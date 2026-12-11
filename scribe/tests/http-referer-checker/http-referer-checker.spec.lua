-- Native Sirius-dialect bounded external script reference observer (http-referer-checker).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded native observation for retained/nse/http-referer-checker.nse:
--   * Wire budget: strictly 1 ordinary, endpoint-bound, credential-free HTTP
--     GET / via Scribe's host HTTP capability. Never crawls links, never
--     follows redirects, never contacts referenced scripts or external hosts,
--     and never sends custom headers or credentials.
--   * Single-page HTML analysis: inspects only the bounded response slice of
--     GET / (up to 16 KiB) with linear-time HTML comment, raw-text (<script>,
--     <style>, <textarea>, <title>, <xmp>, <iframe>, <noembed>, <noframes>),
--     inert <template>, and <base href> handling. Classifies <script src>
--     references using origin semantics (scheme, host, effective port).
--   * Zero URL/path/secret retention: emits categories and integer counts only;
--     never emits referenced URLs, hostnames, paths, queries, cookies,
--     credentials, raw headers, or response bodies in output, summaries, or logs.
--   * Inventory only: always returns verdict = "unknown" with zero findings;
--     never claims a vulnerability from external script inclusion.
--   * Dispatch: protocol-only static TCP match, permissive default (eligible on
--     missing, unknown, conflicting, and nonstandard-port targets), with shared
--     "identity-filtered" and "disabled" modes sending zero connects on skip.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local FIXED_PATH = "/"
local MAX_TAG_BYTES = 4096
local MAX_ATTRS_PER_TAG = 64
local MAX_SCRIPT_TAGS = 256
local MAX_SCAN_TOKENS = 4096
local MAX_URL_BYTES = 2048

local REDIRECT_STATUSES = { [300] = true, [301] = true, [302] = true, [303] = true, [307] = true, [308] = true }
local RAW_TEXT_TAGS = {
  script = true, style = true, textarea = true, title = true,
  xmp = true, iframe = true, noembed = true, noframes = true, noscript = true,
}

-- WHATWG MIME Sniffing §4.3 executable JavaScript MIME types plus "module".
local JS_SCRIPT_TYPES = {
  [""] = true, ["module"] = true,
  ["application/ecmascript"] = true, ["application/javascript"] = true,
  ["application/x-ecmascript"] = true, ["application/x-javascript"] = true,
  ["text/ecmascript"] = true, ["text/javascript"] = true,
  ["text/javascript1.0"] = true, ["text/javascript1.1"] = true,
  ["text/javascript1.2"] = true, ["text/javascript1.3"] = true,
  ["text/javascript1.4"] = true, ["text/javascript1.5"] = true,
  ["text/jscript"] = true, ["text/livescript"] = true,
  ["text/x-ecmascript"] = true, ["text/x-javascript"] = true,
}

local NAMED_ENTITIES = { amp = "&", lt = "<", gt = ">", quot = "\"", apos = "'" }
local HTML_MARKUP_HINTS = { "<!doctype", "<html", "<head", "<body", "<script", "<base", "<title", "<meta", "<div", "<p" }

local function is_ascii_ws(b)
  return b == 32 or b == 9 or b == 10 or b == 13 or b == 12
end

local function trim_ascii_ws(text)
  if type(text) ~= "string" then return "" end
  local s, e = 1, #text
  while s <= e and is_ascii_ws(text:byte(s)) do s = s + 1 end
  while e >= s and is_ascii_ws(text:byte(e)) do e = e - 1 end
  return s > e and "" or text:sub(s, e)
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function split_char(s, sep_byte)
  local parts, start_idx = {}, 1
  for i = 1, #s do
    if s:byte(i) == sep_byte then
      parts[#parts + 1] = s:sub(start_idx, i - 1)
      start_idx = i + 1
    end
  end
  parts[#parts + 1] = s:sub(start_idx)
  return parts
end

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local pat = needle:gsub("([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
  return s:find(pat, init)
end

local function decode_html_entities(raw)
  if type(raw) ~= "string" or not find_plain(raw, "&", 1) then return raw or "" end
  local out, pos, len, count = {}, 1, #raw, 0
  while pos <= len do
    local amp = find_plain(raw, "&", pos)
    if not amp or count >= 128 then
      out[#out + 1] = raw:sub(pos)
      break
    end
    if amp > pos then out[#out + 1] = raw:sub(pos, amp - 1) end
    local semi = find_plain(raw, ";", amp + 1)
    local repl = nil
    if semi and (semi - amp) <= 12 then
      local entity = raw:sub(amp + 1, semi - 1)
      local lowered = entity:lower()
      if NAMED_ENTITIES[lowered] then
        repl = NAMED_ENTITIES[lowered]
      elseif entity:sub(1, 2) == "#x" or entity:sub(1, 2) == "#X" then
        local hex = entity:sub(3)
        if #hex >= 1 and #hex <= 6 and hex:match("^[0-9A-Fa-f]+$") then
          local cp = tonumber(hex, 16)
          if cp and cp >= 0 and cp <= 127 then repl = string.char(cp) end
        end
      elseif entity:sub(1, 1) == "#" then
        local dec = entity:sub(2)
        if #dec >= 1 and #dec <= 7 and dec:match("^%d+$") then
          local cp = tonumber(dec, 10)
          if cp and cp >= 0 and cp <= 127 then repl = string.char(cp) end
        end
      end
    end
    if repl ~= nil then
      out[#out + 1] = repl
      pos = semi + 1
      count = count + 1
    else
      out[#out + 1] = "&"
      pos = amp + 1
    end
  end
  return table.concat(out)
end

local function parse_media_type(raw)
  if type(raw) ~= "string" or raw == "" then return nil end
  local media = trim_ascii_ws(raw:match("^([^;]+)") or ""):lower()
  if media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") then return media end
  return nil
end

local function is_executable_script_type(raw_type)
  if raw_type == nil then return true end
  local cleaned = trim_ascii_ws(raw_type:match("^([^;]+)") or ""):lower()
  return JS_SCRIPT_TYPES[cleaned] == true
end

local function is_binary_body(body)
  local check_len = math.min(#body, 2048)
  if check_len == 0 then return false end
  local ctrl = 0
  for i = 1, check_len do
    local b = body:byte(i)
    if b == 0 then return true end
    if b < 32 and b ~= 9 and b ~= 10 and b ~= 13 and b ~= 12 then ctrl = ctrl + 1 end
  end
  return (ctrl * 10) > check_len
end

local function has_html_markup_hint(body_lower)
  local prefix = body_lower:sub(1, 2048)
  for _, token in ipairs(HTML_MARKUP_HINTS) do
    if prefix:find(token, 1, true) then return true end
  end
  return false
end

local function parse_canonical_octet(label)
  if #label == 0 or #label > 3 or (#label > 1 and label:byte(1) == 48) or not label:match("^%d+$") then
    return nil
  end
  local n = tonumber(label)
  return (n and n >= 0 and n <= 255) and n or nil
end

local function parse_canonical_ipv4(host)
  if type(host) ~= "string" or #host < 7 or #host > 15 then return nil end
  local labels = split_char(host, 46)
  if #labels ~= 4 then return nil end
  local o1 = parse_canonical_octet(labels[1])
  local o2 = parse_canonical_octet(labels[2])
  local o3 = parse_canonical_octet(labels[3])
  local o4 = parse_canonical_octet(labels[4])
  if not (o1 and o2 and o3 and o4) then return nil end
  return string.format("%d.%d.%d.%d", o1, o2, o3, o4), o1, o2, o3, o4
end

local function canonicalize_ipv6(literal)
  if type(literal) ~= "string" or #literal < 2 or #literal > 45 or not literal:find(":", 1, true) then return nil end
  if not literal:match("^[0-9A-Fa-f:%.]+$") or literal:find(":::", 1, true) then return nil end
  local dcolon_s, dcolon_e = find_plain(literal, "::", 1)
  local has_dcolon = dcolon_s ~= nil
  if has_dcolon and find_plain(literal, "::", dcolon_e + 1) then return nil end
  if (literal:sub(1, 1) == ":" and literal:sub(1, 2) ~= "::")
    or (literal:sub(-1) == ":" and literal:sub(-2) ~= "::") then
    return nil
  end

  local function parse_side(side, allow_v4_tail)
    local out = {}
    if side == "" then return out end
    local parts = split_char(side, 58)
    for i, part in ipairs(parts) do
      if part == "" then return nil end
      if part:find(".", 1, true) then
        if not allow_v4_tail or i ~= #parts then return nil end
        local ip, o1, o2, o3, o4 = parse_canonical_ipv4(part)
        if not ip then return nil end
        out[#out + 1] = o1 * 256 + o2
        out[#out + 1] = o3 * 256 + o4
      else
        if #part > 4 or not part:match("^[0-9A-Fa-f]+$") then return nil end
        out[#out + 1] = tonumber(part, 16)
      end
    end
    return out
  end

  local left = parse_side(has_dcolon and literal:sub(1, dcolon_s - 1) or literal, not has_dcolon)
  if not left then return nil end
  local right = has_dcolon and parse_side(literal:sub(dcolon_e + 1), true) or {}
  if not right then return nil end
  local total = #left + #right
  if (has_dcolon and total >= 8) or (not has_dcolon and total ~= 8) then return nil end

  local groups = {}
  for _, v in ipairs(left) do groups[#groups + 1] = string.format("%04x", v) end
  if has_dcolon then
    for _ = 1, (8 - total) do groups[#groups + 1] = "0000" end
  end
  for _, v in ipairs(right) do groups[#groups + 1] = string.format("%04x", v) end
  return table.concat(groups, ":")
end

local function is_numeric_like_label(label)
  return label:match("^%d+$") ~= nil or label:match("^0[xX][0-9A-Fa-f]+$") ~= nil
end

local function is_valid_dns_hostname(core, labels)
  if #core == 0 or #core > 253 or labels[#labels]:match("^%d+$") then return false end
  for _, label in ipairs(labels) do
    if #label == 0 or #label > 63 then return false end
    if not label:match("^[A-Za-z0-9]$") and not label:match("^[A-Za-z0-9][A-Za-z0-9%-]*[A-Za-z0-9]$") then
      return false
    end
  end
  return true
end

local function default_port_for_scheme(scheme)
  return scheme == "https" and 443 or 80
end

local function normalize_target_host(raw_host)
  local host = trim_ascii_ws(raw_host):lower()
  if host:find(":", 1, true) then
    return canonicalize_ipv6(host) or host
  end
  return host
end

local function compare_origins(ref_origin, page_origin)
  if ref_origin.scheme == page_origin.scheme
    and ref_origin.host == page_origin.host
    and ref_origin.port == page_origin.port then
    return "same_origin"
  end
  if ref_origin.host ~= page_origin.host then return "external_cross_host" end
  if ref_origin.scheme ~= page_origin.scheme then return "external_same_host_cross_scheme" end
  return "external_same_host_cross_port"
end

local function parse_optional_port(port_str, scheme)
  if port_str == "" then return default_port_for_scheme(scheme), true end
  if #port_str > 5 or not port_str:match("^[1-9]%d*$") then return nil, false end
  local n = tonumber(port_str)
  if not n or n < 1 or n > 65535 then return nil, false end
  return n, true
end

local function parse_authority(authority, scheme)
  if authority == "" then return { status = "malformed", code = "empty_authority" } end
  if authority:find("@", 1, true) then return { status = "ambiguous", code = "userinfo_authority" } end
  if authority:find("\\", 1, true) then return { status = "ambiguous", code = "backslash_authority" } end

  if authority:sub(1, 1) == "[" then
    local close_pos = find_plain(authority, "]", 2)
    if not close_pos then return { status = "malformed", code = "malformed_ip_literal" } end
    local literal = authority:sub(2, close_pos - 1)
    local tail = authority:sub(close_pos + 1)
    local port = default_port_for_scheme(scheme)
    if tail ~= "" then
      if tail:sub(1, 1) ~= ":" then return { status = "malformed", code = "invalid_port" } end
      local p, ok_p = parse_optional_port(tail:sub(2), scheme)
      if not ok_p then return { status = "malformed", code = "invalid_port" } end
      port = p
    end
    local canon_v6 = canonicalize_ipv6(literal)
    if not canon_v6 then return { status = "malformed", code = "malformed_ip_literal" } end
    return { status = "ok", origin = { scheme = scheme, host = canon_v6, port = port } }
  end

  if authority:find("[", 1, true) or authority:find("]", 1, true) then
    return { status = "malformed", code = "malformed_host" }
  end

  local host, port = authority, default_port_for_scheme(scheme)
  local colon_pos = find_plain(authority, ":", 1)
  if colon_pos then
    if find_plain(authority, ":", colon_pos + 1) then return { status = "malformed", code = "invalid_port" } end
    host = authority:sub(1, colon_pos - 1)
    local p, ok_p = parse_optional_port(authority:sub(colon_pos + 1), scheme)
    if not ok_p then return { status = "malformed", code = "invalid_port" } end
    port = p
  end

  if host == "" then return { status = "malformed", code = "empty_host" } end
  if host:find("%", 1, true) then return { status = "ambiguous", code = "percent_encoded_host" } end
  for i = 1, #host do
    if host:byte(i) >= 128 then return { status = "ambiguous", code = "non_ascii_host" } end
  end
  if not host:match("^[A-Za-z0-9%.%-]+$") then return { status = "malformed", code = "malformed_host" } end

  local has_trailing_dot = host:sub(-1) == "."
  local core = has_trailing_dot and host:sub(1, -2) or host
  if core == "" or core:sub(1, 1) == "." or core:find("..", 1, true) then
    return { status = "malformed", code = "malformed_host" }
  end

  if not has_trailing_dot then
    local canonical_ip = parse_canonical_ipv4(core)
    if canonical_ip then
      return { status = "ok", origin = { scheme = scheme, host = canonical_ip, port = port } }
    end
  end

  local labels = split_char(core, 46)
  local all_numeric_like = true
  for _, label in ipairs(labels) do
    if not is_numeric_like_label(label) then
      all_numeric_like = false
      break
    end
  end
  if all_numeric_like then
    if #labels > 4 then return { status = "malformed", code = "invalid_ipv4_literal" } end
    if #labels == 4 then
      for _, label in ipairs(labels) do
        if label:match("^%d+$") then
          local n = tonumber(label)
          if not n or n > 255 then return { status = "malformed", code = "invalid_ipv4_literal" } end
        end
      end
    end
    return { status = "ambiguous", code = "noncanonical_ipv4_host" }
  end

  if is_valid_dns_hostname(core, labels) then
    return { status = "ok", origin = { scheme = scheme, host = host:lower(), port = port } }
  end
  return { status = "malformed", code = "malformed_host" }
end

local function classify_url_reference(raw_val, base_state)
  local val = trim_ascii_ws(raw_val)
  if val == "" then return { status = "empty" } end
  if #val > MAX_URL_BYTES then return { status = "ambiguous", code = "url_exceeds_limit" } end
  for i = 1, #val do
    local b = val:byte(i)
    if b <= 32 or b == 127 then return { status = "malformed", code = "invalid_uri_chars" } end
  end
  if val:sub(1, 1) == "\\" then return { status = "ambiguous", code = "backslash_url" } end

  local function resolve_relative()
    if base_state.status ~= "ok" then
      return { status = base_state.status, form = "relative", code = "base_origin_unresolved" }
    end
    return { status = "ok", form = "relative", origin = base_state.origin }
  end

  -- Network-path / scheme-relative reference: //authority...
  if val:sub(1, 2) == "//" then
    if val:sub(1, 3) == "///" then
      return { status = "ambiguous", form = "scheme_relative", code = "empty_network_path_authority" }
    end
    if base_state.status ~= "ok" then
      return { status = base_state.status, form = "scheme_relative", code = "base_origin_unresolved" }
    end
    local rest = val:sub(3)
    local delim = rest:find("[/%?#]")
    local parsed = parse_authority(delim and rest:sub(1, delim - 1) or rest, base_state.origin.scheme)
    parsed.form = "scheme_relative"
    return parsed
  end

  local first = val:sub(1, 1)
  if first == "/" or first == "?" or first == "#" then return resolve_relative() end

  local delim_pos = val:find("[:/%?#\\]")
  if not delim_pos then return resolve_relative() end
  local delim_ch = val:sub(delim_pos, delim_pos)
  if delim_ch == "\\" then return { status = "ambiguous", code = "backslash_url" } end
  if delim_ch ~= ":" then return resolve_relative() end

  local scheme_raw = val:sub(1, delim_pos - 1)
  if not scheme_raw:match("^[A-Za-z][A-Za-z0-9%+%-%.]*$") then
    return { status = "malformed", code = "invalid_scheme" }
  end
  local scheme = scheme_raw:lower()
  if scheme ~= "http" and scheme ~= "https" then
    return { status = "non_http_scheme", form = "other_scheme", code = "non_http_scheme" }
  end

  local after_colon = val:sub(delim_pos + 1)
  if after_colon:sub(1, 2) ~= "//" then
    return { status = "ambiguous", form = "absolute", code = "http_scheme_without_authority_prefix" }
  end
  local rest = after_colon:sub(3)
  local auth_delim = rest:find("[/%?#]")
  local parsed = parse_authority(auth_delim and rest:sub(1, auth_delim - 1) or rest, scheme)
  parsed.form = "absolute"
  return parsed
end

local function find_rawtext_close(body_lower, tag_name, start_pos)
  local needle = "</" .. tag_name
  local nlen, len, pos = #needle, #body_lower, start_pos
  while pos <= len do
    local s = find_plain(body_lower, needle, pos)
    if not s then return nil end
    local after = s + nlen
    local b = after <= len and body_lower:byte(after) or nil
    if b == 62 or b == 47 or is_ascii_ws(b) then
      local gt = find_plain(body_lower, ">", after)
      return gt and (gt + 1) or nil
    end
    pos = after
  end
  return nil
end

local function parse_start_tag(body, start_pos, capture_attrs)
  local len = #body
  local max_end = math.min(len, start_pos + MAX_TAG_BYTES)
  local pos, attr_count = start_pos, 0
  local attrs = capture_attrs and {} or nil

  while pos <= max_end do
    while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
    if pos > max_end then break end
    local b = body:byte(pos)
    if b == 62 then return pos, attrs, false, false, false end
    if b == 47 then
      if pos + 1 <= max_end and body:byte(pos + 1) == 62 then
        return pos + 1, attrs, true, false, false
      end
      pos = pos + 1
    else
      local name_start = pos
      while pos <= max_end do
        local nb = body:byte(pos)
        if is_ascii_ws(nb) or nb == 61 or nb == 62 or nb == 47 then break end
        pos = pos + 1
      end
      local attr_name = capture_attrs and body:sub(name_start, pos - 1):lower() or nil
      while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
      local attr_val = ""
      if pos <= max_end and body:byte(pos) == 61 then
        pos = pos + 1
        while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
        if pos <= max_end then
          local qb = body:byte(pos)
          if qb == 34 or qb == 39 then
            pos = pos + 1
            local rel_q = body:sub(pos, max_end):find(string.char(qb), 1, true)
            if not rel_q then
              local has_later = (max_end < len) and (find_plain(body, string.char(qb), max_end + 1) ~= nil)
              return nil, nil, false, (not has_later), has_later
            end
            local close_q = pos + rel_q - 1
            if capture_attrs then attr_val = body:sub(pos, close_q - 1) end
            pos = close_q + 1
          else
            local val_start = pos
            while pos <= max_end do
              local vb = body:byte(pos)
              if is_ascii_ws(vb) or vb == 62 then break end
              pos = pos + 1
            end
            if capture_attrs then attr_val = body:sub(val_start, pos - 1) end
          end
        end
      end
      attr_count = attr_count + 1
      if capture_attrs and attr_name and attr_name ~= "" and attr_count <= MAX_ATTRS_PER_TAG then
        if attrs[attr_name] == nil then attrs[attr_name] = attr_val end
      end
      if capture_attrs and attr_count > MAX_ATTRS_PER_TAG then
        return nil, nil, false, false, true
      end
    end
  end

  local hit_eof = (pos > len)
  return nil, nil, false, hit_eof, (not hit_eof)
end

local function scan_html_scripts(body, body_lower, page_origin, is_xhtml, body_truncated)
  local len, pos, steps = #body, 1, 0
  local template_depth = 0
  local parse_truncated, limit_reached = false, false
  local diagnostics, diag_seen = {}, {}
  local base_state = { status = "ok", origin = page_origin, seen = false, relation = "none" }
  local seen_external_origins = {}
  local counts = {
    script_tags_total = 0, inline_scripts = 0, script_src_total = 0,
    external_script_refs = 0, distinct_external_origins = 0,
    external_cross_host = 0, external_same_host_cross_scheme = 0, external_same_host_cross_port = 0,
    external_http_refs = 0, external_https_refs = 0, base_resolved_external_refs = 0,
    same_origin_script_refs = 0, non_http_scheme_refs = 0, empty_src_refs = 0,
    non_js_type_src_refs = 0, ambiguous_src_refs = 0, malformed_src_refs = 0,
    absolute_refs = 0, scheme_relative_refs = 0, relative_refs = 0,
  }

  local function mark_eof()
    if body_truncated then parse_truncated = true end
  end

  local function apply_base_href(raw_href)
    base_state.seen = true
    local parsed_base = classify_url_reference(decode_html_entities(raw_href), { status = "ok", origin = page_origin })
    if parsed_base.status == "empty" then
      base_state.status, base_state.origin, base_state.relation = "ok", page_origin, "same_origin"
    elseif parsed_base.status == "ok" then
      base_state.status, base_state.origin = "ok", parsed_base.origin
      base_state.relation = compare_origins(parsed_base.origin, page_origin)
      if base_state.relation ~= "same_origin" then add_unique(diagnostics, diag_seen, "external_base_href") end
    elseif parsed_base.status == "non_http_scheme" then
      base_state.status, base_state.relation = "non_http_scheme", "non_http_scheme"
      add_unique(diagnostics, diag_seen, "non_http_base_href")
    else
      base_state.status, base_state.relation = "ambiguous", "ambiguous"
      add_unique(diagnostics, diag_seen, "ambiguous_base_href")
    end
  end

  local function record_script_src(raw_src)
    counts.script_src_total = counts.script_src_total + 1
    local ref = classify_url_reference(decode_html_entities(raw_src), base_state)
    if ref.form == "absolute" then
      counts.absolute_refs = counts.absolute_refs + 1
    elseif ref.form == "scheme_relative" then
      counts.scheme_relative_refs = counts.scheme_relative_refs + 1
    elseif ref.form == "relative" then
      counts.relative_refs = counts.relative_refs + 1
    end

    if ref.status == "empty" then
      counts.empty_src_refs = counts.empty_src_refs + 1
    elseif ref.status == "non_http_scheme" then
      counts.non_http_scheme_refs = counts.non_http_scheme_refs + 1
    elseif ref.status == "ambiguous" then
      counts.ambiguous_src_refs = counts.ambiguous_src_refs + 1
      if ref.code then add_unique(diagnostics, diag_seen, "src_" .. ref.code) end
    elseif ref.status == "malformed" then
      counts.malformed_src_refs = counts.malformed_src_refs + 1
      if ref.code then add_unique(diagnostics, diag_seen, "src_" .. ref.code) end
    elseif ref.status == "ok" then
      local rel = compare_origins(ref.origin, page_origin)
      if rel == "same_origin" then
        counts.same_origin_script_refs = counts.same_origin_script_refs + 1
      else
        counts.external_script_refs = counts.external_script_refs + 1
        counts[rel] = counts[rel] + 1
        if ref.origin.scheme == "https" then
          counts.external_https_refs = counts.external_https_refs + 1
        else
          counts.external_http_refs = counts.external_http_refs + 1
        end
        if ref.form == "relative" then
          counts.base_resolved_external_refs = counts.base_resolved_external_refs + 1
        end
        local key = ref.origin.scheme .. "|" .. ref.origin.host .. "|" .. tostring(ref.origin.port)
        if not seen_external_origins[key] then
          seen_external_origins[key] = true
          counts.distinct_external_origins = counts.distinct_external_origins + 1
        end
      end
    end
  end

  while pos <= len do
    local lt = find_plain(body, "<", pos)
    if not lt then break end
    steps = steps + 1
    if steps > MAX_SCAN_TOKENS then
      limit_reached = true
      add_unique(diagnostics, diag_seen, "scan_token_limit_reached")
      break
    end

    local b2 = lt + 1 <= len and body:byte(lt + 1) or nil
    if not b2 then mark_eof(); break end

    if b2 == 33 then -- '!' comment / CDATA / declaration
      if body:sub(lt, lt + 3) == "<!--" then
        if body:sub(lt, lt + 4) == "<!-->" then
          pos = lt + 5
        elseif body:sub(lt, lt + 5) == "<!--->" then
          pos = lt + 6
        else
          local close_s, close_e = body:find("%-%-!?>", lt + 4)
          if not close_s then mark_eof(); break end
          pos = close_e + 1
        end
      elseif body_lower:sub(lt, lt + 8) == "<![cdata[" then
        local close_s, close_e = find_plain(body, "]]>", lt + 9)
        if not close_s then mark_eof(); break end
        pos = close_e + 1
      else
        local gt = find_plain(body, ">", lt + 2)
        if not gt then mark_eof(); break end
        pos = gt + 1
      end
    elseif b2 == 63 or b2 == 47 then -- '?' processing instruction or '/' closing tag
      local gt = find_plain(body, ">", lt + 2)
      if not gt then mark_eof(); break end
      if b2 == 47 and template_depth > 0 and body_lower:sub(lt, lt + 9) == "</template" then
        local after = body:byte(lt + 10)
        if after == 62 or after == 47 or is_ascii_ws(after) then template_depth = template_depth - 1 end
      end
      pos = gt + 1
    elseif (b2 >= 65 and b2 <= 90) or (b2 >= 97 and b2 <= 122) then
      local name_end = lt + 1
      while name_end <= len do
        local nb = body:byte(name_end)
        if (nb >= 65 and nb <= 90) or (nb >= 97 and nb <= 122)
          or (nb >= 48 and nb <= 57) or nb == 45 or nb == 95 or nb == 58 then
          name_end = name_end + 1
        else
          break
        end
      end
      local after_b = name_end <= len and body:byte(name_end) or nil
      if not after_b then mark_eof(); break end
      if not (is_ascii_ws(after_b) or after_b == 62 or after_b == 47) then
        pos = lt + 1
      else
        local tag_name = body_lower:sub(lt + 1, name_end - 1)
        local capture = template_depth == 0 and (tag_name == "script" or tag_name == "base")
        local tag_end, attrs, self_closing, hit_eof, hit_tag_limit = parse_start_tag(body, name_end, capture)

        if not tag_end then
          if hit_eof then mark_eof(); break end
          if capture or hit_tag_limit then
            limit_reached = true
            add_unique(diagnostics, diag_seen, "tag_parse_limit_reached")
          end
          local fallback_gt = find_plain(body, ">", name_end)
          if not fallback_gt then mark_eof(); break end
          pos = fallback_gt + 1
        else
          pos = tag_end + 1
          if tag_name == "template" then
            if not (is_xhtml and self_closing) then template_depth = template_depth + 1 end
          elseif tag_name == "plaintext" and not is_xhtml then
            break
          elseif tag_name == "base" and capture then
            if (not base_state.seen) and attrs and attrs["href"] ~= nil then
              apply_base_href(attrs["href"])
            end
          elseif tag_name == "script" and capture then
            counts.script_tags_total = counts.script_tags_total + 1
            if counts.script_tags_total > MAX_SCRIPT_TAGS then
              counts.script_tags_total = MAX_SCRIPT_TAGS
              limit_reached = true
              add_unique(diagnostics, diag_seen, "script_tag_limit_reached")
              break
            end
            if attrs["src"] == nil then
              counts.inline_scripts = counts.inline_scripts + 1
            elseif not is_executable_script_type(attrs["type"]) then
              counts.non_js_type_src_refs = counts.non_js_type_src_refs + 1
            else
              record_script_src(attrs["src"])
            end
          end
          if RAW_TEXT_TAGS[tag_name] then
            if not (is_xhtml and self_closing) then
              local next_pos = find_rawtext_close(body_lower, tag_name, pos)
              if not next_pos then mark_eof(); break end
              pos = next_pos
            end
          end
        end
      end
    else
      pos = lt + 1
    end
  end

  return {
    counts = counts,
    base_state = base_state,
    parse_truncated = parse_truncated,
    limit_reached = limit_reached,
    diagnostics = diagnostics,
  }
end

local function observe_http_referer_checker(ctx)
  local tls = ctx.target.tls == true
  local resp = ctx.http_get(FIXED_PATH)

  if not resp.ok then
    return {
      identity = {
        confidence = "none",
        basis = "No valid HTTP response was received from fixed path '/'.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "Passive HTTP GET / failed before HTML script references could be observed.",
        observations = {
          method = "GET", request_path = FIXED_PATH, tls = tls,
          requests_sent = ctx.io_stats().requests_attempted,
          credentials_sent = false, crawled = false,
          referenced_resources_contacted = false, redirect_followed = false,
          classification = "unavailable", external_scripts_observed = false,
          counts_complete = false,
        },
      },
      reason = {
        code = resp.error_code or "transport_error",
        detail = "Endpoint did not return a valid HTTP response.",
      },
    }
  end

  local status = resp.status
  local raw_ct = resp.header_first("content-type")
  local media_type = parse_media_type(raw_ct)
  local media_category = "non_html"
  if media_type == nil then
    media_category = (raw_ct == nil or trim_ascii_ws(raw_ct) == "") and "missing" or "non_html"
  elseif media_type == "text/html" then
    media_category = "html"
  elseif media_type == "application/xhtml+xml" then
    media_category = "xhtml"
  end

  local body = resp.body_slice or ""
  local body_truncated = resp.body_truncated == true
  local cl_raw = resp.header_first("content-length")
  local ce_raw = resp.header_first("content-encoding")
  if (not body_truncated) and cl_raw and (not ce_raw or trim_ascii_ws(ce_raw) == "") then
    local cl_num = tonumber(trim_ascii_ws(cl_raw))
    if cl_num and cl_num > #body then body_truncated = true end
  end

  local function base_obs(classification)
    return {
      method = "GET", request_path = FIXED_PATH, tls = tls,
      requests_sent = 1, credentials_sent = false, crawled = false,
      referenced_resources_contacted = false, redirect_followed = false,
      http_status = status, media_type_category = media_category,
      body_bytes = resp.body_bytes or #body, body_truncated = body_truncated,
      parse_truncated = false, counts_complete = false,
      classification = classification, external_scripts_observed = false,
      base_href_present = false, base_origin_relation = "none",
    }
  end

  local function make_identity(extra_signal)
    local signals = { "http_status_" .. tostring(status) }
    if extra_signal then signals[#signals + 1] = extra_signal end
    return {
      service = tls and "https" or "http",
      confidence = "medium",
      signals = signals,
      basis = "Observed valid HTTP status " .. tostring(status) .. " over " .. (tls and "TLS" or "plaintext TCP") .. ".",
    }
  end

  local function inconclusive(cls, code, summary, detail)
    return {
      identity = make_identity(code),
      assessment = {
        verdict = "unknown", outcome = "inconclusive", confidence = "none",
        summary = summary, observations = base_obs(cls),
      },
      reason = { code = code, detail = detail },
    }
  end

  if REDIRECT_STATUSES[status] then
    return inconclusive(
      "redirect_not_followed", "redirect_not_followed",
      "HTTP GET / returned redirect status " .. tostring(status) .. "; redirects are not followed.",
      "Endpoint returned an HTTP redirect; redirects are never followed by this single-page observation."
    )
  end
  if status == 401 or status == 407 then
    return inconclusive(
      "auth_required", "auth_required",
      "HTTP GET / returned authentication challenge " .. tostring(status) .. "; credentials are never sent.",
      "Endpoint required authentication; unauthenticated single-page inspection could not read the HTML document."
    )
  end
  if status ~= 200 then
    return inconclusive(
      "non_200_status", "non_200_http_status",
      "HTTP GET / returned non-200 status " .. tostring(status) .. "; landing page HTML was not inspected.",
      "Only HTTP 200 HTML responses are inspected for landing-page script references."
    )
  end
  if media_category == "non_html" then
    return inconclusive(
      "non_html_content_type", "non_html_content_type",
      "HTTP 200 response on GET / declared a non-HTML Content-Type; no HTML document was inspected.",
      "Response Content-Type is not HTML or XHTML; script reference observation requires an HTML document."
    )
  end
  if #body == 0 then
    return inconclusive(
      "empty_body", "empty_body",
      "HTTP 200 response on GET / had an empty body; no HTML document was available to inspect.",
      "Empty HTTP 200 response body provided no HTML document to inspect."
    )
  end
  if is_binary_body(body) then
    return inconclusive(
      "binary_body", "binary_body",
      "HTTP 200 response on GET / contained binary data rather than HTML.",
      "Response body contained binary bytes rather than parseable HTML."
    )
  end

  local body_lower = body:lower()
  if media_category == "missing" and not has_html_markup_hint(body_lower) then
    return inconclusive(
      "non_html_content_type", "missing_content_type_non_html",
      "HTTP 200 response on GET / omitted Content-Type and lacked HTML markup.",
      "Response omitted Content-Type and did not contain recognizable HTML markup."
    )
  end

  local page_origin = {
    scheme = tls and "https" or "http",
    host = normalize_target_host(ctx.target.host),
    port = ctx.target.port,
  }
  local parsed = scan_html_scripts(body, body_lower, page_origin, media_category == "xhtml", body_truncated)
  local c = parsed.counts
  local counts_complete = (not body_truncated) and (not parsed.parse_truncated) and (not parsed.limit_reached)
  local has_ambiguous = (c.ambiguous_src_refs > 0) or (c.malformed_src_refs > 0)
  local external_observed = c.external_script_refs > 0

  local classification, outcome, confidence, reason_code, reason_detail, summary
  if external_observed then
    outcome = "observed"
    classification = counts_complete and "external_scripts_observed" or "external_scripts_observed_truncated"
    confidence = (counts_complete and (not has_ambiguous) and media_category ~= "missing") and "high" or "medium"
    reason_code = classification
    reason_detail = counts_complete
      and "Observed external script src reference(s) on GET /; categories and counts only, referenced resources were not contacted, and no vulnerability is claimed."
      or "Observed external script src reference(s) before bounded read or parse limits were reached; counts are lower bounds, referenced resources were not contacted, and no vulnerability is claimed."
    summary = string.format(
      "Observed %d external script reference(s) across %d distinct external origin(s) on GET / (%d same-origin, %d inline%s); observational counts only.",
      c.external_script_refs, c.distinct_external_origins, c.same_origin_script_refs, c.inline_scripts,
      counts_complete and "" or ", truncated"
    )
  elseif not counts_complete then
    classification, outcome, confidence, reason_code = "truncated_inconclusive", "inconclusive", "none", "response_truncated"
    reason_detail = "Response body or HTML scan reached bounded limits with 0 external script references in the inspected prefix; absence across the full document could not be confirmed."
    summary = "HTTP 200 HTML response on GET / reached bounded read or parse limits before full-page script inspection could complete."
  elseif has_ambiguous then
    classification, outcome, confidence, reason_code = "ambiguous_script_references", "inconclusive", "low", "ambiguous_script_references"
    reason_detail = "Observed 0 confirmed external script references, but one or more script src values or base URL references were ambiguous or malformed."
    summary = string.format(
      "Inspected GET / HTML response; 0 confirmed external script references, but %d ambiguous and %d malformed script src reference(s) prevented a clean negative result.",
      c.ambiguous_src_refs, c.malformed_src_refs
    )
  else
    classification, outcome, reason_code = "no_external_scripts", "not_matched", "no_external_scripts_observed"
    confidence = (media_category == "missing") and "medium" or "high"
    reason_detail = "Completed bounded single-page HTML inspection of GET / with 0 external script references observed."
    summary = string.format(
      "Inspected GET / HTML response; observed 0 external script references (%d same-origin, %d inline).",
      c.same_origin_script_refs, c.inline_scripts
    )
  end

  local obs = base_obs(classification)
  obs.parse_truncated = parsed.parse_truncated
  obs.counts_complete = counts_complete
  obs.external_scripts_observed = external_observed
  obs.base_href_present = parsed.base_state.seen
  obs.base_origin_relation = parsed.base_state.relation
  obs.counts = c
  if #parsed.diagnostics > 0 then obs.diagnostics = parsed.diagnostics end

  return {
    identity = make_identity(classification),
    assessment = {
      verdict = "unknown", outcome = outcome, confidence = confidence,
      summary = summary, observations = obs,
    },
    reason = { code = reason_code, detail = reason_detail },
  }
end

local MODULE_SPEC = {
  id = "http-referer-checker",
  name = "HTTP External Script Reference Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http", "https", "http-alt", "https-alt",
      "http-proxy", "https-proxy", "ssl/http", "ssl/https",
      "http-mgmt", "https-mgmt", "www", "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8180, 8443, 8888, 9080, 9090 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 64,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_list_items = 24,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_nodes = 200,
    max_output_bytes = 8192,
    max_output_depth = 6,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument (fixed single GET '/', no crawling, custom paths, headers, or redirect following)"
      end
    end
    return true
  end,
  observe = observe_http_referer_checker,
}
