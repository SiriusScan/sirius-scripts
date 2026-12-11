-- Native Sirius-dialect HTTP Cross-Domain Policy Collector (http-cross-domain-policy).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded, zero-auth, read-only inventory collector for the two fixed public
-- cross-domain policy documents on a caller-supplied TCP HTTP(S) endpoint:
--   1. GET /crossdomain.xml         (Adobe Cross-Domain Policy File spec)
--   2. GET /clientaccesspolicy.xml  (Microsoft Silverlight Client Access Policy spec)
--
-- Safety and operational guarantees:
--   * Wire budget: at most 2 read-only HTTP GET requests (the two fixed paths).
--     Never follows redirects, never resolves external DNS, never contacts
--     third-party services (e.g. instantdomainsearch.com), never expands
--     targets, never fetches linked DTDs/resources, never sends credentials or
--     mutating methods.
--   * Dispatch: defaults to "permissive" (runs when service identity is missing
--     or unknown and on nonstandard ports) while enforcing ObservationCore hard
--     protocol/state/port/host guards. Strict identity matching is opt-in via
--     args.dispatch_mode = "identity-filtered", and "disabled" skips with zero
--     requests.
--   * Strict validation: parses XML with a bounded stack-based parser, enforces
--     expected policy root and element schemas, rejects soft 404s, HTML pages,
--     unsupported media types, binary payloads, malformed XML, and incomplete
--     or truncated XML. Commented-out entries are ignored.
--   * Inventory only: always returns verdict = "unknown" with no findings.
--     Inventories validated policy entries, wildcards, and metadata without
--     ever inferring a vulnerability or CVE.
--
-- Supported arguments (args):
--   * args.dispatch_mode:
--       "permissive" (default), "identity-filtered" (opt-in strict HTTP service
--       matching), or "disabled" (zero-request skip).
--   * Unsupported legacy/expansion arguments (truthy domain-lookup /
--     http-cross-domain-policy.domain-lookup, custom path/paths/url, or
--     truthy follow_redirects) fail validate_args before any network I/O.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local CROSSDOMAIN_PATH = "/crossdomain.xml"
local CLIENTACCESS_PATH = "/clientaccesspolicy.xml"

local MAX_XML_ELEMENTS = 512
local MAX_XML_DEPTH = 16
local MAX_XML_ATTRS = 16
local MAX_XML_STEPS = 8192

local MAX_RECORDED_ENTRIES_PER_DOC = 16
local MAX_RECORDED_DOMAINS = 24
local MAX_RECORDED_WILDCARDS = 16

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

local HTML_MEDIA_TYPES = {
  ["text/html"] = true,
  ["application/xhtml+xml"] = true,
}

local ALLOWED_POLICY_MEDIA_TYPES = {
  [""] = true,
  ["application/xml"] = true,
  ["text/xml"] = true,
  ["text/x-cross-domain-policy"] = true,
  ["application/x-cross-domain-policy"] = true,
  ["text/plain"] = true,
}

local HTML_ROOT_TAGS = {
  html = true,
  head = true,
  body = true,
  div = true,
  span = true,
  p = true,
  h1 = true,
  h2 = true,
  title = true,
  script = true,
  section = true,
  main = true,
}

local SOFT_404_XML_ROOTS = {
  error = true,
  errors = true,
  fault = true,
  notfound = true,
  not_found = true,
  errormessage = true,
}

local VALID_SITE_CONTROL_VALUES = {
  ["none"] = true,
  ["master-only"] = true,
  ["by-content-type"] = true,
  ["by-ftp-filename"] = true,
  ["all"] = true,
  ["all-by-content-type"] = true,
}

local function cdp_trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

-- Portable plain substring search from 1-based index `init`.
-- Avoids a quirk in Scribe's pinned golua VM where `s:find(needle, init, true)`
-- with `init > 1` returns indices relative to `init` rather than `s`.
local function find_plain_from(s, needle, init)
  local start = init or 1
  if start < 1 then
    start = 1
  end
  local nlen = #needle
  local slen = #s
  if nlen == 0 then
    return start <= slen + 1 and start or nil
  end
  local last = slen - nlen + 1
  if start > last then
    return nil
  end
  local first_byte = needle:byte(1)
  for i = start, last do
    if s:byte(i) == first_byte then
      if nlen == 1 then
        return i
      end
      local matched = true
      for j = 2, nlen do
        if s:byte(i + j - 1) ~= needle:byte(j) then
          matched = false
          break
        end
      end
      if matched then
        return i
      end
    end
  end
  return nil
end

local function is_xml_ws(b)
  return b == 32 or b == 9 or b == 10 or b == 13
end

local function is_name_start(b)
  if b == nil then
    return false
  end
  return (b >= 65 and b <= 90) or (b >= 97 and b <= 122) or b == 95 or b == 58
end

local function is_name_char(b)
  if b == nil then
    return false
  end
  return is_name_start(b) or (b >= 48 and b <= 57) or b == 45 or b == 46
end

local function add_unique_bounded(list, seen, value, max_items)
  if seen[value] then
    return false, false
  end
  seen[value] = true
  if #list < max_items then
    list[#list + 1] = value
    return true, false
  end
  return true, true
end

local function extract_media_type(resp)
  local raw = resp.header_first("content-type")
  if not raw then
    return ""
  end
  local semi = raw:find(";", 1, true)
  local media = semi and raw:sub(1, semi - 1) or raw
  return cdp_trim(media):lower()
end

local function has_auth_challenge_header(resp)
  return resp.has_header("www-authenticate") or resp.has_header("proxy-authenticate")
end

local function is_binary_body(body)
  local head = body:sub(1, 1024)
  if head:find("\0", 1, true) then
    return true
  end
  local control = 0
  for i = 1, #head do
    local b = head:byte(i)
    if b < 9 or (b > 13 and b < 32) or b == 127 then
      control = control + 1
    end
  end
  return #head > 0 and (control * 10 > #head)
end

local function looks_like_html_text(body)
  local sample = cdp_trim(body:sub(1, 2048)):lower()
  if sample:match("^<!doctype%s+html")
    or sample:match("^<html[%s/>]")
    or sample:match("^<head[%s/>]")
    or sample:match("^<body[%s/>]")
    or sample:match("^<title[%s/>]")
    or sample:match("^<meta[%s/>]")
    or sample:match("^<script[%s/>]") then
    return true
  end
  if sample:find("<!doctype html", 1, true) then
    return true
  end
  local has_html = sample:match("<html[%s>]") or sample:match("<body[%s>]") or sample:match("<head[%s>]")
  local has_close = sample:match("</html") or sample:match("</body") or sample:match("</head")
  return has_html ~= nil and has_close ~= nil
end

local function looks_like_soft_404_text(body)
  local sample = cdp_trim(body:sub(1, 1024)):lower()
  if sample == "" then
    return false
  end
  if sample:find("404", 1, true)
    or sample:find("not found", 1, true)
    or sample:find("no such file", 1, true)
    or sample:find("no such key", 1, true)
    or sample:find("page cannot be found", 1, true)
    or sample:find("cannot get ", 1, true)
    or sample:find("does not exist", 1, true) then
    return true
  end
  return false
end

local function decode_xml_entities(raw)
  if not raw:find("&", 1, true) then
    return raw, nil
  end
  local out = {}
  local pos = 1
  local len = #raw
  local steps = 0
  while pos <= len do
    steps = steps + 1
    if steps > MAX_XML_STEPS then
      return nil, "entity expansion step limit exceeded"
    end
    local amp = find_plain_from(raw, "&", pos)
    if not amp then
      out[#out + 1] = raw:sub(pos)
      break
    end
    if amp > pos then
      out[#out + 1] = raw:sub(pos, amp - 1)
    end
    local semi = find_plain_from(raw, ";", amp + 1)
    if not semi or semi == amp + 1 or (semi - amp) > 16 then
      return nil, "malformed XML entity reference"
    end
    local ent = raw:sub(amp + 1, semi - 1)
    if ent == "amp" then
      out[#out + 1] = "&"
    elseif ent == "lt" then
      out[#out + 1] = "<"
    elseif ent == "gt" then
      out[#out + 1] = ">"
    elseif ent == "quot" then
      out[#out + 1] = "\""
    elseif ent == "apos" then
      out[#out + 1] = "'"
    elseif ent:sub(1, 2) == "#x" or ent:sub(1, 2) == "#X" then
      local hex = ent:sub(3)
      if not hex:match("^[0-9A-Fa-f]+$") then
        return nil, "invalid hex character reference"
      end
      local cp = tonumber(hex, 16)
      if not cp or (cp ~= 9 and (cp < 32 or cp > 126)) then
        return nil, "disallowed character reference codepoint"
      end
      out[#out + 1] = string.char(cp)
    elseif ent:sub(1, 1) == "#" then
      local dec = ent:sub(2)
      if not dec:match("^[0-9]+$") then
        return nil, "invalid numeric character reference"
      end
      local cp = tonumber(dec, 10)
      if not cp or (cp ~= 9 and (cp < 32 or cp > 126)) then
        return nil, "disallowed character reference codepoint"
      end
      out[#out + 1] = string.char(cp)
    else
      return nil, "unsupported or undefined XML entity reference"
    end
    pos = semi + 1
  end
  return table.concat(out), nil
end

local function skip_ws(src, pos, len)
  while pos <= len and is_xml_ws(src:byte(pos)) do
    pos = pos + 1
  end
  return pos
end

local function scan_xml_name(src, pos, len)
  if pos > len or not is_name_start(src:byte(pos)) then
    return nil, pos
  end
  local start = pos
  pos = pos + 1
  while pos <= len and is_name_char(src:byte(pos)) do
    pos = pos + 1
  end
  return src:sub(start, pos - 1), pos
end

local function scan_comment(src, pos, len)
  -- pos points at "<!--"
  local close_idx = find_plain_from(src, "-->", pos + 4)
  if not close_idx then
    return nil, "incomplete_xml", "unterminated XML comment"
  end
  local body = src:sub(pos + 4, close_idx - 1)
  if body:find("--", 1, true) or body:sub(-1) == "-" then
    return nil, "malformed_xml", "invalid '--' sequence inside XML comment"
  end
  return close_idx + 3, nil, nil
end

local function scan_pi(src, pos, len, allow_xml_decl, saw_any_prolog)
  -- pos points at "<?"
  local close_idx = find_plain_from(src, "?>", pos + 2)
  if not close_idx then
    return nil, "incomplete_xml", "unterminated XML processing instruction"
  end
  local target, after_target = scan_xml_name(src, pos + 2, close_idx - 1)
  if not target then
    return nil, "malformed_xml", "invalid XML processing instruction target"
  end
  if after_target <= close_idx - 1 and not is_xml_ws(src:byte(after_target)) then
    return nil, "malformed_xml", "missing whitespace after XML processing instruction target"
  end
  if target:lower() == "xml" then
    if not allow_xml_decl or saw_any_prolog or target ~= "xml" then
      return nil, "malformed_xml", "misplaced, duplicate, or invalid XML declaration"
    end
  end
  return close_idx + 2, nil, nil
end

local function scan_doctype(src, pos, len)
  -- pos points at "<!DOCTYPE" (or case variant)
  local prefix = src:sub(pos, pos + 8)
  local p = pos + 9
  if p > len or not is_xml_ws(src:byte(p)) then
    return nil, nil, "malformed_xml", "invalid DOCTYPE declaration"
  end
  p = skip_ws(src, p, len)
  local name, after_name = scan_xml_name(src, p, len)
  if not name then
    return nil, nil, "malformed_xml", "missing DOCTYPE root name"
  end
  if name:lower() == "html" then
    return nil, name, "html_response", "HTML DOCTYPE declaration rejected"
  end
  if prefix ~= "<!DOCTYPE" then
    return nil, name, "malformed_xml", "non-XML lowercase DOCTYPE declaration"
  end
  p = after_name
  local quote = nil
  while p <= len do
    local b = src:byte(p)
    if quote then
      if b == quote then
        quote = nil
      end
    else
      if b == 34 or b == 39 then
        quote = b
      elseif b == 91 then -- '[' internal DTD subset
        return nil, name, "malformed_xml", "DOCTYPE internal subset is not permitted"
      elseif b == 60 then -- '<'
        return nil, name, "malformed_xml", "unexpected '<' inside DOCTYPE declaration"
      elseif b == 62 then -- '>'
        return p + 1, name, nil, nil
      end
    end
    p = p + 1
  end
  return nil, name, "incomplete_xml", "unterminated DOCTYPE declaration"
end

-- Strict, bounded, single-pass XML 1.0 subset parser for policy validation.
-- Returns: { ok = true, root = node, doctype = string|nil }
--      or: { ok = false, kind = "malformed_xml"|"incomplete_xml"|"html_response", detail = string }
local function parse_xml_strict(src)
  local len = #src
  local pos = 1
  local saw_any_prolog = false
  local saw_xml_decl = false
  local saw_doctype = false
  local doctype_name = nil
  local steps = 0

  -- 1. Prolog
  while pos <= len do
    steps = steps + 1
    if steps > MAX_XML_STEPS then
      return { ok = false, kind = "malformed_xml", detail = "XML parser step limit exceeded in prolog" }
    end
    local next_pos = skip_ws(src, pos, len)
    if next_pos > pos then
      if not saw_any_prolog and next_pos > 1 then
        -- Leading whitespace before <?xml is disallowed per XML 1.0, so mark prolog seen.
        saw_any_prolog = true
      end
      pos = next_pos
    end
    if pos > len then
      return { ok = false, kind = "incomplete_xml", detail = "XML document contains no root element" }
    end
    if src:byte(pos) ~= 60 then -- '<'
      return { ok = false, kind = "malformed_xml", detail = "non-whitespace content before XML root element" }
    end
    if src:sub(pos, pos + 3) == "<!--" then
      local after_c, err_kind, err_detail = scan_comment(src, pos, len)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      saw_any_prolog = true
      pos = after_c
    elseif src:sub(pos, pos + 1) == "<?" then
      local allow_decl = (not saw_xml_decl) and (not saw_any_prolog)
      local after_pi, err_kind, err_detail = scan_pi(src, pos, len, allow_decl, saw_any_prolog)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      if src:sub(pos + 2, pos + 4) == "xml" then
        saw_xml_decl = true
      end
      saw_any_prolog = true
      pos = after_pi
    elseif src:sub(pos, pos + 8):lower() == "<!doctype" then
      if saw_doctype then
        return { ok = false, kind = "malformed_xml", detail = "duplicate DOCTYPE declaration" }
      end
      local after_dt, dt_name, err_kind, err_detail = scan_doctype(src, pos, len)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      saw_doctype = true
      doctype_name = dt_name
      saw_any_prolog = true
      pos = after_dt
    elseif src:sub(pos, pos + 1) == "<!" then
      return { ok = false, kind = "malformed_xml", detail = "unexpected declaration in XML prolog" }
    elseif src:sub(pos, pos + 1) == "</" then
      return { ok = false, kind = "malformed_xml", detail = "unexpected closing tag before XML root element" }
    else
      break
    end
  end

  if pos > len then
    return { ok = false, kind = "incomplete_xml", detail = "XML document ended before root element" }
  end

  -- 2. Root element and descendants
  local stack = {}
  local root = nil
  local element_count = 0

  while pos <= len do
    steps = steps + 1
    if steps > MAX_XML_STEPS then
      return { ok = false, kind = "malformed_xml", detail = "XML parser step limit exceeded" }
    end
    if root ~= nil and #stack == 0 then
      break
    end

    if src:byte(pos) ~= 60 then -- character data inside open element
      local lt = find_plain_from(src, "<", pos)
      local chunk = lt and src:sub(pos, lt - 1) or src:sub(pos)
      if chunk:find("]]>", 1, true) then
        return { ok = false, kind = "malformed_xml", detail = "illegal ']]>' sequence in character data" }
      end
      local decoded, ent_err = decode_xml_entities(chunk)
      if ent_err then
        return { ok = false, kind = "malformed_xml", detail = ent_err }
      end
      if cdp_trim(decoded) ~= "" and #stack > 0 then
        stack[#stack].has_text = true
      end
      if not lt then
        pos = len + 1
        break
      end
      pos = lt
    else
      if src:sub(pos, pos + 3) == "<!--" then
        local after_c, err_kind, err_detail = scan_comment(src, pos, len)
        if err_kind then
          return { ok = false, kind = err_kind, detail = err_detail }
        end
        pos = after_c
      elseif src:sub(pos, pos + 1) == "<?" then
        local after_pi, err_kind, err_detail = scan_pi(src, pos, len, false, true)
        if err_kind then
          return { ok = false, kind = err_kind, detail = err_detail }
        end
        pos = after_pi
      elseif src:sub(pos, pos + 8) == "<![CDATA[" then
        local close_cd = find_plain_from(src, "]]>", pos + 9)
        if not close_cd then
          return { ok = false, kind = "incomplete_xml", detail = "unterminated CDATA section" }
        end
        if cdp_trim(src:sub(pos + 9, close_cd - 1)) ~= "" and #stack > 0 then
          stack[#stack].has_text = true
        end
        pos = close_cd + 3
      elseif src:sub(pos, pos + 1) == "<!" then
        return { ok = false, kind = "malformed_xml", detail = "unexpected declaration inside XML element" }
      elseif src:sub(pos, pos + 1) == "</" then
        local close_name, after_name = scan_xml_name(src, pos + 2, len)
        if not close_name then
          return { ok = false, kind = "malformed_xml", detail = "invalid closing XML tag name" }
        end
        local gt_pos = skip_ws(src, after_name, len)
        if gt_pos > len then
          return { ok = false, kind = "incomplete_xml", detail = "unterminated closing tag </" .. close_name .. ">" }
        end
        if src:byte(gt_pos) ~= 62 then -- '>'
          return { ok = false, kind = "malformed_xml", detail = "malformed closing tag </" .. close_name .. ">" }
        end
        if #stack == 0 then
          return { ok = false, kind = "malformed_xml", detail = "unexpected closing tag </" .. close_name .. ">" }
        end
        local top = stack[#stack]
        if top.name ~= close_name then
          return { ok = false, kind = "malformed_xml", detail = "mismatched closing tag </" .. close_name .. "> (expected </" .. top.name .. ">)" }
        end
        stack[#stack] = nil
        pos = gt_pos + 1
      else
        -- Opening or self-closing tag
        element_count = element_count + 1
        if element_count > MAX_XML_ELEMENTS then
          return { ok = false, kind = "malformed_xml", detail = "XML element count exceeded limit" }
        end
        local tag_name, p = scan_xml_name(src, pos + 1, len)
        if not tag_name then
          return { ok = false, kind = "malformed_xml", detail = "invalid opening XML tag name" }
        end

        local attrs = {}
        local attr_count = 0
        local self_closing = false

        while true do
          local after_ws = skip_ws(src, p, len)
          local had_ws = after_ws > p
          p = after_ws
          if p > len then
            return { ok = false, kind = "incomplete_xml", detail = "unterminated opening tag <" .. tag_name .. ">" }
          end
          local b = src:byte(p)
          if b == 62 then -- '>'
            p = p + 1
            break
          elseif b == 47 then -- '/'
            if p + 1 > len then
              return { ok = false, kind = "incomplete_xml", detail = "unterminated self-closing tag <" .. tag_name .. "/>" }
            end
            if src:byte(p + 1) ~= 62 then
              return { ok = false, kind = "malformed_xml", detail = "expected '>' after '/' in <" .. tag_name .. ">" }
            end
            self_closing = true
            p = p + 2
            break
          end

          if not had_ws then
            return { ok = false, kind = "malformed_xml", detail = "missing whitespace before attribute in <" .. tag_name .. ">" }
          end
          local attr_name, after_attr = scan_xml_name(src, p, len)
          if not attr_name then
            return { ok = false, kind = "malformed_xml", detail = "invalid attribute name in <" .. tag_name .. ">" }
          end
          attr_count = attr_count + 1
          if attr_count > MAX_XML_ATTRS then
            return { ok = false, kind = "malformed_xml", detail = "attribute count exceeded limit on <" .. tag_name .. ">" }
          end
          if attrs[attr_name] ~= nil then
            return { ok = false, kind = "malformed_xml", detail = "duplicate attribute '" .. attr_name .. "' on <" .. tag_name .. ">" }
          end

          p = skip_ws(src, after_attr, len)
          if p > len then
            return { ok = false, kind = "incomplete_xml", detail = "unterminated attribute '" .. attr_name .. "' on <" .. tag_name .. ">" }
          end
          if src:byte(p) ~= 61 then -- '='
            return { ok = false, kind = "malformed_xml", detail = "missing '=' after attribute '" .. attr_name .. "' on <" .. tag_name .. ">" }
          end
          p = skip_ws(src, p + 1, len)
          if p > len then
            return { ok = false, kind = "incomplete_xml", detail = "unterminated attribute value for '" .. attr_name .. "'" }
          end
          local quote = src:byte(p)
          if quote ~= 34 and quote ~= 39 then
            return { ok = false, kind = "malformed_xml", detail = "unquoted attribute value for '" .. attr_name .. "' on <" .. tag_name .. ">" }
          end
          local quote_char = string.char(quote)
          local val_start = p + 1
          local val_end = find_plain_from(src, quote_char, val_start)
          if not val_end then
            return { ok = false, kind = "incomplete_xml", detail = "unterminated quoted value for attribute '" .. attr_name .. "'" }
          end
          local raw_val = src:sub(val_start, val_end - 1)
          if raw_val:find("<", 1, true) then
            return { ok = false, kind = "malformed_xml", detail = "illegal '<' inside attribute value '" .. attr_name .. "'" }
          end
          local decoded_val, ent_err = decode_xml_entities(raw_val)
          if ent_err then
            return { ok = false, kind = "malformed_xml", detail = ent_err }
          end
          attrs[attr_name] = decoded_val
          p = val_end + 1
        end

        local node = {
          name = tag_name,
          attrs = attrs,
          children = {},
          has_text = false,
        }
        if root == nil then
          root = node
          if HTML_ROOT_TAGS[tag_name:lower()] then
            return { ok = false, kind = "html_response", detail = "HTML root element <" .. tag_name .. "> rejected" }
          end
        else
          local parent = stack[#stack]
          parent.children[#parent.children + 1] = node
        end
        if not self_closing then
          if #stack >= MAX_XML_DEPTH then
            return { ok = false, kind = "malformed_xml", detail = "XML nesting depth exceeded limit" }
          end
          stack[#stack + 1] = node
        end
        pos = p
      end
    end
  end

  if root == nil then
    return { ok = false, kind = "incomplete_xml", detail = "XML document contains no root element" }
  end
  if #stack > 0 then
    return { ok = false, kind = "incomplete_xml", detail = "unclosed XML element <" .. stack[#stack].name .. ">" }
  end

  -- 3. Epilog (only whitespace, comments, and non-xml processing instructions allowed)
  while pos <= len do
    steps = steps + 1
    if steps > MAX_XML_STEPS then
      return { ok = false, kind = "malformed_xml", detail = "XML parser step limit exceeded in epilog" }
    end
    pos = skip_ws(src, pos, len)
    if pos > len then
      break
    end
    if src:sub(pos, pos + 3) == "<!--" then
      local after_c, err_kind, err_detail = scan_comment(src, pos, len)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      pos = after_c
    elseif src:sub(pos, pos + 1) == "<?" then
      local after_pi, err_kind, err_detail = scan_pi(src, pos, len, false, true)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      pos = after_pi
    else
      return { ok = false, kind = "malformed_xml", detail = "unexpected trailing content after XML root element" }
    end
  end

  return {
    ok = true,
    root = root,
    doctype = doctype_name,
  }
end

-- Validate and classify a host/domain pattern (without scheme/port).
-- Returns: ok, normalized_host, wildcard_type ("any" | "tld" | "subdomain" | "none")
local function validate_ipv4(host)
  local a, b, c, d = host:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return false
  end
  local nums = { tonumber(a), tonumber(b), tonumber(c), tonumber(d) }
  for i = 1, 4 do
    if not nums[i] or nums[i] < 0 or nums[i] > 255 then
      return false
    end
  end
  return true
end

local function is_valid_dns_labels(host)
  if #host == 0 or #host > 253 then
    return false
  end
  if host:sub(1, 1) == "." or host:sub(-1) == "." or host:find("..", 1, true) then
    return false
  end
  local label_count = 0
  for label in host:gmatch("[^%.]+") do
    label_count = label_count + 1
    if #label == 0 or #label > 63 then
      return false
    end
    if not label:match("^[a-z0-9%-]+$") then
      return false
    end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return false
    end
  end
  return label_count > 0
end

local function classify_host_pattern(raw_host)
  local h = raw_host:lower()
  if h == "" or #h > 253 then
    return false, nil, nil
  end
  if h == "*" or h == "*.*" then
    return true, h, "any"
  end
  if h:sub(1, 2) == "*." then
    local rest = h:sub(3)
    if rest:find("*", 1, true) then
      if rest == "*" then
        return true, h, "any"
      end
      return false, nil, nil
    end
    if not is_valid_dns_labels(rest) then
      return false, nil, nil
    end
    if rest:find(".", 1, true) then
      return true, h, "subdomain"
    end
    return true, h, "tld"
  end
  if h:find("*", 1, true) then
    -- Permit IPv4 prefix wildcards such as 192.168.* or 10.*.*.* as scoped wildcards,
    -- rejecting arbitrary malformed wildcard characters.
    if h:match("^[0-9%.%*]+$") and h:find(".", 1, true) then
      if h:match("^[%*%.]+$") then
        return true, h, "any"
      end
      return true, h, "subdomain"
    end
    return false, nil, nil
  end
  if validate_ipv4(h) then
    return true, h, "none"
  end
  if h:sub(1, 1) == "[" and h:sub(-1) == "]" and h:sub(2, -2):match("^[0-9a-f:]+$") then
    return true, h, "none"
  end
  if is_valid_dns_labels(h) then
    return true, h, "none"
  end
  return false, nil, nil
end

local function classify_crossdomain_entry(raw_domain)
  local d = cdp_trim(raw_domain)
  if d == "" or #d > 256 then
    return false, nil, nil
  end
  for i = 1, #d do
    local b = d:byte(i)
    if b <= 32 or b == 127 then
      return false, nil, nil
    end
  end
  local lower = d:lower()
  if lower == "*" or lower == "*.*" or lower == "http://" or lower == "https://"
    or lower == "http://*" or lower == "https://*"
    or lower == "http://*/" or lower == "https://*/" then
    return true, lower, "any"
  end
  -- Reject URLs with userinfo, query, fragment, or paths in crossdomain.xml domain attribute
  if lower:find("[@%?#/\\]", 1) then
    return false, nil, nil
  end
  return classify_host_pattern(lower)
end

local function classify_clientaccess_uri(raw_uri)
  local u = cdp_trim(raw_uri)
  if u == "" or #u > 256 then
    return false, nil, nil
  end
  for i = 1, #u do
    local b = u:byte(i)
    if b <= 32 or b == 127 then
      return false, nil, nil
    end
  end
  local lower = u:lower()
  -- Never allow userinfo, query strings, or fragments in Silverlight domain URI rules
  if lower:find("[@%?#%%\\]", 1) then
    return false, nil, nil
  end
  if lower == "*" or lower == "*.*"
    or lower == "http://" or lower == "https://"
    or lower == "http://*" or lower == "https://*"
    or lower == "http://*/" or lower == "https://*/"
    or lower == "http://*.*" or lower == "https://*.*" then
    return true, lower, "any"
  end

  local scheme = ""
  local rest = lower
  local s_prefix, s_rest = lower:match("^(https?://)(.+)$")
  if s_prefix then
    scheme = s_prefix
    rest = s_rest
  elseif lower:find("://", 1, true) or lower:find(":", 1, true) then
    -- Disallow non-http(s) schemes such as javascript:, file:, ftp:, data:
    if not lower:match("^%[?[0-9a-f:]+%]?:%d+$") and not lower:match("^[a-z0-9%.%-_%*]+:%d+$") then
      return false, nil, nil
    end
  end

  -- Strip optional single trailing slash after authority
  if rest:sub(-1) == "/" then
    rest = rest:sub(1, -2)
  end
  -- No path segments permitted in Silverlight <domain uri="..."/>
  if rest == "" or rest:find("/", 1, true) then
    return false, nil, nil
  end

  local host_part = rest
  local port_suffix = ""
  if rest:sub(1, 1) == "[" then
    local bracket_end = find_plain_from(rest, "]", 2)
    if not bracket_end then
      return false, nil, nil
    end
    host_part = rest:sub(1, bracket_end)
    local tail = rest:sub(bracket_end + 1)
    if tail ~= "" then
      local port_str = tail:match("^:(%d+)$")
      local pnum = port_str and tonumber(port_str) or nil
      if not pnum or pnum < 1 or pnum > 65535 then
        return false, nil, nil
      end
      port_suffix = ":" .. port_str
    end
  else
    local h_only, port_str = rest:match("^([^:]+):(%d+)$")
    if h_only then
      local pnum = tonumber(port_str)
      if not pnum or pnum < 1 or pnum > 65535 then
        return false, nil, nil
      end
      host_part = h_only
      port_suffix = ":" .. port_str
    elseif rest:find(":", 1, true) then
      return false, nil, nil
    end
  end

  local ok_h, norm_host, wtype = classify_host_pattern(host_part)
  if not ok_h then
    return false, nil, nil
  end
  return true, scheme .. norm_host .. port_suffix, wtype
end

local function validate_to_ports(raw_ports)
  local p = cdp_trim(raw_ports)
  if p == "" or #p > 128 then
    return false, nil
  end
  if p == "*" then
    return true, "*"
  end
  local items = 0
  for seg in p:gmatch("[^,]+") do
    items = items + 1
    if items > 32 then
      return false, nil
    end
    local s = cdp_trim(seg)
    local lo, hi = s:match("^(%d+)%-(%d+)$")
    if lo then
      local n1, n2 = tonumber(lo), tonumber(hi)
      if not n1 or not n2 or n1 < 1 or n2 > 65535 or n1 > n2 then
        return false, nil
      end
    else
      local single = s:match("^(%d+)$")
      local n = single and tonumber(single) or nil
      if not n or n < 1 or n > 65535 then
        return false, nil
      end
    end
  end
  if items == 0 then
    return false, nil
  end
  return true, p
end

local function validate_header_pattern_attr(raw_val)
  local v = cdp_trim(raw_val)
  if v == "" or #v > 128 then
    return false, nil
  end
  for i = 1, #v do
    local b = v:byte(i)
    if b < 32 or b == 127 then
      return false, nil
    end
  end
  return true, v
end

local function validate_crossdomain_policy(parsed_xml)
  local root = parsed_xml.root
  if parsed_xml.doctype and parsed_xml.doctype ~= "cross-domain-policy" then
    return {
      ok = false,
      classification = "unexpected_xml_root",
      detail = "DOCTYPE root '" .. parsed_xml.doctype .. "' does not match cross-domain-policy.",
    }
  end
  if root.name ~= "cross-domain-policy" then
    local lower_root = root.name:lower()
    if HTML_ROOT_TAGS[lower_root] then
      return {
        ok = false,
        classification = "html_response",
        html_detected = true,
        detail = "XML root <" .. root.name .. "> is HTML rather than <cross-domain-policy>.",
      }
    end
    return {
      ok = false,
      classification = "unexpected_xml_root",
      soft_404_suspected = SOFT_404_XML_ROOTS[lower_root] == true,
      detail = "Unexpected XML root <" .. root.name .. "> (expected <cross-domain-policy>).",
    }
  end
  if root.has_text then
    return {
      ok = false,
      classification = "malformed_policy_entry",
      detail = "Unexpected non-whitespace text inside <cross-domain-policy>.",
    }
  end

  local entries = {}
  local all_domains, seen_doc_domains = {}, {}
  local all_wildcards, seen_doc_wildcards = {}, {}
  local all_sub_wildcards, seen_doc_sub_wildcards = {}, {}
  local entry_count = 0
  local entries_omitted = 0
  local wildcard_detected = false
  local subdomain_wildcard_detected = false
  local wildcard_header_detected = false
  local wildcard_port_detected = false
  local site_control_all_detected = false
  local insecure_transport_allowed = false
  local site_control = nil
  local identity_policy_count = 0

  for _, child in ipairs(root.children) do
    local cname = child.name
    if cname == "allow-access-from" then
      if #child.children > 0 or child.has_text then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-access-from> must be an empty element.",
        }
      end
      local ok_d, norm_domain, wtype = classify_crossdomain_entry(child.attrs.domain)
      if not ok_d then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-access-from> has missing or invalid domain attribute.",
        }
      end

      local entry = {
        element = "allow-access-from",
        domain = norm_domain,
        wildcard_type = wtype,
      }

      if child.attrs["to-ports"] ~= nil then
        local ok_p, norm_ports = validate_to_ports(child.attrs["to-ports"])
        if not ok_p then
          return {
            ok = false,
            classification = "malformed_policy_entry",
            detail = "<allow-access-from> has invalid to-ports attribute.",
          }
        end
        entry.to_ports = norm_ports
        if norm_ports == "*" then
          wildcard_port_detected = true
        end
      end

      if child.attrs.secure ~= nil then
        local sec = cdp_trim(child.attrs.secure):lower()
        if sec == "true" then
          entry.secure = true
        elseif sec == "false" then
          entry.secure = false
          insecure_transport_allowed = true
        else
          return {
            ok = false,
            classification = "malformed_policy_entry",
            detail = "<allow-access-from> has invalid secure attribute.",
          }
        end
      end

      if wtype == "any" then
        wildcard_detected = true
        add_unique_bounded(all_wildcards, seen_doc_wildcards, norm_domain, MAX_RECORDED_WILDCARDS)
      elseif wtype == "subdomain" or wtype == "tld" then
        subdomain_wildcard_detected = true
        add_unique_bounded(all_sub_wildcards, seen_doc_sub_wildcards, norm_domain, MAX_RECORDED_WILDCARDS)
      end
      add_unique_bounded(all_domains, seen_doc_domains, norm_domain, MAX_XML_ELEMENTS)

      entry_count = entry_count + 1
      if #entries < MAX_RECORDED_ENTRIES_PER_DOC then
        entries[#entries + 1] = entry
      else
        entries_omitted = entries_omitted + 1
      end
    elseif cname == "allow-http-request-headers-from" then
      if #child.children > 0 or child.has_text then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-http-request-headers-from> must be an empty element.",
        }
      end
      local ok_d, norm_domain, wtype = classify_crossdomain_entry(child.attrs.domain)
      if not ok_d then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-http-request-headers-from> has missing or invalid domain attribute.",
        }
      end
      local ok_h, norm_hdrs = validate_header_pattern_attr(child.attrs.headers)
      if not ok_h then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-http-request-headers-from> has missing or invalid headers attribute.",
        }
      end

      local entry = {
        element = "allow-http-request-headers-from",
        domain = norm_domain,
        wildcard_type = wtype,
        allowed_headers = norm_hdrs,
      }
      if norm_hdrs == "*" then
        wildcard_header_detected = true
      end

      if child.attrs.secure ~= nil then
        local sec = cdp_trim(child.attrs.secure):lower()
        if sec == "true" then
          entry.secure = true
        elseif sec == "false" then
          entry.secure = false
          insecure_transport_allowed = true
        else
          return {
            ok = false,
            classification = "malformed_policy_entry",
            detail = "<allow-http-request-headers-from> has invalid secure attribute.",
          }
        end
      end

      if wtype == "any" then
        wildcard_detected = true
        add_unique_bounded(all_wildcards, seen_doc_wildcards, norm_domain, MAX_RECORDED_WILDCARDS)
      elseif wtype == "subdomain" or wtype == "tld" then
        subdomain_wildcard_detected = true
        add_unique_bounded(all_sub_wildcards, seen_doc_sub_wildcards, norm_domain, MAX_RECORDED_WILDCARDS)
      end
      add_unique_bounded(all_domains, seen_doc_domains, norm_domain, MAX_XML_ELEMENTS)

      entry_count = entry_count + 1
      if #entries < MAX_RECORDED_ENTRIES_PER_DOC then
        entries[#entries + 1] = entry
      else
        entries_omitted = entries_omitted + 1
      end
    elseif cname == "site-control" then
      if #child.children > 0 or child.has_text then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<site-control> must be an empty element.",
        }
      end
      local perm = cdp_trim(child.attrs["permitted-cross-domain-policies"]):lower()
      if not VALID_SITE_CONTROL_VALUES[perm] then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<site-control> has missing or unrecognized permitted-cross-domain-policies attribute.",
        }
      end
      site_control = perm
      if perm == "all" then
        site_control_all_detected = true
      end
    elseif cname == "allow-access-from-identity" then
      identity_policy_count = identity_policy_count + 1
    else
      return {
        ok = false,
        classification = "unexpected_policy_element",
        detail = "Unexpected child element <" .. cname .. "> inside <cross-domain-policy>.",
      }
    end
  end

  return {
    ok = true,
    entries = entries,
    all_domains = all_domains,
    all_wildcards = all_wildcards,
    all_sub_wildcards = all_sub_wildcards,
    entry_count = entry_count,
    entries_omitted = entries_omitted,
    wildcard_detected = wildcard_detected,
    subdomain_wildcard_detected = subdomain_wildcard_detected,
    wildcard_header_detected = wildcard_header_detected,
    wildcard_port_detected = wildcard_port_detected,
    site_control_all_detected = site_control_all_detected,
    insecure_transport_allowed = insecure_transport_allowed,
    site_control = site_control,
    identity_policy_count = identity_policy_count,
  }
end

local function validate_clientaccess_policy(parsed_xml)
  local root = parsed_xml.root
  if parsed_xml.doctype and parsed_xml.doctype ~= "access-policy" then
    return {
      ok = false,
      classification = "unexpected_xml_root",
      detail = "DOCTYPE root '" .. parsed_xml.doctype .. "' does not match access-policy.",
    }
  end
  if root.name ~= "access-policy" then
    local lower_root = root.name:lower()
    if HTML_ROOT_TAGS[lower_root] then
      return {
        ok = false,
        classification = "html_response",
        html_detected = true,
        detail = "XML root <" .. root.name .. "> is HTML rather than <access-policy>.",
      }
    end
    return {
      ok = false,
      classification = "unexpected_xml_root",
      soft_404_suspected = SOFT_404_XML_ROOTS[lower_root] == true,
      detail = "Unexpected XML root <" .. root.name .. "> (expected <access-policy>).",
    }
  end
  if root.has_text then
    return {
      ok = false,
      classification = "malformed_policy_entry",
      detail = "Unexpected non-whitespace text inside <access-policy>.",
    }
  end
  if #root.children == 0 then
    return {
      ok = false,
      classification = "malformed_policy_entry",
      detail = "<access-policy> missing required <cross-domain-access> element.",
    }
  end

  local entries = {}
  local all_domains, seen_doc_domains = {}, {}
  local all_wildcards, seen_doc_wildcards = {}, {}
  local all_sub_wildcards, seen_doc_sub_wildcards = {}, {}
  local entry_count = 0
  local entries_omitted = 0
  local policy_count = 0
  local resource_count = 0
  local socket_resource_count = 0
  local grants_root_subpaths = false
  local wildcard_detected = false
  local subdomain_wildcard_detected = false
  local wildcard_header_detected = false
  local saw_cda = false

  for _, cda in ipairs(root.children) do
    if cda.name ~= "cross-domain-access" then
      return {
        ok = false,
        classification = "unexpected_policy_element",
        detail = "Unexpected child element <" .. cda.name .. "> inside <access-policy> (expected <cross-domain-access>).",
      }
    end
    if cda.has_text then
      return {
        ok = false,
        classification = "malformed_policy_entry",
        detail = "Unexpected non-whitespace text inside <cross-domain-access>.",
      }
    end
    saw_cda = true

    for _, pol in ipairs(cda.children) do
      if pol.name ~= "policy" then
        return {
          ok = false,
          classification = "unexpected_policy_element",
          detail = "Unexpected child element <" .. pol.name .. "> inside <cross-domain-access> (expected <policy>).",
        }
      end
      if pol.has_text then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "Unexpected non-whitespace text inside <policy>.",
        }
      end
      policy_count = policy_count + 1

      for _, pchild in ipairs(pol.children) do
        if pchild.name == "allow-from" then
          if pchild.has_text then
            return {
              ok = false,
              classification = "malformed_policy_entry",
              detail = "Unexpected non-whitespace text inside <allow-from>.",
            }
          end
          local allow_hdrs = nil
          if pchild.attrs["http-request-headers"] ~= nil then
            local ok_h, norm_h = validate_header_pattern_attr(pchild.attrs["http-request-headers"])
            if not ok_h then
              return {
                ok = false,
                classification = "malformed_policy_entry",
                detail = "<allow-from> has invalid http-request-headers attribute.",
              }
            end
            allow_hdrs = norm_h
            if norm_h == "*" then
              wildcard_header_detected = true
            end
          end
          local allow_methods = nil
          if pchild.attrs["http-methods"] ~= nil then
            local ok_m, norm_m = validate_header_pattern_attr(pchild.attrs["http-methods"])
            if not ok_m then
              return {
                ok = false,
                classification = "malformed_policy_entry",
                detail = "<allow-from> has invalid http-methods attribute.",
              }
            end
            allow_methods = norm_m
          end

          for _, dnode in ipairs(pchild.children) do
            if dnode.name ~= "domain" then
              return {
                ok = false,
                classification = "unexpected_policy_element",
                detail = "Unexpected child element <" .. dnode.name .. "> inside <allow-from> (expected <domain>).",
              }
            end
            if #dnode.children > 0 or dnode.has_text then
              return {
                ok = false,
                classification = "malformed_policy_entry",
                detail = "<domain> must be an empty element.",
              }
            end
            local ok_u, norm_uri, wtype = classify_clientaccess_uri(dnode.attrs.uri)
            if not ok_u then
              return {
                ok = false,
                classification = "malformed_policy_entry",
                detail = "<domain> has missing or invalid uri attribute.",
              }
            end

            local entry = {
              element = "domain",
              uri = norm_uri,
              wildcard_type = wtype,
            }
            if allow_hdrs then
              entry.allowed_headers = allow_hdrs
            end
            if allow_methods then
              entry.allowed_methods = allow_methods
            end

            if wtype == "any" then
              wildcard_detected = true
              add_unique_bounded(all_wildcards, seen_doc_wildcards, norm_uri, MAX_RECORDED_WILDCARDS)
            elseif wtype == "subdomain" or wtype == "tld" then
              subdomain_wildcard_detected = true
              add_unique_bounded(all_sub_wildcards, seen_doc_sub_wildcards, norm_uri, MAX_RECORDED_WILDCARDS)
            end
            add_unique_bounded(all_domains, seen_doc_domains, norm_uri, MAX_XML_ELEMENTS)

            entry_count = entry_count + 1
            if #entries < MAX_RECORDED_ENTRIES_PER_DOC then
              entries[#entries + 1] = entry
            else
              entries_omitted = entries_omitted + 1
            end
          end
        elseif pchild.name == "grant-to" then
          if pchild.has_text then
            return {
              ok = false,
              classification = "malformed_policy_entry",
              detail = "Unexpected non-whitespace text inside <grant-to>.",
            }
          end
          for _, gnode in ipairs(pchild.children) do
            if gnode.name == "resource" then
              if #gnode.children > 0 or gnode.has_text then
                return {
                  ok = false,
                  classification = "malformed_policy_entry",
                  detail = "<resource> must be an empty element.",
                }
              end
              local rpath = cdp_trim(gnode.attrs.path)
              if rpath == "" or rpath:sub(1, 1) ~= "/" then
                return {
                  ok = false,
                  classification = "malformed_policy_entry",
                  detail = "<resource> has missing or invalid path attribute.",
                }
              end
              local inc = gnode.attrs["include-subpaths"]
              if inc ~= nil then
                local il = cdp_trim(inc):lower()
                if il ~= "true" and il ~= "false" then
                  return {
                    ok = false,
                    classification = "malformed_policy_entry",
                    detail = "<resource> has invalid include-subpaths attribute.",
                  }
                end
                if rpath == "/" and il == "true" then
                  grants_root_subpaths = true
                end
              end
              resource_count = resource_count + 1
            elseif gnode.name == "socket-resource" then
              if #gnode.children > 0 or gnode.has_text then
                return {
                  ok = false,
                  classification = "malformed_policy_entry",
                  detail = "<socket-resource> must be an empty element.",
                }
              end
              local sport = cdp_trim(gnode.attrs.port)
              local sproto = cdp_trim(gnode.attrs.protocol):lower()
              if sport == "" or sproto == "" then
                return {
                  ok = false,
                  classification = "malformed_policy_entry",
                  detail = "<socket-resource> requires port and protocol attributes.",
                }
              end
              socket_resource_count = socket_resource_count + 1
            else
              return {
                ok = false,
                classification = "unexpected_policy_element",
                detail = "Unexpected child element <" .. gnode.name .. "> inside <grant-to>.",
              }
            end
          end
        else
          return {
            ok = false,
            classification = "unexpected_policy_element",
            detail = "Unexpected child element <" .. pchild.name .. "> inside <policy>.",
          }
        end
      end
    end
  end

  if not saw_cda then
    return {
      ok = false,
      classification = "malformed_policy_entry",
      detail = "<access-policy> missing <cross-domain-access>.",
    }
  end

  return {
    ok = true,
    entries = entries,
    all_domains = all_domains,
    all_wildcards = all_wildcards,
    all_sub_wildcards = all_sub_wildcards,
    entry_count = entry_count,
    entries_omitted = entries_omitted,
    policy_count = policy_count,
    resource_count = resource_count,
    socket_resource_count = socket_resource_count,
    grants_root_subpaths = grants_root_subpaths,
    wildcard_detected = wildcard_detected,
    subdomain_wildcard_detected = subdomain_wildcard_detected,
    wildcard_header_detected = wildcard_header_detected,
  }
end

local function is_fatal_dial_error(err_text)
  if type(err_text) ~= "string" then
    return false
  end
  local lower = err_text:lower()
  if lower:find("utf-8", 1, true) or lower:find("utf8", 1, true) or lower:find("body limit", 1, true) then
    return false
  end
  if lower:find("connection refused", 1, true)
    or lower:find("dial tcp", 1, true)
    or lower:find("i/o timeout", 1, true)
    or lower:find("deadline exceeded", 1, true)
    or lower:find("no such host", 1, true)
    or lower:find("network is unreachable", 1, true)
    or lower:find("tls:", 1, true)
    or lower:find("handshake", 1, true) then
    return true
  end
  return false
end

local function is_utf8_conversion_error(err_text)
  if type(err_text) ~= "string" then
    return false
  end
  local lower = err_text:lower()
  return lower:find("utf-8", 1, true) ~= nil or lower:find("utf8", 1, true) ~= nil
end

local function inspect_policy_document(ctx, path, kind)
  local resp = ctx.http_get(path)
  if not resp.ok then
    local err_msg = ctx.sanitize_text(resp.error or "transport error", 160)
    if is_utf8_conversion_error(resp.error) then
      return {
        path = path,
        fetched = true,
        classification = "binary_body",
        valid = false,
        ambiguous = true,
        entry_count = 0,
        wildcard_detected = false,
        subdomain_wildcard_detected = false,
        detail = "Response contained non-UTF-8/binary bytes rejected by runtime UTF-8 boundary.",
      }, false, false
    end
    return {
      path = path,
      fetched = true,
      classification = "request_failed",
      valid = false,
      ambiguous = false,
      transport_failed = true,
      entry_count = 0,
      wildcard_detected = false,
      subdomain_wildcard_detected = false,
      detail = err_msg,
    }, false, is_fatal_dial_error(resp.error)
  end

  local status = resp.status
  local media_type = extract_media_type(resp)
  local doc = {
    path = path,
    fetched = true,
    status = status,
    body_bytes = resp.body_bytes,
    body_truncated = resp.body_truncated == true,
    valid = false,
    ambiguous = false,
    entry_count = 0,
    wildcard_detected = false,
    subdomain_wildcard_detected = false,
  }
  if media_type ~= "" then
    doc.content_type = media_type
  end

  if status == 404 or status == 410 then
    doc.classification = "not_found"
    doc.detail = "HTTP " .. tostring(status) .. " returned; policy document absent."
    return doc, true, false
  end

  if status == 204 then
    doc.classification = "empty"
    doc.detail = "HTTP 204 No Content returned; policy document absent."
    return doc, true, false
  end

  if REDIRECT_STATUSES[status] then
    doc.classification = "redirect_not_followed"
    doc.ambiguous = true
    doc.location_present = resp.has_header("location")
    doc.detail = "HTTP " .. tostring(status) .. " redirect returned; redirects are not followed."
    return doc, true, false
  end

  if status == 401 or status == 407 then
    doc.classification = "auth_challenge"
    doc.ambiguous = true
    doc.detail = "HTTP " .. tostring(status) .. " authentication challenge returned; no credentials sent."
    return doc, true, false
  end

  if status == 403 then
    doc.classification = has_auth_challenge_header(resp) and "auth_challenge" or "access_denied"
    doc.ambiguous = true
    doc.detail = "HTTP 403 prevented reading public policy document."
    return doc, true, false
  end

  if status ~= 200 then
    doc.classification = "ambiguous_status"
    doc.ambiguous = true
    doc.detail = "Non-200 HTTP status " .. tostring(status) .. " is inconclusive."
    return doc, true, false
  end

  if has_auth_challenge_header(resp) then
    doc.classification = "auth_challenge"
    doc.ambiguous = true
    doc.detail = "HTTP 200 response included an authentication challenge header."
    return doc, true, false
  end

  if HTML_MEDIA_TYPES[media_type] then
    doc.classification = "html_response"
    doc.html_detected = true
    doc.soft_404_suspected = true
    doc.ambiguous = true
    doc.detail = "HTTP 200 returned " .. media_type .. " instead of XML policy content."
    return doc, true, false
  end

  if not ALLOWED_POLICY_MEDIA_TYPES[media_type] then
    doc.classification = "unsupported_content_type"
    doc.ambiguous = true
    doc.detail = "HTTP 200 returned unsupported media type '" .. media_type .. "'."
    return doc, true, false
  end

  local raw_body = resp.body_slice or ""
  if raw_body:sub(1, 3) == "\239\187\191" then
    raw_body = raw_body:sub(4)
  end

  if is_binary_body(raw_body) then
    doc.classification = "binary_body"
    doc.ambiguous = true
    doc.detail = "HTTP 200 body contained binary control bytes."
    return doc, true, false
  end

  if cdp_trim(raw_body) == "" then
    doc.classification = "empty_policy_body"
    doc.ambiguous = true
    doc.detail = "HTTP 200 body was empty; cannot validate XML policy."
    return doc, true, false
  end

  if looks_like_html_text(raw_body) then
    doc.classification = "html_response"
    doc.html_detected = true
    doc.soft_404_suspected = true
    doc.ambiguous = true
    doc.detail = "HTTP 200 body contained HTML document markup."
    return doc, true, false
  end

  if resp.body_truncated then
    doc.classification = "incomplete_xml"
    doc.ambiguous = true
    doc.detail = "HTTP 200 body exceeded max_read_bytes (" .. tostring(ctx.limits.max_read_bytes) .. ") and was truncated before full XML validation."
    return doc, true, false
  end

  local xml_res = parse_xml_strict(raw_body)
  if not xml_res.ok then
    if xml_res.kind == "html_response" then
      doc.classification = "html_response"
      doc.html_detected = true
      doc.soft_404_suspected = true
    elseif looks_like_soft_404_text(raw_body) and not cdp_trim(raw_body):match("^<") then
      doc.classification = "soft_404"
      doc.soft_404_suspected = true
    else
      doc.classification = xml_res.kind
    end
    doc.ambiguous = true
    doc.detail = xml_res.detail
    return doc, true, false
  end

  local validated
  if kind == "crossdomain" then
    validated = validate_crossdomain_policy(xml_res)
  else
    validated = validate_clientaccess_policy(xml_res)
  end

  if not validated.ok then
    doc.classification = validated.classification
    doc.ambiguous = true
    if validated.html_detected then
      doc.html_detected = true
    end
    if validated.soft_404_suspected then
      doc.soft_404_suspected = true
    end
    doc.detail = validated.detail
    return doc, true, false
  end

  doc.classification = "valid_policy"
  doc.valid = true
  doc.ambiguous = false
  doc.entry_count = validated.entry_count
  doc.wildcard_detected = validated.wildcard_detected
  doc.subdomain_wildcard_detected = validated.subdomain_wildcard_detected
  if validated.entries_omitted > 0 then
    doc.entries_omitted = validated.entries_omitted
  end
  if #validated.entries > 0 then
    doc.entries = validated.entries
  end

  if kind == "crossdomain" then
    if validated.site_control then
      doc.site_control = validated.site_control
    end
    if validated.identity_policy_count > 0 then
      doc.identity_policy_count = validated.identity_policy_count
    end
    doc.detail = "Validated /crossdomain.xml policy (" .. tostring(validated.entry_count) .. " entry/entries)."
  else
    doc.policy_count = validated.policy_count
    doc.resource_count = validated.resource_count
    doc.socket_resource_count = validated.socket_resource_count
    if validated.grants_root_subpaths then
      doc.grants_root_subpaths = true
    end
    doc.detail = "Validated /clientaccesspolicy.xml policy (" .. tostring(validated.entry_count) .. " domain entry/entries across " .. tostring(validated.policy_count) .. " policy block(s))."
  end

  return doc, true, false, validated
end

local function sanitize_doc_for_output(doc)
  local out = {}
  for k, v in pairs(doc) do
    if k ~= "transport_failed" then
      out[k] = v
    end
  end
  return out
end

local function observe_cross_domain_policy(ctx)
  local tls = ctx.target.tls == true
  local service_name = tls and "https" or "http"

  local cd_doc, cd_http_ok, cd_fatal, cd_val = inspect_policy_document(ctx, CROSSDOMAIN_PATH, "crossdomain")
  local ca_doc, ca_http_ok, ca_val
  if cd_fatal then
    ca_doc = {
      path = CLIENTACCESS_PATH,
      fetched = false,
      classification = "skipped_after_transport_error",
      valid = false,
      ambiguous = false,
      transport_failed = true,
      entry_count = 0,
      wildcard_detected = false,
      subdomain_wildcard_detected = false,
      detail = "Skipped after transport-level connection failure on /crossdomain.xml.",
    }
    ca_http_ok = false
    ca_val = nil
  else
    ca_doc, ca_http_ok, _, ca_val = inspect_policy_document(ctx, CLIENTACCESS_PATH, "clientaccesspolicy")
  end

  local docs = { cd_doc, ca_doc }
  local valid_count = 0
  local ambiguous_count = 0
  local not_found_count = 0
  local failed_count = 0
  local total_entries = 0
  local any_wildcard = false
  local any_sub_wildcard = false
  local any_hdr_wildcard = false
  local any_port_wildcard = false
  local any_site_control_all = false
  local any_insecure = false

  local trusted_domains, seen_domains = {}, {}
  local trusted_omitted = 0
  local wildcard_entries, seen_wildcards = {}, {}
  local subdomain_wildcards, seen_sub_wildcards = {}, {}

  local function collect_entries(doc_val)
    if not doc_val or not doc_val.ok then
      return
    end
    if doc_val.wildcard_header_detected then
      any_hdr_wildcard = true
    end
    if doc_val.wildcard_port_detected then
      any_port_wildcard = true
    end
    if doc_val.site_control_all_detected then
      any_site_control_all = true
    end
    if doc_val.insecure_transport_allowed then
      any_insecure = true
    end
    for _, value in ipairs(doc_val.all_domains) do
      local added, omitted = add_unique_bounded(trusted_domains, seen_domains, value, MAX_RECORDED_DOMAINS)
      if added and omitted then
        trusted_omitted = trusted_omitted + 1
      end
    end
    for _, value in ipairs(doc_val.all_wildcards) do
      add_unique_bounded(wildcard_entries, seen_wildcards, value, MAX_RECORDED_WILDCARDS)
    end
    for _, value in ipairs(doc_val.all_sub_wildcards) do
      add_unique_bounded(subdomain_wildcards, seen_sub_wildcards, value, MAX_RECORDED_WILDCARDS)
    end
  end

  collect_entries(cd_val)
  collect_entries(ca_val)

  for _, d in ipairs(docs) do
    if d.valid then
      valid_count = valid_count + 1
      total_entries = total_entries + (d.entry_count or 0)
      if d.wildcard_detected then
        any_wildcard = true
      end
      if d.subdomain_wildcard_detected then
        any_sub_wildcard = true
      end
    elseif d.ambiguous then
      ambiguous_count = ambiguous_count + 1
    elseif d.transport_failed then
      failed_count = failed_count + 1
    else
      not_found_count = not_found_count + 1
    end
  end

  local http_responses = (cd_http_ok and 1 or 0) + (ca_http_ok and 1 or 0)
  local id_signals, seen_sig = {}, {}
  if cd_http_ok and cd_doc.status then
    add_unique_bounded(id_signals, seen_sig, "http_status_" .. tostring(cd_doc.status), 8)
  end
  if ca_http_ok and ca_doc.status then
    add_unique_bounded(id_signals, seen_sig, "http_status_" .. tostring(ca_doc.status), 8)
  end
  if cd_doc.valid then
    add_unique_bounded(id_signals, seen_sig, "cross_domain_policy_xml", 8)
  end
  if ca_doc.valid then
    add_unique_bounded(id_signals, seen_sig, "client_access_policy_xml", 8)
  end

  local obs = {
    source_nse = "retained/nse/http-cross-domain-policy.nse",
    inventory_only = true,
    proves_vulnerability = false,
    proves_cve = false,
    external_dns_performed = false,
    redirects_followed = false,
    credentials_sent = false,
    checked_paths = { CROSSDOMAIN_PATH, CLIENTACCESS_PATH },
    max_read_bytes = ctx.limits.max_read_bytes,
    policies_found = valid_count > 0,
    valid_document_count = valid_count,
    ambiguous_document_count = ambiguous_count,
    not_found_document_count = not_found_count,
    failed_document_count = failed_count,
    total_entry_count = total_entries,
    wildcard_detected = any_wildcard,
    subdomain_wildcard_detected = any_sub_wildcard,
    wildcard_header_detected = any_hdr_wildcard,
    wildcard_port_detected = any_port_wildcard,
    site_control_all_detected = any_site_control_all,
    insecure_transport_allowed = any_insecure,
    documents = {
      crossdomain = sanitize_doc_for_output(cd_doc),
      clientaccesspolicy = sanitize_doc_for_output(ca_doc),
    },
  }

  if #trusted_domains > 0 then
    obs.trusted_domains = trusted_domains
  end
  if trusted_omitted > 0 then
    obs.trusted_domains_omitted = trusted_omitted
  end
  if #wildcard_entries > 0 then
    obs.wildcard_entries = wildcard_entries
  end
  if #subdomain_wildcards > 0 then
    obs.subdomain_wildcards = subdomain_wildcards
  end

  -- Case 1: At least one validated policy document was observed.
  if valid_count > 0 then
    obs.classification = any_wildcard and "policy_observed_with_wildcards" or "policy_observed"
    local assess_conf = (ambiguous_count == 0 and failed_count == 0) and "high" or "medium"
    local summary
    if any_wildcard then
      summary = string.format(
        "Validated %d cross-domain policy document(s) with %d entry/entries including %d wildcard entry/entries (%s). Inventory only; does not infer a CVE.",
        valid_count,
        total_entries,
        #wildcard_entries,
        table.concat(wildcard_entries, ", ")
      )
    elseif total_entries > 0 then
      summary = string.format(
        "Validated %d cross-domain policy document(s) with %d scoped policy entry/entries and no unrestricted wildcards. Inventory only; does not infer a CVE.",
        valid_count,
        total_entries
      )
    else
      summary = string.format(
        "Validated %d restrictive cross-domain policy document(s) with 0 allowed domain entries. Inventory only; does not infer a CVE.",
        valid_count
      )
    end

    local detail = "Validated public cross-domain policy inventory collected; policy presence and wildcards are observational evidence and do not establish a CVE."
    if ambiguous_count > 0 or failed_count > 0 then
      detail = detail .. " The companion policy path returned an ambiguous or unavailable response."
    end

    return {
      identity = {
        service = service_name,
        confidence = "high",
        signals = id_signals,
        basis = "Endpoint returned HTTP 200 with validated XML cross-domain policy document(s).",
      },
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = assess_conf,
        summary = summary,
        observations = obs,
      },
      reason = {
        code = "inventory_only",
        detail = detail,
      },
    }
  end

  -- Case 2: Neither policy document exists (clean 404/410/204 on both paths).
  if not_found_count == 2 then
    obs.classification = "no_policy_documents"
    return {
      identity = {
        service = service_name,
        confidence = "medium",
        signals = id_signals,
        basis = "Endpoint returned HTTP responses for /crossdomain.xml and /clientaccesspolicy.xml.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "Neither /crossdomain.xml nor /clientaccesspolicy.xml was present on the endpoint.",
        observations = obs,
      },
      reason = {
        code = "no_policy_documents",
        detail = "Both fixed policy paths returned absence statuses (404/410/204); inventory only.",
      },
    }
  end

  -- Case 3: No HTTP response received at all (transport failure).
  if http_responses == 0 and failed_count > 0 then
    obs.classification = "request_failed"
    return {
      identity = {
        confidence = "none",
        basis = "Bounded HTTP requests failed before receiving an HTTP response.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "HTTP requests for /crossdomain.xml and /clientaccesspolicy.xml failed: " .. cd_doc.detail,
        observations = obs,
      },
      reason = {
        code = "request_failed",
        detail = "Endpoint did not yield a usable HTTP response for the fixed policy paths.",
      },
    }
  end

  -- Case 4: Ambiguous / rejected responses (soft 404, HTML, malformed/incomplete XML, redirects, auth walls, 5xx, etc.)
  obs.classification = "ambiguous"
  local reason_code = "ambiguous_policy_response"
  if cd_doc.ambiguous and ca_doc.ambiguous then
    if cd_doc.classification == ca_doc.classification then
      reason_code = cd_doc.classification
    end
  elseif cd_doc.ambiguous then
    reason_code = cd_doc.classification
  elseif ca_doc.ambiguous then
    reason_code = ca_doc.classification
  elseif failed_count > 0 then
    reason_code = "partial_request_failure"
  end

  local identity_block
  if http_responses > 0 then
    identity_block = {
      service = service_name,
      confidence = "medium",
      signals = id_signals,
      basis = "Endpoint returned HTTP response(s) that did not contain validated XML policy documents.",
    }
  else
    identity_block = {
      confidence = "none",
      basis = "Responses could not be validated as XML policy documents.",
    }
  end

  return {
    identity = identity_block,
    assessment = {
      verdict = "unknown",
      outcome = "inconclusive",
      confidence = "none",
      summary = "No validated cross-domain policy document observed (" .. cd_doc.path .. ": " .. cd_doc.classification .. "; " .. ca_doc.path .. ": " .. ca_doc.classification .. ").",
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = "One or both fixed policy paths returned an ambiguous, non-XML, malformed, incomplete, redirected, or restricted response.",
    },
  }
end

local function is_truthy_unsupported_flag(val)
  if val == nil or val == false then
    return false
  end
  if type(val) == "string" then
    local lower = cdp_trim(val):lower()
    if lower == "" or lower == "false" or lower == "0" or lower == "no" then
      return false
    end
  end
  return true
end

local MODULE_SPEC = {
  id = "http-cross-domain-policy",
  name = "HTTP Cross-Domain Policy Collector",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http",
      "https",
      "http-alt",
      "https-alt",
      "http-proxy",
      "https-proxy",
      "ssl/http",
      "ssl/https",
      "http-mgmt",
      "https-mgmt",
      "www",
      "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888 },
    require_service = true,
  },
  limits = {
    max_requests = 2,
    max_path_bytes = 256,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_list_items = 48,
    max_signals = 16,
    max_findings = 8,
    max_references = 8,
    max_output_nodes = 512,
    max_output_bytes = 16384,
    max_output_depth = 7,
  },
  validate_args = function(args)
    if is_truthy_unsupported_flag(args["http-cross-domain-policy.domain-lookup"])
      or is_truthy_unsupported_flag(args["domain-lookup"])
      or is_truthy_unsupported_flag(args["domain_lookup"]) then
      return false, "domain-lookup is unsupported: external DNS and third-party lookups are forbidden"
    end
    if args.path ~= nil or args.paths ~= nil or args.url ~= nil then
      return false, "custom path/url arguments are unsupported: only /crossdomain.xml and /clientaccesspolicy.xml are read"
    end
    if is_truthy_unsupported_flag(args.follow_redirects) then
      return false, "follow_redirects is unsupported: redirects are never followed"
    end
    return true
  end,
  observe = observe_cross_domain_policy,
}
