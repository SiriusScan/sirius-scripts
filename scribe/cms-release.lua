-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local release_ok, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  product = true,
  path = true,
}

local valid_products = {
  wordpress = true,
  drupal = true,
  joomla = true,
  phpmyadmin = true,
}

local PRODUCT_LABELS = {
  wordpress = "WordPress",
  drupal = "Drupal",
  joomla = "Joomla",
  phpmyadmin = "phpMyAdmin",
}

local DEFAULT_PATHS = {
  wordpress = "/",
  drupal = "/CHANGELOG.txt",
  joomla = "/administrator/manifests/files/joomla.xml",
  phpmyadmin = "/",
}

local MAX_SCAN_BYTES = 524288

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function trim(s)
  if type(s) ~= "string" then return "" end
  return s:match("^%s*(.-)%s*$") or ""
end

local function valid_path(value)
  if type(value) ~= "string" or #value == 0 or #value > 256 then
    return false
  end
  if value:sub(1, 1) ~= "/" or value:sub(1, 2) == "//" then
    return false
  end
  if value:find("[?#\\]") then
    return false
  end
  for i = 1, #value do
    local b = value:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function header_first(headers, name)
  if type(headers) ~= "table" then return nil end
  local values = headers[name]
  if type(values) ~= "table" or type(values[1]) ~= "string" then
    return nil
  end
  return values[1]
end

local function media_type(headers)
  local raw = header_first(headers, "content-type")
  if not raw then return nil end
  local semi = find_plain(raw, ";", 1)
  if semi then
    raw = raw:sub(1, semi - 1)
  end
  return trim(raw):lower()
end

local function strip_html_comments(s)
  local out = {}
  local pos = 1
  local len = #s
  local steps = 0
  while pos <= len and steps < 512 do
    steps = steps + 1
    local cs = find_plain(s, "<!--", pos)
    if not cs then
      out[#out + 1] = s:sub(pos)
      break
    end
    if cs > pos then
      out[#out + 1] = s:sub(pos, cs - 1)
    end
    local _, ce_e = find_plain(s, "-->", cs + 4)
    if not ce_e then
      break
    end
    out[#out + 1] = " "
    pos = ce_e + 1
  end
  if pos <= len and steps >= 512 then
    out[#out + 1] = s:sub(pos)
  end
  return table.concat(out)
end

local function is_ascii_ws(b)
  return b == 32 or b == 9 or b == 10 or b == 13
end

local function parse_tag_attrs(tag_text)
  local attrs = {}
  local len = #tag_text
  local pos = 1
  local first_ws = tag_text:find("%s")
  if not first_ws then return attrs end
  pos = first_ws + 1
  local iter = 0
  while pos <= len and iter < 32 do
    iter = iter + 1
    while pos <= len and (is_ascii_ws(tag_text:byte(pos)) or tag_text:byte(pos) == 47) do
      pos = pos + 1
    end
    if pos > len or tag_text:byte(pos) == 62 then
      break
    end
    local name_start = pos
    while pos <= len do
      local b = tag_text:byte(pos)
      if is_ascii_ws(b) or b == 61 or b == 62 or b == 47 then
        break
      end
      pos = pos + 1
    end
    local name = tag_text:sub(name_start, pos - 1):lower()
    while pos <= len and is_ascii_ws(tag_text:byte(pos)) do
      pos = pos + 1
    end
    local val = ""
    if pos <= len and tag_text:byte(pos) == 61 then
      pos = pos + 1
      while pos <= len and is_ascii_ws(tag_text:byte(pos)) do
        pos = pos + 1
      end
      if pos <= len then
        local q = tag_text:byte(pos)
        if q == 34 or q == 39 then
          pos = pos + 1
          local val_start = pos
          local close_q = find_plain(tag_text, string.char(q), pos)
          if close_q then
            val = tag_text:sub(val_start, close_q - 1)
            pos = close_q + 1
          else
            val = tag_text:sub(val_start)
            pos = len + 1
          end
        else
          local val_start = pos
          while pos <= len do
            local b = tag_text:byte(pos)
            if is_ascii_ws(b) or b == 62 then
              break
            end
            pos = pos + 1
          end
          val = tag_text:sub(val_start, pos - 1)
        end
      end
    end
    if name ~= "" and attrs[name] == nil then
      attrs[name] = trim(val)
    end
  end
  return attrs
end

local function has_prerelease_marker(low)
  if low:find("%-alpha") or low:find("%-beta") or low:find("%-rc")
    or low:find("%-dev") or low:find("%-pre") or low:find("%-snapshot")
    or low:find("%-nightly") or low:find("%.alpha") or low:find("%.beta")
    or low:find("%.rc") or low:find("~alpha") or low:find("~beta")
    or low:find("~rc") or low:find("^%d+%.%d+[%.%d]*[ab]%d+$")
    or low:find("^%d+%.%d+[%.%d]*rc%d*$")
    or low:find("^%d+%.%d+[%.%d]*dev$") then
    return true
  end
  if low:find("alpha", 1, true) or low:find("beta", 1, true)
    or low:find("rc%d") or low:find("%-rc") or low:find("dev", 1, true)
    or low:find("nightly", 1, true) or low:find("snapshot", 1, true) then
    return true
  end
  return false
end

local function has_distro_backport_marker(low)
  if low:find("%+deb") or low:find("%-deb") or low:find("~deb")
    or low:find("deb%d") or low:find("debian", 1, true)
    or low:find("ubuntu", 1, true) or low:find("bpo", 1, true)
    or low:find("dfsg", 1, true) or low:find("%+ds")
    or low:find("el%d") or low:find("rhel", 1, true)
    or low:find("centos", 1, true) or low:find("fedora", 1, true)
    or low:find("fc%d") or low:find("suse", 1, true)
    or low:find("alpine", 1, true) or low:find("amzn", 1, true)
    or low:find("backport", 1, true) or low:find("distro", 1, true)
    or low:find("bitnami", 1, true) or low:find("plesk", 1, true)
    or low:find("+", 1, true) or low:find("~", 1, true) then
    return true
  end
  return false
end

local function parse_numeric_parts(ver)
  if type(ver) ~= "string" or ver == "" or #ver > 32 then
    return nil
  end
  if not ver:match("^[%d%.]+$") or ver:sub(1, 1) == "." or ver:sub(-1) == "." or ver:find("..", 1, true) then
    return nil
  end
  local parts = {}
  local pos = 1
  local len = #ver
  while pos <= len do
    local dot = find_plain(ver, ".", pos)
    local seg
    if dot then
      seg = ver:sub(pos, dot - 1)
      pos = dot + 1
    else
      seg = ver:sub(pos)
      pos = len + 1
    end
    if seg == "" or (#seg > 1 and seg:sub(1, 1) == "0") then
      return nil
    end
    local n = tonumber(seg)
    if type(n) ~= "number" or n ~= n or n < 0 or n % 1 ~= 0 then
      return nil
    end
    parts[#parts + 1] = n
  end
  return parts
end

local function starts_with_token(s, prefix)
  if s:sub(1, #prefix) ~= prefix then
    return false
  end
  local nxt = s:sub(#prefix + 1, #prefix + 1)
  return nxt == "" or nxt:match("%W") ~= nil
end

-- Classifies a raw extracted version token against product precision,
-- prerelease, and distro/backport rules before release.match_rules is called.
local function validate_product_version(product, raw_token, trailing_context)
  local token = trim(raw_token)
  if token == "" then
    return nil, "missing_version", false
  end
  token = token:gsub("[,;:%)%]]+$", "")
  if token == "" then
    return nil, "missing_version", false
  end

  local low = token:lower()
  local trail_low = trim(trailing_context or ""):lower()

  if has_prerelease_marker(low)
    or trail_low:match("^%-?rc%d*")
    or trail_low:match("^%-?beta%d*")
    or trail_low:match("^%-?alpha%d*")
    or starts_with_token(trail_low, "-dev")
    or starts_with_token(trail_low, "dev") then
    return nil, "prerelease_ambiguous", false
  end

  if has_distro_backport_marker(low)
    or trail_low:match("^%(?ubuntu")
    or trail_low:match("^%(?debian")
    or trail_low:match("^%(?deb%d")
    or trail_low:match("^%(?el%d")
    or trail_low:match("^%(?rhel")
    or trail_low:match("^%(?centos")
    or trail_low:match("^%(?alpine")
    or trail_low:match("^%(?backport") then
    return nil, "backport_risk", true
  end

  if low:find("-", 1, true) then
    if low:match("^%d+%.%d+[%.%d]*%-%d+$") or low:match("^%d+%.%d+[%.%d]*%-[a-z]") then
      return nil, "backport_risk", true
    end
    return nil, "malformed_version", false
  end

  local parts = parse_numeric_parts(token)
  if not parts then
    return nil, "malformed_version", false
  end

  if product == "wordpress" then
    if #parts == 1 then
      return nil, "major_only_version", false
    end
    if #parts > 3 then
      return nil, "malformed_version", false
    end
    if #parts == 2 then
      return string.format("%d.%d.0", parts[1], parts[2]), nil, false
    end
    return string.format("%d.%d.%d", parts[1], parts[2], parts[3]), nil, false
  elseif product == "drupal" then
    if #parts == 1 then
      return nil, "major_only_version", false
    end
    if #parts == 2 then
      if parts[1] <= 7 then
        return string.format("%d.%d", parts[1], parts[2]), nil, false
      end
      return nil, "insufficient_version_precision", false
    end
    if #parts == 3 then
      return string.format("%d.%d.%d", parts[1], parts[2], parts[3]), nil, false
    end
    return nil, "malformed_version", false
  elseif product == "joomla" then
    if #parts == 1 then
      return nil, "major_only_version", false
    end
    if #parts ~= 3 then
      return nil, "insufficient_version_precision", false
    end
    return string.format("%d.%d.%d", parts[1], parts[2], parts[3]), nil, false
  elseif product == "phpmyadmin" then
    if #parts == 1 then
      return nil, "major_only_version", false
    end
    if #parts == 2 then
      return nil, "insufficient_version_precision", false
    end
    if #parts == 3 then
      return string.format("%d.%d.%d", parts[1], parts[2], parts[3]), nil, false
    elseif #parts == 4 then
      return string.format("%d.%d.%d.%d", parts[1], parts[2], parts[3], parts[4]), nil, false
    end
    return nil, "malformed_version", false
  end

  return nil, "unsupported_product", false
end

local function header_signals_other_cms(headers, own_product)
  local xgen = header_first(headers, "x-generator")
  if xgen then
    local low = xgen:lower()
    if own_product ~= "wordpress" and low:find("wordpress", 1, true) then return true end
    if own_product ~= "drupal" and low:find("drupal", 1, true) then return true end
    if own_product ~= "joomla" and low:find("joomla", 1, true) then return true end
    if own_product ~= "phpmyadmin" and low:find("phpmyadmin", 1, true) then return true end
  end
  return false
end

local function scan_html_meta_generators(body)
  local lower = body:lower()
  local entries = {}
  local pos = 1
  local count = 0
  while pos <= #lower and count < 128 do
    local s = find_plain(lower, "<meta", pos)
    if not s then break end
    local after = lower:byte(s + 5)
    if after and is_ascii_ws(after) then
      local gt = find_plain(body, ">", s + 5)
      if not gt then break end
      count = count + 1
      local attrs = parse_tag_attrs(body:sub(s, gt))
      if attrs.name and attrs.name:lower() == "generator" then
        entries[#entries + 1] = attrs.content or ""
      end
      pos = gt + 1
    else
      pos = s + 5
    end
  end
  return entries
end

local function meta_signals_other_cms(meta_entries, own_product)
  for _, content in ipairs(meta_entries) do
    local low = trim(content):lower()
    if own_product ~= "wordpress" and starts_with_token(low, "wordpress") then return true end
    if own_product ~= "drupal" and starts_with_token(low, "drupal") then return true end
    if own_product ~= "joomla" and (starts_with_token(low, "joomla") or starts_with_token(low, "joomla!")) then return true end
    if own_product ~= "phpmyadmin" and starts_with_token(low, "phpmyadmin") then return true end
  end
  return false
end

local function body_has_other_cms_markers(stripped, lower_stripped, own_product)
  if own_product ~= "joomla" and lower_stripped:find("<name>files_joomla</name>", 1, true) then
    return true
  end
  if own_product ~= "phpmyadmin" and lower_stripped:find("<title>phpmyadmin", 1, true) then
    return true
  end
  if own_product ~= "drupal" and stripped:match("Drupal%s+%d+%.%d+") then
    return true
  end
  return false
end

local function extract_wordpress(resp, body, lower_body)
  if header_signals_other_cms(resp.headers, "wordpress") then
    return nil, nil, "cross_product_mismatch", false
  end
  local meta_entries = scan_html_meta_generators(body)
  if meta_signals_other_cms(meta_entries, "wordpress")
    or body_has_other_cms_markers(body, lower_body, "wordpress") then
    return nil, nil, "cross_product_mismatch", false
  end

  local candidates = {}
  local saw_bare_wp = false
  local first_err_reason = nil
  local saw_backport = false

  for _, content in ipairs(meta_entries) do
    local cleaned = trim(content)
    local low = cleaned:lower()
    if starts_with_token(low, "wordpress") then
      local rest = trim(cleaned:sub(10))
      if rest == "" then
        saw_bare_wp = true
      else
        local tok, trail = rest:match("^([^%s]+)%s*(.*)$")
        if tok and tok:sub(1, 1):match("%d") then
          candidates[#candidates + 1] = { raw = tok, trail = trail, source = "html_meta_generator" }
        else
          saw_bare_wp = true
        end
      end
    end
  end

  -- Also support RSS/Atom <generator> declarations on WordPress feeds.
  local pos = 1
  local gen_count = 0
  while pos <= #lower_body and gen_count < 32 do
    local gs = find_plain(lower_body, "<generator", pos)
    if not gs then break end
    local after = lower_body:byte(gs + 10)
    if after and (is_ascii_ws(after) or after == 62) then
      local gt = find_plain(body, ">", gs + 10)
      if not gt then break end
      gen_count = gen_count + 1
      local attrs = parse_tag_attrs(body:sub(gs, gt))
      if attrs.uri and attrs.uri:lower():find("wordpress.org", 1, true) then
        if attrs.version and attrs.version ~= "" then
          candidates[#candidates + 1] = { raw = attrs.version, trail = "", source = "feed_generator" }
        else
          saw_bare_wp = true
        end
      end
      local _, end_e = find_plain(lower_body, "</generator>", gt + 1)
      if end_e then
        local inner = trim(body:sub(gt + 1, end_e - 12))
        local inner_low = inner:lower()
        local rss_v = inner:match("^[Hh][Tt][Tt][Pp][Ss]?://[Ww][Oo][Rr][Dd][Pp][Rr][Ee][Ss][Ss]%.[Oo][Rr][Gg]/%?[Vv]=([^%s<>\"]+)")
        if rss_v and rss_v ~= "" then
          candidates[#candidates + 1] = { raw = rss_v, trail = "", source = "rss_generator" }
        elseif starts_with_token(inner_low, "wordpress") then
          saw_bare_wp = true
        end
        pos = end_e + 1
      else
        pos = gt + 1
      end
    else
      pos = gs + 10
    end
  end

  if #candidates == 0 then
    if saw_bare_wp then
      return nil, nil, "missing_version", false
    end
    return nil, nil, "product_not_attributed", false
  end

  local resolved = nil
  local resolved_source = nil
  for _, cand in ipairs(candidates) do
    local norm, err_reason, is_bp = validate_product_version("wordpress", cand.raw, cand.trail)
    if is_bp then
      saw_backport = true
    end
    if not norm then
      first_err_reason = first_err_reason or err_reason
    else
      if resolved and resolved ~= norm then
        return nil, nil, "conflicting_version_signals", false
      end
      resolved = norm
      resolved_source = resolved_source or cand.source
    end
  end

  if saw_backport then
    return nil, nil, "backport_risk", true
  end
  if not resolved or first_err_reason ~= nil then
    return nil, nil, first_err_reason or "malformed_version", false
  end
  return resolved, resolved_source, nil, false
end

local function extract_drupal_token_from_text(text)
  local pos = 1
  local iter = 0
  local first_major_only = nil
  while pos <= #text and iter < 64 do
    iter = iter + 1
    local ds, de = find_plain(text, "Drupal", pos)
    if not ds then break end
    local prev = ds > 1 and text:sub(ds - 1, ds - 1) or ""
    if prev == "" or not prev:match("[%w_]") then
      local after_slice = text:sub(de + 1, de + 96)
      local sp, tok, trail = after_slice:match("^(%s+)([0-9][^%s,;<>\"'%)]*)%s*(.*)$")
      if sp and tok then
        local clean_tok = tok:gsub("[%.]+$", "")
        if clean_tok:match("^%d+$") then
          if not first_major_only then
            first_major_only = clean_tok
          end
        else
          return clean_tok, trail
        end
      end
    end
    pos = de + 1
  end
  if first_major_only then
    return first_major_only, ""
  end
  return nil, nil
end

local function extract_drupal(resp, body, lower_body)
  if header_signals_other_cms(resp.headers, "drupal") then
    return nil, nil, "cross_product_mismatch", false
  end
  local meta_entries = scan_html_meta_generators(body)
  if meta_signals_other_cms(meta_entries, "drupal") then
    return nil, nil, "cross_product_mismatch", false
  end
  if lower_body:find("<name>files_joomla</name>", 1, true)
    or lower_body:find("<title>phpmyadmin", 1, true) then
    return nil, nil, "cross_product_mismatch", false
  end

  local header_major = nil
  local exact_candidates = {}
  local saw_major_only = false

  local xgen = header_first(resp.headers, "x-generator")
  if xgen and starts_with_token(xgen:lower(), "drupal") then
    local rest = trim(xgen:sub(7))
    local tok, trail = rest:match("^([^%s%(%);,]+)%s*(.*)$")
    if tok and tok:match("^%d+$") then
      header_major = tonumber(tok)
      saw_major_only = true
    elseif tok and tok:sub(1, 1):match("%d") then
      exact_candidates[#exact_candidates + 1] = { raw = tok, trail = trail, source = "x_generator_header" }
    else
      saw_major_only = true
    end
  end

  for _, content in ipairs(meta_entries) do
    local cleaned = trim(content)
    if starts_with_token(cleaned:lower(), "drupal") then
      local rest = trim(cleaned:sub(7))
      local tok, trail = rest:match("^([^%s%(%);,]+)%s*(.*)$")
      if tok and tok:match("^%d+$") then
        local m = tonumber(tok)
        if header_major and m and header_major ~= m then
          return nil, nil, "conflicting_version_signals", false
        end
        header_major = header_major or m
        saw_major_only = true
      elseif tok and tok:sub(1, 1):match("%d") then
        exact_candidates[#exact_candidates + 1] = { raw = tok, trail = trail, source = "html_meta_generator" }
      else
        saw_major_only = true
      end
    end
  end

  local body_tok, body_trail = extract_drupal_token_from_text(body)
  if body_tok then
    if body_tok:match("^%d+$") then
      local m = tonumber(body_tok)
      if header_major and m and header_major ~= m then
        return nil, nil, "conflicting_version_signals", false
      end
      saw_major_only = true
    else
      local src = find_plain(lower_body, "<html", 1) and "published_version_string" or "changelog_txt"
      exact_candidates[#exact_candidates + 1] = { raw = body_tok, trail = body_trail, source = src }
    end
  end

  if #exact_candidates == 0 then
    if saw_major_only then
      return nil, nil, "major_only_version", false
    end
    return nil, nil, "product_not_attributed", false
  end

  local resolved = nil
  local resolved_source = nil
  local first_err = nil
  local saw_backport = false

  for _, cand in ipairs(exact_candidates) do
    local norm, err_reason, is_bp = validate_product_version("drupal", cand.raw, cand.trail)
    if is_bp then
      saw_backport = true
    end
    if not norm then
      first_err = first_err or err_reason
    else
      local major = tonumber(norm:match("^(%d+)"))
      if header_major and major and header_major ~= major then
        return nil, nil, "conflicting_version_signals", false
      end
      if resolved and resolved ~= norm then
        return nil, nil, "conflicting_version_signals", false
      end
      resolved = norm
      resolved_source = resolved_source or cand.source
    end
  end

  if saw_backport then
    return nil, nil, "backport_risk", true
  end
  if not resolved or first_err ~= nil then
    return nil, nil, first_err or "malformed_version", false
  end
  return resolved, resolved_source, nil, false
end

local function extract_xml_tag_values(body, lower_body, tag_name)
  local values = {}
  local open_needle = "<" .. tag_name
  local close_needle = "</" .. tag_name .. ">"
  local pos = 1
  local count = 0
  while pos <= #lower_body and count < 16 do
    local s = find_plain(lower_body, open_needle, pos)
    if not s then break end
    local after = lower_body:byte(s + #open_needle)
    if after and (after == 62 or is_ascii_ws(after)) then
      local gt = find_plain(body, ">", s + #open_needle)
      if not gt then break end
      local _, ce = find_plain(lower_body, close_needle, gt + 1)
      if not ce then
        return nil, "truncated_xml_element"
      end
      count = count + 1
      values[#values + 1] = trim(body:sub(gt + 1, ce - #close_needle))
      pos = ce + 1
    else
      pos = s + #open_needle
    end
  end
  return values, nil
end

local function extract_joomla(resp, body, lower_body)
  if header_signals_other_cms(resp.headers, "joomla") then
    return nil, nil, "cross_product_mismatch", false
  end
  local meta_entries = scan_html_meta_generators(body)
  if meta_signals_other_cms(meta_entries, "joomla")
    or body_has_other_cms_markers(body, lower_body, "joomla") then
    return nil, nil, "cross_product_mismatch", false
  end

  local names, name_err = extract_xml_tag_values(body, lower_body, "name")
  if name_err then
    return nil, nil, name_err, false
  end
  local has_files_joomla = false
  local has_non_core_name = false
  for _, n in ipairs(names) do
    local nl = n:lower()
    if nl == "files_joomla" or nl == "joomla" then
      has_files_joomla = true
    elseif nl ~= "" then
      has_non_core_name = true
    end
  end
  if has_non_core_name and not has_files_joomla then
    return nil, nil, "non_core_extension", false
  end

  local has_extension_tag = false
  local ext_pos = find_plain(lower_body, "<extension", 1)
  if ext_pos then
    local after = lower_body:byte(ext_pos + 10)
    if after and (is_ascii_ws(after) or after == 62) then
      local gt = find_plain(body, ">", ext_pos + 10)
      if gt then
        has_extension_tag = true
      end
    end
  end

  if not has_files_joomla and not has_extension_tag then
    return nil, nil, "product_not_attributed", false
  end

  local versions, ver_err = extract_xml_tag_values(body, lower_body, "version")
  if ver_err then
    return nil, nil, ver_err, false
  end
  if #versions == 0 then
    return nil, nil, "missing_version", false
  end

  local resolved = nil
  for _, raw_v in ipairs(versions) do
    local tok, trail = raw_v:match("^([^%s]+)%s*(.*)$")
    local norm, err_reason, is_bp = validate_product_version("joomla", tok or raw_v, trail)
    if is_bp then
      return nil, nil, "backport_risk", true
    end
    if not norm then
      return nil, nil, err_reason or "malformed_version", false
    end
    if resolved and resolved ~= norm then
      return nil, nil, "conflicting_version_signals", false
    end
    resolved = norm
  end

  return resolved, "joomla_manifest_xml", nil, false
end

local function extract_phpmyadmin(resp, body, lower_body)
  if header_signals_other_cms(resp.headers, "phpmyadmin") then
    return nil, nil, "cross_product_mismatch", false
  end
  local meta_entries = scan_html_meta_generators(body)
  if meta_signals_other_cms(meta_entries, "phpmyadmin")
    or body_has_other_cms_markers(body, lower_body, "phpmyadmin") then
    return nil, nil, "cross_product_mismatch", false
  end

  local has_attr = find_plain(lower_body, "phpmyadmin", 1) ~= nil
  if not has_attr then
    local xgen = header_first(resp.headers, "x-generator")
    if xgen and xgen:lower():find("phpmyadmin", 1, true) then
      has_attr = true
    end
  end
  if not has_attr then
    return nil, nil, "product_not_attributed", false
  end

  local candidates = {}

  -- 1. Direct "phpMyAdmin X.Y.Z[.W]" (or "- X.Y.Z", "/X.Y.Z") indicators.
  local pos = 1
  local steps = 0
  while pos <= #lower_body and steps < 32 do
    steps = steps + 1
    local ps, pe = find_plain(lower_body, "phpmyadmin", pos)
    if not ps then break end
    local after_slice = body:sub(pe + 1, pe + 80)
    local tok, trail = after_slice:match("^[%s/:%-]+v?(%d+%.[^%s<>\"'%;%)]*)%s*(.*)$")
    if tok then
      candidates[#candidates + 1] = { raw = tok, trail = trail, source = "phpmyadmin_banner" }
      break
    end
    local major_digits, after_digit = after_slice:match("^[%s/:%-]+(%d+)(.?)")
    if major_digits and #major_digits <= 2 and after_digit ~= "." then
      candidates[#candidates + 1] = { raw = major_digits, trail = "", source = "phpmyadmin_banner" }
    end
    pos = pe + 1
  end

  -- 2. Dedicated Version information / ChangeLog / JSON version fields when attributed.
  if #candidates == 0 then
    local vtok, vtrail = body:match("[Vv]ersion%s+[Ii]nformation%s*:%s*v?(%d+%.[^%s<>\"'%;%)]*)%s*([^\n<]*)")
    if vtok then
      candidates[#candidates + 1] = { raw = vtok, trail = vtrail, source = "phpmyadmin_version_info" }
    end
  end
  if #candidates == 0 then
    local vtok, vtrail = body:match("[Vv]ersion%s*[:=]%s*v?(%d+%.[^%s<>\"'%;%)]*)%s*([^\n<]*)")
    if vtok then
      candidates[#candidates + 1] = { raw = vtok, trail = vtrail, source = "phpmyadmin_version_label" }
    end
  end
  if #candidates == 0 then
    local ctok = body:match("^%s*(%d+%.%d+%.%d+[^%s%(<]*)%s*%(")
      or body:match("\n%s*(%d+%.%d+%.%d+[^%s%(<]*)%s*%(")
    if ctok then
      candidates[#candidates + 1] = { raw = ctok, trail = "", source = "phpmyadmin_changelog" }
    end
  end
  if #candidates == 0 then
    local jtok = body:match("\"version\"%s*:%s*\"(%d+%.%d+[^\"]*)\"")
    if jtok then
      candidates[#candidates + 1] = { raw = jtok, trail = "", source = "phpmyadmin_package_json" }
    end
  end

  if #candidates == 0 then
    return nil, nil, "missing_version", false
  end

  local resolved = nil
  local resolved_source = nil
  local first_err = nil
  local saw_backport = false

  for _, cand in ipairs(candidates) do
    local norm, err_reason, is_bp = validate_product_version("phpmyadmin", cand.raw, cand.trail)
    if is_bp then
      saw_backport = true
    end
    if not norm then
      first_err = first_err or err_reason
    else
      resolved = norm
      resolved_source = cand.source
      break
    end
  end

  if saw_backport then
    return nil, nil, "backport_risk", true
  end
  if not resolved then
    return nil, nil, first_err or "malformed_version", false
  end
  return resolved, resolved_source, nil, false
end

local EXTRACTORS = {
  wordpress = extract_wordpress,
  drupal = extract_drupal,
  joomla = extract_joomla,
  phpmyadmin = extract_phpmyadmin,
}

-- Cataloged Wave 4 CMS release rules (121/121 rows).
-- Rule tables strictly keep only release.match_rules-allowed keys:
-- id, ranges, and optional has_unverified_prerequisites.
local PRODUCT_RULES = {
  wordpress = {
    {
      id = "CVE-2023-5561",
      ranges = {
        { min = "4.7", max = "4.7.27", max_exclusive = true },
        { min = "4.8", max = "4.8.23", max_exclusive = true },
        { min = "4.9", max = "4.9.24", max_exclusive = true },
        { min = "5.0", max = "5.0.20", max_exclusive = true },
        { min = "5.1", max = "5.1.17", max_exclusive = true },
        { min = "5.2", max = "5.2.19", max_exclusive = true },
        { min = "5.3", max = "5.3.16", max_exclusive = true },
        { min = "5.4", max = "5.4.14", max_exclusive = true },
        { min = "5.5", max = "5.5.13", max_exclusive = true },
        { min = "5.6", max = "5.6.12", max_exclusive = true },
        { min = "5.7", max = "5.7.10", max_exclusive = true },
        { min = "5.8", max = "5.8.8", max_exclusive = true },
        { min = "5.9", max = "5.9.8", max_exclusive = true },
        { min = "6.0", max = "6.0.6", max_exclusive = true },
        { min = "6.1", max = "6.1.4", max_exclusive = true },
        { min = "6.2", max = "6.2.3", max_exclusive = true },
        { min = "6.3", max = "6.3.2", max_exclusive = true },
      },
    },
    { id = "CVE-2019-17671", ranges = { { max = "5.2.4", max_exclusive = true } } },
    { id = "CVE-2018-6389", ranges = { { max = "4.9.2" } } },
    { id = "CVE-2020-28032", ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2020-28033", has_unverified_prerequisites = true, ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2020-28035", ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2020-28036", has_unverified_prerequisites = true, ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2020-28037", ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2017-6514", ranges = { { exact = "4.7.2" } } },
    { id = "CVE-2018-20151", ranges = { { max = "4.9.9", max_exclusive = true }, { min = "5.0", max = "5.0.1", max_exclusive = true } } },
    { id = "CVE-2012-6707", ranges = { { max = "4.8.2" } } },
    { id = "CVE-2017-1001000", has_unverified_prerequisites = true, ranges = { { min = "4.7.0", max = "4.7.2", max_exclusive = true } } },
    {
      id = "CVE-2017-14719",
      ranges = {
        { min = "3.0", max = "3.0.6" },
        { min = "3.1", max = "3.1.4" },
        { min = "3.2", max = "3.2.1" },
        { min = "3.3", max = "3.3.3" },
        { min = "3.4", max = "3.4.2" },
        { min = "3.5", max = "3.5.2" },
        { min = "3.6", max = "3.6.1" },
        { min = "3.7", max = "3.7.22" },
        { min = "3.8", max = "3.8.22" },
        { min = "3.9", max = "3.9.20" },
        { min = "4.0", max = "4.0.19" },
        { min = "4.1", max = "4.1.19" },
        { min = "4.2", max = "4.2.16" },
        { min = "4.3", max = "4.3.12" },
        { min = "4.4", max = "4.4.11" },
        { min = "4.5", max = "4.5.10" },
        { min = "4.6", max = "4.6.7" },
        { min = "4.7", max = "4.7.5" },
        { min = "4.8", max = "4.8.1" },
      },
    },
    { id = "CVE-2017-14722", ranges = { { min = "4.7", max = "4.7.5" }, { min = "4.8", max = "4.8.1" } } },
    { id = "CVE-2017-14723", ranges = { { max = "4.8.1" } } },
    { id = "CVE-2017-16510", ranges = { { max = "4.8.2" } } },
    { id = "CVE-2017-5487", ranges = { { max = "4.7" } } },
    { id = "CVE-2017-5491", ranges = { { max = "4.7" } } },
    { id = "CVE-2017-5493", ranges = { { max = "4.7" } } },
    { id = "CVE-2017-5610", ranges = { { max = "4.7.1" } } },
    { id = "CVE-2017-5611", ranges = { { max = "4.7.1" } } },
    { id = "CVE-2017-8295", has_unverified_prerequisites = true, ranges = { { max = "4.7.4" } } },
    { id = "CVE-2017-9062", has_unverified_prerequisites = true, ranges = { { max = "4.7.4" } } },
    { id = "CVE-2017-9065", has_unverified_prerequisites = true, ranges = { { max = "4.7.4" } } },
    { id = "CVE-2017-9066", ranges = { { max = "4.7.4" } } },
    { id = "CVE-2016-2222", ranges = { { exact = "4.4.1" } } },
    { id = "CVE-2016-4029", ranges = { { max = "4.5", max_exclusive = true } } },
    { id = "CVE-2016-5832", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5835", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5836", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5837", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5838", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5839", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2005-1688", ranges = { { max = "1.5" } } },
  },
  drupal = {
    {
      id = "CVE-2018-7600",
      ranges = {
        { max = "7.57" },
        { min = "8.0.0", max = "8.3.9", max_exclusive = true },
        { min = "8.4.0", max = "8.4.6", max_exclusive = true },
        { min = "8.5.0", max = "8.5.1", max_exclusive = true },
      },
    },
    {
      id = "CVE-2026-132165",
      ranges = {
        { max = "10.6.22", max_exclusive = true },
        { min = "11.0.0", max = "11.3.22", max_exclusive = true },
        { min = "11.4.0", max = "11.4.13", max_exclusive = true },
      },
    },
    {
      id = "CVE-2026-136716",
      ranges = {
        { max = "10.6.23", max_exclusive = true },
        { min = "11.0.0", max = "11.3.23", max_exclusive = true },
        { min = "11.4.0", max = "11.4.14", max_exclusive = true },
      },
    },
    {
      id = "CVE-2026-55806",
      ranges = {
        { max = "10.5.12", max_exclusive = true },
        { min = "10.6.0", max = "10.6.11", max_exclusive = true },
        { min = "11.0.0", max = "11.2.14", max_exclusive = true },
        { min = "11.3.0", max = "11.3.12", max_exclusive = true },
      },
    },
    {
      id = "CVE-2026-9082",
      ranges = {
        { min = "8.9.0", max = "10.4.10", max_exclusive = true },
        { min = "10.5.0", max = "10.5.10", max_exclusive = true },
        { min = "10.6.0", max = "10.6.9", max_exclusive = true },
        { min = "11.0.0", max = "11.1.10", max_exclusive = true },
        { min = "11.2.0", max = "11.2.12", max_exclusive = true },
        { min = "11.3.0", max = "11.3.10", max_exclusive = true },
      },
    },
    {
      id = "CVE-2025-13080",
      ranges = {
        { min = "8.0.0", max = "10.4.9", max_exclusive = true },
        { min = "10.5.0", max = "10.5.6", max_exclusive = true },
        { min = "11.0.0", max = "11.1.9", max_exclusive = true },
        { min = "11.2.0", max = "11.2.8", max_exclusive = true },
      },
    },
    {
      id = "CVE-2025-13083",
      ranges = {
        { min = "8.0.0", max = "10.4.9", max_exclusive = true },
        { min = "10.5.0", max = "10.5.6", max_exclusive = true },
        { min = "11.0.0", max = "11.1.9", max_exclusive = true },
        { min = "11.2.0", max = "11.2.8", max_exclusive = true },
      },
    },
    { id = "CVE-2024-11942", ranges = { { min = "10.0.0", max = "10.2.10", max_exclusive = true } } },
    {
      id = "CVE-2024-55636",
      ranges = {
        { min = "8.0.0", max = "10.2.11", max_exclusive = true },
        { min = "10.3.0", max = "10.3.9", max_exclusive = true },
        { min = "11.0.0", max = "11.0.8", max_exclusive = true },
      },
    },
    {
      id = "CVE-2024-55637",
      ranges = {
        { min = "8.0.0", max = "10.2.11", max_exclusive = true },
        { min = "10.3.0", max = "10.3.9", max_exclusive = true },
        { min = "11.0.0", max = "11.0.8", max_exclusive = true },
      },
    },
    {
      id = "CVE-2024-55638",
      ranges = {
        { min = "7.0", max = "7.102", max_exclusive = true },
        { min = "8.0.0", max = "10.2.11", max_exclusive = true },
        { min = "10.3.0", max = "10.3.9", max_exclusive = true },
      },
    },
    { id = "CVE-2024-22362", ranges = { { exact = "9.3.6" } } },
    { id = "CVE-2019-6342", ranges = { { exact = "8.7.4" } } },
    {
      id = "CVE-2022-25275",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "7.0", max = "7.91", max_exclusive = true },
        { min = "8.0.0", max = "9.3.19", max_exclusive = true },
        { min = "9.4.0", max = "9.4.3", max_exclusive = true },
      },
    },
    { id = "CVE-2017-6921", has_unverified_prerequisites = true, ranges = { { min = "8.0.0", max = "8.3.4", max_exclusive = true } } },
    { id = "CVE-2017-6924", has_unverified_prerequisites = true, ranges = { { min = "8.0.0", max = "8.3.7", max_exclusive = true } } },
    {
      id = "CVE-2019-6339",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "7.0", max = "7.62", max_exclusive = true },
        { min = "8.5.0", max = "8.5.9", max_exclusive = true },
        { min = "8.6.0", max = "8.6.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2019-6340",
      ranges = {
        { min = "8.5.0", max = "8.5.11", max_exclusive = true },
        { min = "8.6.0", max = "8.6.10", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13670",
      ranges = {
        { min = "8.8.0", max = "8.8.10", max_exclusive = true },
        { min = "8.9.0", max = "8.9.6", max_exclusive = true },
        { min = "9.0.0", max = "9.0.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13675",
      ranges = {
        { min = "8.0.0", max = "8.9.19", max_exclusive = true },
        { min = "9.1.0", max = "9.1.13", max_exclusive = true },
        { min = "9.2.0", max = "9.2.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13677",
      ranges = {
        { min = "8.0.0", max = "8.9.19", max_exclusive = true },
        { min = "9.1.0", max = "9.1.13", max_exclusive = true },
        { min = "9.2.0", max = "9.2.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2022-25271",
      ranges = {
        { min = "7.0.0", max = "7.88", max_exclusive = true },
        { min = "9.2.0", max = "9.2.13", max_exclusive = true },
        { min = "9.3.0", max = "9.3.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2018-7602",
      ranges = {
        { min = "7.0", max = "7.59", max_exclusive = true },
        { min = "8.4.0", max = "8.4.8", max_exclusive = true },
        { min = "8.5.0", max = "8.5.3", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13665",
      ranges = {
        { min = "8.8.0", max = "8.8.8", max_exclusive = true },
        { min = "8.9.0", max = "8.9.1", max_exclusive = true },
        { min = "9.0.0", max = "9.0.1", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13667",
      ranges = {
        { min = "8.8.0", max = "8.8.10", max_exclusive = true },
        { min = "8.9.0", max = "8.9.6", max_exclusive = true },
        { min = "9.0.0", max = "9.0.6", max_exclusive = true },
      },
    },
    { id = "CVE-2017-6925", ranges = { { min = "8.0.0", max = "8.3.7", max_exclusive = true } } },
    { id = "CVE-2017-6920", ranges = { { min = "8.0.0", max = "8.3.4", max_exclusive = true } } },
    { id = "CVE-2017-6930", has_unverified_prerequisites = true, ranges = { { min = "8.4.0", max = "8.4.5", max_exclusive = true } } },
    { id = "CVE-2017-6377", ranges = { { min = "8.2.0", max = "8.2.6" } } },
    {
      id = "CVE-2017-6381",
      ranges = {
        { min = "8.0.0", max = "8.0.6" },
        { min = "8.1.0", max = "8.1.10" },
        { min = "8.2.0", max = "8.2.1" },
      },
    },
    {
      id = "CVE-2016-3163",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "6.0", max = "6.8" },
        { min = "6.10", max = "6.37" },
        { min = "7.0", max = "7.38" },
        { min = "7.40", max = "7.42" },
      },
    },
    {
      id = "CVE-2016-3169",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "6.0", max = "6.37" },
        { min = "7.0", max = "7.38" },
        { min = "7.40", max = "7.42" },
      },
    },
    {
      id = "CVE-2016-9450",
      ranges = {
        { min = "8.0.0", max = "8.0.6" },
        { min = "8.1.0", max = "8.1.10" },
        { min = "8.2.0", max = "8.2.2" },
      },
    },
  },
  joomla = {
    { id = "CVE-2026-90907", ranges = { { min = "1.5.0", max = "5.4.8", max_exclusive = true }, { min = "6.0.0", max = "6.1.3", max_exclusive = true } } },
    { id = "CVE-2026-90917", ranges = { { min = "4.0.0", max = "5.4.8", max_exclusive = true }, { min = "6.0.0", max = "6.1.3", max_exclusive = true } } },
    { id = "CVE-2026-90918", ranges = { { min = "4.0.0", max = "5.4.8", max_exclusive = true }, { min = "6.0.0", max = "6.1.3", max_exclusive = true } } },
    { id = "CVE-2026-92227", has_unverified_prerequisites = true, ranges = { { min = "4.0.0", max = "5.4.8", max_exclusive = true }, { min = "6.0.0", max = "6.1.3", max_exclusive = true } } },
    { id = "CVE-2023-23752", ranges = { { min = "4.0.0", max = "4.2.8", max_exclusive = true } } },
    { id = "CVE-2023-23755", has_unverified_prerequisites = true, ranges = { { min = "4.2.0", max = "4.3.2", max_exclusive = true } } },
    { id = "CVE-2022-23793", ranges = { { min = "3.0.0", max = "3.10.6" }, { min = "4.0.0", max = "4.1.0" } } },
    { id = "CVE-2022-23794", ranges = { { min = "3.0.0", max = "3.10.6" }, { min = "4.0.0", max = "4.1.0" } } },
    { id = "CVE-2022-23797", ranges = { { min = "3.0.0", max = "3.10.6" }, { min = "4.0.0", max = "4.1.0" } } },
    { id = "CVE-2022-23799", ranges = { { min = "4.0.0", max = "4.1.0" } } },
    { id = "CVE-2022-27911", ranges = { { exact = "4.2.0" } } },
    { id = "CVE-2022-27912", has_unverified_prerequisites = true, ranges = { { min = "4.0.0", max = "4.2.3" } } },
    { id = "CVE-2021-23123", ranges = { { min = "3.0.0", max = "3.9.23" } } },
    { id = "CVE-2021-23126", has_unverified_prerequisites = true, ranges = { { min = "3.2.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-23127", has_unverified_prerequisites = true, ranges = { { min = "3.2.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-23128", ranges = { { min = "3.2.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-23131", ranges = { { min = "3.2.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-23132", ranges = { { min = "3.0.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-26027", ranges = { { min = "3.0.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-26029", ranges = { { min = "1.6.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-26031", ranges = { { min = "3.0.0", max = "3.9.25" } } },
    { id = "CVE-2021-26036", ranges = { { min = "2.5.0", max = "3.9.27" } } },
    { id = "CVE-2021-26037", ranges = { { min = "2.5.0", max = "3.9.27" } } },
    { id = "CVE-2021-26038", ranges = { { min = "2.5.0", max = "3.9.27" } } },
    { id = "CVE-2021-26040", ranges = { { exact = "4.0.0" } } },
    { id = "CVE-2019-15028", ranges = { { min = "1.6.2", max = "3.9.11", max_exclusive = true } } },
    { id = "CVE-2020-10238", ranges = { { min = "2.5.0", max = "3.9.16", max_exclusive = true } } },
    { id = "CVE-2020-10240", ranges = { { min = "3.0.0", max = "3.9.16", max_exclusive = true } } },
    { id = "CVE-2020-10243", ranges = { { min = "1.7.0", max = "3.9.16", max_exclusive = true } } },
    { id = "CVE-2020-11889", ranges = { { min = "2.5.0", max = "3.9.17", max_exclusive = true } } },
    { id = "CVE-2020-11890", ranges = { { min = "2.5.0", max = "3.9.17", max_exclusive = true } } },
    { id = "CVE-2020-11891", ranges = { { min = "3.8.8", max = "3.9.17", max_exclusive = true } } },
    { id = "CVE-2020-13763", ranges = { { exact = "2.5.0" }, { min = "2.5.1", max = "3.9.19", max_exclusive = true } } },
    { id = "CVE-2020-15699", ranges = { { min = "2.5.0", max = "3.9.19" } } },
    { id = "CVE-2019-10945", ranges = { { min = "1.5.0", max = "3.9.4" } } },
    { id = "CVE-2019-12765", ranges = { { min = "3.9.0", max = "3.9.6" } } },
  },
  phpmyadmin = {
    { id = "CVE-2019-11768", ranges = { { max = "4.9.0.1", max_exclusive = true } } },
    { id = "CVE-2019-18622", ranges = { { max = "4.9.2", max_exclusive = true } } },
    { id = "CVE-2020-26935", ranges = { { min = "4.9.0", max = "4.9.6", max_exclusive = true }, { min = "5.0.0", max = "5.0.3", max_exclusive = true } } },
    { id = "CVE-2019-6798", ranges = { { min = "4.5.0", max = "4.8.4" } } },
    {
      id = "CVE-2016-2038",
      ranges = {
        { min = "4.0.0", max = "4.0.1" },
        { min = "4.0.10", max = "4.0.10.12" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.3" },
        { min = "4.5.0", max = "4.5.3" },
      },
    },
    {
      id = "CVE-2016-2039",
      ranges = {
        { min = "4.0.0", max = "4.0.1" },
        { min = "4.0.10", max = "4.0.10.12" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.3" },
        { min = "4.5.0", max = "4.5.3" },
      },
    },
    {
      id = "CVE-2016-2041",
      ranges = {
        { min = "4.0.0", max = "4.0.1" },
        { min = "4.0.10", max = "4.0.10.12" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.3" },
        { min = "4.5.0", max = "4.5.3" },
      },
    },
    {
      id = "CVE-2016-2042",
      ranges = {
        { min = "4.4.1", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.3" },
        { min = "4.5.0", max = "4.5.3" },
      },
    },
    { id = "CVE-2016-2044", ranges = { { min = "4.5.0", max = "4.5.3" } } },
    { id = "CVE-2016-2562", ranges = { { min = "4.5.0", max = "4.5.5" } } },
    { id = "CVE-2016-5702", has_unverified_prerequisites = true, ranges = { { min = "4.6.0", max = "4.6.2" } } },
    {
      id = "CVE-2016-5703",
      ranges = {
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-5706",
      ranges = {
        { min = "4.0.0", max = "4.0.10.15" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-5730",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "4.0.0", max = "4.0.10.15" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-5734",
      ranges = {
        { min = "4.0.0", max = "4.0.10.15" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-5739",
      ranges = {
        { min = "4.0.0", max = "4.0.10.15" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-6606",
      ranges = {
        { min = "4.0.0", max = "4.0.10.16" },
        { min = "4.4.0", max = "4.4.15.7" },
        { min = "4.6.0", max = "4.6.3" },
      },
    },
    {
      id = "CVE-2016-6611",
      ranges = {
        { min = "4.0.0", max = "4.0.10.16" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.7" },
        { min = "4.6.0", max = "4.6.3" },
      },
    },
  },
}

local RULE_META = {
  -- WordPress (34)
  ["CVE-2023-5561"] = {
    title = "WordPress core post author email disclosure (CVE-2023-5561)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-5561", "https://www.cve.org/CVERecord?id=CVE-2023-5561" },
  },
  ["CVE-2019-17671"] = {
    title = "WordPress core information exposure (CVE-2019-17671)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-17671", "https://core.trac.wordpress.org/changeset/46474" },
  },
  ["CVE-2018-6389"] = {
    title = "WordPress core denial of service (CVE-2018-6389)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-6389", "https://www.cve.org/CVERecord?id=CVE-2018-6389" },
  },
  ["CVE-2020-28032"] = {
    title = "WordPress core unsafe deserialization (CVE-2020-28032)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28032", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2020-28033"] = {
    title = "WordPress core multisite disabled-site embed handling (CVE-2020-28033)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28033", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2020-28035"] = {
    title = "WordPress core privilege escalation (CVE-2020-28035)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28035", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2020-28036"] = {
    title = "WordPress core missing authorization in XML-RPC (CVE-2020-28036)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28036", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2020-28037"] = {
    title = "WordPress core code execution (CVE-2020-28037)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28037", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2017-6514"] = {
    title = "WordPress core information disclosure (CVE-2017-6514)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6514", "https://www.cve.org/CVERecord?id=CVE-2017-6514" },
  },
  ["CVE-2018-20151"] = {
    title = "WordPress core information exposure (CVE-2018-20151)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-20151", "https://codex.wordpress.org/Version_4.9.9" },
  },
  ["CVE-2012-6707"] = {
    title = "WordPress core weak MD5 password hashing (CVE-2012-6707)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2012-6707", "https://core.trac.wordpress.org/ticket/21022" },
  },
  ["CVE-2017-1001000"] = {
    title = "WordPress core REST API posts controller authorization bypass (CVE-2017-1001000)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-1001000", "https://www.cve.org/CVERecord?id=CVE-2017-1001000" },
  },
  ["CVE-2017-14719"] = {
    title = "WordPress core path traversal (CVE-2017-14719)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-14719", "https://core.trac.wordpress.org/changeset/41457" },
  },
  ["CVE-2017-14722"] = {
    title = "WordPress core path traversal (CVE-2017-14722)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-14722", "https://core.trac.wordpress.org/changeset/41397" },
  },
  ["CVE-2017-14723"] = {
    title = "WordPress core SQL injection (CVE-2017-14723)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-14723", "https://core.trac.wordpress.org/changeset/41470" },
  },
  ["CVE-2017-16510"] = {
    title = "WordPress core SQL injection in prepare() (CVE-2017-16510)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-16510", "https://codex.wordpress.org/Version_4.8.3" },
  },
  ["CVE-2017-5487"] = {
    title = "WordPress core information disclosure (CVE-2017-5487)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5487", "https://codex.wordpress.org/Version_4.7.1" },
  },
  ["CVE-2017-5491"] = {
    title = "WordPress core access-control weakness (CVE-2017-5491)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5491", "https://codex.wordpress.org/Version_4.7.1" },
  },
  ["CVE-2017-5493"] = {
    title = "WordPress core access-control weakness (CVE-2017-5493)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5493", "https://codex.wordpress.org/Version_4.7.1" },
  },
  ["CVE-2017-5610"] = {
    title = "WordPress core access-control weakness (CVE-2017-5610)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5610", "https://codex.wordpress.org/Version_4.7.2" },
  },
  ["CVE-2017-5611"] = {
    title = "WordPress core SQL injection (CVE-2017-5611)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5611", "https://codex.wordpress.org/Version_4.7.2" },
  },
  ["CVE-2017-8295"] = {
    title = "WordPress core Host header password-reset weakness (CVE-2017-8295)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-8295", "https://www.cve.org/CVERecord?id=CVE-2017-8295" },
  },
  ["CVE-2017-9062"] = {
    title = "WordPress core cross-site scripting in XML (CVE-2017-9062)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-9062", "https://codex.wordpress.org/Version_4.7.5" },
  },
  ["CVE-2017-9065"] = {
    title = "WordPress core improper input validation in XML (CVE-2017-9065)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-9065", "https://codex.wordpress.org/Version_4.7.5" },
  },
  ["CVE-2017-9066"] = {
    title = "WordPress core SSRF in HTTP (CVE-2017-9066)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-9066", "https://wordpress.org/news/2017/05/wordpress-4-7-5/" },
  },
  ["CVE-2016-2222"] = {
    title = "WordPress core SSRF in HTTP (CVE-2016-2222)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2222", "https://wordpress.org/news/2016/02/wordpress-4-4-2-security-and-maintenance-release/" },
  },
  ["CVE-2016-4029"] = {
    title = "WordPress core server-side request forgery (CVE-2016-4029)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-4029", "https://www.cve.org/CVERecord?id=CVE-2016-4029" },
  },
  ["CVE-2016-5832"] = {
    title = "WordPress core access-control weakness (CVE-2016-5832)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5832", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5835"] = {
    title = "WordPress core information exposure (CVE-2016-5835)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5835", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5836"] = {
    title = "WordPress core denial of service (CVE-2016-5836)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5836", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5837"] = {
    title = "WordPress core access-control weakness (CVE-2016-5837)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5837", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5838"] = {
    title = "WordPress core access-control weakness (CVE-2016-5838)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5838", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5839"] = {
    title = "WordPress core access-control weakness (CVE-2016-5839)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5839", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2005-1688"] = {
    title = "WordPress core information disclosure (CVE-2005-1688)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2005-1688", "https://www.cve.org/CVERecord?id=CVE-2005-1688" },
  },

  -- Drupal (33)
  ["CVE-2018-7600"] = {
    title = "Drupal core render API remote code execution (SA-CORE-2018-002 / CVE-2018-7600)",
    references = { "https://www.drupal.org/sa-core-2018-002", "https://nvd.nist.gov/vuln/detail/CVE-2018-7600" },
  },
  ["CVE-2026-132165"] = {
    title = "Drupal core remote code execution (SA-CORE-2026-017 / CVE-2026-132165)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-132165", "https://www.drupal.org/sa-core-2026-017" },
  },
  ["CVE-2026-136716"] = {
    title = "Drupal core access bypass (SA-CORE-2026-019 / CVE-2026-136716)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-136716", "https://www.drupal.org/sa-core-2026-019" },
  },
  ["CVE-2026-55806"] = {
    title = "Drupal core cache poisoning and open redirect (SA-CORE-2026-007 / CVE-2026-55806)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-55806", "https://www.drupal.org/sa-core-2026-007" },
  },
  ["CVE-2026-9082"] = {
    title = "Drupal core SQL injection (SA-CORE-2026-004 / CVE-2026-9082)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-9082", "https://www.drupal.org/sa-core-2026-004" },
  },
  ["CVE-2025-13080"] = {
    title = "Drupal core denial of service (SA-CORE-2025-005 / CVE-2025-13080)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2025-13080", "https://www.drupal.org/sa-core-2025-005" },
  },
  ["CVE-2025-13083"] = {
    title = "Drupal core information disclosure (SA-CORE-2025-008 / CVE-2025-13083)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2025-13083", "https://www.drupal.org/sa-core-2025-008" },
  },
  ["CVE-2024-11942"] = {
    title = "Drupal core improper error handling (SA-CORE-2024-002 / CVE-2024-11942)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-11942", "https://www.drupal.org/sa-core-2024-002" },
  },
  ["CVE-2024-55636"] = {
    title = "Drupal core gadget chain (SA-CORE-2024-006 / CVE-2024-55636)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-55636", "https://www.drupal.org/sa-core-2024-006" },
  },
  ["CVE-2024-55637"] = {
    title = "Drupal core gadget chain (SA-CORE-2024-007 / CVE-2024-55637)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-55637", "https://www.drupal.org/sa-core-2024-007" },
  },
  ["CVE-2024-55638"] = {
    title = "Drupal core gadget chain (SA-CORE-2024-008 / CVE-2024-55638)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-55638", "https://www.drupal.org/sa-core-2024-008" },
  },
  ["CVE-2024-22362"] = {
    title = "Drupal core denial of service (CVE-2024-22362)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-22362", "https://www.cve.org/CVERecord?id=CVE-2024-22362" },
  },
  ["CVE-2019-6342"] = {
    title = "Drupal core access bypass (SA-CORE-2019-008 / CVE-2019-6342)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6342", "https://www.drupal.org/sa-core-2019-008" },
  },
  ["CVE-2022-25275"] = {
    title = "Drupal core Image module file access check weakness (CVE-2022-25275)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-25275", "https://www.drupal.org/sa-core-2022-012" },
  },
  ["CVE-2017-6921"] = {
    title = "Drupal core File REST resource validation weakness (CVE-2017-6921)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6921", "https://www.drupal.org/forum/newsletters/security-advisories-for-drupal-core/2017-06-21/drupal-core-multiple" },
  },
  ["CVE-2017-6924"] = {
    title = "Drupal core REST API comment approval bypass (CVE-2017-6924)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6924", "https://www.drupal.org/forum/newsletters/security-advisories-for-drupal-core/2017-08-16/drupal-core-multiple" },
  },
  ["CVE-2019-6339"] = {
    title = "Drupal core PHAR stream wrapper code execution (SA-CORE-2019-002 / CVE-2019-6339)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6339", "https://www.drupal.org/sa-core-2019-002" },
  },
  ["CVE-2019-6340"] = {
    title = "Drupal core remote code execution (SA-CORE-2019-003 / CVE-2019-6340)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6340", "https://www.drupal.org/sa-core-2019-003" },
  },
  ["CVE-2020-13670"] = {
    title = "Drupal core information disclosure (SA-CORE-2020-011 / CVE-2020-13670)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13670", "https://www.drupal.org/sa-core-2020-011" },
  },
  ["CVE-2020-13675"] = {
    title = "Drupal core HTTP access-control weakness (SA-CORE-2021-008 / CVE-2020-13675)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13675", "https://www.drupal.org/sa-core-2021-008" },
  },
  ["CVE-2020-13677"] = {
    title = "Drupal core access-control weakness (SA-CORE-2021-010 / CVE-2020-13677)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13677", "https://www.drupal.org/sa-core-2021-010" },
  },
  ["CVE-2022-25271"] = {
    title = "Drupal core improper input validation (SA-CORE-2022-003 / CVE-2022-25271)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-25271", "https://www.drupal.org/sa-core-2022-003" },
  },
  ["CVE-2018-7602"] = {
    title = "Drupal core remote code execution (SA-CORE-2018-004 / CVE-2018-7602)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-7602", "https://www.drupal.org/sa-core-2018-004" },
  },
  ["CVE-2020-13665"] = {
    title = "Drupal core access-control weakness (SA-CORE-2020-006 / CVE-2020-13665)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13665", "https://www.drupal.org/sa-core-2020-006" },
  },
  ["CVE-2020-13667"] = {
    title = "Drupal core access-control weakness (SA-CORE-2020-008 / CVE-2020-13667)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13667", "https://www.drupal.org/sa-core-2020-008" },
  },
  ["CVE-2017-6925"] = {
    title = "Drupal core entity access weakness (CVE-2017-6925)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6925", "https://www.drupal.org/forum/newsletters/security-advisories-for-drupal-core/2017-08-16/drupal-core-multiple" },
  },
  ["CVE-2017-6920"] = {
    title = "Drupal core code execution (CVE-2017-6920)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6920", "https://www.drupal.org/forum/newsletters/security-advisories-for-drupal-core/2017-06-21/drupal-core-multiple" },
  },
  ["CVE-2017-6930"] = {
    title = "Drupal core hook_node_access_records weakness (SA-CORE-2018-001 / CVE-2017-6930)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6930", "https://www.drupal.org/sa-core-2018-001" },
  },
  ["CVE-2017-6377"] = {
    title = "Drupal core access-control weakness (SA-2017-001 / CVE-2017-6377)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6377", "https://www.drupal.org/SA-2017-001" },
  },
  ["CVE-2017-6381"] = {
    title = "Drupal core code execution (SA-2017-001 / CVE-2017-6381)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6381", "https://www.drupal.org/SA-2017-001" },
  },
  ["CVE-2016-3163"] = {
    title = "Drupal core XML-RPC brute-force weakness (SA-CORE-2016-001 / CVE-2016-3163)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-3163", "https://www.drupal.org/SA-CORE-2016-001" },
  },
  ["CVE-2016-3169"] = {
    title = "Drupal core User module privilege escalation (SA-CORE-2016-001 / CVE-2016-3169)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-3169", "https://www.drupal.org/SA-CORE-2016-001" },
  },
  ["CVE-2016-9450"] = {
    title = "Drupal core password reset cache poisoning (SA-CORE-2016-005 / CVE-2016-9450)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-9450", "https://www.drupal.org/SA-CORE-2016-005" },
  },

  -- Joomla (36)
  ["CVE-2026-90907"] = {
    title = "Joomla core unauthorized account creation via profile.save (CVE-2026-90907)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-90907", "https://developer.joomla.org/security-centre/1082-20260902-core-unauthorized-user-account-creation-via-profile-save-controller.html" },
  },
  ["CVE-2026-90917"] = {
    title = "Joomla core improper ACL checks for tagged items (CVE-2026-90917)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-90917", "https://developer.joomla.org/security-centre/1087-20260907-core-improper-acl-checks-in-outputs-for-tagged-items.html" },
  },
  ["CVE-2026-90918"] = {
    title = "Joomla core XSS in HTML mail templates (CVE-2026-90918)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-90918", "https://developer.joomla.org/security-centre/1088-20260908-core-xss-in-html-mail-templates.html" },
  },
  ["CVE-2026-92227"] = {
    title = "Joomla core MFA bypass via rememberme cookies (CVE-2026-92227)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-92227", "https://developer.joomla.org/security-centre/1094-20260914-core-mfa-authentication-bypass-through-rememberme-cookies.html" },
  },
  ["CVE-2023-23752"] = {
    title = "Joomla core improper access check in webservice endpoints (CVE-2023-23752)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-23752", "https://developer.joomla.org/security-centre/894-20230201-core-improper-access-check-in-webservice-endpoints.html" },
  },
  ["CVE-2023-23755"] = {
    title = "Joomla core MFA screen bruteforce prevention bypass (CVE-2023-23755)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-23755", "https://developer.joomla.org/security-centre/900-20230502-core-bruteforce-prevention-within-the-mfa-screen.html" },
  },
  ["CVE-2022-23793"] = {
    title = "Joomla core Zip Slip within Tar extractor (CVE-2022-23793)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-23793", "https://developer.joomla.org/security-centre/870-20220301-core-zip-slip-within-the-tar-extractor.html" },
  },
  ["CVE-2022-23794"] = {
    title = "Joomla core path disclosure in filesystem errors (CVE-2022-23794)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-23794", "https://developer.joomla.org/security-centre/871-20220302-core-path-disclosure-within-filesystem-error-messages.html" },
  },
  ["CVE-2022-23797"] = {
    title = "Joomla core inadequate filtering on selected IDs (CVE-2022-23797)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-23797", "https://developer.joomla.org/security-centre/874-20220305-core-inadequate-filtering-on-the-selected-ids.html" },
  },
  ["CVE-2022-23799"] = {
    title = "Joomla core variable tampering on JInput REQUEST data (CVE-2022-23799)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-23799", "https://developer.joomla.org/security-centre/876-20220307-core-variable-tampering-on-jinput-request-data.html" },
  },
  ["CVE-2022-27911"] = {
    title = "Joomla core full path disclosure missing _JEXEC check (CVE-2022-27911)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-27911", "https://developer.joomla.org/security-centre/884-20220801-core-multiple-full-path-disclosures-because-of-missing-jexec-or-die-check.html" },
  },
  ["CVE-2022-27912"] = {
    title = "Joomla core Debug Mode request payload disclosure (CVE-2022-27912)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-27912", "https://developer.joomla.org/security-centre/885-20221001-core-disclosure-of-critical-information-in-debug-mode.html" },
  },
  ["CVE-2021-23123"] = {
    title = "Joomla core com_modules exposes module names (CVE-2021-23123)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23123", "https://developer.joomla.org/security-centre/836-20210101-core-com-modules-exposes-module-names.html" },
  },
  ["CVE-2021-23126"] = {
    title = "Joomla core insecure randomness in 2FA secret generation (CVE-2021-23126)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23126", "https://developer.joomla.org/security-centre/841-20210301-core-insecure-randomness-within-2fa-secret-generation.html" },
  },
  ["CVE-2021-23127"] = {
    title = "Joomla core insecure randomness in 2FA secret generation (CVE-2021-23127)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23127", "https://developer.joomla.org/security-centre/841-20210301-core-insecure-randomness-within-2fa-secret-generation.html" },
  },
  ["CVE-2021-23128"] = {
    title = "Joomla core potential insecure FOFEncryptRandval (CVE-2021-23128)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23128", "https://developer.joomla.org/security-centre/842-20210302-core-potential-insecure-fofencryptrandval.html" },
  },
  ["CVE-2021-23131"] = {
    title = "Joomla core template manager input validation (CVE-2021-23131)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23131", "https://developer.joomla.org/security-centre/845-20210305-core-input-validation-within-the-template-manager.html" },
  },
  ["CVE-2021-23132"] = {
    title = "Joomla core com_media allowed upload paths (CVE-2021-23132)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23132", "https://developer.joomla.org/security-centre/846-20210306-core-com-media-allowed-paths-that-are-not-intended-for-image-uploads.html" },
  },
  ["CVE-2021-26027"] = {
    title = "Joomla core com_content frontend editing ACL violation (CVE-2021-26027)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26027", "https://developer.joomla.org/security-centre/847-20210307-core-acl-violation-within-com-content-frontend-editing.html" },
  },
  ["CVE-2021-26029"] = {
    title = "Joomla core form author field overwrite (CVE-2021-26029)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26029", "https://developer.joomla.org/security-centre/849-20210309-core-inadequate-filtering-of-form-contents-could-allow-to-overwrite-the-author-field.html" },
  },
  ["CVE-2021-26031"] = {
    title = "Joomla core module layout settings filtering (CVE-2021-26031)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26031", "https://developer.joomla.org/security-centre/851-20210402-core-inadequate-filters-on-module-layout-settings.html" },
  },
  ["CVE-2021-26036"] = {
    title = "Joomla core DoS via usergroup table manipulation (CVE-2021-26036)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26036", "https://developer.joomla.org/security-centre/857-20210702-core-dos-through-usergroup-table-manipulation.html" },
  },
  ["CVE-2021-26037"] = {
    title = "Joomla core lack of enforced session termination (CVE-2021-26037)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26037", "https://developer.joomla.org/security-centre/858-20210703-core-lack-of-enforced-session-termination.html" },
  },
  ["CVE-2021-26038"] = {
    title = "Joomla core privilege escalation through com_installer (CVE-2021-26038)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26038", "https://developer.joomla.org/security-centre/859-20210704-core-privilege-escalation-through-com-installer.html" },
  },
  ["CVE-2021-26040"] = {
    title = "Joomla core com_media deletion access control (CVE-2021-26040)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26040", "https://developer.joomla.org/security-centre/861-20210801-core-insufficient-access-control-for-com-media-deletion-endpoint" },
  },
  ["CVE-2019-15028"] = {
    title = "Joomla core com_contact disabled forms mail submission (CVE-2019-15028)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-15028", "https://developer.joomla.org/security-centre/789-20190801-core-hardening-com-contact-contact-form" },
  },
  ["CVE-2020-10238"] = {
    title = "Joomla core incorrect access control in com_templates (CVE-2020-10238)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-10238", "https://developer.joomla.org/security-centre/804-20200303-core-incorrect-access-control-in-com-templates" },
  },
  ["CVE-2020-10240"] = {
    title = "Joomla core identifier collisions in com_users (CVE-2020-10240)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-10240", "https://developer.joomla.org/security-centre/805-20200304-core-identifier-collisions-in-com-users" },
  },
  ["CVE-2020-10243"] = {
    title = "Joomla core SQL injection in featured articles parameters (CVE-2020-10243)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-10243", "https://developer.joomla.org/security-centre/807-20200306-core-sql-injection-in-featured-articles-menu-parameters" },
  },
  ["CVE-2020-11889"] = {
    title = "Joomla core access-level deletion access control (CVE-2020-11889)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-11889", "https://developer.joomla.org/security-centre/811-20200403-core-incorrect-access-control-in-com-users-access-level-deletion-function" },
  },
  ["CVE-2020-11890"] = {
    title = "Joomla core missing checks for root usergroup (CVE-2020-11890)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-11890", "https://developer.joomla.org/security-centre/810-20200402-core-missing-checks-for-the-root-usergroup-in-usergroup-table.html" },
  },
  ["CVE-2020-11891"] = {
    title = "Joomla core access-level editing access control (CVE-2020-11891)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-11891", "https://developer.joomla.org/security-centre/809-20200401-core-incorrect-access-control-in-com-users-access-level-editing-function.html" },
  },
  ["CVE-2020-13763"] = {
    title = "Joomla core default global textfilter configuration (CVE-2020-13763)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13763", "https://developer.joomla.org/security-centre/814-20200602-core-inconsistent-default-textfilter-settings" },
  },
  ["CVE-2020-15699"] = {
    title = "Joomla core usergroups table missing checks (CVE-2020-15699)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-15699", "https://developer.joomla.org/security-centre/819-20200702-core-missing-checks-can-lead-to-a-broken-usergroups-table-record.html" },
  },
  ["CVE-2019-10945"] = {
    title = "Joomla core directory traversal in com_media (CVE-2019-10945)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-10945", "https://developer.joomla.org/security-centre/777-20190401-core-directory-traversal-in-com-media" },
  },
  ["CVE-2019-12765"] = {
    title = "Joomla core CSV injection in com_actionlogs (CVE-2019-12765)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-12765", "https://developer.joomla.org/security-centre/783-20190601-core-csv-injection-in-com-actionlogs" },
  },

  -- phpMyAdmin (18)
  ["CVE-2019-11768"] = {
    title = "phpMyAdmin SQL injection (PMASA-2019-3 / CVE-2019-11768)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-11768", "https://www.phpmyadmin.net/security/PMASA-2019-3/" },
  },
  ["CVE-2019-18622"] = {
    title = "phpMyAdmin SQL injection (PMASA-2019-5 / CVE-2019-18622)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-18622", "https://www.phpmyadmin.net/security/PMASA-2019-5/" },
  },
  ["CVE-2020-26935"] = {
    title = "phpMyAdmin SQL injection (PMASA-2020-6 / CVE-2020-26935)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-26935", "https://www.phpmyadmin.net/security/PMASA-2020-6/" },
  },
  ["CVE-2019-6798"] = {
    title = "phpMyAdmin SQL injection (PMASA-2019-2 / CVE-2019-6798)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6798", "https://www.phpmyadmin.net/security/PMASA-2019-2/" },
  },
  ["CVE-2016-2038"] = {
    title = "phpMyAdmin information disclosure (CVE-2016-2038)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2038", "https://www.cve.org/CVERecord?id=CVE-2016-2038" },
  },
  ["CVE-2016-2039"] = {
    title = "phpMyAdmin access-control weakness (CVE-2016-2039)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2039", "https://www.cve.org/CVERecord?id=CVE-2016-2039" },
  },
  ["CVE-2016-2041"] = {
    title = "phpMyAdmin access-control weakness (CVE-2016-2041)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2041", "https://www.cve.org/CVERecord?id=CVE-2016-2041" },
  },
  ["CVE-2016-2042"] = {
    title = "phpMyAdmin information disclosure (CVE-2016-2042)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2042", "https://www.cve.org/CVERecord?id=CVE-2016-2042" },
  },
  ["CVE-2016-2044"] = {
    title = "phpMyAdmin information disclosure (CVE-2016-2044)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2044", "https://www.cve.org/CVERecord?id=CVE-2016-2044" },
  },
  ["CVE-2016-2562"] = {
    title = "phpMyAdmin X.509 information disclosure (PMASA-2016-13 / CVE-2016-2562)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2562", "https://www.phpmyadmin.net/security/PMASA-2016-13/" },
  },
  ["CVE-2016-5702"] = {
    title = "phpMyAdmin cookie-attribute injection when PHP_SELF absent (PMASA-2016-18 / CVE-2016-5702)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5702", "https://www.phpmyadmin.net/security/PMASA-2016-18/" },
  },
  ["CVE-2016-5703"] = {
    title = "phpMyAdmin SQL injection (PMASA-2016-19 / CVE-2016-5703)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5703", "https://www.phpmyadmin.net/security/PMASA-2016-19/" },
  },
  ["CVE-2016-5706"] = {
    title = "phpMyAdmin denial of service (PMASA-2016-22 / CVE-2016-5706)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5706", "https://www.phpmyadmin.net/security/PMASA-2016-22/" },
  },
  ["CVE-2016-5730"] = {
    title = "phpMyAdmin OpenID information disclosure (PMASA-2016-23 / CVE-2016-5730)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5730", "https://www.phpmyadmin.net/security/PMASA-2016-23/" },
  },
  ["CVE-2016-5734"] = {
    title = "phpMyAdmin code injection (PMASA-2016-27 / CVE-2016-5734)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5734", "https://www.phpmyadmin.net/security/PMASA-2016-27/" },
  },
  ["CVE-2016-5739"] = {
    title = "phpMyAdmin information exposure (PMASA-2016-28 / CVE-2016-5739)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5739", "https://www.phpmyadmin.net/security/PMASA-2016-28/" },
  },
  ["CVE-2016-6606"] = {
    title = "phpMyAdmin information exposure (PMASA-2016-29 / CVE-2016-6606)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-6606", "https://www.phpmyadmin.net/security/PMASA-2016-29" },
  },
  ["CVE-2016-6611"] = {
    title = "phpMyAdmin SQL injection (PMASA-2016-34 / CVE-2016-6611)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-6611", "https://www.phpmyadmin.net/security/PMASA-2016-34" },
  },
}

local function inconclusive(product, req_path, reason, backport_risk, extra_status)
  local data = {
    outcome = "inconclusive",
    reason = reason,
    product = product,
    path = req_path,
    backport_risk = backport_risk == true,
  }
  if extra_status ~= nil then
    data.status = extra_status
  end
  return {
    verdict = "unknown",
    data = data,
  }
end

local function action(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return {}
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return {}
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or type(args.endpoint_port) ~= "number"
    or args.endpoint_port ~= args.endpoint_port
    or args.endpoint_port % 1 ~= 0
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or target.port ~= args.endpoint_port
    or not valid_products[args.product] then
    return {}
  end

  if args.path ~= nil and not valid_path(args.path) then
    return {}
  end

  local product = args.product
  local req_path = args.path or DEFAULT_PATHS[product]

  if not release_ok or type(release) ~= "table" or type(release.match_rules) ~= "function" then
    return {
      verdict = "unknown",
      data = {
        outcome = "unavailable",
        reason = "release_comparator_unavailable",
        product = product,
        path = req_path,
      },
    }
  end

  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok or type(resp) ~= "table" then
    return inconclusive(product, req_path, "http_request_failed", false)
  end
  if resp.truncated == true or resp.body_truncated == true then
    return inconclusive(product, req_path, "response_truncated", false, resp.status)
  end
  if resp.status ~= 200 or type(resp.body) ~= "string" or resp.body == "" then
    return inconclusive(product, req_path, "non_200_or_empty_body", false, resp.status)
  end
  if #resp.body > MAX_SCAN_BYTES then
    return inconclusive(product, req_path, "response_truncated", false, resp.status)
  end

  local mt = media_type(resp.headers)
  if product == "wordpress" or product == "phpmyadmin" then
    if mt == "application/octet-stream" or mt == "image/png" or mt == "image/jpeg" then
      return inconclusive(product, req_path, "unexpected_media_type", false, resp.status)
    end
  elseif product == "joomla" then
    if mt == "text/html" or mt == "application/xhtml+xml" then
      return inconclusive(product, req_path, "unexpected_media_type", false, resp.status)
    end
  end

  local stripped = strip_html_comments(resp.body)
  local lower_stripped = stripped:lower()
  local extractor = EXTRACTORS[product]
  local observed_raw, version_source, ext_err, is_backport = extractor(resp, stripped, lower_stripped)
  if not observed_raw then
    return inconclusive(product, req_path, ext_err or "inconclusive", is_backport == true, resp.status)
  end

  local rules = PRODUCT_RULES[product]
  local call_ok, batch, merr = pcall(release.match_rules, observed_raw, rules, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not call_ok or type(batch) ~= "table" or merr ~= nil then
    return inconclusive(product, req_path, "release_match_failed", false, resp.status)
  end
  if type(batch.release) ~= "table"
    or type(batch.release.canonical) ~= "string"
    or batch.release.canonical == ""
    or batch.release.backport_risk == true
    or (type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "") then
    return inconclusive(product, req_path, "invalid_release_parse", batch.release and batch.release.backport_risk == true, resp.status)
  end

  local canonical = batch.release.canonical
  local findings = {}
  local seen = {}
  local prereq_unverified_count = 0

  if type(batch.results) == "table" then
    for _, r in ipairs(batch.results) do
      if type(r) == "table"
        and type(r.id) == "string"
        and r.in_range == true
        and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
        local cve = r.id
        local meta_entry = RULE_META[cve]
        if meta_entry and not seen[cve] then
          seen[cve] = true
          if r.reason == "prerequisites_unverified" then
            prereq_unverified_count = prereq_unverified_count + 1
          end
          findings[#findings + 1] = {
            id = "review-" .. string.lower(cve),
            title = meta_entry.title,
            severity = "info",
            evidence = string.format(
              "Observed %s release %s (%s) matches %s affected range; runtime configuration, plugins, and backports are unverified.",
              PRODUCT_LABELS[product], canonical, version_source, cve
            ),
            references = meta_entry.references,
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = cve,
              advisory_id = cve,
              product = product,
              observed_release = canonical,
              version_source = version_source,
              match_outcome = r.outcome,
              match_reason = r.reason,
              exploitation_verified = false,
              prerequisites_verified = false,
              backport_risk = false,
            },
          }
        end
      end
    end
  end

  if #findings > 0 then
    return {
      verdict = "unknown",
      data = {
        outcome = "review_required",
        product = product,
        path = req_path,
        observed_release = canonical,
        version_source = version_source,
        evaluated_rules = #rules,
        matched_count = #findings,
        prerequisites_unverified_count = prereq_unverified_count,
        backport_risk = false,
      },
      findings = findings,
    }
  end

  return {
    verdict = "not_vulnerable",
    data = {
      outcome = "not_matched",
      product = product,
      path = req_path,
      observed_release = canonical,
      version_source = version_source,
      evaluated_rules = #rules,
      matched_count = 0,
      prerequisites_unverified_count = 0,
      backport_risk = false,
    },
  }
end

return { api_version = 1, action = action }
