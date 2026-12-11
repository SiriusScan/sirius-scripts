-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}
--
-- Atlassian Jira and Confluence unauthenticated release-review module.
-- Covers 47 of 48 Wave 4 Atlassian conditions (14/14 Confluence, 33/34 Jira).
-- Excluded as evidence-limited:
--   Rank 743 (CVE-2020-14168): conditions.csv condition text ("before 7.13.16,
--   8.5.0 before 8.5.7") contradicts conditions.csv threshold and workbook
--   Affected ranges ("< 7.13.14, 8.5.0..< 8.5.5"), plus unverified email
--   client prerequisite.
-- Rank 186 (CVE-2022-26134): uses verified official Atlassian advisory fixed
--   versions (7.4.17, 7.13.7, 7.14.3, 7.15.2, 7.16.4, 7.17.4, 7.18.1).

local release_ok, release_mod = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  product = true,
  path = true,
}

local valid_products = {
  jira = true,
  confluence = true,
}

local MAX_JSON_BYTES = 262144
local MAX_JSON_DEPTH = 20
local MAX_JSON_VALUES = 8000
local MAX_HTML_BYTES = 524288
local MAX_META_SCAN = 256
local JSON_NULL = {}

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
  local target_name = name:lower()
  local values = headers[target_name]
  if type(values) ~= "table" then
    for k, v in pairs(headers) do
      if type(k) == "string" and k:lower() == target_name then
        values = v
        break
      end
    end
  end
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

local function is_json_media(mt)
  return mt == "application/json"
    or mt == "application/problem+json"
    or mt == "text/json"
end

local function is_html_media(mt)
  return mt == nil or mt == "" or mt == "text/html" or mt == "application/xhtml+xml"
end

-- Bounded RFC 8259 JSON parser (uses byte indexing, avoiding golua string.find init > 1 bug).
local function parse_json(src)
  if type(src) ~= "string" or #src == 0 or #src > MAX_JSON_BYTES then
    return nil, nil, "invalid size"
  end

  local len = #src
  local pos = 1
  local value_count = 0
  local arrays = {}

  local function skip_ws()
    while pos <= len do
      local b = src:byte(pos)
      if b == 32 or b == 9 or b == 10 or b == 13 then
        pos = pos + 1
      else
        break
      end
    end
  end

  local function utf8_encode(cp)
    if cp <= 0x7F then
      return string.char(cp)
    elseif cp <= 0x7FF then
      return string.char(0xC0 + math.floor(cp / 64), 0x80 + (cp % 64))
    elseif cp <= 0xFFFF then
      return string.char(
        0xE0 + math.floor(cp / 4096),
        0x80 + (math.floor(cp / 64) % 64),
        0x80 + (cp % 64)
      )
    elseif cp <= 0x10FFFF then
      return string.char(
        0xF0 + math.floor(cp / 262144),
        0x80 + (math.floor(cp / 4096) % 64),
        0x80 + (math.floor(cp / 64) % 64),
        0x80 + (cp % 64)
      )
    end
    return nil
  end

  local function parse_hex4()
    if pos + 3 > len then return nil end
    local hex = src:sub(pos, pos + 3)
    if not hex:match("^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$") then
      return nil
    end
    pos = pos + 4
    return tonumber(hex, 16)
  end

  local function parse_string()
    if src:byte(pos) ~= 34 then return nil, "expected string" end
    pos = pos + 1
    local parts = {}
    local start = pos
    while pos <= len do
      local b = src:byte(pos)
      if b == 34 then
        if pos > start then
          parts[#parts + 1] = src:sub(start, pos - 1)
        end
        pos = pos + 1
        return table.concat(parts)
      elseif b == 92 then
        if pos > start then
          parts[#parts + 1] = src:sub(start, pos - 1)
        end
        pos = pos + 1
        if pos > len then return nil, "unterminated escape" end
        local esc = src:byte(pos)
        pos = pos + 1
        if esc == 34 then parts[#parts + 1] = "\""
        elseif esc == 92 then parts[#parts + 1] = "\\"
        elseif esc == 47 then parts[#parts + 1] = "/"
        elseif esc == 98 then parts[#parts + 1] = "\b"
        elseif esc == 102 then parts[#parts + 1] = "\f"
        elseif esc == 110 then parts[#parts + 1] = "\n"
        elseif esc == 114 then parts[#parts + 1] = "\r"
        elseif esc == 116 then parts[#parts + 1] = "\t"
        elseif esc == 117 then
          local cp = parse_hex4()
          if not cp then return nil, "invalid unicode escape" end
          if cp >= 0xD800 and cp <= 0xDBFF then
            if src:sub(pos, pos + 1) == "\\u" then
              pos = pos + 2
              local low = parse_hex4()
              if not low or low < 0xDC00 or low > 0xDFFF then
                return nil, "invalid surrogate pair"
              end
              cp = 0x10000 + ((cp - 0xD800) * 1024) + (low - 0xDC00)
            else
              return nil, "unpaired high surrogate"
            end
          elseif cp >= 0xDC00 and cp <= 0xDFFF then
            return nil, "unpaired low surrogate"
          end
          local encoded = utf8_encode(cp)
          if not encoded then return nil, "invalid codepoint" end
          parts[#parts + 1] = encoded
        else
          return nil, "invalid escape"
        end
        start = pos
      elseif b < 32 then
        return nil, "unescaped control character"
      else
        pos = pos + 1
      end
    end
    return nil, "unterminated string"
  end

  local parse_value

  local function parse_number()
    local slice = src:sub(pos, pos + 127)
    local int_part = slice:match("^-?%d+")
    if not int_part then return nil, "invalid number" end
    if int_part:match("^-?0%d") then
      return nil, "leading zero in number"
    end
    local end_rel = #int_part
    if slice:byte(end_rel + 1) == 46 then
      local frac = slice:sub(end_rel + 1):match("^%.%d+")
      if not frac then return nil, "invalid fraction" end
      end_rel = end_rel + #frac
    end
    local exp_ch = slice:byte(end_rel + 1)
    if exp_ch == 101 or exp_ch == 69 then
      local exp = slice:sub(end_rel + 1):match("^[eE][%+%-]?%d+")
      if not exp then return nil, "invalid exponent" end
      end_rel = end_rel + #exp
    end
    local num = tonumber(slice:sub(1, end_rel))
    if not num then return nil, "number out of range" end
    pos = pos + end_rel
    return num
  end

  local function parse_array(depth)
    pos = pos + 1
    local arr = {}
    arrays[arr] = true
    skip_ws()
    if pos <= len and src:byte(pos) == 93 then
      pos = pos + 1
      return arr
    end
    while true do
      local item, err = parse_value(depth + 1)
      if err then return nil, err end
      arr[#arr + 1] = item
      skip_ws()
      if pos > len then return nil, "unterminated array" end
      local b = src:byte(pos)
      if b == 93 then
        pos = pos + 1
        return arr
      elseif b == 44 then
        pos = pos + 1
      else
        return nil, "expected comma or closing bracket"
      end
    end
  end

  local function parse_object(depth)
    pos = pos + 1
    local obj = {}
    skip_ws()
    if pos <= len and src:byte(pos) == 125 then
      pos = pos + 1
      return obj
    end
    while true do
      skip_ws()
      if pos > len or src:byte(pos) ~= 34 then
        return nil, "expected object key"
      end
      local key, kerr = parse_string()
      if kerr then return nil, kerr end
      value_count = value_count + 1
      if value_count > MAX_JSON_VALUES then
        return nil, "too many JSON values"
      end
      skip_ws()
      if pos > len or src:byte(pos) ~= 58 then
        return nil, "expected colon"
      end
      pos = pos + 1
      local val, verr = parse_value(depth + 1)
      if verr then return nil, verr end
      obj[key] = val
      skip_ws()
      if pos > len then return nil, "unterminated object" end
      local b = src:byte(pos)
      if b == 125 then
        pos = pos + 1
        return obj
      elseif b == 44 then
        pos = pos + 1
      else
        return nil, "expected comma or closing brace"
      end
    end
  end

  parse_value = function(depth)
    if depth > MAX_JSON_DEPTH then
      return nil, "nesting too deep"
    end
    value_count = value_count + 1
    if value_count > MAX_JSON_VALUES then
      return nil, "too many JSON values"
    end
    skip_ws()
    if pos > len then return nil, "unexpected EOF" end
    local b = src:byte(pos)
    if b == 34 then
      return parse_string()
    elseif b == 123 then
      return parse_object(depth)
    elseif b == 91 then
      return parse_array(depth)
    elseif b == 116 and src:sub(pos, pos + 3) == "true" then
      pos = pos + 4
      return true
    elseif b == 102 and src:sub(pos, pos + 4) == "false" then
      pos = pos + 5
      return false
    elseif b == 110 and src:sub(pos, pos + 3) == "null" then
      pos = pos + 4
      return JSON_NULL
    elseif b == 45 or (b >= 48 and b <= 57) then
      return parse_number()
    end
    return nil, "unexpected token"
  end

  local root, err = parse_value(1)
  if err then return nil, nil, err end
  skip_ws()
  if pos <= len then
    return nil, nil, "trailing characters"
  end
  return root, arrays, nil
end

local function is_array(v, arrays)
  return type(v) == "table" and arrays[v] == true
end

local function is_object(v, arrays)
  return type(v) == "table" and v ~= JSON_NULL and arrays[v] ~= true
end

local function strip_html_comments(html)
  local parts = {}
  local pos = 1
  for _ = 1, 256 do
    local s = find_plain(html, "<!--", pos)
    if not s then
      parts[#parts + 1] = html:sub(pos)
      return table.concat(parts)
    end
    parts[#parts + 1] = html:sub(pos, s - 1)
    local e = find_plain(html, "-->", s + 4)
    if not e then
      return table.concat(parts)
    end
    pos = e + 3
  end
  parts[#parts + 1] = html:sub(pos)
  return table.concat(parts)
end

local function parse_tag_attrs(tag)
  local attrs = {}
  local i = 6
  local stop = #tag - 1
  while i <= stop do
    local ws = tag:sub(i, stop):match("^%s+")
    if ws then i = i + #ws end
    if i > stop or tag:sub(i, i) == "/" then
      break
    end
    local attr_name = tag:sub(i, stop):match("^([A-Za-z0-9_:%-]+)")
    if not attr_name then
      break
    end
    i = i + #attr_name
    local ws2 = tag:sub(i, stop):match("^%s+")
    if ws2 then i = i + #ws2 end
    if i <= stop and tag:sub(i, i) == "=" then
      i = i + 1
      local ws3 = tag:sub(i, stop):match("^%s+")
      if ws3 then i = i + #ws3 end
      if i > stop then break end
      local q = tag:sub(i, i)
      local val = ""
      if q == "\"" or q == "'" then
        local end_q = find_plain(tag, q, i + 1)
        if not end_q or end_q > stop + 1 then break end
        val = tag:sub(i + 1, end_q - 1)
        i = end_q + 1
      else
        local bare = tag:sub(i, stop):match("^([^%s/>\"']+)")
        if not bare then break end
        val = bare
        i = i + #bare
      end
      attrs[attr_name:lower()] = val
    else
      attrs[attr_name:lower()] = ""
    end
  end
  return attrs
end

local function scan_html_meta(html)
  local clean = strip_html_comments(html)
  local lower = clean:lower()
  local info = {
    lower = lower,
    clean = clean,
    ajs_versions = {},
    ajs_app_names = {},
    app_names = {},
    app_data_names = {},
    app_data_versions = {},
    has_ajs_context_path = false,
    has_confluence_meta = false,
  }

  local pos = 1
  for _ = 1, MAX_META_SCAN do
    local s = find_plain(lower, "<meta", pos)
    if not s then break end
    local next_ch = lower:sub(s + 5, s + 5)
    if next_ch:match("[%s/>]") then
      local close = find_plain(lower, ">", s + 5)
      if not close then break end
      local attrs = parse_tag_attrs(clean:sub(s, close))
      local meta_name = trim(attrs.name or ""):lower()
      local meta_content = trim(attrs.content or "")
      if meta_name == "ajs-version-number" and meta_content ~= "" then
        info.ajs_versions[#info.ajs_versions + 1] = meta_content
      elseif meta_name == "ajs-application-name" and meta_content ~= "" then
        info.ajs_app_names[#info.ajs_app_names + 1] = meta_content:lower()
      elseif meta_name == "application-name" then
        if meta_content ~= "" then
          info.app_names[#info.app_names + 1] = meta_content:lower()
        end
        if attrs["data-name"] and trim(attrs["data-name"]) ~= "" then
          info.app_data_names[#info.app_data_names + 1] = trim(attrs["data-name"]):lower()
        end
        if attrs["data-version"] and trim(attrs["data-version"]) ~= "" then
          info.app_data_versions[#info.app_data_versions + 1] = trim(attrs["data-version"])
        end
      elseif meta_name == "ajs-context-path" then
        info.has_ajs_context_path = true
      elseif meta_name:sub(1, 11) == "confluence-" then
        info.has_confluence_meta = true
      end
      pos = close + 1
    else
      pos = s + 5
    end
  end

  return info
end

local function list_has(list, target_val)
  for _, v in ipairs(list) do
    if v == target_val then return true end
  end
  return false
end

local function unique_single_value(list)
  if #list == 0 then return nil, false end
  local first = list[1]
  for i = 2, #list do
    if list[i] ~= first then
      return nil, true
    end
  end
  return first, false
end

local function extract_confluence_footer_version(clean, lower)
  local pos = 1
  for _ = 1, 16 do
    local p = find_plain(lower, "powered by", pos)
    if not p then return nil end
    local window_end = math.min(#lower, p + 220)
    local window_lower = lower:sub(p, window_end)
    local ac = find_plain(window_lower, "atlassian confluence", 1)
    if ac then
      local after_idx = p + ac + #"atlassian confluence" - 1
      local tail = clean:sub(after_idx, math.min(#clean, after_idx + 140))
      -- Strip inline tags such as </a> or <span> around the footer version token.
      local stripped = tail:gsub("<[^>]->", " ")
      stripped = stripped:gsub("^%s*[:%-]?%s*", "")
      local tok = stripped:match("^([0-9]+%.[A-Za-z0-9%.%+%-_]*)")
      if tok and tok ~= "" then
        return tok
      end
    end
    pos = p + 10
  end
  return nil
end

local function parse_clean_atlassian_version(raw)
  if type(raw) ~= "string" then return nil end
  local s = trim(raw)
  if #s < 3 or #s > 32 then return nil end
  if not s:match("^%d+%.%d+[%.%d]*$") then
    return nil
  end
  local parts = {}
  local pos = 1
  while pos <= #s do
    local dot = find_plain(s, ".", pos)
    local seg
    if dot then
      seg = s:sub(pos, dot - 1)
      pos = dot + 1
      if pos > #s then return nil end
    else
      seg = s:sub(pos)
      pos = #s + 1
    end
    if seg == "" or #seg > 5 or not seg:match("^%d+$") then
      return nil
    end
    if #seg > 1 and seg:sub(1, 1) == "0" then
      return nil
    end
    parts[#parts + 1] = seg
  end
  if #parts < 2 or #parts > 4 then
    return nil
  end
  return s
end

local function has_jira_html_markers(meta)
  return list_has(meta.ajs_app_names, "jira")
    or list_has(meta.app_data_names, "jira")
    or list_has(meta.app_names, "jira")
    or find_plain(meta.lower, "atlassian-jira", 1) ~= nil
end

local function has_confluence_html_markers(headers, meta)
  local x_conf = header_first(headers, "x-confluence-request-time")
  return (x_conf ~= nil and trim(x_conf) ~= "")
    or meta.has_confluence_meta
    or list_has(meta.ajs_app_names, "confluence")
    or list_has(meta.app_data_names, "confluence")
    or list_has(meta.app_names, "confluence")
    or find_plain(meta.lower, "atlassian-confluence", 1) ~= nil
    or find_plain(meta.lower, "powered by atlassian confluence", 1) ~= nil
end

local function extract_jira(resp)
  local mt = media_type(resp.headers)
  local body = resp.body
  local trimmed = trim(body)

  if is_json_media(mt) or ((mt == nil or mt == "") and trimmed:sub(1, 1) == "{") then
    if header_first(resp.headers, "x-confluence-request-time") ~= nil then
      return nil, "cross_product_mismatch"
    end
    local root, arrays = parse_json(body)
    if not is_object(root, arrays) then
      return nil, "invalid_json"
    end
    if type(root.version) ~= "string" or trim(root.version) == "" then
      return nil, "missing_version"
    end
    if type(root.serverTitle) == "string" and find_plain(root.serverTitle:lower(), "confluence", 1) ~= nil then
      return nil, "cross_product_mismatch"
    end
    if type(root.baseUrl) == "string"
      and find_plain(root.baseUrl:lower(), "confluence", 1) ~= nil
      and find_plain(root.baseUrl:lower(), "jira", 1) == nil then
      return nil, "cross_product_mismatch"
    end

    local deployment = "unknown"
    local has_deployment = false
    if root.deploymentType ~= nil then
      if type(root.deploymentType) ~= "string" then
        return nil, "invalid_deployment_type"
      end
      local dt = trim(root.deploymentType):lower()
      if dt == "cloud" then
        return nil, "cloud_deployment_excluded"
      elseif dt == "server" then
        deployment = "server"
        has_deployment = true
      elseif dt == "data center" then
        deployment = "data_center"
        has_deployment = true
      else
        return nil, "invalid_deployment_type"
      end
    end

    local has_title = type(root.serverTitle) == "string" and trim(root.serverTitle) ~= ""
    local has_base_url = type(root.baseUrl) == "string" and trim(root.baseUrl) ~= ""
    local has_ver_nums = is_array(root.versionNumbers, arrays) and #root.versionNumbers >= 2
    local has_build_num = type(root.buildNumber) == "number" or (type(root.buildNumber) == "string" and trim(root.buildNumber) ~= "")

    local marker_count = 0
    if has_deployment then marker_count = marker_count + 1 end
    if has_title then marker_count = marker_count + 1 end
    if has_base_url then marker_count = marker_count + 1 end
    if has_ver_nums then marker_count = marker_count + 1 end
    if has_build_num then marker_count = marker_count + 1 end

    local title_has_jira = has_title and find_plain(root.serverTitle:lower(), "jira", 1) ~= nil
    if not (has_deployment or title_has_jira or ((has_title or has_base_url) and marker_count >= 2)) then
      return nil, "product_not_attributed"
    end

    return {
      raw_version = root.version,
      deployment = deployment,
      attribution = "rest_server_info",
    }, nil
  end

  if not is_html_media(mt) then
    return nil, "unsupported_media_type"
  end

  local meta = scan_html_meta(body)
  if has_confluence_html_markers(resp.headers, meta) then
    return nil, "cross_product_mismatch"
  end
  if not has_jira_html_markers(meta) then
    return nil, "product_not_attributed"
  end

  local ver, conflict = unique_single_value(meta.ajs_versions)
  if conflict then
    return nil, "conflicting_version_tags"
  end
  if not ver then
    local dv, dv_conflict = unique_single_value(meta.app_data_versions)
    if dv_conflict then
      return nil, "conflicting_version_tags"
    end
    ver = dv
  end
  if not ver then
    return nil, "missing_version"
  end

  return {
    raw_version = ver,
    deployment = "unknown",
    attribution = "html_meta",
  }, nil
end

local function extract_confluence(resp)
  local mt = media_type(resp.headers)
  local body = resp.body
  local trimmed = trim(body)

  if is_json_media(mt) or ((mt == nil or mt == "") and trimmed:sub(1, 1) == "{") then
    local root, arrays = parse_json(body)
    if is_object(root, arrays) and (root.deploymentType ~= nil or root.serverTitle ~= nil or root.versionNumbers ~= nil) then
      return nil, "cross_product_mismatch"
    end
    return nil, "unsupported_media_type"
  end

  if not is_html_media(mt) then
    return nil, "unsupported_media_type"
  end

  local meta = scan_html_meta(body)
  if has_jira_html_markers(meta) then
    return nil, "cross_product_mismatch"
  end

  local explicit_conf = has_confluence_html_markers(resp.headers, meta)
    or (meta.has_ajs_context_path and find_plain(meta.lower, "confluence", 1) ~= nil)
  if not explicit_conf then
    return nil, "product_not_attributed"
  end

  local meta_ver, conflict = unique_single_value(meta.ajs_versions)
  if conflict then
    return nil, "conflicting_version_tags"
  end
  local footer_ver = extract_confluence_footer_version(meta.clean, meta.lower)
  if meta_ver and footer_ver and trim(meta_ver) ~= trim(footer_ver) then
    return nil, "conflicting_version_tags"
  end

  local raw_ver = meta_ver or footer_ver
  if not raw_ver then
    return nil, "missing_version"
  end

  return {
    raw_version = raw_ver,
    deployment = "unknown",
    attribution = meta_ver and "html_meta" or "html_footer",
  }, nil
end

-- Audited Atlassian Confluence release rules (14/14 Wave 4 rows).
local CONFLUENCE_RULES = {
  {
    id = "CVE-2021-26084",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "6.13.23", max_exclusive = true },
      { min = "6.14.0", max = "7.4.11", max_exclusive = true },
      { min = "7.5.0", max = "7.11.6", max_exclusive = true },
      { min = "7.12.0", max = "7.12.5", max_exclusive = true },
    },
  },
  {
    id = "CVE-2022-26134",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "1.3.0", max = "7.4.17", max_exclusive = true },
      { min = "7.5.0", max = "7.13.7", max_exclusive = true },
      { min = "7.14.0", max = "7.14.3", max_exclusive = true },
      { min = "7.15.0", max = "7.15.2", max_exclusive = true },
      { min = "7.16.0", max = "7.16.4", max_exclusive = true },
      { min = "7.17.0", max = "7.17.4", max_exclusive = true },
      { min = "7.18.0", max = "7.18.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2023-22515",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.0.0", max = "8.3.3", max_exclusive = true },
      { min = "8.4.0", max = "8.4.3", max_exclusive = true },
      { min = "8.5.0", max = "8.5.2", max_exclusive = true },
    },
  },
  {
    id = "CVE-2023-22527",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "8.0.0", max = "8.5.4", max_exclusive = true },
      { exact = "8.7.0" },
    },
  },
  {
    id = "CVE-2026-21579",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.19.26", max = "7.19.30" },
      { min = "8.5.14", max = "8.5.31" },
      { min = "8.9.5", max = "8.9.8" },
      { min = "9.0.1", max = "9.0.3" },
      { min = "9.1.0", max = "9.1.1" },
      { min = "9.2.0", max = "9.2.21" },
      { min = "10.0.2", max = "10.0.3" },
      { min = "10.1.0", max = "10.1.2" },
      { min = "10.2.0", max = "10.2.13" },
    },
  },
  {
    id = "CVE-2026-21589",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "5.10.0", max = "9.2.26", max_exclusive = true },
      { min = "9.3.0", max = "10.2.19", max_exclusive = true },
    },
  },
  {
    id = "CVE-2023-22512",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "5.6.0", max = "7.19.14", max_exclusive = true },
      { min = "8.0.0", max = "8.5.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2024-21674",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "7.19.0", max = "7.19.18", max_exclusive = true },
      { min = "8.5.0", max = "8.5.5", max_exclusive = true },
      { min = "8.7.0", max = "8.7.2", max_exclusive = true },
    },
  },
  {
    id = "CVE-2023-22518",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "1.0.0", max = "7.19.16", max_exclusive = true },
      { min = "7.20.0", max = "8.3.4", max_exclusive = true },
      { min = "8.4.0", max = "8.4.4", max_exclusive = true },
      { min = "8.5.0", max = "8.5.3", max_exclusive = true },
      { exact = "8.6.0" },
    },
  },
  {
    id = "CVE-2020-29448",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "6.13.18", max_exclusive = true },
      { min = "6.14.0", max = "7.4.6", max_exclusive = true },
      { min = "7.5.0", max = "7.8.3", max_exclusive = true },
    },
  },
  {
    id = "CVE-2023-22503",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.15", max_exclusive = true },
      { min = "7.14.0", max = "7.19.7", max_exclusive = true },
      { min = "7.20.0", max = "8.2.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-3395",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "6.6.12", max_exclusive = true },
      { min = "6.7.0", max = "6.12.3", max_exclusive = true },
      { min = "6.13.0", max = "6.13.3", max_exclusive = true },
      { min = "6.14.0", max = "6.14.2", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-3396",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "6.6.12", max_exclusive = true },
      { min = "6.7.0", max = "6.12.3", max_exclusive = true },
      { min = "6.13.0", max = "6.13.3", max_exclusive = true },
      { min = "6.14.0", max = "6.14.2", max_exclusive = true },
    },
  },
  {
    id = "CVE-2017-7415",
    has_unverified_prerequisites = false,
    ranges = {
      { exact = "6.0.0" },
      { exact = "6.0.1" },
      { exact = "6.0.2" },
      { exact = "6.0.3" },
      { exact = "6.0.4" },
      { exact = "6.0.5" },
      { exact = "6.0.6" },
    },
  },
}

-- Audited Atlassian Jira release rules (33/34 Wave 4 rows; Rank 743 CVE-2020-14168 omitted as evidence-limited).
local JIRA_RULES = {
  {
    id = "CVE-2022-0540",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.13.8", max_exclusive = true },
      { min = "8.14.0", max = "8.20.6", max_exclusive = true },
      { min = "8.21.0", max = "8.22.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-29453",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "8.5.10", max = "8.5.11", max_exclusive = true },
      { min = "8.6.0", max = "8.13.3", max_exclusive = true },
      { min = "8.14.0", max = "8.15.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-36235",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.13.2", max_exclusive = true },
      { min = "8.14.0", max = "8.14.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-36289",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.5.13", max_exclusive = true },
      { min = "8.6.0", max = "8.13.5", max_exclusive = true },
      { min = "8.14.0", max = "8.15.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2021-39123",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.16.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-14179",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.5.8", max_exclusive = true },
      { min = "8.6.0", max = "8.11.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-14181",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.6", max_exclusive = true },
      { min = "8.0.0", max = "8.5.7", max_exclusive = true },
      { min = "8.6.0", max = "8.12.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-14185",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.18", max_exclusive = true },
      { min = "8.0.0", max = "8.5.9", max_exclusive = true },
      { min = "8.6.0", max = "8.12.2", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-36238",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.5.13", max_exclusive = true },
      { min = "8.6.0", max = "8.13.5", max_exclusive = true },
      { min = "8.14.0", max = "8.15.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-36239",
    -- Data Center edition only in workbook/advisory; handled dynamically per observed deploymentType.
    has_unverified_prerequisites = true,
    ranges = {
      { min = "6.3.0", max = "8.5.16", max_exclusive = true },
      { min = "8.6.0", max = "8.13.8", max_exclusive = true },
      { min = "8.14.0", max = "8.17.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-36286",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.5.13", max_exclusive = true },
      { min = "8.6.0", max = "8.13.5", max_exclusive = true },
      { min = "8.14.0", max = "8.15.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2021-26070",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.13.3", max_exclusive = true },
      { min = "8.14.0", max = "8.14.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2021-26086",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.5.14", max_exclusive = true },
      { min = "8.6.0", max = "8.13.6", max_exclusive = true },
      { min = "8.14.0", max = "8.16.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2021-39119",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.19.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2021-41312",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.19.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-20403",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "7.13.0", max = "8.5.5", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-20408",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.7.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-20413",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.9", max_exclusive = true },
      { min = "8.0.0", max = "8.4.2", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-20899",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.5.4", max_exclusive = true },
      { min = "8.5.5", max = "8.6.1", max_exclusive = true },
      { min = "8.6.2", max = "8.7.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2020-14167",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.14", max_exclusive = true },
      { min = "8.5.0", max = "8.5.5", max_exclusive = true },
      { min = "8.8.0", max = "8.8.2", max_exclusive = true },
      { min = "8.9.0", max = "8.9.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-11581",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "4.4.0", max = "7.6.14", max_exclusive = true },
      { min = "7.7.0", max = "7.13.5", max_exclusive = true },
      { min = "8.0.0", max = "8.0.3", max_exclusive = true },
      { min = "8.1.0", max = "8.1.2", max_exclusive = true },
      { min = "8.2.0", max = "8.2.3", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-14995",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "7.6.0", max = "8.4.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-3401",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.3", max_exclusive = true },
      { min = "8.0.0", max = "8.1.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-3403",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.3", max_exclusive = true },
      { min = "8.0.0", max = "8.0.4", max_exclusive = true },
      { min = "8.1.0", max = "8.1.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-8442",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.4", max_exclusive = true },
      { min = "8.0.0", max = "8.0.4", max_exclusive = true },
      { min = "8.1.0", max = "8.1.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-8443",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.13.4", max_exclusive = true },
      { min = "8.0.0", max = "8.0.4", max_exclusive = true },
      { min = "8.1.0", max = "8.1.1", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-8446",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "7.6.0", max = "8.3.2", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-8449",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "8.4.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2019-8451",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "7.6.0", max = "8.4.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2017-18101",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.6.5", max_exclusive = true },
      { min = "7.7.0", max = "7.7.3", max_exclusive = true },
      { min = "7.8.0", max = "7.8.3", max_exclusive = true },
    },
  },
  {
    id = "CVE-2017-18104",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.6.7", max_exclusive = true },
      { min = "7.7.0", max = "7.11.0", max_exclusive = true },
    },
  },
  {
    id = "CVE-2018-5231",
    has_unverified_prerequisites = false,
    ranges = {
      { max = "7.6.6", max_exclusive = true },
      { min = "7.7.0", max = "7.7.4", max_exclusive = true },
      { min = "7.8.0", max = "7.8.4", max_exclusive = true },
      { min = "7.9.0", max = "7.9.2", max_exclusive = true },
    },
  },
  {
    id = "CVE-2017-5983",
    has_unverified_prerequisites = false,
    ranges = {
      { exact = "4.2.4" },
      { min = "4.3.0", max = "4.3.4" },
      { min = "4.4.0", max = "4.4.5" },
      { min = "5.0.0", max = "5.0.5" },
      { exact = "5.0.7" },
      { min = "5.1.0", max = "5.1.8" },
      { min = "5.2.0", max = "5.2.11" },
      { min = "6.0.0", max = "6.0.5" },
      { min = "6.0.7", max = "6.0.8" },
      { min = "6.1.0", max = "6.1.9" },
      { min = "6.2.0", max = "6.2.7" },
    },
  },
}

local RULE_META = {
  ["CVE-2021-26084"] = {
    title = "Atlassian Confluence OGNL injection affected release (CVE-2021-26084)",
    refs = {
      "https://confluence.atlassian.com/doc/confluence-security-advisory-2021-08-25-1077906215.html",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-26084",
    },
  },
  ["CVE-2022-26134"] = {
    title = "Atlassian Confluence OGNL evaluation affected release (CVE-2022-26134)",
    refs = {
      "https://confluence.atlassian.com/doc/confluence-security-advisory-2022-06-02-1130377146.html",
      "https://nvd.nist.gov/vuln/detail/CVE-2022-26134",
    },
  },
  ["CVE-2023-22515"] = {
    title = "Atlassian Confluence broken access control affected release (CVE-2023-22515)",
    refs = {
      "https://confluence.atlassian.com/security/cve-2023-22515-broken-access-control-vulnerability-in-confluence-data-center-and-server-1295682276.html",
      "https://nvd.nist.gov/vuln/detail/CVE-2023-22515",
    },
  },
  ["CVE-2023-22527"] = {
    title = "Atlassian Confluence template injection affected release (CVE-2023-22527)",
    refs = {
      "https://confluence.atlassian.com/security/cve-2023-22527-rce-remote-code-execution-vulnerability-in-confluence-data-center-and-confluence-server-1333990257.html",
      "https://nvd.nist.gov/vuln/detail/CVE-2023-22527",
    },
  },
  ["CVE-2026-21579"] = {
    title = "Atlassian Confluence information disclosure affected release (CVE-2026-21579)",
    refs = {
      "https://confluence.atlassian.com/pages/viewpage.action?pageId=1821999345",
      "https://nvd.nist.gov/vuln/detail/CVE-2026-21579",
    },
  },
  ["CVE-2026-21589"] = {
    title = "Atlassian Confluence Data Center affected release (CVE-2026-21589)",
    refs = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-21589",
      "https://jira.atlassian.com/browse/BAM-26567",
    },
  },
  ["CVE-2023-22512"] = {
    title = "Atlassian Confluence denial of service affected release (CVE-2023-22512)",
    refs = {
      "https://confluence.atlassian.com/pages/viewpage.action?pageId=1283691616",
      "https://nvd.nist.gov/vuln/detail/CVE-2023-22512",
    },
  },
  ["CVE-2024-21674"] = {
    title = "Atlassian Confluence code execution affected release (CVE-2024-21674)",
    refs = {
      "https://confluence.atlassian.com/security/security-bulletin-january-16-2024-1333335615.html",
      "https://nvd.nist.gov/vuln/detail/CVE-2024-21674",
    },
  },
  ["CVE-2023-22518"] = {
    title = "Atlassian Confluence incorrect authorization affected release (CVE-2023-22518)",
    refs = {
      "https://confluence.atlassian.com/pages/viewpage.action?pageId=1311473907",
      "https://nvd.nist.gov/vuln/detail/CVE-2023-22518",
    },
  },
  ["CVE-2020-29448"] = {
    title = "Atlassian Confluence resource download information disclosure affected release (CVE-2020-29448)",
    refs = {
      "https://jira.atlassian.com/browse/CONFSERVER-60469",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-29448",
    },
  },
  ["CVE-2023-22503"] = {
    title = "Atlassian Confluence information disclosure affected release (CVE-2023-22503)",
    refs = {
      "https://jira.atlassian.com/browse/CONFSERVER-82403",
      "https://nvd.nist.gov/vuln/detail/CVE-2023-22503",
    },
  },
  ["CVE-2019-3395"] = {
    title = "Atlassian Confluence WebDAV SSRF affected release (CVE-2019-3395)",
    refs = {
      "https://jira.atlassian.com/browse/CONFSERVER-57971",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-3395",
    },
  },
  ["CVE-2019-3396"] = {
    title = "Atlassian Confluence Widget Connector path traversal affected release (CVE-2019-3396)",
    refs = {
      "https://jira.atlassian.com/browse/CONFSERVER-57974",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-3396",
    },
  },
  ["CVE-2017-7415"] = {
    title = "Atlassian Confluence authentication bypass affected release (CVE-2017-7415)",
    refs = {
      "https://jira.atlassian.com/browse/CONFSERVER-52222",
      "https://nvd.nist.gov/vuln/detail/CVE-2017-7415",
    },
  },
  ["CVE-2022-0540"] = {
    title = "Atlassian Jira HTTP authentication bypass affected release (CVE-2022-0540)",
    refs = {
      "https://confluence.atlassian.com/display/JIRA/Jira+Security+Advisory+2022-04-20",
      "https://nvd.nist.gov/vuln/detail/CVE-2022-0540",
    },
  },
  ["CVE-2020-29453"] = {
    title = "Atlassian Jira path traversal affected release (CVE-2020-29453)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-72014",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-29453",
    },
  },
  ["CVE-2020-36235"] = {
    title = "Atlassian Jira information disclosure affected release (CVE-2020-36235)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-71950",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-36235",
    },
  },
  ["CVE-2020-36289"] = {
    title = "Atlassian Jira information disclosure affected release (CVE-2020-36289)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-71559",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-36289",
    },
  },
  ["CVE-2021-39123"] = {
    title = "Atlassian Jira denial of service affected release (CVE-2021-39123)",
    refs = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-39123",
      "https://www.cve.org/CVERecord?id=CVE-2021-39123",
    },
  },
  ["CVE-2020-14179"] = {
    title = "Atlassian Jira information disclosure affected release (CVE-2020-14179)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-71536",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-14179",
    },
  },
  ["CVE-2020-14181"] = {
    title = "Atlassian Jira information disclosure affected release (CVE-2020-14181)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-71560",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-14181",
    },
  },
  ["CVE-2020-14185"] = {
    title = "Atlassian Jira missing authorization affected release (CVE-2020-14185)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-71696",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-14185",
    },
  },
  ["CVE-2020-36238"] = {
    title = "Atlassian Jira incorrect authorization affected release (CVE-2020-36238)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-72249",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-36238",
    },
  },
  ["CVE-2020-36239"] = {
    title = "Atlassian Jira Data Center unsafe deserialization affected release (CVE-2020-36239)",
    refs = {
      "https://confluence.atlassian.com/adminjiraserver/jira-data-center-and-jira-service-management-data-center-security-advisory-2021-07-21-1063571388.html",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-36239",
    },
  },
  ["CVE-2020-36286"] = {
    title = "Atlassian Jira membersOf JQL information disclosure affected release (CVE-2020-36286)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-72272",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-36286",
    },
  },
  ["CVE-2021-26070"] = {
    title = "Atlassian Jira improper authentication affected release (CVE-2021-26070)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-72029",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-26070",
    },
  },
  ["CVE-2021-26086"] = {
    title = "Atlassian Jira XML path traversal affected release (CVE-2021-26086)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-72695",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-26086",
    },
  },
  ["CVE-2021-39119"] = {
    title = "Atlassian Jira access-control weakness affected release (CVE-2021-39119)",
    refs = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-39119",
      "https://www.cve.org/CVERecord?id=CVE-2021-39119",
    },
  },
  ["CVE-2021-41312"] = {
    title = "Atlassian Jira improper authentication affected release (CVE-2021-41312)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-72801",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-41312",
    },
  },
  ["CVE-2019-20403"] = {
    title = "Atlassian Jira information disclosure affected release (CVE-2019-20403)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-70565",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-20403",
    },
  },
  ["CVE-2019-20408"] = {
    title = "Atlassian Jira servlet SSRF affected release (CVE-2019-20408)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-71204",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-20408",
    },
  },
  ["CVE-2019-20413"] = {
    title = "Atlassian Jira denial of service affected release (CVE-2019-20413)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-70883",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-20413",
    },
  },
  ["CVE-2019-20899"] = {
    title = "Atlassian Jira Gadget API denial of service affected release (CVE-2019-20899)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-70808",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-20899",
    },
  },
  ["CVE-2020-14167"] = {
    title = "Atlassian Jira denial of service affected release (CVE-2020-14167)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-71197",
      "https://nvd.nist.gov/vuln/detail/CVE-2020-14167",
    },
  },
  ["CVE-2019-11581"] = {
    title = "Atlassian Jira template injection affected release (CVE-2019-11581)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69532",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-11581",
    },
  },
  ["CVE-2019-14995"] = {
    title = "Atlassian Jira incorrect authorization affected release (CVE-2019-14995)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69792",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-14995",
    },
  },
  ["CVE-2019-3401"] = {
    title = "Atlassian Jira incorrect authorization affected release (CVE-2019-3401)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69244",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-3401",
    },
  },
  ["CVE-2019-3403"] = {
    title = "Atlassian Jira incorrect authorization affected release (CVE-2019-3403)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69242",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-3403",
    },
  },
  ["CVE-2019-8442"] = {
    title = "Atlassian Jira resource download access bypass affected release (CVE-2019-8442)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69241",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-8442",
    },
  },
  ["CVE-2019-8443"] = {
    title = "Atlassian Jira access-control weakness affected release (CVE-2019-8443)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69240",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-8443",
    },
  },
  ["CVE-2019-8446"] = {
    title = "Atlassian Jira incorrect authorization affected release (CVE-2019-8446)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69777",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-8446",
    },
  },
  ["CVE-2019-8449"] = {
    title = "Atlassian Jira information disclosure affected release (CVE-2019-8449)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69796",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-8449",
    },
  },
  ["CVE-2019-8451"] = {
    title = "Atlassian Jira servlet SSRF affected release (CVE-2019-8451)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-69793",
      "https://nvd.nist.gov/vuln/detail/CVE-2019-8451",
    },
  },
  ["CVE-2017-18101"] = {
    title = "Atlassian Jira improper access control affected release (CVE-2017-18101)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-67107",
      "https://nvd.nist.gov/vuln/detail/CVE-2017-18101",
    },
  },
  ["CVE-2017-18104"] = {
    title = "Atlassian Jira information exposure affected release (CVE-2017-18104)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-59980",
      "https://nvd.nist.gov/vuln/detail/CVE-2017-18104",
    },
  },
  ["CVE-2018-5231"] = {
    title = "Atlassian Jira denial of service affected release (CVE-2018-5231)",
    refs = {
      "https://jira.atlassian.com/browse/JRASERVER-67290",
      "https://nvd.nist.gov/vuln/detail/CVE-2018-5231",
    },
  },
  ["CVE-2017-5983"] = {
    title = "Atlassian Jira XML unsafe deserialization affected release (CVE-2017-5983)",
    refs = {
      "https://confluence.atlassian.com/jira063/jira-security-advisory-2017-03-09-875604401.html",
      "https://nvd.nist.gov/vuln/detail/CVE-2017-5983",
    },
  },
}

local function build_jira_rules(deployment)
  local out = {}
  for _, rule in ipairs(JIRA_RULES) do
    if rule.id == "CVE-2020-36239" then
      if deployment ~= "server" then
        out[#out + 1] = {
          id = rule.id,
          has_unverified_prerequisites = (deployment ~= "data_center"),
          ranges = rule.ranges,
        }
      end
    else
      out[#out + 1] = {
        id = rule.id,
        has_unverified_prerequisites = rule.has_unverified_prerequisites,
        ranges = rule.ranges,
      }
    end
  end
  return out
end

local function build_confluence_rules()
  local out = {}
  for _, rule in ipairs(CONFLUENCE_RULES) do
    out[#out + 1] = {
      id = rule.id,
      has_unverified_prerequisites = rule.has_unverified_prerequisites,
      ranges = rule.ranges,
    }
  end
  return out
end

local function unknown_result(reason, product_slug, extra)
  local data = {
    outcome = reason == "release_capability_unavailable" and "unavailable" or "inconclusive",
    reason = reason,
  }
  if product_slug then
    data.product = product_slug
  end
  if type(extra) == "table" then
    for k, v in pairs(extra) do
      data[k] = v
    end
  end
  return {
    verdict = "unknown",
    data = data,
  }
end

local function rule(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or type(args.endpoint_port) ~= "number"
    or math.floor(args.endpoint_port) ~= args.endpoint_port
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or target.port ~= args.endpoint_port then
    return false
  end
  return true
end

local function action(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return unknown_result("invalid_scope", nil)
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return unknown_result("unknown_arg", nil)
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or type(args.endpoint_port) ~= "number"
    or math.floor(args.endpoint_port) ~= args.endpoint_port
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or target.port ~= args.endpoint_port then
    return unknown_result("invalid_scope", valid_products[args.product] and ("atlassian_" .. args.product) or nil)
  end
  if not valid_products[args.product] then
    return unknown_result("invalid_scope", nil)
  end
  if args.path ~= nil and not valid_path(args.path) then
    return unknown_result("invalid_path", "atlassian_" .. args.product)
  end

  if not release_ok or type(release_mod) ~= "table" or type(release_mod.match_rules) ~= "function" then
    return unknown_result("release_capability_unavailable", "atlassian_" .. args.product)
  end

  local product_slug = "atlassian_" .. args.product
  local product_title = args.product == "jira" and "Atlassian Jira" or "Atlassian Confluence"
  local req_path = args.path or (args.product == "jira" and "/rest/api/2/serverInfo" or "/")

  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok or type(resp) ~= "table" then
    return unknown_result("http_request_failed", product_slug, { source_path = req_path })
  end
  if resp.truncated == true then
    return unknown_result("response_truncated", product_slug, { source_path = req_path })
  end
  if resp.status ~= 200 or type(resp.body) ~= "string" or resp.body == "" or #resp.body > MAX_HTML_BYTES then
    return unknown_result("unexpected_http_response", product_slug, { source_path = req_path })
  end

  local extracted, extract_err
  if args.product == "jira" then
    extracted, extract_err = extract_jira(resp)
  else
    extracted, extract_err = extract_confluence(resp)
  end
  if not extracted then
    return unknown_result(extract_err or "product_not_attributed", product_slug, { source_path = req_path })
  end

  local clean_version = parse_clean_atlassian_version(extracted.raw_version)
  if not clean_version then
    return unknown_result("unparsed_or_prerelease_version", product_slug, {
      source_path = req_path,
      attribution = extracted.attribution,
    })
  end

  local rules = args.product == "jira"
    and build_jira_rules(extracted.deployment)
    or build_confluence_rules()

  local batch, match_err = release_mod.match_rules(clean_version, rules, {
    scheme = "numeric",
    backport_risk = false,
  })
  if match_err or type(batch) ~= "table" or type(batch.release) ~= "table" or type(batch.results) ~= "table" then
    return unknown_result("release_match_failed", product_slug, {
      source_path = req_path,
      attribution = extracted.attribution,
    })
  end
  if (type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "") or batch.release.backport_risk == true then
    return unknown_result("prerelease_or_backport_ambiguous", product_slug, {
      source_path = req_path,
      attribution = extracted.attribution,
    })
  end

  local canonical = batch.release.canonical
  if type(canonical) ~= "string" or canonical == "" then
    return unknown_result("missing_canonical_release", product_slug, {
      source_path = req_path,
      attribution = extracted.attribution,
    })
  end

  local findings = {}
  local has_ambiguous = false
  for _, r in ipairs(batch.results) do
    if r.in_range == true and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
      local cve = r.id
      local meta = RULE_META[cve]
      local refs = (meta and meta.refs) or { "https://nvd.nist.gov/vuln/detail/" .. cve }
      local title = (meta and meta.title) or (product_title .. " affected release (" .. cve .. ")")
      findings[#findings + 1] = {
        id = "review-" .. string.lower(cve),
        title = title,
        severity = "info",
        evidence = string.format(
          "Observed unauthenticated %s release %s (%s) matching affected-release review rule %s (%s); patch/backport and exploitation state remain unverified.",
          product_title,
          canonical,
          extracted.attribution,
          cve,
          r.reason
        ),
        references = refs,
        metadata = {
          evidence_class = "affected_release",
          review = true,
          related_cve = cve,
          advisory_id = cve,
          product = product_slug,
          observed_release = canonical,
          match_outcome = r.outcome,
          match_reason = r.reason,
          exploitation_verified = false,
          backport_risk = false,
          prerequisites_verified = (r.outcome == "matched"),
        },
      }
    elseif r.outcome == "unknown" then
      has_ambiguous = true
    end
  end

  if has_ambiguous and #findings == 0 then
    return unknown_result("release_evaluation_ambiguous", product_slug, {
      observed_release = canonical,
      deployment_type = extracted.deployment,
      attribution = extracted.attribution,
      source_path = req_path,
    })
  end

  local data = {
    outcome = #findings > 0 and "matched" or "not_matched",
    product = product_slug,
    observed_release = canonical,
    deployment_type = extracted.deployment,
    attribution = extracted.attribution,
    source_path = req_path,
    rules_evaluated = #rules,
    matched_count = #findings,
    in_range_count = batch.in_range_count,
  }

  if #findings > 0 then
    return {
      verdict = "unknown",
      data = data,
      findings = findings,
    }
  end

  return {
    verdict = "not_vulnerable",
    data = data,
  }
end

return { api_version = 1, rule = rule, action = action }
