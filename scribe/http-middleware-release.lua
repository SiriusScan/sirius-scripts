-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local has_release, release = pcall(require, "release")
if not has_release or type(release) ~= "table" or type(release.match_rules) ~= "function" then
  has_release = false
  release = nil
end

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  product = true,
  path = true,
}

local MAX_JSON_BYTES = 262144
local MAX_JSON_DEPTH = 20
local MAX_JSON_VALUES = 16000
local MAX_HTML_SCAN_BYTES = 262144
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

local function is_html_media(mt)
  return mt == nil or mt == "" or mt == "text/html" or mt == "application/xhtml+xml"
end

-- Bounded RFC 8259 JSON parser tracking array identity separately so empty []
-- and {} remain distinguishable without mutating parsed tables.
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

local function is_object(v, arrays)
  return type(v) == "table" and v ~= JSON_NULL and arrays[v] ~= true
end

local function extract_json_object_at(src, start_pos, max_bytes)
  if type(src) ~= "string" or start_pos < 1 or start_pos > #src or src:byte(start_pos) ~= 123 then
    return nil
  end
  local limit = math.min(#src, start_pos + max_bytes - 1)
  local depth = 0
  local in_string = false
  local escaped = false
  for i = start_pos, limit do
    local b = src:byte(i)
    if in_string then
      if escaped then
        escaped = false
      elseif b == 92 then
        escaped = true
      elseif b == 34 then
        in_string = false
      end
    else
      if b == 34 then
        in_string = true
      elseif b == 123 then
        depth = depth + 1
      elseif b == 125 then
        depth = depth - 1
        if depth == 0 then
          return src:sub(start_pos, i)
        end
      end
    end
  end
  return nil
end

local BACKPORT_SUBSTRINGS = {
  "ubuntu",
  "debian",
  "dfsg",
  "bpo",
  "rhel",
  "centos",
  "fedora",
  "amzn",
  "almalinux",
  "rocky",
  "suse",
  "sles",
  "opensuse",
  "alpine",
  "backport",
  "security",
  "hotfix",
  "patch",
  "custom",
  "redhat",
  "red hat",
  "canonical",
  "bitnami",
  "homebrew",
  "wolfi",
  "chainguard",
  "distro",
}

local function has_distro_token(text)
  if type(text) ~= "string" or text == "" then
    return false
  end
  local lower = text:lower()
  if find_plain(lower, "~", 1) then
    return true
  end
  for _, tok in ipairs(BACKPORT_SUBSTRINGS) do
    if find_plain(lower, tok, 1) then
      return true
    end
  end
  if lower:match("[%-+%.]deb%d")
    or lower:match("[%-+%.]el%d+")
    or lower:match("[%-+%.]fc%d+")
    or lower:match("[%-+%.]apk")
    or lower:match("%-r%d+$") then
    return true
  end
  return false
end

local PRERELEASE_SUBSTRINGS = {
  "alpha",
  "beta",
  "snapshot",
  "nightly",
  "canary",
  "preview",
  "milestone",
}

local function has_prerelease_token(lower_ver)
  for _, tok in ipairs(PRERELEASE_SUBSTRINGS) do
    if find_plain(lower_ver, tok, 1) then
      return true
    end
  end
  if lower_ver:match("[%-%.]rc%d*")
    or lower_ver:match("[%-%.]pre%d*")
    or lower_ver:match("[%-%.]dev%d*")
    or lower_ver:match("%-m%d+$")
    or lower_ver:match("%-ea%d*$") then
    return true
  end
  return false
end

local function classify_version(raw, extra_state)
  if type(raw) ~= "string" then
    return nil, "invalid_version", nil
  end
  if not utf8.len(raw) then
    return nil, "invalid_version", nil
  end
  local s = trim(raw)
  if s == "" or #s > 64 or s:find("[%c%s]") then
    return nil, "invalid_version", nil
  end
  if s:match("^[vV]%d") then
    s = s:sub(2)
  end

  if type(extra_state) == "table" and extra_state.backport_risk == true then
    return nil, "backport_risk", { backport_risk = true, raw = s }
  end
  if has_distro_token(s) then
    return nil, "backport_risk", { backport_risk = true, raw = s }
  end
  local lower = s:lower()
  if (type(extra_state) == "table" and extra_state.prerelease == true) or has_prerelease_token(lower) then
    return nil, "prerelease_version", { prerelease = true, raw = s }
  end

  local maj, min, pat = s:match("^(%d+)%.(%d+)%.(%d+)$")
  if maj then
    if maj:match("^0%d") or min:match("^0%d") or pat:match("^0%d") then
      return nil, "invalid_version", nil
    end
    return s, nil, nil
  end

  if s:match("^%d+%.%d+%.%d+[%-+~._]") then
    return nil, "backport_risk", { backport_risk = true, raw = s }
  end
  if s:match("^%d+%.%d+$") then
    return nil, "incomplete_version", nil
  end
  return nil, "invalid_version", nil
end

local function has_forbidden_cross_headers(headers)
  return header_first(headers, "x-elastic-product") ~= nil
    or header_first(headers, "kbn-name") ~= nil
    or header_first(headers, "kbn-version") ~= nil
end

local function extract_elasticsearch(resp)
  local elastic_hdr = header_first(resp.headers, "x-elastic-product")
  if elastic_hdr ~= nil and elastic_hdr ~= "Elasticsearch" then
    return nil, nil, { err = "product_mismatch" }
  end
  if header_first(resp.headers, "kbn-name") ~= nil or header_first(resp.headers, "kbn-version") ~= nil then
    return nil, nil, { err = "product_mismatch" }
  end
  local mt = media_type(resp.headers)
  if mt ~= "application/json" then
    return nil, nil, { err = "unexpected_media_type" }
  end
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return nil, nil, { err = "empty_body" }
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) then
    return nil, nil, { err = "invalid_json" }
  end
  if root.tagline ~= "You Know, for Search" or not is_object(root.version, arrays) then
    return nil, nil, { err = "missing_attribution" }
  end
  if type(root.version.number) ~= "string" then
    return nil, nil, { err = "missing_version" }
  end
  if type(root.version.lucene_version) ~= "string" and type(root.cluster_name) ~= "string" then
    return nil, nil, { err = "missing_attribution" }
  end
  if root.version.build_snapshot == true then
    return root.version.number, "root_json", { prerelease = true }
  end
  if type(root.version.build_flavor) == "string" then
    local flavor = root.version.build_flavor:lower()
    if flavor == "custom" or flavor == "distro" then
      return root.version.number, "root_json", { backport_risk = true }
    end
  end
  return root.version.number, "root_json", nil
end

local function extract_couchdb(resp)
  if has_forbidden_cross_headers(resp.headers) then
    return nil, nil, { err = "product_mismatch" }
  end
  local mt = media_type(resp.headers)
  if mt ~= "application/json" then
    return nil, nil, { err = "unexpected_media_type" }
  end
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return nil, nil, { err = "empty_body" }
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) then
    return nil, nil, { err = "invalid_json" }
  end
  if root.couchdb ~= "Welcome" then
    return nil, nil, { err = "missing_attribution" }
  end
  if type(root.version) ~= "string" then
    return nil, nil, { err = "missing_version" }
  end
  if is_object(root.vendor, arrays) and type(root.vendor.name) == "string" then
    if has_distro_token(root.vendor.name) then
      return root.version, "root_json", { backport_risk = true }
    end
  end
  local srv_hdr = header_first(resp.headers, "server")
  if srv_hdr and find_plain(srv_hdr:lower(), "couchdb/", 1) and has_distro_token(srv_hdr) then
    return root.version, "root_json", { backport_risk = true }
  end
  return root.version, "root_json", nil
end

local function extract_solr(resp)
  if has_forbidden_cross_headers(resp.headers) then
    return nil, nil, { err = "product_mismatch" }
  end
  local mt = media_type(resp.headers)
  if mt ~= nil and mt ~= "" and mt ~= "application/json" and mt ~= "text/plain" then
    return nil, nil, { err = "unexpected_media_type" }
  end
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return nil, nil, { err = "empty_body" }
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) then
    return nil, nil, { err = "invalid_json" }
  end
  if not is_object(root.lucene, arrays) then
    return nil, nil, { err = "missing_attribution" }
  end
  if not is_object(root.responseHeader, arrays)
    and type(root.lucene["lucene-spec-version"]) ~= "string"
    and type(root.lucene["solr-impl-version"]) ~= "string" then
    return nil, nil, { err = "missing_attribution" }
  end
  if type(root.lucene["solr-spec-version"]) ~= "string" then
    return nil, nil, { err = "missing_version" }
  end
  return root.lucene["solr-spec-version"], "system_info_json", nil
end

local function extract_grafana_boot_version(body)
  if type(body) ~= "string" or #body == 0 or #body > MAX_HTML_SCAN_BYTES then
    return nil, "invalid_body"
  end
  local lower = body:lower()
  local has_title = find_plain(lower, "<title>grafana", 1) ~= nil
  local saw_boot_marker = false
  local search_pos = 1

  for _ = 1, 8 do
    local boot_pos = find_plain(body, "grafanaBootData", search_pos)
    if not boot_pos then
      break
    end
    saw_boot_marker = true
    local bi_key_pos = find_plain(body, '"buildInfo"', boot_pos)
    if has_title or bi_key_pos then
      local eq_pos = find_plain(body, "=", boot_pos + 15)
      if eq_pos and eq_pos - (boot_pos + 15) <= 16 then
        local brace_pos = eq_pos + 1
        while brace_pos <= #body do
          local b = body:byte(brace_pos)
          if b == 32 or b == 9 or b == 10 or b == 13 then
            brace_pos = brace_pos + 1
          else
            break
          end
        end
        local raw_obj = extract_json_object_at(body, brace_pos, MAX_JSON_BYTES)
        if raw_obj then
          local boot, arrays = parse_json(raw_obj)
          if is_object(boot, arrays) then
            if is_object(boot.settings, arrays)
              and is_object(boot.settings.buildInfo, arrays)
              and type(boot.settings.buildInfo.version) == "string" then
              return boot.settings.buildInfo.version, nil
            end
            if is_object(boot.buildInfo, arrays) and type(boot.buildInfo.version) == "string" then
              return boot.buildInfo.version, nil
            end
            if type(boot.version) == "string" then
              return boot.version, nil
            end
          end
        end
      end

      if bi_key_pos and bi_key_pos - boot_pos <= 131072 then
        local colon_pos = find_plain(body, ":", bi_key_pos + 11)
        if colon_pos and colon_pos - (bi_key_pos + 11) <= 16 then
          local brace_pos = colon_pos + 1
          while brace_pos <= #body do
            local b = body:byte(brace_pos)
            if b == 32 or b == 9 or b == 10 or b == 13 then
              brace_pos = brace_pos + 1
            else
              break
            end
          end
          local raw_bi = extract_json_object_at(body, brace_pos, 16384)
          if raw_bi then
            local bi, arrays = parse_json(raw_bi)
            if is_object(bi, arrays)
              and type(bi.version) == "string"
              and (type(bi.commit) == "string" or type(bi.edition) == "string" or type(bi.env) == "string") then
              return bi.version, nil
            end
          end
        end
      end
    end
    search_pos = boot_pos + 15
  end

  if not saw_boot_marker then
    return nil, "missing_attribution"
  end
  return nil, "missing_version"
end

local function extract_grafana(resp)
  if has_forbidden_cross_headers(resp.headers) then
    return nil, nil, { err = "product_mismatch" }
  end
  local mt = media_type(resp.headers)
  if mt == "application/json" then
    if type(resp.body) ~= "string" or #resp.body == 0 then
      return nil, nil, { err = "empty_body" }
    end
    local root, arrays = parse_json(resp.body)
    if not is_object(root, arrays) then
      return nil, nil, { err = "invalid_json" }
    end
    if root.couchdb ~= nil or root.tagline ~= nil or root.lucene ~= nil then
      return nil, nil, { err = "product_mismatch" }
    end
    if type(root.database) ~= "string" or root.database == ""
      or type(root.commit) ~= "string" or root.commit == "" then
      return nil, nil, { err = "missing_attribution" }
    end
    if type(root.version) ~= "string" then
      return nil, nil, { err = "missing_version" }
    end
    return root.version, "health_json", nil
  elseif is_html_media(mt) then
    local ver, verr = extract_grafana_boot_version(resp.body)
    if not ver then
      return nil, nil, { err = verr or "missing_version" }
    end
    return ver, "login_boot_data", nil
  end
  return nil, nil, { err = "unexpected_media_type" }
end

local function extract_kibana(resp)
  local elastic_hdr = header_first(resp.headers, "x-elastic-product")
  if elastic_hdr ~= nil and elastic_hdr ~= "Kibana" then
    return nil, nil, { err = "product_mismatch" }
  end
  local kbn_name = header_first(resp.headers, "kbn-name")
  if kbn_name ~= nil and trim(kbn_name):lower() ~= "kibana" then
    return nil, nil, { err = "product_mismatch" }
  end
  local kbn_version = header_first(resp.headers, "kbn-version")
  local attributed_hdr = (kbn_name ~= nil and trim(kbn_name):lower() == "kibana")
    or (elastic_hdr == "Kibana")

  local mt = media_type(resp.headers)
  if mt == "application/json" then
    if type(resp.body) ~= "string" or #resp.body == 0 then
      return nil, nil, { err = "empty_body" }
    end
    local root, arrays = parse_json(resp.body)
    if not is_object(root, arrays) then
      return nil, nil, { err = "invalid_json" }
    end
    if root.tagline ~= nil or root.couchdb ~= nil or root.lucene ~= nil then
      return nil, nil, { err = "product_mismatch" }
    end
    if not is_object(root.version, arrays) or type(root.version.number) ~= "string" then
      return nil, nil, { err = "missing_version" }
    end
    if root.version.lucene_version ~= nil then
      return nil, nil, { err = "product_mismatch" }
    end
    local body_attributed = is_object(root.status, arrays) and is_object(root.status.overall, arrays)
    if not attributed_hdr and not body_attributed then
      return nil, nil, { err = "missing_attribution" }
    end
    if kbn_version ~= nil and trim(kbn_version) ~= "" and trim(kbn_version) ~= trim(root.version.number) then
      return nil, nil, { err = "conflicting_version" }
    end
    if root.version.build_snapshot == true then
      return root.version.number, "status_json", { prerelease = true }
    end
    return root.version.number, "status_json", nil
  elseif is_html_media(mt) then
    if not attributed_hdr then
      return nil, nil, { err = "missing_attribution" }
    end
    if kbn_version == nil or trim(kbn_version) == "" then
      return nil, nil, { err = "missing_version" }
    end
    return kbn_version, "kbn_version_header", nil
  end
  return nil, nil, { err = "unexpected_media_type" }
end

local function extract_ofbiz(resp)
  if has_forbidden_cross_headers(resp.headers) then
    return nil, nil, { err = "product_mismatch" }
  end
  local mt = media_type(resp.headers)
  if not is_html_media(mt) then
    return nil, nil, { err = "unexpected_media_type" }
  end
  local body = resp.body
  if type(body) ~= "string" or #body == 0 or #body > MAX_HTML_SCAN_BYTES then
    return nil, nil, { err = "invalid_body" }
  end
  local lower = body:lower()
  local has_context = find_plain(lower, "the apache software foundation", 1) ~= nil
    or (find_plain(lower, "ofbiz", 1) ~= nil and (
      find_plain(lower, "webtools", 1) ~= nil
      or find_plain(lower, "checklogin", 1) ~= nil
      or find_plain(lower, 'name="username"', 1) ~= nil
      or find_plain(lower, "name='username'", 1) ~= nil
    ))
  if not has_context then
    return nil, nil, { err = "missing_attribution" }
  end

  local pos = 1
  local found_ofbiz_anchor = false
  for _ = 1, 16 do
    local url_pos = find_plain(lower, "ofbiz.apache.org", pos)
    if not url_pos then
      break
    end
    local search_start = math.max(1, url_pos - 256)
    local open_a = nil
    local p = search_start
    while p <= url_pos do
      local hit = find_plain(lower, "<a", p)
      if not hit or hit > url_pos then
        break
      end
      open_a = hit
      p = hit + 2
    end
    if open_a then
      local open_end = find_plain(lower, ">", url_pos)
      if open_end and open_end - open_a <= 320 then
        local close_a = find_plain(lower, "</a>", open_end + 1)
        if close_a and close_a - open_end <= 128 then
          local inner = lower:sub(open_end + 1, close_a - 1)
          if find_plain(inner, "apache ofbiz", 1) then
            found_ofbiz_anchor = true
            local tail = body:sub(close_a + 4, close_a + 80)
            local before_tag = tail:match("^([^<]*)") or ""
            local candidate = trim((before_tag:gsub("^[:%-]+", "")))
            local clower = candidate:lower()
            if clower:sub(1, 7) == "release" then
              candidate = trim(candidate:sub(8))
            elseif clower:sub(1, 7) == "version" then
              candidate = trim(candidate:sub(8))
            end
            candidate = trim(candidate:gsub("^[:%-]+", ""))
            local tok = candidate:match("^([%w%.%+%-~_]+)")
            if tok and tok:match("^[vV]?%d") then
              return tok, "footer_html", nil
            end
          end
        end
      end
    end
    pos = url_pos + 16
  end

  if not found_ofbiz_anchor then
    return nil, nil, { err = "missing_attribution" }
  end
  return nil, nil, { err = "missing_version" }
end

local PRODUCT_SPECS = {
  elasticsearch = {
    label = "Elasticsearch",
    default_path = "/",
    extract = extract_elasticsearch,
    rules = {
      {
        id = "CVE-2026-78605",
        has_unverified_prerequisites = true,
        ranges = {
          { exact = "9.5.0" },
          { min = "8.18.0", max = "8.19.20", max_exclusive = true },
          { min = "9.0.0", max = "9.4.5", max_exclusive = true },
        },
      },
    },
    references = {
      ["CVE-2026-78605"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-78605",
        "https://discuss.elastic.co/t/elasticsearch-8-19-20-9-4-5-9-5-1-security-update-esa-2026-141/390092",
      },
    },
  },
  couchdb = {
    label = "Apache CouchDB",
    default_path = "/",
    extract = extract_couchdb,
    rules = {
      {
        id = "CVE-2022-24706",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "3.2.2", max_exclusive = true },
        },
      },
      {
        id = "CVE-2020-1955",
        has_unverified_prerequisites = true,
        ranges = {
          { exact = "3.0.0" },
        },
      },
    },
    references = {
      ["CVE-2022-24706"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2022-24706",
        "https://lists.apache.org/thread/w24wo0h8nlctfps65txvk0oc5hdcnv00",
      },
      ["CVE-2020-1955"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2020-1955",
        "https://docs.couchdb.org/en/master/cve/2020-1955.html",
      },
    },
  },
  solr = {
    label = "Apache Solr",
    default_path = "/solr/admin/info/system",
    extract = extract_solr,
    rules = {
      {
        id = "CVE-2020-13957",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "6.6.0", max = "6.6.6" },
          { min = "7.0.0", max = "7.7.3" },
          { min = "8.0.0", max = "8.6.2" },
        },
      },
      {
        id = "CVE-2021-27905",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "8.8.2", max_exclusive = true },
        },
      },
      {
        id = "CVE-2021-29943",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "8.8.2", max_exclusive = true },
        },
      },
      {
        id = "CVE-2021-44548",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "8.11.1", max_exclusive = true },
        },
      },
      {
        id = "CVE-2017-12629",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "5.5.0", max = "5.5.4" },
          { min = "6.0.0", max = "6.6.1" },
          { min = "7.0.0", max = "7.0.1" },
        },
      },
      {
        id = "CVE-2021-29262",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "8.8.2", max_exclusive = true },
        },
      },
      {
        id = "CVE-2019-0192",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "5.0.0", max = "5.5.5" },
          { min = "6.0.0", max = "6.6.5" },
        },
      },
      {
        id = "CVE-2019-12409",
        has_unverified_prerequisites = true,
        ranges = {
          { exact = "8.1.1" },
          { exact = "8.2.0" },
        },
      },
    },
    references = {
      ["CVE-2020-13957"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2020-13957",
        "https://mail-archives.us.apache.org/mod_mbox/www-announce/202010.mbox/%3CCAECwjAWCVLoVaZy%3DTNRQ6Wk9KWVxdPRiGS8NT%2BPHMJCxbbsEVg%40mail.gmail.com%3E",
      },
      ["CVE-2021-27905"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-27905",
        "https://lists.apache.org/thread.html/r0ddc3a82bd7523b1453cb7a5e09eb5559517145425074a42eb326b10%40%3Cannounce.apache.org%3E",
      },
      ["CVE-2021-29943"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-29943",
        "https://lists.apache.org/thread.html/r91dd0ff556e0c9aab4c92852e0e540c59d4633718ce12881558cf44d%40%3Cusers.solr.apache.org%3E",
      },
      ["CVE-2021-44548"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44548",
        "https://solr.apache.org/security.html#cve-2021-44548-apache-solr-information-disclosure-vulnerability-through-dataimporthandler",
      },
      ["CVE-2017-12629"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2017-12629",
        "https://s.apache.org/FJDl",
      },
      ["CVE-2021-29262"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-29262",
        "https://lists.apache.org/thread.html/r536da4c4e4e406f7843461cc754a3d0a3fe575aa576e2b71a9cd57d0%40%3Cannounce.apache.org%3E",
      },
      ["CVE-2019-0192"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2019-0192",
        "https://www.cve.org/CVERecord?id=CVE-2019-0192",
      },
      ["CVE-2019-12409"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2019-12409",
        "https://www.cve.org/CVERecord?id=CVE-2019-12409",
      },
    },
  },
  grafana = {
    label = "Grafana",
    default_path = "/api/health",
    extract = extract_grafana,
    rules = {
      {
        id = "CVE-2026-27880",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "12.1.0", max_exclusive = true },
          { min = "12.1.10", max = "12.2.0", max_exclusive = true },
          { min = "12.2.8", max = "12.3.0", max_exclusive = true },
          { min = "12.3.6", max = "12.4.0", max_exclusive = true },
        },
      },
      {
        id = "CVE-2025-41115",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "12.0.0", max = "12.2.1", max_exclusive = true },
        },
      },
    },
    references = {
      ["CVE-2026-27880"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-27880",
        "https://grafana.com/security/security-advisories/cve-2026-27880",
      },
      ["CVE-2025-41115"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-41115",
        "https://www.cve.org/CVERecord?id=CVE-2025-41115",
      },
    },
  },
  kibana = {
    label = "Kibana",
    default_path = "/api/status",
    extract = extract_kibana,
    rules = {
      {
        id = "CVE-2026-33463",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "8.0.0", max = "8.19.16", max_exclusive = true },
          { min = "9.0.0", max = "9.3.5", max_exclusive = true },
        },
      },
      {
        id = "CVE-2018-17246",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "5.0.0", max = "5.6.13", max_exclusive = true },
          { min = "6.0.0", max = "6.4.3", max_exclusive = true },
        },
      },
    },
    references = {
      ["CVE-2026-33463"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-33463",
        "https://discuss.elastic.co/t/8-19-16-9-3-5-security-update-esa-2026-33/386551",
      },
      ["CVE-2018-17246"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2018-17246",
        "https://discuss.elastic.co/t/elastic-stack-6-4-3-and-5-6-13-security-update/155594",
      },
    },
  },
  ofbiz = {
    label = "Apache OFBiz",
    default_path = "/webtools/control/main",
    extract = extract_ofbiz,
    rules = {
      {
        id = "CVE-2024-45195",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "18.12.16", max_exclusive = true },
        },
      },
    },
    references = {
      ["CVE-2024-45195"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-45195",
        "https://issues.apache.org/jira/browse/OFBIZ-13130",
      },
    },
  },
}

local function is_rule_match(r)
  if type(r) ~= "table" then
    return false
  end
  return r.in_range == true and (r.outcome == "matched" or r.reason == "prerequisites_unverified")
end

local function unknown_result(product, reason, extra)
  local data = {
    product = product,
    outcome = "unknown",
    reason = reason,
  }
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

local function action(target, args)
  if type(args) ~= "table" then return {} end
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if type(target) ~= "table"
    or target.protocol ~= "tcp"
    or type(target.ip) ~= "string"
    or target.ip == ""
    or type(args.endpoint_ip) ~= "string"
    or args.endpoint_ip == ""
    or target.ip ~= args.endpoint_ip
    or type(args.endpoint_port) ~= "number"
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or args.endpoint_port ~= math.floor(args.endpoint_port)
    or target.port ~= args.endpoint_port then
    return {}
  end

  local spec = PRODUCT_SPECS[args.product]
  if not spec then
    return {}
  end

  local req_path = spec.default_path
  if args.path ~= nil then
    if not valid_path(args.path) then
      return {}
    end
    req_path = args.path
  end
  if args.product == "solr" then
    req_path = req_path .. "?wt=json"
  end

  if not has_release then
    return unknown_result(args.product, "release_module_unavailable", {
      outcome = "unavailable",
    })
  end

  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok or type(resp) ~= "table" then
    return unknown_result(args.product, "http_request_failed")
  end
  if resp.truncated == true then
    return unknown_result(args.product, "response_truncated")
  end
  if resp.status == 401 or resp.status == 403 then
    return unknown_result(args.product, "auth_required", { http_status = resp.status })
  end
  if resp.status ~= 200 then
    return unknown_result(args.product, "unexpected_http_status", { http_status = resp.status })
  end

  local raw_version, signal_source, extra_state = spec.extract(resp)
  if not raw_version then
    local reason = (type(extra_state) == "table" and extra_state.err) or "missing_version"
    return unknown_result(args.product, reason)
  end

  local clean_version, class_err, class_meta = classify_version(raw_version, extra_state)
  if not clean_version then
    if class_err == "backport_risk" and type(class_meta) == "table" then
      return unknown_result(args.product, "backport_or_custom_build", {
        observed_release = class_meta.raw,
        signal_source = signal_source,
        backport_risk = true,
      })
    elseif class_err == "prerelease_version" and type(class_meta) == "table" then
      return unknown_result(args.product, "prerelease_version", {
        observed_release = class_meta.raw,
        signal_source = signal_source,
        backport_risk = false,
        prerelease = true,
      })
    end
    return unknown_result(args.product, class_err or "invalid_version", {
      signal_source = signal_source,
    })
  end

  local m_ok, batch, m_err = pcall(release.match_rules, clean_version, spec.rules, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not m_ok or type(batch) ~= "table" or m_err ~= nil
    or type(batch.release) ~= "table" or type(batch.results) ~= "table" then
    return unknown_result(args.product, "release_match_failed", {
      observed_release = clean_version,
      signal_source = signal_source,
    })
  end

  local canonical = clean_version
  if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
    canonical = batch.release.canonical
  end

  if batch.release.backport_risk == true then
    return unknown_result(args.product, "backport_or_custom_build", {
      observed_release = canonical,
      signal_source = signal_source,
      backport_risk = true,
    })
  end
  if (type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "") then
    return unknown_result(args.product, "prerelease_version", {
      observed_release = canonical,
      signal_source = signal_source,
      backport_risk = false,
      prerelease = true,
    })
  end

  local findings = {}
  local seen_cve = {}
  for _, r in ipairs(batch.results) do
    if is_rule_match(r) then
      local cve = r.id
      if type(cve) == "string" and cve ~= "" and not seen_cve[cve] then
        seen_cve[cve] = true
        local match_outcome = type(r.outcome) == "string" and r.outcome ~= "" and r.outcome or "unknown"
        local match_reason = type(r.reason) == "string" and r.reason ~= "" and r.reason or "prerequisites_unverified"
        findings[#findings + 1] = {
          id = "review-" .. string.lower(cve),
          title = string.format("%s %s falls within affected release range for %s (patch review)", spec.label, canonical, cve),
          severity = "info",
          evidence = string.format(
            "Unauthenticated %s endpoint reported release %s matching the advisory range for %s; component, configuration, and backport prerequisites remain unverified.",
            spec.label,
            canonical,
            cve
          ),
          references = spec.references[cve],
          metadata = {
            evidence_class = "affected_release",
            review = true,
            related_cve = cve,
            advisory_id = cve,
            product = args.product,
            observed_release = canonical,
            match_outcome = match_outcome,
            match_reason = match_reason,
            exploitation_verified = false,
            backport_risk = false,
          },
        }
      end
    end
  end

  if #findings > 0 then
    return {
      verdict = "unknown",
      data = {
        product = args.product,
        observed_release = canonical,
        signal_source = signal_source,
        matched_count = #findings,
        backport_risk = false,
        outcome = "matched_review",
      },
      findings = findings,
    }
  end

  if type(batch.unknown_count) == "number" and batch.unknown_count > 0 then
    return unknown_result(args.product, "inconclusive_rule_evaluation", {
      observed_release = canonical,
      signal_source = signal_source,
      backport_risk = false,
    })
  end

  return {
    verdict = "not_vulnerable",
    data = {
      product = args.product,
      observed_release = canonical,
      signal_source = signal_source,
      matched_count = 0,
      backport_risk = false,
      outcome = "not_vulnerable",
    },
  }
end

return { api_version = 1, action = action }
