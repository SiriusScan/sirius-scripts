-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp","udp"]}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  check = true,
  policy_id = true,
  vantage_class = true,
  require_authentication = true,
  restrict_access = true,
  path = true,
}

local valid_checks = {
  redis_info = true,
  mongo_rest = true,
  elastic_indices = true,
  couchdb_inventory = true,
  memcached_stats = true,
  memcached_udp = true,
}

local http_checks = {
  mongo_rest = true,
  elastic_indices = true,
  couchdb_inventory = true,
}

local valid_vantages = {
  internal = true,
  external = true,
  loopback = true,
}

local MAX_JSON_BYTES = 262144
local MAX_JSON_DEPTH = 20
local MAX_JSON_VALUES = 8000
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

local function valid_policy_id(value)
  return type(value) == "string"
    and #value >= 1
    and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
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

-- Bounded RFC 8259 JSON parser tracking array identity separately so empty []
-- and {} are distinguishable without mutating parsed tables.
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

local function split_lines_crlf(raw)
  local lines = {}
  local pos = 1
  local len = #raw
  while pos <= len do
    local nl = find_plain(raw, "\n", pos)
    if not nl then
      lines[#lines + 1] = raw:sub(pos)
      break
    end
    local line = raw:sub(pos, nl - 1)
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    lines[#lines + 1] = line
    pos = nl + 1
  end
  return lines
end

local function check_redis_info(target, args)
  if target.protocol ~= "tcp" or args.require_authentication ~= true then
    return {}
  end

  local ok, resp = pcall(sirius.call, "tcp.exchange", {
    { "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n", "\r\n" },
    { "*1\r\n$4\r\nQUIT\r\n", -1 },
  })
  if not ok or type(resp) ~= "table" or type(resp.replies) ~= "table" or #resp.replies < 1 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local r1 = resp.replies[1]
  if type(r1) ~= "table" or type(r1.data) ~= "string" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if r1.data:match("^%-NOAUTH") or r1.data:match("^%-ERR") then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local len_s = r1.data:match("^%$(%d+)\r\n$")
  local bulk_len = tonumber(len_s)
  if not bulk_len or bulk_len < 1 or bulk_len > 65534 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local r2 = resp.replies[2]
  if type(r2) ~= "table" or r2.truncated == true or type(r2.data) ~= "string" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if #r2.data < bulk_len + 2 or r2.data:sub(bulk_len + 1, bulk_len + 2) ~= "\r\n" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local body = r2.data:sub(1, bulk_len)
  local lines = split_lines_crlf(body)
  local has_server_hdr = false
  local has_version = false
  local secondary = 0
  local kv_count = 0
  local secondary_keys = {
    redis_mode = true,
    os = true,
    tcp_port = true,
    uptime_in_seconds = true,
    process_id = true,
  }

  for _, line in ipairs(lines) do
    if line == "# Server" then
      has_server_hdr = true
    elseif line ~= "" and line:sub(1, 1) ~= "#" then
      local k, v = line:match("^([A-Za-z0-9_.-]+):(.*)$")
      if k and v ~= nil then
        kv_count = kv_count + 1
        if k == "redis_version" and v ~= "" then
          has_version = true
        elseif secondary_keys[k] and v ~= "" then
          secondary = secondary + 1
        end
      end
    end
  end

  if not (has_server_hdr and has_version and secondary >= 2 and kv_count >= 4) then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local metadata = {
    service = "redis",
    resource_class = "server_info",
    schema_match = true,
    credential_supplied = false,
    item_count = kv_count,
    observation_complete = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "redis-info",
      title = "Redis server INFO metadata accessible without authentication",
      severity = "high",
      evidence = "An unauthenticated RESP INFO server command returned a complete Redis # Server metadata section; field values and paths were omitted.",
      metadata = metadata,
      references = {
        "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
        "https://www.tenable.com/plugins/nessus/100634",
      },
    }},
  }
end

local function check_mongo_rest(target, args)
  if target.protocol ~= "tcp" or args.require_authentication ~= true then
    return {}
  end

  local req_path = args.path or "/listDatabases"
  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok or type(resp) ~= "table" or resp.truncated == true or resp.status ~= 200 or type(resp.body) ~= "string" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if find_plain(resp.body, "REST is not enabled", 1) then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  local mt = media_type(resp.headers)
  if mt == "text/html" or mt == "application/xhtml+xml" then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) or root.ok ~= 1 or not is_array(root.databases, arrays) or #root.databases < 1 then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  for _, entry in ipairs(root.databases) do
    if not is_object(entry, arrays)
      or type(entry.name) ~= "string"
      or entry.name == ""
      or (type(entry.sizeOnDisk) ~= "number" and type(entry.empty) ~= "boolean") then
      return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
    end
  end

  local metadata = {
    service = "mongodb",
    resource_class = "database_inventory",
    schema_match = true,
    credential_supplied = false,
    item_count = #root.databases,
    observation_complete = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "mongo-rest",
      title = "Legacy MongoDB REST interface exposes database metadata without authentication",
      severity = "medium",
      evidence = "An unauthenticated MongoDB REST response returned a valid database-list schema; database names and collection contents were omitted.",
      metadata = metadata,
      references = {
        "https://www.tenable.com/plugins/nessus/81778",
      },
    }},
  }
end

local VALID_ES_HEALTH = { green = true, yellow = true, red = true }
local VALID_ES_STATUS = { open = true, close = true }

local function check_elastic_indices(target, args)
  if target.protocol ~= "tcp"
    or args.require_authentication ~= true
    or not valid_policy_id(args.policy_id)
    or not valid_vantages[args.vantage_class] then
    return {}
  end

  local base_path = args.path or "/_cat/indices"
  local ok, resp = pcall(sirius.call, "http.get", base_path .. "?format=json")
  if not ok or type(resp) ~= "table" or resp.truncated == true or resp.status ~= 200 or type(resp.body) ~= "string" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  local mt = media_type(resp.headers)
  if mt ~= "application/json" then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  local es_product = header_first(resp.headers, "x-elastic-product")
  if es_product ~= nil and es_product ~= "Elasticsearch" then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local root, arrays = parse_json(resp.body)
  if not is_array(root, arrays) or #root < 1 then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  for _, row in ipairs(root) do
    if not is_object(row, arrays)
      or type(row.index) ~= "string" or row.index == ""
      or type(row.uuid) ~= "string" or row.uuid == ""
      or not VALID_ES_HEALTH[row.health]
      or not VALID_ES_STATUS[row.status]
      or (type(row.pri) ~= "string" and type(row.pri) ~= "number")
      or (type(row.rep) ~= "string" and type(row.rep) ~= "number") then
      return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
    end
  end

  local metadata = {
    service = "elasticsearch",
    resource_class = "index_inventory",
    schema_match = true,
    credential_supplied = false,
    item_count = #root,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "elastic-indices",
      title = "Elasticsearch index inventory readable without credentials",
      severity = "medium",
      evidence = "An unauthenticated Elasticsearch _cat/indices JSON response exposed index inventory records under an authentication policy; index names and UUIDs were omitted.",
      metadata = metadata,
      references = {
        "https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html",
      },
    }},
  }
end

local function check_couchdb_inventory(target, args)
  if target.protocol ~= "tcp"
    or args.require_authentication ~= true
    or not valid_policy_id(args.policy_id)
    or not valid_vantages[args.vantage_class] then
    return {}
  end

  local req_path = args.path or "/_all_dbs"
  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok or type(resp) ~= "table" or resp.truncated == true or resp.status ~= 200 or type(resp.body) ~= "string" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  local mt = media_type(resp.headers)
  if mt ~= "application/json" then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local server_hdr = header_first(resp.headers, "server")
  local couch_req_id = header_first(resp.headers, "x-couch-request-id")
  local attributed = (server_hdr and find_plain(server_hdr:lower(), "couchdb", 1) ~= nil)
    or (couch_req_id ~= nil and couch_req_id ~= "")
  if not attributed then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local root, arrays = parse_json(resp.body)
  if not is_array(root, arrays) or #root < 1 then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  for _, name in ipairs(root) do
    if type(name) ~= "string" or name == "" then
      return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
    end
  end

  local metadata = {
    service = "couchdb",
    resource_class = "database_inventory",
    schema_match = true,
    credential_supplied = false,
    item_count = #root,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "couchdb-inventory",
      title = "CouchDB database inventory readable without credentials",
      severity = "medium",
      evidence = "An attributed unauthenticated CouchDB _all_dbs response returned a database-name array under a policy restricting anonymous database listing; database names were omitted.",
      metadata = metadata,
      references = {
        "https://docs.couchdb.org/en/stable/config/auth.html",
      },
    }},
  }
end

local MEMCACHED_CORE_KEYS = {
  pid = true,
  uptime = true,
  version = true,
  curr_items = true,
  total_items = true,
  curr_connections = true,
  cmd_get = true,
  cmd_set = true,
  bytes = true,
}

local function check_memcached_stats(target, args)
  if target.protocol ~= "tcp"
    or target.tls ~= false
    or args.restrict_access ~= true
    or not valid_policy_id(args.policy_id)
    or not valid_vantages[args.vantage_class] then
    return {}
  end

  local ok, resp = pcall(sirius.call, "tcp.exchange", {
    { "stats\r\n", "END\r\n" },
    { "quit\r\n", 0 },
  })
  if not ok or type(resp) ~= "table" or type(resp.replies) ~= "table" or #resp.replies < 1 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local r1 = resp.replies[1]
  if type(r1) ~= "table" or r1.truncated == true or type(r1.data) ~= "string" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if r1.data:sub(-5) ~= "END\r\n" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local body = r1.data:sub(1, -6)
  if body == "" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  local lines = split_lines_crlf(body)
  local count = 0
  local seen_core = {}
  local core_hits = 0

  for _, line in ipairs(lines) do
    local k, v = line:match("^STAT ([%w_%-]+) ([^\r\n]+)$")
    if not k or v == "" then
      return { verdict = "unknown", data = { outcome = "inconclusive" } }
    end
    count = count + 1
    if MEMCACHED_CORE_KEYS[k] and not seen_core[k] then
      seen_core[k] = true
      core_hits = core_hits + 1
    end
  end

  if core_hits < 4 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local metadata = {
    service = "memcached",
    resource_class = "server_stats",
    schema_match = true,
    credential_supplied = false,
    item_count = count,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "memcached-stats",
      title = "Memcached statistics accessible outside trusted clients",
      severity = "medium",
      evidence = "A cleartext TCP Memcached stats command returned a complete END-terminated counter table from a restricted vantage; counter values were omitted.",
      metadata = metadata,
      references = {
        "https://docs.memcached.org/serverguide/configuring/",
      },
    }},
  }
end

local function check_memcached_udp(target, args)
  if target.protocol ~= "udp"
    or target.tls ~= false
    or args.restrict_access ~= true
    or not valid_policy_id(args.policy_id)
    or not valid_vantages[args.vantage_class] then
    return {}
  end

  local probe = "\x00\x2a\x00\x00\x00\x01\x00\x00version\r\n"
  local ok, resp = pcall(sirius.call, "udp.exchange", probe, 512)
  if not ok or type(resp) ~= "table" or type(resp.data) ~= "string" or #resp.data < 18 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local b1, b2, b3, b4, b5, b6, b7, b8 = resp.data:byte(1, 8)
  if b1 ~= 0x00 or b2 ~= 0x2a or b3 ~= 0x00 or b4 ~= 0x00
    or b5 ~= 0x00 or b6 < 1 or b7 ~= 0x00 or b8 ~= 0x00 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local payload = resp.data:sub(9)
  if not payload:match("^VERSION [%w%.%-_]+\r\n$") then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local metadata = {
    service = "memcached",
    resource_class = "udp_transport",
    schema_match = true,
    credential_supplied = false,
    item_count = 1,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "memcached-udp",
      title = "Memcached UDP transport exposed outside trusted scope",
      severity = "high",
      evidence = "A UDP Memcached version probe with matching 8-byte frame request ID returned a valid VERSION reply under a policy restricting UDP or external access.",
      metadata = metadata,
      references = {
        "https://docs.memcached.org/serverguide/configuring/",
      },
    }},
  }
end

local function action(target, args)
  if type(args) ~= "table" then return {} end
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if (target.protocol ~= "tcp" and target.protocol ~= "udp")
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or target.port ~= args.endpoint_port
    or not valid_checks[args.check] then
    return {}
  end

  if args.policy_id ~= nil and not valid_policy_id(args.policy_id) then
    return {}
  end
  if args.vantage_class ~= nil and not valid_vantages[args.vantage_class] then
    return {}
  end
  if args.require_authentication ~= nil and type(args.require_authentication) ~= "boolean" then
    return {}
  end
  if args.restrict_access ~= nil and type(args.restrict_access) ~= "boolean" then
    return {}
  end
  if args.path ~= nil then
    if not http_checks[args.check] or not valid_path(args.path) then
      return {}
    end
  end

  if args.check == "redis_info" then
    return check_redis_info(target, args)
  elseif args.check == "mongo_rest" then
    return check_mongo_rest(target, args)
  elseif args.check == "elastic_indices" then
    return check_elastic_indices(target, args)
  elseif args.check == "couchdb_inventory" then
    return check_couchdb_inventory(target, args)
  elseif args.check == "memcached_stats" then
    return check_memcached_stats(target, args)
  end
  return check_memcached_udp(target, args)
end

return { api_version = 1, action = action }
