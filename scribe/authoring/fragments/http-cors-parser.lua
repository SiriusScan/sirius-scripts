local function trim_ows(text)
  local start_idx = 1
  local end_idx = #text
  while start_idx <= end_idx do
    local b = text:byte(start_idx)
    if b == 32 or b == 9 then
      start_idx = start_idx + 1
    else
      break
    end
  end
  while end_idx >= start_idx do
    local b = text:byte(end_idx)
    if b == 32 or b == 9 then
      end_idx = end_idx - 1
    else
      break
    end
  end
  if start_idx > end_idx then
    return ""
  end
  return text:sub(start_idx, end_idx)
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function has_invalid_bytes(s)
  if type(s) ~= "string" or utf8.len(s) == nil then
    return true
  end
  for i = 1, #s do
    local b = s:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then
      return true
    end
  end
  return false
end

local function split_csv(s)
  local parts = {}
  local start_idx = 1
  local len = #s
  for i = 1, len do
    if s:byte(i) == 44 then -- ','
      parts[#parts + 1] = s:sub(start_idx, i - 1)
      start_idx = i + 1
    end
  end
  parts[#parts + 1] = s:sub(start_idx)
  return parts
end

local function validate_path_value(raw_path)
  if type(raw_path) ~= "string" or #raw_path == 0 or #raw_path > MAX_PATH_BYTES then
    return nil, "path must be a non-empty string of at most 1024 bytes"
  end
  if raw_path:sub(1, 1) ~= "/" or raw_path:sub(1, 2) == "//" then
    return nil, "path must be an origin-form path starting with a single '/'"
  end
  for i = 1, #raw_path do
    local b = raw_path:byte(i)
    if b <= 32 or b == 127 or b == 35 or b == 92 then
      return nil, "path contains disallowed whitespace, control, fragment, or backslash characters"
    end
  end
  return raw_path, nil
end

local function is_valid_port_str(port_str)
  if #port_str == 0 or #port_str > 5 then
    return false
  end
  if port_str:byte(1) == 48 then
    return false
  end
  if not port_str:match("^%d+$") then
    return false
  end
  local n = tonumber(port_str)
  return n ~= nil and n >= 1 and n <= 65535
end

local function is_valid_ipv4(host)
  local a, b, c, d = host:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return false
  end
  for _, oct in ipairs({ a, b, c, d }) do
    if #oct > 3 or (#oct > 1 and oct:byte(1) == 48) then
      return false
    end
    local n = tonumber(oct)
    if not n or n > 255 then
      return false
    end
  end
  return true
end

local function is_valid_hostname(host)
  local len = #host
  if len == 0 or len > 253 then
    return false
  end
  if host:byte(1) == 46 or host:byte(len) == 46 then
    return false
  end
  local all_numeric = true
  local start_idx = 1
  for i = 1, len + 1 do
    if i > len or host:byte(i) == 46 then -- '.'
      local label = host:sub(start_idx, i - 1)
      if #label == 0 or #label > 63 then
        return false
      end
      if label:byte(1) == 45 or label:byte(#label) == 45 then
        return false
      end
      if not label:match("^[A-Za-z0-9%-]+$") then
        return false
      end
      if not label:match("^%d+$") then
        all_numeric = false
      end
      start_idx = i + 1
    end
  end
  if all_numeric then
    return is_valid_ipv4(host)
  end
  return true
end

local function is_valid_serialized_origin(s)
  if #s == 0 or #s > 512 then
    return false
  end
  local scheme, authority = s:match("^([A-Za-z][A-Za-z0-9%+%-%.]*)://(.+)$")
  if not scheme or not authority then
    return false
  end
  local scheme_lower = scheme:lower()
  if scheme_lower ~= "http" and scheme_lower ~= "https" then
    return false
  end
  if authority:find("[/%?#@\\%s]") then
    return false
  end
  if authority:sub(1, 1) == "[" then
    local close = nil
    for i = 2, #authority do
      if authority:byte(i) == 93 then -- ']'
        close = i
        break
      end
    end
    if not close then
      return false
    end
    local ipv6 = authority:sub(2, close - 1)
    local rest = authority:sub(close + 1)
    if #ipv6 < 2 or not ipv6:find(":", 1, true) or not ipv6:match("^[0-9A-Fa-f:%.]+$") then
      return false
    end
    if rest == "" then
      return true
    end
    if rest:sub(1, 1) ~= ":" then
      return false
    end
    return is_valid_port_str(rest:sub(2))
  end
  local colon = nil
  for i = 1, #authority do
    if authority:byte(i) == 58 then -- ':'
      if colon ~= nil then
        return false
      end
      colon = i
    end
  end
  local host = authority
  if colon then
    host = authority:sub(1, colon - 1)
    if not is_valid_port_str(authority:sub(colon + 1)) then
      return false
    end
  end
  return is_valid_hostname(host)
end

local function is_valid_origin_atom(atom)
  return atom == "*" or atom == "null" or is_valid_serialized_origin(atom)
end

local function classify_allow_origin(resp, diagnostics, diag_seen)
  local name = "access-control-allow-origin"
  local lines = resp.header_values(name)
  if resp.header_truncated(name) then
    add_unique(diagnostics, diag_seen, "allow_origin_truncated")
    return { state = "truncated", category = "truncated", line_count = #lines, has_wildcard = false }
  end
  if #lines == 0 then
    return { state = "absent", category = "absent", line_count = 0, has_wildcard = false }
  end
  local any_invalid_bytes = false
  local any_wildcard = false
  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      any_invalid_bytes = true
    elseif trim_ows(line) == "*" then
      any_wildcard = true
    end
  end
  if any_invalid_bytes then
    add_unique(diagnostics, diag_seen, "allow_origin_invalid_bytes")
    return { state = "invalid", category = "invalid", line_count = #lines, has_wildcard = any_wildcard }
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "allow_origin_duplicate_lines")
    return { state = "duplicate", category = "duplicate_lines", line_count = #lines, has_wildcard = any_wildcard }
  end
  local val = trim_ows(lines[1])
  if val == "" then
    add_unique(diagnostics, diag_seen, "allow_origin_empty")
    return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = false }
  end
  if val == "*" then
    return { state = "wildcard", category = "wildcard", line_count = 1, has_wildcard = true }
  end
  if val == "null" then
    return { state = "valid", category = "null_origin", line_count = 1, has_wildcard = false }
  end
  if val:find(",", 1, true) then
    local parts = split_csv(val)
    local all_valid = #parts >= 2
    local folded_wildcard = false
    for _, part in ipairs(parts) do
      local atom = trim_ows(part)
      if atom == "*" then
        folded_wildcard = true
      end
      if not is_valid_origin_atom(atom) then
        all_valid = false
      end
    end
    if all_valid then
      add_unique(diagnostics, diag_seen, "allow_origin_duplicate_folded")
      return { state = "duplicate", category = "duplicate_folded", line_count = 1, has_wildcard = folded_wildcard }
    end
    add_unique(diagnostics, diag_seen, "allow_origin_invalid")
    return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = folded_wildcard }
  end
  if is_valid_serialized_origin(val) then
    return { state = "valid", category = "specific_origin", line_count = 1, has_wildcard = false }
  end
  add_unique(diagnostics, diag_seen, "allow_origin_invalid")
  return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = false }
end

local function classify_allow_credentials(resp, diagnostics, diag_seen)
  local name = "access-control-allow-credentials"
  local lines = resp.header_values(name)
  if resp.header_truncated(name) then
    add_unique(diagnostics, diag_seen, "allow_credentials_truncated")
    return { state = "truncated", category = "truncated", line_count = #lines }
  end
  if #lines == 0 then
    return { state = "absent", category = "absent", line_count = 0 }
  end
  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      add_unique(diagnostics, diag_seen, "allow_credentials_invalid_bytes")
      return { state = "invalid", category = "invalid", line_count = #lines }
    end
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "allow_credentials_duplicate_lines")
    return { state = "duplicate", category = "duplicate_lines", line_count = #lines }
  end
  local val = trim_ows(lines[1])
  if val == "true" then
    return { state = "valid", category = "true", line_count = 1 }
  end
  if val:find(",", 1, true) then
    local parts = split_csv(val)
    local all_true = #parts >= 2
    for _, part in ipairs(parts) do
      if trim_ows(part) ~= "true" then
        all_true = false
      end
    end
    if all_true then
      add_unique(diagnostics, diag_seen, "allow_credentials_duplicate_folded")
      return { state = "duplicate", category = "duplicate_folded", line_count = 1 }
    end
  end
  add_unique(diagnostics, diag_seen, "allow_credentials_invalid")
  return { state = "invalid", category = "invalid", line_count = 1 }
end
