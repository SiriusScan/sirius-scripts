-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

local SERVICE = "ms-sql-m"
local PRODUCT = "Microsoft SQL Server Browser"

local function unicast_ipv4(address, prefix_length)
  local a, b, c, d = address:match("^([0-9]+)%.([0-9]+)%.([0-9]+)%.([0-9]+)$")
  if not a then return false end
  for _, octet in ipairs({ a, b, c, d }) do
    if #octet > 3 or (#octet > 1 and octet:sub(1, 1) == "0") or tonumber(octet) > 255 then
      return false
    end
  end
  if tonumber(a) == 0 or tonumber(a) >= 224 then return false end
  -- /30 is the longest IPv4 subnet with a directed broadcast. In the
  -- absence of a prefix, any address ending in two 1 bits is ambiguous.
  if prefix_length == nil then return tonumber(d) % 4 ~= 3 end
  if prefix_length >= 31 then return true end
  local ip = ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
  local subnet_size = 2 ^ (32 - prefix_length)
  local host_number = ip % subnet_size
  return host_number ~= 0 and host_number ~= subnet_size - 1
end

local function ipv6_groups(half)
  local groups = {}
  if half == "" then return groups end
  if not half:match("^[0-9a-f:]+$") or half:sub(1, 1) == ":" or half:sub(-1) == ":" then
    return nil
  end
  for group in half:gmatch("[^:]+") do
    if #group > 4 then return nil end
    groups[#groups + 1] = tonumber(group, 16)
  end
  return groups
end

local function unicast_ipv6(address)
  address = address:lower()
  local compressed = address:find("::", 1, true)
  local left = ipv6_groups(compressed and address:sub(1, compressed - 1) or address)
  local right = ipv6_groups(compressed and address:sub(compressed + 2) or "")
  if not left or not right or (compressed and address:find("::", compressed + 2, true)) then
    return false
  end
  local count = #left + #right
  if (compressed and count >= 8) or (not compressed and count ~= 8) then return false end

  -- Allow native global and unique-local unicast, and loopback.
  local first = left[1] or 0
  if (first >= 0x2000 and first <= 0x3fff) or (first >= 0xfc00 and first <= 0xfdff) then
    return true
  end
  local last = compressed and right[#right] or (not compressed and left[8])
  if last ~= 1 then return false end
  for i = 1, #left do
    if left[i] ~= (i == 8 and 1 or 0) then return false end
  end
  for i = 1, #right - 1 do
    if right[i] ~= 0 then return false end
  end
  return true
end

local function guard(target, args)
  -- udpcap uses IP when pinned and otherwise connects to Host.
  local address = target.ip ~= nil and target.ip ~= "" and target.ip or target.host
  if unicast_ipv4(address, args.ipv4_prefix_length) or unicast_ipv6(address) then
    return true
  end
  return false, "unicast_ip_required", "SQL Browser requires a fixed eligible unicast IP."
end

local function declared_version(frame)
  if #frame < 3 or frame:byte(1) ~= 0x05 then return nil end
  local low, high = frame:byte(2, 3)
  local payload = frame:sub(4)
  if #payload ~= low + 256 * high or #payload > 1024 or payload:sub(-2) ~= ";;"
      or payload:find("[^ -~]") then
    return nil
  end

  local fields = {}
  for field in payload:sub(1, -2):gmatch("([^;]*);") do
    if field == "" then return nil end
    fields[#fields + 1] = field
  end
  if #fields ~= 8 and #fields ~= 10 and #fields ~= 12 then return nil end
  local clustered = fields[6]:lower()
  if fields[1]:lower() ~= "servername" or #fields[2] > 255 or not fields[2]:find("[^ ]")
      or fields[3]:lower() ~= "instancename" or fields[4]:upper() ~= "MSSQLSERVER"
      or fields[5]:lower() ~= "isclustered" or (clustered ~= "yes" and clustered ~= "no")
      or fields[7]:lower() ~= "version" then
    return nil
  end

  local version = fields[8]
  if #version > 16 or not (version:match("^[0-9]+%.[0-9]+%.[0-9]+$")
      or version:match("^[0-9]+%.[0-9]+%.[0-9]+%.[0-9]+$")) then
    return nil
  end

  -- Section 2.2.5 permits optional transport keys in any order, once each.
  local seen = {}
  for i = 9, #fields, 2 do
    local key, value = fields[i]:lower(), fields[i + 1]
    if seen[key] then return nil end
    seen[key] = true
    if key == "tcp" then
      local port = value:match("^[0-9]+$") and tonumber(value)
      if not port or port < 1 or port > 65535 then return nil end
    elseif key == "np" then
      local name = value:lower():match([[^\\[^\]+\pipe\(.+)$]])
      if not name or name:sub(1, 1) == "\\" or name:sub(-1) == "\\" or name:find("\\\\", 1, true) then
        return nil
      end
    else
      return nil
    end
  end
  return version
end

local REASONS = {
  observed = "SQL Browser declared a version for the default instance MSSQLSERVER.",
  transport_error = "The SQL Browser exchange failed or its reply could not be delivered.",
  request_budget_exceeded = "The SQL Browser exchange exceeded the request budget.",
  invalid_response = "The reply did not contain a supported single default-instance record.",
}

local function observe(ctx)
  local reply = ctx.sql_browser_default_instance()
  local version = reply.ok and declared_version(reply.data)
  local reason = version and "observed" or reply.error_code or "invalid_response"
  return {
    assessment = {
      verdict = "unknown",
      outcome = version and "observed" or "inconclusive",
      confidence = version and "high" or "none",
      summary = REASONS[reason],
      observations = version and { browser_declared_default_instance_version = version } or nil,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "ms-sql-info",
  name = "SQL Browser Default Instance Version",
  transport = "udp",
  tls_policy = "forbidden",
  capabilities = { "udp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { SERVICE },
    products = { PRODUCT },
    advisory_ports = { 1434 },
  },
  limits = { max_requests = 1, max_read_bytes = 1027 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" and key ~= "ipv4_prefix_length" then
        return false, "Unsupported argument for the SQL Browser observation."
      end
    end
    local prefix = args.ipv4_prefix_length
    if prefix ~= nil and (type(prefix) ~= "number" or prefix % 1 ~= 0 or prefix < 0 or prefix > 32) then
      return false, "ipv4_prefix_length must be an integer from 0 to 32."
    end
    return true
  end,
  guard = guard,
  observe = observe,
}
