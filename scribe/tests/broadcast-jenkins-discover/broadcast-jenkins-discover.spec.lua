-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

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
  if not left or not right or (compressed and address:find("::", compressed + 2)) then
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
  return false, "unicast_ip_required", "Jenkins discovery requires a fixed eligible unicast IP."
end

local SPACE = "[ \t\r\n]"
local MAX_DEPTH = 16
local MAX_ELEMENTS = 128
local ENTITIES = { amp = true, lt = true, gt = true, apos = true, quot = true }
local PRERELEASES = { "alpha", "beta", "rc" }

local function xml_char(code)
  return code == 9 or code == 10 or code == 13
    or (code >= 0x20 and code <= 0xd7ff)
    or (code >= 0xe000 and code <= 0xfffd)
    or (code >= 0x10000 and code <= 0x10ffff)
end

-- Use pattern searches for positional single-byte finds in the Scribe runtime.
local function valid_references(text)
  local amp = text:find("&", 1, true)
  while amp do
    local stop = text:find(";", amp + 1)
    if not stop then return false end
    local ref = text:sub(amp + 1, stop - 1)
    if not ENTITIES[ref] then
      local hex = ref:match("^#x([0-9a-fA-F]+)$")
      local digits = hex or ref:match("^#([0-9]+)$")
      if not digits then return false end
      local first_nonzero = digits:find("[^0]")
      if not first_nonzero then return false end
      digits = digits:sub(first_nonzero)
      if #digits > 7 then return false end
      local code = tonumber(digits, hex and 16 or 10)
      if not code or not xml_char(code) then return false end
    end
    amp = text:find("&", stop + 1)
  end
  return true
end

-- XML 1.0 NameStartChar and the extra characters allowed in NameChar.
local function name_start(code)
  return code == 58 or code == 95
    or (code >= 65 and code <= 90) or (code >= 97 and code <= 122)
    or (code >= 0xc0 and code <= 0xd6) or (code >= 0xd8 and code <= 0xf6)
    or (code >= 0xf8 and code <= 0x2ff) or (code >= 0x370 and code <= 0x37d)
    or (code >= 0x37f and code <= 0x1fff) or (code >= 0x200c and code <= 0x200d)
    or (code >= 0x2070 and code <= 0x218f) or (code >= 0x2c00 and code <= 0x2fef)
    or (code >= 0x3001 and code <= 0xd7ff) or (code >= 0xf900 and code <= 0xfdcf)
    or (code >= 0xfdf0 and code <= 0xfffd) or (code >= 0x10000 and code <= 0xeffff)
end

local function read_name(xml, pos)
  local name, after = xml:match("^([^ \t\r\n/<>=]+)()", pos)
  if not name then return nil end
  for offset, code in utf8.codes(name) do
    if not name_start(code) and (offset == 1 or not (
      code == 45 or code == 46 or code == 0xb7 or (code >= 48 and code <= 57)
      or (code >= 0x300 and code <= 0x36f) or (code >= 0x203f and code <= 0x2040)
    )) then
      return nil
    end
  end
  return name, after
end

local function opening_tag(xml, pos)
  local name, after = read_name(xml, pos + 1)
  if not name then return nil end
  local attributes = {}
  while true do
    local next_token = xml:match("^" .. SPACE .. "*()", after)
    if xml:sub(next_token, next_token) == ">" then
      return name, next_token + 1, false, next(attributes) == nil
    end
    if xml:sub(next_token, next_token + 1) == "/>" then
      return name, next_token + 2, true
    end
    if next_token == after then return nil end
    local key, after_key = read_name(xml, next_token)
    if not key or attributes[key] then return nil end
    local quote_pos = xml:match("^" .. SPACE .. "*=" .. SPACE .. "*()", after_key)
    if not quote_pos then return nil end
    local quote = xml:sub(quote_pos, quote_pos)
    if quote ~= '"' and quote ~= "'" then return nil end
    local stop = xml:find(quote, quote_pos + 1)
    if not stop then return nil end
    local value = xml:sub(quote_pos + 1, stop - 1)
    if value:find("<", 1, true) or not valid_references(value) then return nil end
    attributes[key] = true
    after = stop + 1
  end
end

local function valid_version(version)
  if not version or #version > 64 then return false end
  local release, suffix = version:match("^([0-9.]+)(.*)$")
  if not release or not (release:match("^[0-9]+%.[0-9]+$")
      or release:match("^[0-9]+%.[0-9]+%.[0-9]+$")) then
    return false
  end
  if suffix == "" or suffix == "-SNAPSHOT" then return true end
  for _, label in ipairs(PRERELEASES) do
    if suffix == "-" .. label or suffix:match("^%-" .. label .. "%-?[0-9]+$") then
      return true
    end
  end
  return false
end

local function discovery_fields(xml)
  if #xml == 0 or #xml > 4096 or not utf8.len(xml) or xml:sub(1, 8) ~= "<hudson>" then
    return nil
  end
  local lower = xml:lower()
  if lower:find("<html", 1, true) or lower:find("<!doctype", 1, true) then return nil end
  for _, code in utf8.codes(xml) do
    if not xml_char(code) then return nil end
  end

  local fields = {
    version = { count = 0 },
    ["slave-port"] = { count = 0 },
  }
  local stack = { { name = "hudson" } }
  local pos, elements = 9, 1
  while #stack > 0 do
    local tag = xml:find("<", pos)
    if not tag then return nil end
    local text = xml:sub(pos, tag - 1)
    if text:find("]]>", 1, true) or not valid_references(text) then return nil end

    local top = stack[#stack]
    if xml:sub(tag, tag + 1) == "</" then
      local name, after = read_name(xml, tag + 2)
      if name ~= top.name then return nil end
      pos = xml:match("^" .. SPACE .. "*>()", after)
      if not pos then return nil end
      if #stack == 1 and xml:sub(tag, pos - 1) ~= "</hudson>" then return nil end
      if top.field and top.plain then top.field.value = text end
      stack[#stack] = nil
    else
      elements = elements + 1
      if #stack >= MAX_DEPTH or elements > MAX_ELEMENTS then return nil end
      local name, after, empty, plain = opening_tag(xml, tag)
      if not name then return nil end
      local field = #stack == 1 and fields[name]
      if field then field.count = field.count + 1 end
      top.plain = false
      if not empty then stack[#stack + 1] = { name = name, field = field, plain = plain } end
      pos = after
    end
  end
  if not xml:match("^" .. SPACE .. "*$", pos) then return nil end

  local version = fields.version.value
  if fields.version.count ~= 1 or not valid_version(version) then return nil end
  local agent = fields["slave-port"]
  local port
  if agent.count == 1 and agent.value and #agent.value <= 5 and agent.value:match("^[0-9]+$") then
    port = tonumber(agent.value)
    if port < 1 or port > 65535 then port = nil end
  end
  return { version = version, agent_port = port }
end

local REASONS = {
  observed = "Jenkins discovery declared legacy instance metadata.",
  transport_error = "The Jenkins discovery exchange failed or its reply could not be delivered.",
  response_incomplete = "The Jenkins discovery reply exceeded the response boundary.",
  request_budget_exceeded = "The Jenkins discovery exchange exceeded the request budget.",
  invalid_response = "The reply did not contain a supported Jenkins discovery document.",
}

local function observe(ctx)
  local reply = ctx.jenkins_udp_discovery()
  local observations = reply.ok and discovery_fields(reply.data) or nil
  local reason = observations and "observed" or reply.error_code or "invalid_response"
  return {
    assessment = {
      verdict = "unknown",
      outcome = observations and "observed" or "inconclusive",
      confidence = observations and "high" or "none",
      summary = REASONS[reason],
      observations = observations,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "broadcast-jenkins-discover",
  name = "Legacy Jenkins UDP Discovery Metadata",
  transport = "udp",
  tls_policy = "forbidden",
  capabilities = { "udp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "jenkins", "hudson" },
    products = { "Jenkins", "Hudson" },
    advisory_ports = { 33848 },
  },
  limits = { max_requests = 1, max_read_bytes = 4096 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" and key ~= "ipv4_prefix_length" then
        return false, "Unsupported argument for the Jenkins discovery observation."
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
