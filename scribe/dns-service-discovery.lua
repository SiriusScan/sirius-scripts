-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

-- Directed unicast DNS-SD enumeration observation. Sends one 46-byte PTR
-- query for _services._dns-sd._udp.local and reports only the count and
-- sorted validated service-type tokens from PTR answers. Instance names,
-- SRV, A/AAAA and TXT data are never emitted. Verdict unknown, no findings.

local QUERY_HEX = "000101000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001"
local QNAME = "_services._dns-sd._udp.local"
local REPLY_LIMIT = 4096

local reasons = {
  invalid_args = "The DNS service discovery observation accepts no arguments.",
  tls_forbidden = "The DNS service discovery observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a UDP endpoint.",
  unicast_ip_required = "The DNS service discovery observation requires a fixed eligible unicast IP.",
  transport_error = "The DNS service discovery exchange did not receive a reply.",
  invalid_response = "The DNS reply was malformed or failed strict validation.",
  response_incomplete = "The DNS reply was truncated.",
  no_ptr_answers = "The DNS reply contained no PTR answers for the DNS-SD enumeration name.",
  observed = "Observed DNS service discovery PTR answers.",
}

local function assessment(code, observations)
  local observed = observations ~= nil
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = observed and "observed" or "inconclusive",
        confidence = observed and "high" or "none",
        summary = reasons[code],
        observations = observations,
      },
      reason = { status = "unknown", code = code, detail = reasons[code] },
    },
  }
end

local function ipv4_octets(address)
  local parts = { address:match("^([0-9]+)%.([0-9]+)%.([0-9]+)%.([0-9]+)$") }
  if #parts ~= 4 then return nil end
  for i, octet in ipairs(parts) do
    if #octet > 3 or (#octet > 1 and octet:sub(1, 1) == "0") then return nil end
    parts[i] = tonumber(octet)
    if parts[i] > 255 then return nil end
  end
  return parts
end

local function unicast_v4(first) return first ~= 0 and first < 224 end

local function ipv6_groups(half)
  local groups = {}
  if half == "" then return groups end
  if half:sub(1, 1) == ":" or half:sub(-1) == ":" then return nil end
  for group in half:gmatch("[^:]+") do
    if not group:match("^[0-9a-f]+$") or #group > 4 then return nil end
    groups[#groups + 1] = tonumber(group, 16)
  end
  return groups
end

local function parse_ipv6(address)
  address = address:lower()
  if not address:match("^[0-9a-f:.]+$") then return nil end
  local head, dotted = address:match("^(.*:)([0-9.]+)$")
  if dotted and dotted:find(".", 1, true) then
    local v4 = ipv4_octets(dotted)
    if not v4 then return nil end
    address = head .. string.format("%x:%x", v4[1] * 256 + v4[2], v4[3] * 256 + v4[4])
  elseif address:find(".", 1, true) then
    return nil
  end
  local compressed = address:find("::", 1, true)
  if compressed and address:find("::", compressed + 1, true) then return nil end
  local left = ipv6_groups(compressed and address:sub(1, compressed - 1) or address)
  local right = ipv6_groups(compressed and address:sub(compressed + 2) or "")
  if not left or not right then return nil end
  local count = #left + #right
  if (compressed and count > 7) or (not compressed and count ~= 8) then return nil end
  local groups = {}
  for _, g in ipairs(left) do groups[#groups + 1] = g end
  for _ = 1, 8 - count do groups[#groups + 1] = 0 end
  for _, g in ipairs(right) do groups[#groups + 1] = g end
  return groups
end

local function unicast_v6(groups)
  if groups[1] >= 0xff00 then return false end
  for i = 1, 5 do if groups[i] ~= 0 then return true end end
  if groups[6] == 0xffff then return unicast_v4(groups[7] >> 8) end
  if groups[6] ~= 0 then return true end
  return groups[7] == 0 and groups[8] == 1
end

local function unicast_address(target)
  local address = target.ip ~= nil and target.ip ~= "" and target.ip or target.host
  if type(address) ~= "string" then return false end
  local v4 = ipv4_octets(address)
  if v4 then return unicast_v4(v4[1]) end
  local v6 = parse_ipv6(address)
  return v6 ~= nil and unicast_v6(v6)
end

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then return nil end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

local function u16(data, pos) return string.unpack(">I2", data, pos) end
local function u32(data, pos) return string.unpack(">I4", data, pos) end

-- Strict name parser: returns lowercased dotted name and next offset, or nil.
local function parse_name(data, offset)
  if offset < 1 or offset > #data then return nil end
  local labels, visited, next_pos, cur, total = {}, {}, nil, offset, 0
  while true do
    if cur < 1 or cur > #data or visited[cur] then return nil end
    visited[cur] = true
    local len = data:byte(cur)
    if len == 0 then
      if not next_pos then next_pos = cur + 1 end
      break
    elseif len >= 0xc0 then
      if cur + 1 > #data then return nil end
      local ptr = (len - 0xc0) * 256 + data:byte(cur + 1) + 1
      if ptr < 1 or ptr > #data then return nil end
      if not next_pos then next_pos = cur + 2 end
      cur = ptr
    elseif len >= 0x40 then
      return nil
    else
      if cur + len > #data then return nil end
      total = total + len + 1
      if total + 1 > 255 then return nil end
      labels[#labels + 1] = data:sub(cur + 1, cur + len)
      cur = cur + 1 + len
    end
  end
  return table.concat(labels, "."):lower(), next_pos
end

local function parse_response(data)
  if #data < 12 then return "invalid_response" end
  if u16(data, 1) ~= 1 then return "invalid_response" end
  local flags = u16(data, 3)
  if (flags & 0x8000) == 0 then return "invalid_response" end
  if (flags & 0x0200) ~= 0 then return "response_incomplete" end
  if (flags & 0x000f) ~= 0 then return "invalid_response" end
  local qd, an, ns, ar = u16(data, 5), u16(data, 7), u16(data, 9), u16(data, 11)
  if qd > 1 then return "invalid_response" end
  local pos = 13
  if qd == 1 then
    local qname
    qname, pos = parse_name(data, pos)
    if not qname or qname ~= QNAME or pos + 3 > #data then return "invalid_response" end
    if u16(data, pos) ~= 12 or u16(data, pos + 2) ~= 1 then return "invalid_response" end
    pos = pos + 4
  end
  local seen, list = {}, {}
  local total_rr = an + ns + ar
  for section = 1, 3 do
    local count = (section == 1 and an) or (section == 2 and ns) or ar
    for _ = 1, count do
      local owner
      owner, pos = parse_name(data, pos)
      if not owner or pos + 9 > #data then return "invalid_response" end
      local rtype, rclass = u16(data, pos), u16(data, pos + 2)
      local rdlen = u16(data, pos + 8)
      local rdata = pos + 10
      local rdend = rdata + rdlen - 1
      if rdend > #data then return "invalid_response" end
      if section == 1 and rtype == 12 and (rclass & 0x7fff) == 1 and owner == QNAME then
        if rdlen < 1 then return "invalid_response" end
        local target, npos = parse_name(data, rdata)
        if not target or npos ~= rdend + 1 then return "invalid_response" end
        local token = target
        if token:sub(-6) == ".local" then token = token:sub(1, -7) end
        if #token <= 32 and (token:match("^_[a-z0-9][a-z0-9%-]*%._tcp$") or token:match("^_[a-z0-9][a-z0-9%-]*%._udp$")) and not seen[token] then
          seen[token] = true
          list[#list + 1] = token
        end
      end
      pos = rdend + 1
    end
  end
  if pos ~= #data + 1 then return "invalid_response" end
  if #list == 0 then return "no_ptr_answers" end
  table.sort(list)
  local capped = {}
  for i = 1, math.min(#list, 64) do capped[i] = list[i] end
  return "observed", { service_type_count = #list, service_types = capped }
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "udp" then return assessment("endpoint_mismatch") end
  if not unicast_address(target) then return assessment("unicast_ip_required") end
  local ok, res = pcall(sirius.call, "udp.exchange", QUERY_HEX, REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" then return assessment("transport_error") end
  if res.truncated == true then return assessment("response_incomplete") end
  local data = decode_hex(res.data_hex)
  if data == nil then return assessment("invalid_response") end
  if #data == 0 then return assessment("transport_error") end
  local code, observations = parse_response(data)
  return assessment(code, observations)
end

return { api_version = 1, action = action }
