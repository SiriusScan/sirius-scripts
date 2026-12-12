-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

-- Sends one 50-byte NBSTAT wildcard query to one unicast UDP endpoint and
-- counts the registered names in the reply. It omits every NetBIOS name,
-- suffix, MAC address, and the raw statistics block. The verdict is unknown
-- and no findings are emitted.

local QUERY_HEX = "1337000000010000000000002041414141414141414141414141414141414141414141414141414141414141410000210001"
local REPLY_LIMIT = 2048
local ENCODED_WILDCARD = string.rep("A", 32)

local reasons = {
  invalid_args = "The NBSTAT observation accepts no arguments.",
  tls_forbidden = "The NBSTAT observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a UDP endpoint.",
  unicast_ip_required = "The NBSTAT observation requires a fixed eligible unicast IP.",
  transport_error = "The NBSTAT request could not run.",
  invalid_response = "The reply was not a valid NBSTAT response.",
  response_incomplete = "The NBSTAT reply was truncated or incomplete.",
  observed = "Counted the registered names in the NBSTAT reply.",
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

-- Rejects 0.0.0.0/8, 224.0.0.0/4, and 240.0.0.0/4. Loopback 127.0.0.0/8 is allowed.
local function unicast_v4(first)
  return first ~= 0 and first < 224
end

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
  for i = 1, 5 do
    if groups[i] ~= 0 then return true end
  end
  if groups[6] == 0xffff then
    return unicast_v4(groups[7] >> 8)
  end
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

-- Returns binary reply, or nil plus a reason code.
local function exchange(req_hex)
  local ok, res = pcall(sirius.call, "udp.exchange", req_hex, REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" then return nil, "transport_error" end
  if res.truncated == true then return nil, "response_incomplete" end
  local resp = decode_hex(res.data_hex)
  if resp == nil then return nil, "invalid_response" end
  if #resp == 0 then return nil, "transport_error" end
  return resp
end

-- Returns registered name count, or nil plus a reason code.
local function parse_nbstat(resp)
  if #resp < 55 then return nil, "response_incomplete" end
  local trn, flags, _, ancount = string.unpack(">I2I2I2I2", resp, 1)
  if trn ~= 0x1337 then return nil, "invalid_response" end
  if flags & 0x8000 == 0 then return nil, "invalid_response" end
  if flags & 0x0200 ~= 0 then return nil, "response_incomplete" end
  if flags & 0x000f ~= 0 then return nil, "invalid_response" end
  if ancount ~= 1 then return nil, "invalid_response" end
  -- Echoed encoded wildcard name at bytes 13..46: 0x20, 32 'A's, 0x00.
  if resp:byte(13) ~= 0x20 or resp:sub(14, 45) ~= ENCODED_WILDCARD or resp:byte(46) ~= 0x00 then
    return nil, "invalid_response"
  end
  if #resp < 56 then return nil, "response_incomplete" end
  local rtype, rclass = string.unpack(">I2I2", resp, 47)
  if rtype ~= 0x0021 or rclass ~= 1 then return nil, "invalid_response" end
  local rdlength = string.unpack(">I2", resp, 55)
  if #resp < 57 then return nil, "response_incomplete" end
  local name_count = resp:byte(57)
  if rdlength < 1 + 18 * name_count then return nil, "invalid_response" end
  if 56 + rdlength > #resp then return nil, "response_incomplete" end
  return name_count
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "udp" then return assessment("endpoint_mismatch") end
  if not unicast_address(target) then return assessment("unicast_ip_required") end

  local resp, err = exchange(QUERY_HEX)
  if not resp then return assessment(err) end
  local count, perr = parse_nbstat(resp)
  if count == nil then return assessment(perr) end
  return assessment("observed", { registered_name_count = count })
end

return { api_version = 1, action = action }
