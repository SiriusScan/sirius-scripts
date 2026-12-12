-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

-- Observes a Ubiquiti discovery reply on one unicast UDP endpoint. The module
-- sends the 4-byte v1 probe and, only when that yields no valid reply, the
-- 4-byte v2 probe. It reports the protocol and, when present, a sanitized
-- model and firmware version. It omits MAC and IP addresses, hostnames, ESSIDs,
-- uptime, management ports, credentials material, and configuration state.
-- The verdict is unknown and no findings are emitted.

local PROBE_V1_HEX = "01000000"
local PROBE_V2_HEX = "02080000"
local REPLY_LIMIT = 2048
local MAX_TEXT = 96

local reasons = {
  invalid_args = "The Ubiquiti discovery observation accepts no arguments.",
  tls_forbidden = "The Ubiquiti discovery observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a UDP endpoint.",
  unicast_ip_required = "The Ubiquiti discovery observation requires a fixed eligible unicast IP.",
  transport_error = "Neither discovery probe received a reply.",
  invalid_response = "The reply was not a valid Ubiquiti discovery packet.",
  observed = "Observed a Ubiquiti discovery reply.",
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

-- Address guard ---------------------------------------------------------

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

-- Rejects 0.0.0.0/8, 224.0.0.0/4 (multicast), and 240.0.0.0/4 (reserved and
-- limited broadcast). Loopback 127.0.0.0/8 is allowed.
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
  -- Expand a trailing dotted IPv4 suffix into two groups.
  local head, dotted = address:match("^(.*:)([0-9.]+)$")
  if dotted and dotted:find(".", 1, true) then
    local v4 = ipv4_octets(dotted)
    if not v4 then return nil end
    address = head .. string.format("%x:%x", v4[1] * 256 + v4[2], v4[3] * 256 + v4[4])
  elseif address:find(".", 1, true) then
    return nil
  end
  local compressed = address:find("::", 1, true)
  if compressed and address:find("::", compressed + 1) then return nil end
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
  if groups[1] >= 0xff00 then return false end -- ff00::/8 multicast
  for i = 1, 5 do
    if groups[i] ~= 0 then return true end
  end
  if groups[6] == 0xffff then -- ::ffff:0:0/96 IPv4-mapped
    return unicast_v4(groups[7] >> 8)
  end
  if groups[6] ~= 0 then return true end
  -- ::/96 holds the unspecified address, loopback, and the deprecated
  -- IPv4-compatible range. Only ::1 is eligible.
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

-- Wire helpers ----------------------------------------------------------

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then return nil end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

-- Returns the printable ASCII value trimmed of spaces, or nil.
local function clean_text(value)
  if type(value) ~= "string" then return nil end
  value = value:match("^ *(.-) *$")
  if #value < 1 or #value > MAX_TEXT or not value:match("^[\32-\126]+$") then return nil end
  return value
end

local RECOGNIZED = { [0x03] = true, [0x0c] = true, [0x14] = true, [0x15] = true, [0x16] = true }

-- Returns the observation table for a valid discovery packet, or nil.
local function parse_reply(resp)
  if #resp < 4 then return nil end
  local version, cmd = resp:byte(1), resp:byte(2)
  local protocol
  if version == 0x01 and cmd == 0x00 then
    protocol = "v1"
  elseif version == 0x02 and (cmd == 0x06 or cmd == 0x09 or cmd == 0x0b) then
    protocol = "v2"
  else
    return nil
  end
  local length = string.unpack(">I2", resp, 3)
  if length == 0 or length ~= #resp - 4 then return nil end

  local fields = {}
  local recognized = false
  local pos = 5
  while pos <= #resp do
    if pos + 2 > #resp then return nil end
    local tlv_type = resp:byte(pos)
    local tlv_len = string.unpack(">I2", resp, pos + 1)
    pos = pos + 3
    if tlv_len > #resp - pos + 1 then return nil end
    local value = resp:sub(pos, pos + tlv_len - 1)
    pos = pos + tlv_len
    if (tlv_type == 0x01 and tlv_len == 6) or (tlv_type == 0x02 and tlv_len == 10)
      or (RECOGNIZED[tlv_type] and tlv_len > 0) then
      recognized = true
    end
    if RECOGNIZED[tlv_type] and fields[tlv_type] == nil then
      fields[tlv_type] = value
    end
  end
  if pos ~= #resp + 1 or not recognized then return nil end

  local observations = { discovery_reply_observed = true, protocol = protocol }
  observations.model = clean_text(fields[0x15]) or clean_text(fields[0x14]) or clean_text(fields[0x0c])
  local firmware = clean_text(fields[0x03])
  local derived = firmware and firmware:match("%.(v%d+%.%d+%.%d+[^%s]*)")
  observations.firmware_version = derived or clean_text(fields[0x16]) or firmware
  return observations
end

-- Returns "ok" with observations, "invalid" for non-empty bytes that fail
-- parsing, or "none" for transport failure or an empty datagram.
local function probe(req_hex)
  local ok, res = pcall(sirius.call, "udp.exchange", req_hex, REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" then return "none" end
  local resp = decode_hex(res.data_hex)
  if resp == nil then return "invalid" end
  if #resp == 0 then return "none" end
  local observations = parse_reply(resp)
  if observations then return "ok", observations end
  return "invalid"
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "udp" then return assessment("endpoint_mismatch") end
  if not unicast_address(target) then return assessment("unicast_ip_required") end

  local v1_state, observations = probe(PROBE_V1_HEX)
  if v1_state == "ok" then return assessment("observed", observations) end
  local v2_state
  v2_state, observations = probe(PROBE_V2_HEX)
  if v2_state == "ok" then return assessment("observed", observations) end
  if v1_state == "invalid" or v2_state == "invalid" then
    return assessment("invalid_response")
  end
  return assessment("transport_error")
end

return { api_version = 1, action = action }
