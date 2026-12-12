-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

-- Directed unicast BJNP identity observation (LAN broadcast discovery is
-- out of scope on connected udp.exchange). Sends printer and/or scanner
-- identity queries per target port and reports only the count of distinct
-- known identity keys and the device class. All KVP values are omitted.
-- Verdict unknown, no findings.

local PRINTER_HEX = "424a4e50013000000001000000000000"
local SCANNER_HEX = "424a4e5002300000000100000000000400000000"
local REPLY_LIMIT = 2048

local KNOWN = {
  printer = { MFG = true, MDL = true, DES = true, VER = true, CMD = true },
  scanner = { MFG = true, MDL = true, DES = true, CMD = true },
}

local reasons = {
  invalid_args = "The BJNP discovery observation accepts no arguments.",
  tls_forbidden = "The BJNP discovery observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a UDP endpoint.",
  unicast_ip_required = "The BJNP discovery observation requires a fixed eligible unicast IP.",
  transport_error = "The BJNP identity exchange did not receive a reply.",
  invalid_response = "The BJNP reply was malformed or failed strict validation.",
  response_incomplete = "The BJNP reply was truncated.",
  observed = "Observed a BJNP identity reply.",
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

-- Per bjnp.lua Header (>c4BBI4I2I4, 16 bytes) and Identity parse: at offset
-- 17 a >I2 length includes its own 2 bytes, payload follows it.
local function parse_reply(resp, sent_type, class)
  if #resp < 18 then return nil end
  if resp:sub(1, 4) ~= "BJNP" then return nil end
  if resp:byte(5) ~= (sent_type | 0x80) or resp:byte(6) ~= 0x30 then return nil end
  if string.unpack(">I4", resp, 7) ~= 1 then return nil end
  if string.unpack(">I2", resp, 11) ~= 0 then return nil end
  local hdr_len = string.unpack(">I4", resp, 13)
  if hdr_len ~= #resp - 16 then return nil end
  local inner_len = string.unpack(">I2", resp, 17)
  if inner_len < 2 or 16 + inner_len ~= #resp then return nil end
  local payload = resp:sub(19, #resp)
  if not payload:match("^[\32-\126]*$") then return nil end
  local known, seen = KNOWN[class], {}
  local count = 0
  -- Scan bytes directly: positional finds are not used in the Scribe runtime.
  local entries, start = {}, 1
  for i = 1, #payload do
    if payload:byte(i) == 59 then
      entries[#entries + 1] = payload:sub(start, i - 1)
      start = i + 1
    end
  end
  entries[#entries + 1] = payload:sub(start)
  for idx, entry in ipairs(entries) do
    if entry ~= "" then
      local key = entry:match("^([A-Z][A-Z0-9]*):")
      if not key then return nil end
      if known[key] and not seen[key] then seen[key] = true; count = count + 1 end
    elseif idx ~= #entries or #entries == 1 then
      return nil
    end
  end
  if count < 1 then return nil end
  return { bjnp_identity_attribute_count = count, device_class = class }
end

local function probe(req_hex, sent_type, class)
  local ok, res = pcall(sirius.call, "udp.exchange", req_hex, REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" then return "none" end
  if res.truncated == true then return "invalid" end
  local resp = decode_hex(res.data_hex)
  if resp == nil then return "invalid" end
  if #resp == 0 then return "none" end
  local observations = parse_reply(resp, sent_type, class)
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

  if target.port == 8611 then
    local state, obs = probe(PRINTER_HEX, 0x01, "printer")
    if state == "ok" then return assessment("observed", obs) end
    return assessment(state == "invalid" and "invalid_response" or "transport_error")
  end
  if target.port == 8612 then
    local state, obs = probe(SCANNER_HEX, 0x02, "scanner")
    if state == "ok" then return assessment("observed", obs) end
    return assessment(state == "invalid" and "invalid_response" or "transport_error")
  end
  local p_state, obs = probe(PRINTER_HEX, 0x01, "printer")
  if p_state == "ok" then return assessment("observed", obs) end
  local s_state
  s_state, obs = probe(SCANNER_HEX, 0x02, "scanner")
  if s_state == "ok" then return assessment("observed", obs) end
  if p_state == "invalid" or s_state == "invalid" then
    return assessment("invalid_response")
  end
  return assessment("transport_error")
end

return { api_version = 1, action = action }
