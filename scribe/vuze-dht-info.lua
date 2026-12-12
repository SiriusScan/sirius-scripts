-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

-- Sends one deterministic 42-byte Vuze DHT PING to one unicast IPv4 UDP
-- endpoint. On a wrong-address ERROR it retries once with the returned
-- address embedded in the request. It reports only protocol version,
-- vendor id, and network id from a PING reply. It omits the connection id,
-- transaction id, instance id, and any ERROR/contact address. The verdict
-- is unknown and no findings are emitted. IPv4 only.

local REPLY_LIMIT = 2048
local ACTION_PING_REQ = 1024
local ACTION_PING_RESP = 1025
local ACTION_ERROR = 1032

local reasons = {
  invalid_args = "The Vuze DHT observation accepts no arguments.",
  tls_forbidden = "The Vuze DHT observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a UDP endpoint.",
  ipv4_required = "The Vuze DHT observation requires an IPv4 endpoint.",
  unicast_ip_required = "The Vuze DHT observation requires a fixed eligible unicast IPv4 address.",
  transport_error = "The Vuze DHT request could not run.",
  invalid_response = "The reply was not a valid Vuze DHT response.",
  wrong_address = "The Vuze DHT endpoint rejected the announced address and the retry did not succeed.",
  observed = "Observed a Vuze DHT PING reply.",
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

local function ipv4_guard(target)
  local address = target.ip ~= nil and target.ip ~= "" and target.ip or target.host
  if type(address) ~= "string" then return false, "unicast_ip_required" end
  local v4 = ipv4_octets(address)
  if v4 then
    if v4[1] ~= 0 and v4[1] < 224 then return true end
    return false, "unicast_ip_required"
  end
  if address:find(":", 1, true) then return false, "ipv4_required" end
  return false, "unicast_ip_required"
end

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then return nil end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

local function to_hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function exchange(req_hex)
  local ok, res = pcall(sirius.call, "udp.exchange", req_hex, REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" then return nil, "transport_error" end
  if res.truncated == true then return nil, "response_incomplete" end
  local resp = decode_hex(res.data_hex)
  if resp == nil then return nil, "invalid_response" end
  if #resp == 0 then return nil, "transport_error" end
  return resp
end

-- 42-byte PING: conn ff00000000000000, action, trans, proto 0x32, vendor 0,
-- network 0, local proto 0x32, s1 address (len byte + 4-byte IPv4), port,
-- instance 1, time 0. Mirrors vuzedht.lua Request.Header packing.
local function ping_hex(trans_id, ip_bytes, port)
  local req = "\xff\x00\x00\x00\x00\x00\x00\x00"
    .. string.pack(">I4I4", ACTION_PING_REQ, trans_id)
    .. string.pack(">B B I4 B", 0x32, 0, 0, 0x32)
    .. "\x04" .. ip_bytes
    .. string.pack(">I2I4I8", port, 1, 0)
  return to_hex(req)
end

-- Response header (vuzedht.lua Response.Header): action I4, trans I4,
-- conn 8 bytes, proto B, vendor B, network I4, instance I4 = 26 bytes.
local function parse_header(resp)
  if #resp < 26 then return nil end
  local action, trans = string.unpack(">I4I4", resp, 1)
  local proto, vendor = resp:byte(17), resp:byte(18)
  local network = string.unpack(">I4", resp, 19)
  return { action = action, trans_id = trans, protocol_version = proto, vendor_id = vendor, network_id = network }
end

local function observed_from(header)
  return assessment("observed", {
    protocol_version = header.protocol_version,
    vendor_id = header.vendor_id,
    network_id = header.network_id,
  })
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "udp" then return assessment("endpoint_mismatch") end
  local allowed, gcode = ipv4_guard(target)
  if not allowed then return assessment(gcode) end

  local resp, err = exchange(ping_hex(1, "\x00\x00\x00\x00", 0))
  if not resp then return assessment(err) end
  local header = parse_header(resp)
  if not header then return assessment("invalid_response") end
  if header.action == ACTION_PING_RESP and header.trans_id == 1 then
    return observed_from(header)
  end
  if header.action ~= ACTION_ERROR or header.trans_id ~= 1 then
    return assessment("invalid_response")
  end
  -- ERROR: err_type I4 at byte 27; type 1 carries an s1 address + port.
  if #resp < 37 then return assessment("invalid_response") end
  local err_type = string.unpack(">I4", resp, 27)
  if err_type ~= 1 then return assessment("invalid_response") end
  if resp:byte(31) ~= 4 then return assessment("invalid_response") end
  local ip_bytes = resp:sub(32, 35)
  local port = string.unpack(">I2", resp, 36)

  local resp2, err2 = exchange(ping_hex(2, ip_bytes, port))
  if not resp2 then return assessment(err2 == "invalid_response" and "invalid_response" or "wrong_address") end
  local header2 = parse_header(resp2)
  if header2 and header2.action == ACTION_PING_RESP and header2.trans_id == 2 then
    return observed_from(header2)
  end
  return assessment("wrong_address")
end

return { api_version = 1, action = action }
