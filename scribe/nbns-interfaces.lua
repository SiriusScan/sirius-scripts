-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

-- Sends one NBSTAT wildcard query, selects the first unique suffix-0x20
-- server name, then sends one NB query for that name and counts the
-- advertised IPv4 addresses (6 bytes each) across NB answers. It omits the
-- hostname, every NetBIOS name, and every advertised address. The verdict
-- is unknown and no findings are emitted. IPv4 only.

local NBSTAT_HEX = "1337000000010000000000002041414141414141414141414141414141414141414141414141414141414141410000210001"
local REPLY_LIMIT = 2048
local ENCODED_WILDCARD = string.rep("A", 32)
local MAX_ADDRESSES = 1024

local reasons = {
  invalid_args = "The NBNS interfaces observation accepts no arguments.",
  tls_forbidden = "The NBNS interfaces observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a UDP endpoint.",
  ipv4_required = "The NBNS interfaces observation requires an IPv4 endpoint.",
  unicast_ip_required = "The NBNS interfaces observation requires a fixed eligible unicast IPv4 address.",
  transport_error = "The NBNS request could not run.",
  invalid_response = "The reply was not a valid NBNS response.",
  response_incomplete = "The NBNS reply was truncated or incomplete.",
  no_server_name = "The NBSTAT reply had no unique server name.",
  observed = "Counted the advertised addresses in the NB reply.",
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

-- Returns true when eligible, plus a reason code when not.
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

local function exchange(req_hex)
  local ok, res = pcall(sirius.call, "udp.exchange", req_hex, REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" then return nil, "transport_error" end
  if res.truncated == true then return nil, "response_incomplete" end
  local resp = decode_hex(res.data_hex)
  if resp == nil then return nil, "invalid_response" end
  if #resp == 0 then return nil, "transport_error" end
  return resp
end

-- Validates an NBSTAT reply. Returns name_count and the 15-byte server
-- name (or nil name), or nil plus a reason code.
local function parse_nbstat(resp)
  if #resp < 55 then return nil, nil, "response_incomplete" end
  local trn, flags, _, ancount = string.unpack(">I2I2I2I2", resp, 1)
  if trn ~= 0x1337 then return nil, nil, "invalid_response" end
  if flags & 0x8000 == 0 then return nil, nil, "invalid_response" end
  if flags & 0x0200 ~= 0 then return nil, nil, "response_incomplete" end
  if flags & 0x000f ~= 0 then return nil, nil, "invalid_response" end
  if ancount ~= 1 then return nil, nil, "invalid_response" end
  if resp:byte(13) ~= 0x20 or resp:sub(14, 45) ~= ENCODED_WILDCARD or resp:byte(46) ~= 0x00 then
    return nil, nil, "invalid_response"
  end
  if #resp < 56 then return nil, nil, "response_incomplete" end
  local rtype, rclass = string.unpack(">I2I2", resp, 47)
  if rtype ~= 0x0021 or rclass ~= 1 then return nil, nil, "invalid_response" end
  local rdlength = string.unpack(">I2", resp, 55)
  if #resp < 57 then return nil, nil, "response_incomplete" end
  local name_count = resp:byte(57)
  if rdlength < 1 + 18 * name_count then return nil, nil, "invalid_response" end
  if 56 + rdlength > #resp then return nil, nil, "response_incomplete" end
  -- Entries start at byte 58: 15-byte name, 1-byte suffix, 2-byte flags.
  local server_name = nil
  for i = 0, name_count - 1 do
    local off = 58 + i * 18
    local suffix = resp:byte(off + 15)
    local eflags = string.unpack(">I2", resp, off + 16)
    if suffix == 0x20 and eflags & 0x8000 == 0 then
      server_name = resp:sub(off, off + 14)
      break
    end
  end
  return name_count, server_name
end

-- RFC 1001 first-level encoding of the 16-byte name (15 bytes + 0x20).
local function encode_server_name(name15)
  local raw = name15 .. "\x20"
  local out = {}
  for i = 1, 16 do
    local b = raw:byte(i)
    out[#out + 1] = string.format("%02x%02x", 0x41 + (b >> 4), 0x41 + (b & 15))
  end
  return table.concat(out), (raw:gsub(".", function(c)
    local b = c:byte()
    return string.char(0x41 + (b >> 4), 0x41 + (b & 15))
  end))
end

-- Cycle-guarded DNS name decoder. Returns next position and decoded name
-- (labels joined by '.'), or nil.
local function decode_name(data, start)
  local pos, next_pos = start, nil
  local parts, expanded = {}, 0
  local seen, jumps = {}, 0
  while true do
    if pos < 1 or pos > #data then return nil end
    local b = data:byte(pos)
    if b == 0 then
      if not next_pos then next_pos = pos + 1 end
      break
    elseif b >= 0xc0 then
      if pos + 1 > #data then return nil end
      local offset = ((b & 0x3f) << 8) + data:byte(pos + 1)
      if offset < 0 or offset >= #data then return nil end
      if seen[offset] then return nil end
      seen[offset] = true
      jumps = jumps + 1
      if jumps > 10 then return nil end
      if not next_pos then next_pos = pos + 2 end
      pos = offset + 1
    elseif b >= 0x40 then
      return nil
    else
      if pos + b > #data then return nil end
      expanded = expanded + b + 1
      if expanded > 255 then return nil end
      parts[#parts + 1] = data:sub(pos + 1, pos + b)
      pos = pos + b + 1
    end
  end
  return next_pos, table.concat(parts, ".")
end

-- Validates the NB answer. Returns advertised address count or nil, code.
local function parse_nb_reply(resp, encoded32)
  if #resp < 12 then return nil, "response_incomplete" end
  local id, flags, qd, an = string.unpack(">I2I2I2I2", resp, 1)
  if id ~= 0x1337 then return nil, "invalid_response" end
  if flags & 0x8000 == 0 then return nil, "invalid_response" end
  if flags & 0x0200 ~= 0 then return nil, "response_incomplete" end
  if flags & 0x000f ~= 0 then return nil, "invalid_response" end
  if an < 1 then return nil, "invalid_response" end
  if qd ~= 0 and qd ~= 1 then return nil, "invalid_response" end
  local pos = 13
  if qd == 1 then
    local qname
    pos, qname = decode_name(resp, pos)
    if not pos or qname ~= encoded32 then return nil, "invalid_response" end
    if pos + 3 > #resp then return nil, "response_incomplete" end
    local qtype, qclass = string.unpack(">I2I2", resp, pos)
    if qtype ~= 0x0020 or qclass ~= 1 then return nil, "invalid_response" end
    pos = pos + 4
  end
  local total, matched = 0, 0
  for _ = 1, an do
    local name_end = decode_name(resp, pos)
    if not name_end then return nil, "invalid_response" end
    pos = name_end
    if pos + 9 > #resp then return nil, "response_incomplete" end
    local rtype, rclass, _, rdlength = string.unpack(">I2I2I4I2", resp, pos)
    pos = pos + 10
    if pos + rdlength - 1 > #resp then return nil, "response_incomplete" end
    if rtype == 0x0020 and rclass == 1 then
      matched = matched + 1
      if rdlength < 6 or rdlength % 6 ~= 0 then return nil, "invalid_response" end
      total = total + rdlength // 6
      if total > MAX_ADDRESSES then return nil, "invalid_response" end
    end
    pos = pos + rdlength
  end
  if matched == 0 then return nil, "invalid_response" end
  return total
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "udp" then return assessment("endpoint_mismatch") end
  local allowed, gcode = ipv4_guard(target)
  if not allowed then return assessment(gcode) end

  local resp, err = exchange(NBSTAT_HEX)
  if not resp then return assessment(err) end
  local _, server_name, perr = parse_nbstat(resp)
  if perr then return assessment(perr) end
  if not server_name then return assessment("no_server_name") end

  local encoded_hex, encoded32 = encode_server_name(server_name)
  local query_hex = "133701000001000000000000" .. "20" .. encoded_hex .. "00" .. "00200001"
  local resp2, err2 = exchange(query_hex)
  if not resp2 then return assessment(err2) end
  local total, perr2 = parse_nb_reply(resp2, encoded32)
  if total == nil then return assessment(perr2) end
  return assessment("observed", { advertised_address_count = total })
end

return { api_version = 1, action = action }
