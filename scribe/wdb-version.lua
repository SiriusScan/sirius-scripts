-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

-- Sends one ONC RPC WDB_TARGET_CONNECT call to a VxWorks Wind DeBug
-- agent on the selected cleartext UDP endpoint and reports only the
-- agent and VxWorks version strings from an accepted reply. OT and ICS
-- scope: use only on endpoints in scope for embedded-device assessment.
-- Emits verdict "unknown" and zero findings; it never reports the
-- endpoint as vulnerable. It omits the boot line, BSP name, CPU type,
-- memory layout, host-pool layout, agent MTU, and page size. Unlike
-- the source NSE script it does not send WDB_TARGET_DISCONNECT.

local XID = 0x53524955
local REPLY_LIMIT = 4096

local reasons = {
  invalid_args = "The WDB observation accepts no arguments.",
  tls_forbidden = "The WDB observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a cleartext UDP endpoint.",
  unicast_ip_required = "The WDB observation requires a fixed eligible unicast IP.",
  transport_error = "The WDB request could not run.",
  response_incomplete = "The WDB reply ended before a complete result.",
  invalid_response = "The WDB reply was not a valid accepted WDB connect result.",
  observed = "Read the version strings from the accepted WDB connect reply.",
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

-- Rejects 0.0.0.0/8, multicast, and reserved/broadcast. Allows loopback.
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

-- Wire helpers ----------------------------------------------------------

local function to_hex(data)
  return (data:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then return nil end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

-- ONC RPC call header (rpc.lua CreateHeader, NULL auth) for the WDB
-- program 0x55555555 version 1, procedure WDB_TARGET_CONNECT (1), plus
-- the WDB wrapper and checksum from wdb-version.nse request().
local function build_request()
  local rpc_header = string.pack(">I4 I4 I4 I4 I4 I4", XID, 0, 2, 0x55555555, 1, 1)
    .. string.pack(">I4 I4 I4 I4", 0, 0, 0, 0)
  local data = string.pack(">I4 I4 I4", 2, 0, 0)
  local wrapper = string.pack(">I4 I4", #data + #rpc_header + 8, 1)
  local checksummed = rpc_header .. "\0\0\0\0" .. wrapper .. data
  local sum = 0
  for pos = 5, #checksummed - 1, 2 do
    sum = sum + string.unpack(">I2", checksummed, pos)
  end
  sum = (sum & 0xffff) + (sum >> 16)
  local checksum = (~sum) & 0xffff
  return rpc_header .. string.pack(">I2 I2", 0xffff, checksum) .. wrapper .. data
end

local function sanitize(raw)
  local last = #raw
  while last > 0 and raw:byte(last) == 0 do
    last = last - 1
  end
  local text = raw:sub(1, last)
  if #text == 0 then return nil end
  if #text > 96 or text:find("[^ -~]") then return false end
  return text
end

local function parse(data)
  local pos = 1
  local function u32()
    if pos + 3 > #data then return nil end
    local value = string.unpack(">I4", data, pos)
    pos = pos + 4
    return value
  end
  local function opaque()
    local len = u32()
    if not len then return nil, "response_incomplete" end
    if len == 0 then return nil, nil, pos end
    local padded = len + ((4 - len % 4) % 4)
    if pos + padded - 1 > #data then return nil, "response_incomplete" end
    local raw = data:sub(pos, pos + len - 1)
    pos = pos + padded
    local text = sanitize(raw)
    if text == false then return nil, "invalid_response" end
    return text, nil, pos
  end

  local xid = u32()
  if not xid then return "response_incomplete" end
  if xid ~= XID then return "invalid_response" end
  local msg_type = u32()
  if not msg_type then return "response_incomplete" end
  if msg_type ~= 1 then return "invalid_response" end
  local reply_stat = u32()
  if not reply_stat then return "response_incomplete" end
  if reply_stat ~= 0 then return "invalid_response" end
  if not u32() then return "response_incomplete" end
  local verf_len = u32()
  if not verf_len then return "response_incomplete" end
  local verf_padded = verf_len + ((4 - verf_len % 4) % 4)
  if pos + verf_padded - 1 > #data then return "response_incomplete" end
  pos = pos + verf_padded
  local accept_stat = u32()
  if not accept_stat then return "response_incomplete" end
  if accept_stat ~= 0 then return "invalid_response" end

  -- WDB wrapper: two header words, then the WDB error word.
  if not u32() or not u32() then return "response_incomplete" end
  local wdberr = u32()
  if not wdberr then return "response_incomplete" end
  if wdberr & 0xc0000000 ~= 0 then return "invalid_response" end

  local agent_version, err = opaque()
  if err then return err end
  local observations = { wdb_connect_accepted = true }
  if agent_version then observations.agent_version = agent_version end
  if pos > #data then return "observed", observations end
  -- Skip agent MTU, agent mode, and runtime type to the VxWorks version.
  if not u32() or not u32() or not u32() then return "response_incomplete" end
  local vxworks_version, verr = opaque()
  if verr then return verr end
  if vxworks_version then observations.vxworks_version = vxworks_version end
  return "observed", observations
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "udp"
    or math.type(target.port) ~= "integer"
    or target.port < 1 or target.port > 65535 then
    return assessment("endpoint_mismatch")
  end
  if not unicast_address(target) then return assessment("unicast_ip_required") end

  local req_hex = to_hex(build_request())
  local ok, res = pcall(sirius.call, "udp.exchange", req_hex, REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" then return assessment("transport_error") end
  local data = decode_hex(res.data_hex)
  if not data then
    if res.data_hex == nil then return assessment("transport_error") end
    return assessment("invalid_response")
  end
  local code, observations = parse(data)
  return assessment(code, observations)
end

return { api_version = 1, action = action }
