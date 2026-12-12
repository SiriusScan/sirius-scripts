-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

-- Counts the CoRE Link Format resources that a CoAP endpoint lists at
-- /.well-known/core. Each request is one confirmable GET sent to one unicast
-- address. Block2 continuations are fetched in order, up to 16 blocks.
-- The module reports an unknown verdict and emits no findings. It omits URIs,
-- titles, rt and if values, ETags, and the raw payload.

local WELL_KNOWN_CORE_HEX = "40015300bb2e77656c6c2d6b6e6f776e04636f7265"
local MID_BASE = 0x5300
local REPLY_LIMIT = 2048
local MAX_BLOCKS = 16
local MAX_PAYLOAD = 16384
local MAX_RESOURCES = 1024
local CONTENT_LINK_FORMAT = 40

local reasons = {
  invalid_args = "The CoAP observation accepts no arguments.",
  tls_forbidden = "The CoAP observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a UDP endpoint.",
  unicast_ip_required = "The CoAP observation requires a fixed eligible unicast IP.",
  transport_error = "The CoAP request could not run.",
  not_coap = "The reply was not a CoAP acknowledgement of the request.",
  separate_response_unsupported = "The endpoint sent an empty acknowledgement; separate responses are not followed.",
  resource_not_found = "The endpoint returned 4.04 Not Found for /.well-known/core.",
  unexpected_code = "The endpoint returned a CoAP response code other than 2.05 Content.",
  invalid_response = "The CoAP reply had malformed options or no payload.",
  unexpected_content_format = "The reply Content-Format was not application/link-format.",
  block2_incomplete = "The Block2 transfer was incomplete or inconsistent.",
  invalid_link_format = "The payload was not valid CoRE Link Format.",
  too_many_resources = "The link format listed more resources than the module counts.",
  observed = "Counted the resources in the CoRE Link Format listing.",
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

local function uint(value, max_len)
  if #value > max_len then return nil end
  local n = 0
  for i = 1, #value do n = n * 256 + value:byte(i) end
  return n
end

-- Builds a follow-up GET for block_num with the negotiated block size.
local function block_request(block_num, szx)
  local mid = MID_BASE + block_num
  return string.format("4001%04x", mid)
    .. "bb2e77656c6c2d6b6e6f776e04636f7265"
    .. string.format("c1%02x", (block_num << 4) | szx)
end

-- Returns a status code (nil when the header is a 2.05 piggybacked ACK).
local function check_header(msg, block_num)
  if #msg < 4 then return "not_coap" end
  local b1, code, mid = string.unpack(">B B I2", msg)
  local version, mtype, tkl = b1 >> 6, (b1 >> 4) & 3, b1 & 15
  if version ~= 1 or mid ~= MID_BASE + block_num or code == 0x01 or mtype ~= 2 then
    return "not_coap"
  end
  if code == 0x00 then
    if #msg == 4 and tkl == 0 then return "separate_response_unsupported" end
    return "not_coap"
  end
  if tkl ~= 0 then return "not_coap" end
  if code == 0x84 then return "resource_not_found" end
  if code ~= 0x45 then return "unexpected_code" end
  return nil
end

-- Walks options after the 4-byte header. Returns a table with the payload,
-- block2, etag, and content_format, or nil and a reason code.
local function parse_options(msg)
  local pos, number = 5, 0
  local seen = {}
  local result = {}
  while true do
    if pos > #msg then return nil, "invalid_response" end
    local b = msg:byte(pos)
    pos = pos + 1
    if b == 0xff then
      result.payload = msg:sub(pos)
      if #result.payload == 0 then return nil, "invalid_response" end
      return result
    end
    local delta, length = b >> 4, b & 15
    if delta == 15 or length == 15 then return nil, "invalid_response" end
    local function extend(n)
      if n == 13 then
        if pos > #msg then return nil end
        local v = msg:byte(pos) + 13
        pos = pos + 1
        return v
      elseif n == 14 then
        if pos + 1 > #msg then return nil end
        local v = string.unpack(">I2", msg, pos) + 269
        pos = pos + 2
        return v
      end
      return n
    end
    delta = extend(delta)
    if not delta then return nil, "invalid_response" end
    length = extend(length)
    if not length then return nil, "invalid_response" end
    if pos + length - 1 > #msg then return nil, "invalid_response" end
    number = number + delta
    local value = msg:sub(pos, pos + length - 1)
    pos = pos + length
    if number == 4 or number == 12 or number == 23 then
      if seen[number] then return nil, "invalid_response" end
      seen[number] = true
    end
    if number == 4 then
      if length < 1 or length > 8 then return nil, "invalid_response" end
      result.etag = value
    elseif number == 12 then
      local cf = uint(value, 2)
      if cf == nil then return nil, "invalid_response" end
      if cf ~= CONTENT_LINK_FORMAT then return nil, "unexpected_content_format" end
    elseif number == 23 then
      local v = uint(value, 3)
      if v == nil then return nil, "invalid_response" end
      result.block2 = { szx = v & 7, more = (v >> 3) & 1, num = v >> 4 }
    end
    -- Other options, including Size2 (28), are skipped.
  end
end

local function exchange(req_hex)
  local ok, res = pcall(sirius.call, "udp.exchange", req_hex, REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" then return nil end
  return decode_hex(res.data_hex)
end

-- RFC 6690 CoRE Link Format ---------------------------------------------

local URI_CHARS = "^[%w%-%._~:/%?#%[%]@!%$&'%(%)%*%+,;=%%]+$"
local PARMNAME = "^[%w!#%$&%+%-%.%^_`|~]+"
local PTOKEN = "^[%w!#%$%%&'%(%)%*%+%-%./:=%?@%[%]%^_`{|}~]+"

-- Returns resource_count and obs_link_count, or nil.
local function parse_link_format(text)
  local pos, n = 1, #text
  local resources, obs_links = 0, 0
  while true do
    if text:sub(pos, pos) ~= "<" then return nil end
    local close = text:find(">", pos + 1)
    if not close then return nil end
    local uri = text:sub(pos + 1, close - 1)
    if uri == "" or not uri:match(URI_CHARS) then return nil end
    pos = close + 1
    local observable = false
    while text:sub(pos, pos) == ";" do
      pos = pos + 1
      local name = text:match(PARMNAME, pos)
      if not name then return nil end
      pos = pos + #name
      if text:sub(pos, pos) == "=" then
        pos = pos + 1
        if text:sub(pos, pos) == '"' then
          pos = pos + 1
          while true do
            if pos > n then return nil end
            local c = text:byte(pos)
            if c == 0x22 then pos = pos + 1; break end
            if c < 0x20 or c == 0x7f then return nil end
            if c == 0x5c then
              pos = pos + 1
              if pos > n then return nil end
              c = text:byte(pos)
              if c < 0x20 or c == 0x7f then return nil end
            end
            pos = pos + 1
          end
        else
          local token = text:match(PTOKEN, pos)
          if not token then return nil end
          pos = pos + #token
        end
      end
      if name:lower() == "obs" then observable = true end
    end
    resources = resources + 1
    if resources > MAX_RESOURCES then return nil, "too_many_resources" end
    if observable then obs_links = obs_links + 1 end
    if pos > n then return resources, obs_links end
    if text:sub(pos, pos) ~= "," then return nil end
    pos = pos + 1
    if pos > n then return nil end
  end
end

-- Action ----------------------------------------------------------------

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "udp" then return assessment("endpoint_mismatch") end
  if not unicast_address(target) then return assessment("unicast_ip_required") end

  local parts = {}
  local total = 0
  local szx, etag
  local block_count = 0
  for block_num = 0, MAX_BLOCKS - 1 do
    local req = block_num == 0 and WELL_KNOWN_CORE_HEX or block_request(block_num, szx)
    local msg = exchange(req)
    if not msg then return assessment("transport_error") end
    local status = check_header(msg, block_num)
    if status then
      return assessment(block_num == 0 and status or "block2_incomplete")
    end
    local opts, err = parse_options(msg)
    if not opts then return assessment(block_num == 0 and err or "block2_incomplete") end
    local payload, b2 = opts.payload, opts.block2
    block_count = block_count + 1
    total = total + #payload
    if total > MAX_PAYLOAD then return assessment("block2_incomplete") end
    parts[#parts + 1] = payload

    if block_num == 0 and not b2 then break end -- single, unblocked response
    if not b2 or b2.szx == 7 or b2.num ~= block_num then
      return assessment("block2_incomplete")
    end
    if block_num == 0 then
      szx, etag = b2.szx, opts.etag
    elseif b2.szx ~= szx or opts.etag ~= etag then
      return assessment("block2_incomplete")
    end
    local size = 1 << (4 + szx)
    if b2.more == 1 then
      if #payload ~= size or block_num == MAX_BLOCKS - 1 then
        return assessment("block2_incomplete")
      end
    else
      if #payload > size then return assessment("block2_incomplete") end
      break
    end
  end

  local body = table.concat(parts)
  if not utf8.len(body) then return assessment("invalid_link_format") end
  local resources, obs_or_err = parse_link_format(body)
  if not resources then
    return assessment(obs_or_err == "too_many_resources" and obs_or_err or "invalid_link_format")
  end
  return assessment("observed", {
    resource_count = resources,
    block2_complete = true,
    block_count = block_count,
    obs_link_count = obs_or_err,
  })
end

return { api_version = 1, action = action }
