-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp","udp"]}}

-- Opt-in policy for one fixed, cleartext endpoint. Probe replies are reduced
-- to framing and policy signals; remote strings never enter the output.
local allowed_args = {
  endpoint_ip = true, endpoint_port = true, check = true,
  policy_id = true, vantage_class = true, disallow_exposure = true,
}
local valid_checks = { jdwp = true, wdb = true, ajp = true }
local valid_vantages = { internal = true, external = true, loopback = true }
local ALLOWED_STATES = { [""] = true, open = true, unfiltered = true, ["open|filtered"] = true }

local function copy_fields(dst, src)
  for key, value in pairs(src) do dst[key] = value end
  return dst
end

local function not_assessed(reason)
  return {
    verdict = "unknown",
    data = { outcome = "not_assessed", reason = reason, observation_complete = false },
  }
end

local function inconclusive(reason, extra)
  local data = { outcome = "inconclusive", reason = reason, observation_complete = false }
  if extra then copy_fields(data, extra) end
  return { verdict = "unknown", data = data }
end

local function not_matched(protocol, reason, extra)
  local data = {
    outcome = "not_matched", reason = reason, protocol = protocol, observation_complete = true,
  }
  if extra then copy_fields(data, extra) end
  return { verdict = "not_vulnerable", data = data }
end

local function matched(args, protocol, fields, finding)
  local data = copy_fields({ outcome = "matched", protocol = protocol, observation_complete = true }, fields)
  local metadata = copy_fields({
    protocol = protocol,
    transport_encrypted = false,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
    observation_complete = true,
  }, fields)
  finding.metadata = copy_fields(metadata, finding.metadata)
  return { verdict = "vulnerable", data = data, findings = { finding } }
end

local function to_hex(data)
  return (data:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then return nil end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

-- Plain find with a non-default start is unreliable in the supported GoLua runtime.
local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

-- JDWP: handshake and VirtualMachine.Version only.
local HANDSHAKE = "JDWP-Handshake"
local HANDSHAKE_HEX = "4a4457502d48616e647368616b65"
local VERSION_HEX = "0000000b00000001000101"
local JDWP_MAX_REPLY = 16384

local function read_jdwp_string(buf, pos, last)
  if pos + 3 > last then return nil end
  local len = string.unpack(">I4", buf, pos)
  pos = pos + 4
  if len > last - pos + 1 then return nil end
  local next_pos = pos + len
  if not utf8.len(buf:sub(pos, next_pos - 1)) then return nil end
  return next_pos
end

local function check_jdwp(_, args)
  local ok, res = pcall(sirius.call, "tcp.exchange",
    { { HANDSHAKE_HEX, 14 }, { VERSION_HEX } }, { encoding = "hex" })
  if not ok then return inconclusive("transport_error") end
  if type(res) ~= "table" or type(res.replies) ~= "table"
    or #res.replies ~= 2 or type(res.replies[1]) ~= "table" or type(res.replies[2]) ~= "table" then
    return inconclusive("invalid_response")
  end
  local reply1 = decode_hex(res.replies[1].data_hex)
  local reply2 = decode_hex(res.replies[2].data_hex)
  if not reply1 or not reply2 then return inconclusive("invalid_response") end
  if #reply1 ~= 14 or reply1 ~= HANDSHAKE then
    return not_matched("jdwp", "not_jdwp", { handshake_echoed = false, version_reply = false })
  end

  if #reply2 > JDWP_MAX_REPLY then return inconclusive("invalid_response") end
  if #reply2 < 11 then return inconclusive("response_incomplete") end
  local pkt_len, pkt_id, flags, err_code = string.unpack(">I4 I4 B I2", reply2)
  if pkt_id ~= 1 or flags ~= 0x80 then
    return not_matched("jdwp", "not_jdwp", { handshake_echoed = true, version_reply = false })
  end
  if pkt_len < 11 or pkt_len > JDWP_MAX_REPLY then return inconclusive("invalid_response") end
  if #reply2 < pkt_len then return inconclusive("response_incomplete") end
  if #reply2 > pkt_len then return inconclusive("invalid_response") end
  if err_code ~= 0 then
    if pkt_len ~= 11 then return inconclusive("invalid_response") end
    return inconclusive("jdwp_error_reply", {
      protocol = "jdwp", handshake_echoed = true, version_reply = false, error_code = err_code,
    })
  end

  local pos = read_jdwp_string(reply2, 12, pkt_len) -- description
  if not pos or pos + 7 > pkt_len then return inconclusive("invalid_response") end
  local major, minor
  major, minor, pos = string.unpack(">i4 i4", reply2, pos)
  pos = read_jdwp_string(reply2, pos, pkt_len) -- VM version
  if not pos then return inconclusive("invalid_response") end
  pos = read_jdwp_string(reply2, pos, pkt_len) -- VM name
  if pos ~= pkt_len + 1 or major < 0 or major > 1000 or minor < 0 or minor > 1000 then
    return inconclusive("invalid_response")
  end

  return matched(args, "jdwp", {
    handshake_echoed = true, version_reply = true, jdwp_major = major, jdwp_minor = minor,
  }, {
    id = "jdwp-exposed",
    title = "Unauthenticated JDWP remote debugger exposed",
    severity = "high",
    evidence = "The cleartext TCP endpoint completed the JDWP-Handshake and answered a VirtualMachine.Version request without authentication, exposing a remote JVM debugger interface capable of remote code execution; VM description and version banners were omitted.",
    metadata = {
      condition_id = "SCRIBE-DEBUG-PROTOCOL-POLICY-JDWP-EXPOSED", authenticated = false,
    },
    references = { "https://docs.oracle.com/en/java/javase/21/docs/specs/jdwp/jdwp-protocol.html" },
  })
end

-- WDB: literal unicast address guard and ONC RPC WDB_TARGET_CONNECT only.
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
  if dotted and find_plain(dotted, ".") then
    local v4 = ipv4_octets(dotted)
    if not v4 then return nil end
    address = head .. string.format("%x:%x", v4[1] * 256 + v4[2], v4[3] * 256 + v4[4])
  elseif find_plain(address, ".") then
    return nil
  end
  local compressed = find_plain(address, "::")
  if compressed and find_plain(address, "::", compressed + 1) then return nil end
  local left = ipv6_groups(compressed and address:sub(1, compressed - 1) or address)
  local right = ipv6_groups(compressed and address:sub(compressed + 2) or "")
  if not left or not right then return nil end
  local count = #left + #right
  if (compressed and count > 7) or (not compressed and count ~= 8) then return nil end
  local groups = {}
  for _, group in ipairs(left) do groups[#groups + 1] = group end
  for _ = 1, 8 - count do groups[#groups + 1] = 0 end
  for _, group in ipairs(right) do groups[#groups + 1] = group end
  return groups
end

local function unicast_address(address)
  local v4 = ipv4_octets(address)
  if v4 then return unicast_v4(v4[1]) end
  local groups = parse_ipv6(address)
  if not groups or groups[1] >= 0xff00 then return false end
  for i = 1, 5 do
    if groups[i] ~= 0 then return true end
  end
  if groups[6] == 0xffff then return unicast_v4(groups[7] >> 8) end
  if groups[6] ~= 0 then return true end
  return groups[7] == 0 and groups[8] == 1
end

local WDB_XID = 0x53524955
local WDB_REPLY_LIMIT = 4096

local function wdb_request()
  local rpc_header = string.pack(">I4 I4 I4 I4 I4 I4", WDB_XID, 0, 2, 0x55555555, 1, 1)
    .. string.pack(">I4 I4 I4 I4", 0, 0, 0, 0) -- NULL credentials and verifier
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

local function check_wdb(target, args)
  if not unicast_address(target.ip) then return not_assessed("unicast_ip_required") end
  local req_hex = to_hex(wdb_request())
  local ok, res = pcall(sirius.call, "udp.exchange", req_hex, WDB_REPLY_LIMIT, { encoding = "hex" })
  if not ok or type(res) ~= "table" or res.data_hex == nil then return inconclusive("transport_error") end
  local buf = decode_hex(res.data_hex)
  if not buf then return inconclusive("invalid_response") end

  local pos = 1
  local function u32()
    if pos + 3 > #buf then return nil end
    local value
    value, pos = string.unpack(">I4", buf, pos)
    return value
  end
  local function skip_opaque(len)
    local padded = len + ((4 - len % 4) % 4)
    if pos + padded - 1 > #buf then return false end
    pos = pos + padded
    return true
  end
  local function version_present()
    local len = u32()
    if not len then return nil, "response_incomplete" end
    local start = pos
    if not skip_opaque(len) then return nil, "response_incomplete" end
    local raw = buf:sub(start, start + len - 1)
    local last = #raw
    while last > 0 and raw:byte(last) == 0 do last = last - 1 end
    if last > 96 or raw:sub(1, last):find("[^ -~]") then return nil, "invalid_response" end
    return last > 0
  end

  local xid = u32()
  if not xid then return inconclusive("response_incomplete") end
  if xid ~= WDB_XID then return inconclusive("invalid_response") end
  local msg_type = u32()
  if not msg_type then return inconclusive("response_incomplete") end
  if msg_type ~= 1 then return inconclusive("invalid_response") end
  local reply_stat = u32()
  if not reply_stat then return inconclusive("response_incomplete") end
  if reply_stat == 1 then
    return not_matched("wdb", "rpc_denied", { wdb_connect_accepted = false })
  end
  if reply_stat ~= 0 then return inconclusive("invalid_response") end
  if not u32() then return inconclusive("response_incomplete") end -- verifier flavor
  local verf_len = u32()
  if not verf_len or not skip_opaque(verf_len) then return inconclusive("response_incomplete") end
  local accept_stat = u32()
  if not accept_stat then return inconclusive("response_incomplete") end
  if accept_stat >= 1 and accept_stat <= 5 then
    return not_matched("wdb", "rpc_rejected", { wdb_connect_accepted = false, accept_stat = accept_stat })
  end
  if accept_stat ~= 0 then return inconclusive("invalid_response") end

  -- WDB wrapper: two header words, then the WDB error word.
  if not u32() or not u32() then return inconclusive("response_incomplete") end
  local wdberr = u32()
  if not wdberr then return inconclusive("response_incomplete") end
  if (wdberr & 0xc0000000) ~= 0 then
    return not_matched("wdb", "wdb_error", { wdb_connect_accepted = false })
  end

  local agent_version_present, err = version_present()
  if err then return inconclusive(err) end
  local vxworks_version_present = false
  if pos <= #buf then
    -- Skip MTU, agent mode, and runtime type. Ignore everything after the version.
    if not u32() or not u32() or not u32() then return inconclusive("response_incomplete") end
    vxworks_version_present, err = version_present()
    if err then return inconclusive(err) end
  end
  return matched(args, "wdb", {
    wdb_connect_accepted = true,
    agent_version_present = agent_version_present,
    vxworks_version_present = vxworks_version_present,
  }, {
    id = "wdb-exposed",
    title = "Unauthenticated VxWorks WDB target debug agent exposed",
    severity = "high",
    evidence = "The cleartext UDP endpoint accepted an unauthenticated ONC RPC WDB_TARGET_CONNECT request (program 0x55555555), exposing a VxWorks Wind DeBug agent; bootline, BSP, CPU, MTU, memory layout, and version strings were omitted.",
    metadata = {
      condition_id = "SCRIBE-DEBUG-PROTOCOL-POLICY-WDB-EXPOSED", authenticated = false,
    },
    references = {
      "https://www.kb.cert.org/vuls/id/362332",
      "https://www.rfc-editor.org/rfc/rfc5531.html",
    },
  })
end

-- AJP13: one fixed GET / with a Host header, no credentials or attributes.
local END_RESPONSE = "\x41\x42\x00\x02\x05"
local END_RESPONSE_HEX = "4142000205"
local AJP_MAX_REPLY = 65536
local RESPONSE_HEADERS = {
  [0xA001] = "content-type",
  [0xA002] = "content-language",
  [0xA003] = "content-length",
  [0xA004] = "date",
  [0xA005] = "last-modified",
  [0xA006] = "location",
  [0xA007] = "set-cookie",
  [0xA008] = "set-cookie2",
  [0xA009] = "servlet-engine",
  [0xA00A] = "status",
  [0xA00B] = "www-authenticate",
}

local function has_space_or_control(s)
  for i = 1, #s do
    local b = s:byte(i)
    if b <= 32 or b == 127 then return true end
  end
  return false
end

local function is_valid_host(host)
  return #host >= 1 and #host <= 255
    and not host:match("^%s") and not host:match("%s$")
    and not host:find("[/%?#@\\%[%]%%]") and not has_space_or_control(host)
end

local function ajp_string(s)
  return string.pack(">s2x", s)
end

local function forward_request(remote_addr, server_name, port)
  local body = table.concat({
    string.pack(">BB", 0x02, 0x02), -- FORWARD_REQUEST, GET
    ajp_string("HTTP/1.1"),
    ajp_string("/"),
    ajp_string(remote_addr),
    "\xFF\xFF", -- remote_host: null
    ajp_string(server_name),
    string.pack(">I2BI2", port, 0, 1), -- port, is_ssl = 0, one header
    string.pack(">I2", 0xA00B), ajp_string(server_name), -- Host
    "\xFF", -- ARE_DONE
  })
  return string.pack(">I2s2", 0x1234, body)
end

-- Reads a string bounded by last: false for malformed, nil for the null string.
local function read_ajp_string(buf, pos, last)
  if pos + 1 > last then return false end
  local len = string.unpack(">I2", buf, pos)
  pos = pos + 2
  if len == 0xFFFF then return nil, pos end
  if pos + len > last or buf:byte(pos + len) ~= 0 then return false end
  return buf:sub(pos, pos + len - 1), pos + len + 1
end

local function parse_send_headers(buf, pos, last)
  if pos + 1 > last then return nil end
  local status = string.unpack(">I2", buf, pos)
  pos = pos + 2
  if status < 100 or status > 599 then return nil end
  local msg
  msg, pos = read_ajp_string(buf, pos, last)
  if msg == false then return nil end
  if pos + 1 > last then return nil end
  local count = string.unpack(">I2", buf, pos)
  pos = pos + 2
  local challenges = {}
  for _ = 1, count do
    if pos + 1 > last then return nil end
    local code = string.unpack(">I2", buf, pos)
    local name
    if code >= 0xA000 then
      name = RESPONSE_HEADERS[code]
      if not name then return nil end
      pos = pos + 2
    else
      name, pos = read_ajp_string(buf, pos, last)
      if not name then return nil end
      name = name:lower()
    end
    local value
    value, pos = read_ajp_string(buf, pos, last)
    if value == false then return nil end
    if name == "www-authenticate" then
      challenges[#challenges + 1] = value or ""
    end
  end
  if pos ~= last + 1 then return nil end
  return status, challenges
end

-- Walk up to the delimiter; an END_RESPONSE prefix inside a chunk cannot
-- terminate a valid frame. Body bytes are skipped without inspection.
local function walk(buf)
  local stop = #buf - 4
  local pos = 1
  local status, values
  while pos < stop do
    if pos + 3 >= stop then return "response_incomplete" end
    if buf:sub(pos, pos + 1) ~= "AB" then return "invalid_response" end
    local len = string.unpack(">I2", buf, pos + 2)
    local first, last = pos + 4, pos + 3 + len
    if len == 0 then return "invalid_response" end
    if last >= stop then return "response_incomplete" end
    local code = buf:byte(first)
    if code == 0x04 then
      if status then return "invalid_response" end
      status, values = parse_send_headers(buf, first + 1, last)
      if not status then return "invalid_response" end
    elseif code == 0x03 then
      if not status or len < 3 then return "invalid_response" end
      local chunk_len = string.unpack(">I2", buf, first + 1)
      if chunk_len == 0 then
        if len ~= 3 and not (len == 4 and buf:byte(last) == 0) then
          return "invalid_response"
        end
      elseif len ~= 3 + chunk_len + 1 or buf:byte(last) ~= 0 then
        return "invalid_response"
      end
    else
      -- GET_BODY_CHUNK (0x06) and unknown codes are not part of a GET reply.
      return "invalid_response"
    end
    pos = last + 1
  end
  if pos ~= stop or not status then return "response_incomplete" end
  return status, values
end

-- RFC 9110 WWW-Authenticate parsing from ajp-auth.lua. Keep its grammar,
-- bounds, ambiguity rules and omission counts, but retain only the algorithm
-- for classification and the scheme names internally for deduplication.
local MAX_HEADER_LINES = 16
local MAX_HEADER_LINE_BYTES = 512
local MAX_CHALLENGES = 16
local MAX_PARAMS_PER_CHALLENGE = 16
local MAX_SCHEME_BYTES = 64
local MAX_PARAM_NAME_BYTES = 64

local SAFE_PARAM_NAMES = {
  realm = true, charset = true, algorithm = true, qop = true,
  stale = true, userhash = true, scope = true, error = true, domain = true,
}
-- Distinguish malformed empty params from token68 padding.
local KNOWN_PARAM_NAMES = copy_fields({
  error_description = true, error_uri = true, nonce = true, opaque = true,
  cnonce = true, snonce = true, nextnonce = true, response = true, rspauth = true,
  salt = true, sid = true, token = true, secret = true,
}, SAFE_PARAM_NAMES)
local PARAM_ONLY_SCHEMES = { basic = true, digest = true }

local function byte_set(chars)
  local set = {}
  for i = 1, #chars do set[chars:byte(i)] = true end
  return set
end

local TCHAR_BYTES = byte_set("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
local TOKEN68_BODY_BYTES = byte_set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/")

local function skip_ows(s, pos, len)
  while pos <= len and (s:byte(pos) == 32 or s:byte(pos) == 9) do pos = pos + 1 end
  return pos
end

local function skip_list_separators(s, pos, len)
  pos = skip_ows(s, pos, len)
  while pos <= len and s:byte(pos) == 44 do
    pos = skip_ows(s, pos + 1, len)
  end
  return pos
end

local function scan_token(s, pos, len)
  local start = pos
  while pos <= len and TCHAR_BYTES[s:byte(pos)] do pos = pos + 1 end
  return s:sub(start, pos - 1), pos
end

local function scan_token68(s, pos, len)
  local start = pos
  while pos <= len and TOKEN68_BODY_BYTES[s:byte(pos)] do pos = pos + 1 end
  if pos == start then return nil end
  while pos <= len and s:byte(pos) == 61 do pos = pos + 1 end
  return pos
end

local function parse_quoted_string(s, pos, len)
  pos = pos + 1
  local parts = {}
  while pos <= len do
    local b = s:byte(pos)
    if b == 92 then -- quoted-pair
      if pos + 1 > len then return nil end
      parts[#parts + 1] = s:sub(pos + 1, pos + 1)
      pos = pos + 2
    elseif b == 34 then
      return table.concat(parts), pos + 1
    else
      parts[#parts + 1] = s:sub(pos, pos)
      pos = pos + 1
    end
  end
  return nil
end

local function has_header_control(s)
  for i = 1, #s do
    local b = s:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then return true end
  end
  return false
end

local function domain_has_redaction(value)
  for uri in value:gmatch("%S+") do
    if find_plain(uri, "#") or find_plain(uri, "?") then return true end
    local _, rest = uri:match("^([A-Za-z][A-Za-z0-9%+%-%.]*://)(.+)$")
    if rest then
      local slash = find_plain(rest, "/")
      if find_plain(slash and rest:sub(1, slash - 1) or rest, "@") then return true end
    end
  end
  return false
end

local function record_param(name, value, challenge, state)
  if challenge.param_count >= MAX_PARAMS_PER_CHALLENGE then
    state.ambiguous = true
    return
  end
  challenge.param_count = challenge.param_count + 1
  name = name:lower()
  if #name > MAX_PARAM_NAME_BYTES then
    state.ambiguous = true
    state.omitted_secret_count = state.omitted_secret_count + 1
    return
  end
  if challenge.seen_params[name] then
    state.ambiguous = true
    return
  end
  challenge.seen_params[name] = true

  local omitted = not SAFE_PARAM_NAMES[name] or utf8.len(value) == nil or has_header_control(value)
  if not omitted then
    if name == "domain" then
      omitted = domain_has_redaction(value)
    elseif name == "stale" or name == "userhash" then
      local lower = value:lower()
      omitted = lower ~= "true" and lower ~= "false"
    elseif name == "error" then
      omitted = not value:match("^[A-Za-z0-9_%-%.]+$")
    elseif name == "algorithm" then
      -- The reference caps this safe parameter at 64 bytes, on a UTF-8 boundary.
      local cut = math.min(64, #value)
      while utf8.len(value:sub(1, cut)) == nil do cut = cut - 1 end
      challenge.params.algorithm = value:sub(1, cut)
    end
  end
  if omitted then state.omitted_secret_count = state.omitted_secret_count + 1 end
end

-- Parse auth-params until a comma followed by a new scheme. A nonstandard
-- unquoted value containing '/' or '=' is ambiguous, as in ajp-auth.lua.
local function parse_auth_params(raw, pos, len, challenge, state)
  while pos <= len do
    local name, name_end = scan_token(raw, pos, len)
    local eq = skip_ows(raw, name_end, len)
    if #name == 0 or raw:byte(eq) ~= 61 then return nil end
    local start = skip_ows(raw, eq + 1, len)
    local b = raw:byte(start)
    if start > len or b == 44 or b == 61 then return nil end

    local value
    if b == 34 then
      value, pos = parse_quoted_string(raw, start, len)
      if value == nil then return nil end
    else
      value, pos = scan_token(raw, start, len)
      local next_byte = raw:byte(pos)
      if next_byte == 47 or (#value > 0 and next_byte == 61) then
        while pos <= len do
          b = raw:byte(pos)
          if not TCHAR_BYTES[b] and b ~= 47 and b ~= 61 then break end
          pos = pos + 1
        end
        value = raw:sub(start, pos - 1)
        state.ambiguous = true
      elseif #value == 0 then
        return nil
      end
    end
    record_param(name, value, challenge, state)

    pos = skip_ows(raw, pos, len)
    if pos > len then break end
    if raw:byte(pos) ~= 44 then return nil end
    pos = skip_list_separators(raw, pos + 1, len)
    if pos > len then break end
    local next_word, word_end = scan_token(raw, pos, len)
    if #next_word == 0 then return nil end
    if raw:byte(skip_ows(raw, word_end, len)) ~= 61 then break end
  end
  return pos
end

local function parse_challenge_line(raw, state)
  if type(raw) ~= "string" or #raw > MAX_HEADER_LINE_BYTES or has_header_control(raw) then
    return false
  end
  local len = #raw
  local pos = skip_list_separators(raw, 1, len)
  local parsed_in_line = false
  while pos <= len do
    if #state.challenges >= MAX_CHALLENGES then
      state.ambiguous = true
      break
    end
    local scheme, scheme_end = scan_token(raw, pos, len)
    if #scheme == 0 or #scheme > MAX_SCHEME_BYTES then return false end
    local scheme_lower = scheme:lower()
    pos = skip_ows(raw, scheme_end, len)
    local b = raw:byte(pos)
    if b == 61 then return false end

    local challenge = { scheme_lower = scheme_lower, params = {}, seen_params = {}, param_count = 0 }
    if pos <= len and b ~= 44 then
      if pos == scheme_end then return false end

      local name, name_end = scan_token(raw, pos, len)
      local eq = skip_ows(raw, name_end, len)
      local param_candidate = #name > 0 and raw:byte(eq) == 61
      local t68_end = not PARAM_ONLY_SCHEMES[scheme_lower] and scan_token68(raw, pos, len)
      local after_t68 = t68_end and skip_ows(raw, t68_end, len)
      local is_t68 = after_t68 and (after_t68 > len or raw:byte(after_t68) == 44)
        and (not param_candidate or (eq == name_end and t68_end > eq and not KNOWN_PARAM_NAMES[name:lower()]))

      if is_t68 then
        state.omitted_secret_count = state.omitted_secret_count + 1
        pos = after_t68
      elseif param_candidate then
        pos = parse_auth_params(raw, pos, len, challenge, state)
        if not pos then return false end
      else
        return false
      end
    end
    state.challenges[#state.challenges + 1] = { scheme_lower = scheme_lower, params = challenge.params }
    if not state.scheme_seen[scheme_lower] then
      state.scheme_seen[scheme_lower] = true
      state.scheme_count = state.scheme_count + 1
    end
    parsed_in_line = true
    pos = skip_list_separators(raw, pos, len)
  end
  return parsed_in_line
end

local function parse_header_values(values)
  local state = {
    challenges = {}, scheme_seen = {}, scheme_count = 0,
    malformed = false, ambiguous = #values > MAX_HEADER_LINES,
    omitted_secret_count = 0, header_count = #values,
  }
  for i = 1, math.min(#values, MAX_HEADER_LINES) do
    if not parse_challenge_line(values[i], state) then state.malformed = true end
  end
  return state
end

local AJP_PROTOCOL_REF = "https://tomcat.apache.org/connectors-doc/ajp/ajpv13a.html"

local function classify_ajp(args, status, parsed)
  local context = { protocol = "ajp13", http_status = status }
  if status >= 200 and status <= 299 then
    if parsed.header_count > 0 then return inconclusive("ambiguous_auth_challenge", context) end
    return matched(args, "ajp13", { http_status = status, auth_required = false, credentials_sent = false }, {
      id = "ajp-unauth-access",
      title = "Cleartext AJP13 servlet connector serves unauthenticated requests",
      severity = "high",
      evidence = "The cleartext TCP AJP13 connector accepted an unauthenticated GET / Forward Request and returned an END_RESPONSE-framed 2xx servlet response without requiring connector or application authentication; headers, cookies, and response body were omitted.",
      metadata = { condition_id = "SCRIBE-DEBUG-PROTOCOL-POLICY-AJP-UNAUTH-ACCESS" },
      references = { AJP_PROTOCOL_REF, "https://tomcat.apache.org/tomcat-10.1-doc/config/ajp.html" },
    })
  end

  if status == 401 then
    if parsed.header_count == 0 then return inconclusive("missing_auth_challenge", context) end
    if parsed.malformed then return inconclusive("malformed_auth_challenge", context) end
    local has_basic, has_digest_md5 = false, false
    for _, challenge in ipairs(parsed.challenges) do
      if challenge.scheme_lower == "basic" then
        has_basic = true
      elseif challenge.scheme_lower == "digest" then
        local algorithm = challenge.params.algorithm
        algorithm = algorithm and algorithm:lower()
        if algorithm == nil or algorithm == "md5" or algorithm == "md5-sess" then
          has_digest_md5 = true
        end
      end
    end
    local fields = {
      http_status = 401, auth_required = true, credentials_sent = false,
      scheme_count = parsed.scheme_count, omitted_secret_count = parsed.omitted_secret_count,
    }
    if has_basic or has_digest_md5 then
      local weak_schemes = {}
      if has_basic then weak_schemes[#weak_schemes + 1] = "basic" end
      if has_digest_md5 then weak_schemes[#weak_schemes + 1] = "digest-md5" end
      fields.weak_schemes = weak_schemes
      return matched(args, "ajp13", fields, {
        id = "ajp-cleartext-auth",
        title = "Cleartext AJP13 connector advertises weak authentication challenge",
        severity = "medium",
        evidence = "The cleartext TCP AJP13 connector returned an END_RESPONSE-framed 401 response advertising Basic or MD5 Digest authentication over an unencrypted AJP13 transport; realms, nonces, opaque values, tokens, cookies, and response bodies were omitted.",
        metadata = {
          condition_id = "SCRIBE-DEBUG-PROTOCOL-POLICY-AJP-CLEARTEXT-AUTH",
          has_basic_over_cleartext = has_basic, has_digest_md5 = has_digest_md5,
        },
        references = { AJP_PROTOCOL_REF, "https://www.rfc-editor.org/rfc/rfc7617.html", "https://www.rfc-editor.org/rfc/rfc7616.html" },
      })
    end
    if parsed.ambiguous then return inconclusive("ambiguous_auth_challenge", context) end
    return not_matched("ajp13", "strong_auth_challenge", fields)
  end

  if status == 403 or status == 407 then
    return not_matched("ajp13", "access_denied", { http_status = status, auth_required = true, credentials_sent = false })
  end
  if status >= 300 and status <= 499 then
    if parsed.header_count > 0 then return inconclusive("ambiguous_auth_challenge", context) end
    return not_matched("ajp13", "non_2xx_response", { http_status = status, auth_required = false, credentials_sent = false })
  end
  return inconclusive("non_actionable_status", context)
end

local function check_ajp(target, args)
  local remote_addr = target.ip
  local server_name = (type(target.host) == "string" and target.host ~= "") and target.host or target.ip
  if not is_valid_host(remote_addr) or not is_valid_host(server_name) then
    return not_assessed("invalid_target")
  end
  local req_hex = to_hex(forward_request(remote_addr, server_name, target.port))
  local ok, res = pcall(sirius.call, "tcp.exchange", req_hex, END_RESPONSE_HEX, { encoding = "hex" })
  if not ok then return inconclusive("transport_error") end
  if type(res) ~= "table" then return inconclusive("invalid_response") end
  local buf = decode_hex(res.data_hex)
  if not buf then return inconclusive("invalid_response") end
  if #buf < 5 or #buf > AJP_MAX_REPLY or buf:sub(-5) ~= END_RESPONSE then
    return inconclusive("response_incomplete")
  end
  local status, values = walk(buf)
  if type(status) == "string" then return inconclusive(status) end
  return classify_ajp(args, status, parse_header_values(values))
end

local function action(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then return not_assessed("invalid_args") end
  for key in pairs(args) do
    if not allowed_args[key] then return not_assessed("invalid_args") end
  end
  local endpoint_port = type(args.endpoint_port) == "number" and math.tointeger(args.endpoint_port)
  if not valid_checks[args.check] or not valid_vantages[args.vantage_class]
    or type(args.policy_id) ~= "string" or #args.policy_id > 253
    or not args.policy_id:match("^[A-Za-z0-9][A-Za-z0-9._-]*$")
    or type(args.disallow_exposure) ~= "boolean"
    or type(args.endpoint_ip) ~= "string" or #args.endpoint_ip < 1 or #args.endpoint_ip > 253
    or has_space_or_control(args.endpoint_ip)
    or not endpoint_port or endpoint_port < 1 or endpoint_port > 65535 then
    return not_assessed("invalid_args")
  end

  local state = type(target.state) == "string" and target.state:lower() or ""
  if not ALLOWED_STATES[state] then return not_assessed("endpoint_not_open") end
  if target.tls ~= false then return not_assessed("tls_forbidden") end
  if type(target.ip) ~= "string" or target.ip == "" or target.ip ~= args.endpoint_ip
    or type(target.port) ~= "number" or target.port ~= endpoint_port then
    return not_assessed("endpoint_mismatch")
  end
  local protocol = args.check == "wdb" and "udp" or "tcp"
  if target.protocol ~= protocol then return not_assessed("protocol_mismatch") end
  if args.disallow_exposure == false then return not_assessed("policy_disabled") end
  if args.check == "jdwp" then return check_jdwp(target, args) end
  if args.check == "wdb" then return check_wdb(target, args) end
  return check_ajp(target, args)
end

return { api_version = 1, action = action }
