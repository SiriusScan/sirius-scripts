-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- Observes the IBM DB2 Administration Server (DAS) release over one cleartext
-- TCP session. The five requests are the db2-das-info NSE transactions,
-- byte for byte; the fourth is send-only. The module reports the release and,
-- when present, the profile ServerType and numeric Platform code. It omits
-- system and host names, addresses, ports, instance and database sections,
-- paths, authentication settings, and the raw profile. The verdict is unknown
-- and no findings are emitted.

local TX1_HEX = "00000000444232444153202020202020010400000010397a00050000000000000000000002"
  .. "0d0000000000000d0000000c0000004a00"
local TX2_HEX = "00000000444232444153202020202020010400000010397a00050000000000000000000005"
  .. "2c0000000000002c0000000c0000000859e71f4b79f0907285e08f3e384538e3e512c43be97de2"
  .. "f5f078cc816f875f91"
local TX3_HEX = "00000000444232444153202020202020010400000010397a0005000000000000000000000a"
  .. "5d0000000000000d0000000c0000004a01000000100000000c0000004cffffffff000000200000"
  .. "000c00000004000004b86462326461734b6e6f776e4473637600000000200000000c0000000400"
  .. "0004b86462324b6e6f776e4473637653727600"
local TX4_HEX = "00000000444232444153202020202020010400000010397a00050000000000000000000006"
  .. "ca0000000000000d0000000c0000004a01000000200000000c0000000800000000000003480000"
  .. "00004afb429000002493000000100000000c0000004cffffffff000000100000000c0000004cff"
  .. "ffffff000000200000000c00000004000004b86462324b6e6f776e447363765372760000000020"
  .. "0000000c00000004000004b86462326461734b6e6f776e44736376000000000c0000000c000000"
  .. "04000000100000000c0000004cffffffff000000100000000c0000004cffffffff000000110000"
  .. "000c00000004000004b800"
local TX5_HEX = "00000000444232444153202020202020010400000010397a00050000000000000000000006"
  .. "a4000000000000200000000c00000004000004b86462326461734b6e6f776e44736376000000"
  .. "00200000000c00000004000004b86462324b6e6f776e4473637653727600000000100000000c"
  .. "0000004c00000000000000100000000c0000004c00000001000000100000000c0000004c0000"
  .. "00000000000c0000000c00000008000000100000000c0000004c00000001000000180000000c"
  .. "000000080000000c0000000c00000018"

local HEADER_LEN = 41
local MAGIC = "\0\0\0\0DB2DAS"
local VERSION_OFFSET = 97
local INFO_LENGTH_OFFSET = 158
local INFO_OFFSET = 160
local PROFILE_OFFSET = 37

local reasons = {
  invalid_args = "The DB2 DAS observation accepts no arguments.",
  tls_forbidden = "The DB2 DAS observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a TCP endpoint.",
  transport_error = "The DB2 DAS exchange could not run.",
  not_db2das = "A reply did not begin with a DB2DAS header.",
  response_incomplete = "A DB2DAS reply was shorter than its declared length.",
  invalid_response = "A DB2DAS reply was malformed or did not carry a server profile.",
  observed = "Observed the DB2 Administration Server release.",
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

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then return nil end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

-- Returns the data section of one DB2DAS packet, or nil and a reason code.
local function read_packet(reply)
  local prefix = math.min(#reply, #MAGIC)
  if reply:sub(1, prefix) ~= MAGIC:sub(1, prefix) then return nil, "not_db2das" end
  if #reply < HEADER_LEN then return nil, "response_incomplete" end
  local format = reply:sub(23, 24) == "9z" and "<I4" or ">I4"
  local data_len = string.unpack(format, reply, 38)
  if #reply < HEADER_LEN + data_len then return nil, "response_incomplete" end
  if #reply > HEADER_LEN + data_len then return nil, "invalid_response" end
  return reply:sub(HEADER_LEN + 1)
end

-- Converts SQLmmnnf... to <major>.<nn>.<f...>, stripping a leading zero
-- from the two-digit major only.
local function release_from(version)
  local major, minor, fixpack = version:match("^SQL(%d%d)(%d%d)(%d+)$")
  if not major or #fixpack > 16 then return nil end
  local release = string.format("%d.%s.%s", tonumber(major), minor, fixpack)
  if not release:match("^[0-9][0-9]?%.[0-9][0-9]%.[0-9]+$") then return nil end
  return release
end

local function parse_profile(data)
  if #data < INFO_LENGTH_OFFSET + 1 then return nil end
  local nul = data:find("\0", VERSION_OFFSET)
  if not nul or nul >= INFO_LENGTH_OFFSET then return nil end
  local release = release_from(data:sub(VERSION_OFFSET, nul - 1))
  if not release then return nil end
  local info_len = string.unpack(">I2", data, INFO_LENGTH_OFFSET) - 4
  if info_len < PROFILE_OFFSET - 1 or INFO_OFFSET - 1 + info_len > #data then return nil end
  local info = data:sub(INFO_OFFSET, INFO_OFFSET - 1 + info_len)
  local profile = "\n" .. info:sub(PROFILE_OFFSET)

  local observations = { das_profile_observed = true, release = release }
  local server_type = profile:match("\nServerType=([^\r\n;]+)")
  if server_type and #server_type >= 3 and #server_type <= 32
    and server_type:match("^DB2[A-Z0-9_]+$") then
    observations.platform = server_type
  end
  local code = profile:match("\nPlatform=(%d+)[\r\n]") or profile:match("\nPlatform=(%d+)$")
  if code and #code <= 5 and tonumber(code) <= 65535 then
    observations.platform_code = math.tointeger(tonumber(code))
  end
  return observations
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "tcp" then return assessment("endpoint_mismatch") end

  local ok, res = pcall(sirius.call, "tcp.exchange",
    { { TX1_HEX }, { TX2_HEX }, { TX3_HEX }, { TX4_HEX, 0 }, { TX5_HEX } },
    { encoding = "hex" })
  if not ok then return assessment("transport_error") end
  if type(res) ~= "table" or type(res.replies) ~= "table" or #res.replies ~= 5 then
    return assessment("invalid_response")
  end
  local data
  for _, index in ipairs({ 1, 2, 3, 5 }) do
    local entry = res.replies[index]
    local reply = type(entry) == "table" and decode_hex(entry.data_hex)
    if not reply then return assessment("invalid_response") end
    if #reply > 0 then
      local packet, err = read_packet(reply)
      if not packet then return assessment(err) end
      data = packet
    elseif index == 5 then
      return assessment("response_incomplete")
    end
  end
  local observations = parse_profile(data)
  if not observations then return assessment("invalid_response") end
  return assessment("observed", observations)
end

return { api_version = 1, action = action }
