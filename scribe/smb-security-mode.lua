-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- Reads the SMB1 security mode from one Negotiate Protocol response.
-- Scope: direct-hosted SMB over cleartext TCP (typically TCP/445). The
-- TCP/139 NetBIOS session-service path is out of scope; this module sends
-- a raw NBSS-framed SMB1 request on the selected TCP endpoint itself.
-- Emits verdict "unknown" and zero findings. It omits the account used,
-- domain, server name, GUID, security blob, server challenge, and the
-- server time and timezone.

local reasons = {
  invalid_args = "The SMB security mode observation accepts no arguments.",
  tls_forbidden = "The SMB security mode observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a cleartext TCP endpoint.",
  transport_error = "The SMB negotiate request could not run.",
  response_incomplete = "The SMB reply was shorter than its NBSS length.",
  invalid_response = "The SMB reply was not a valid SMB1 negotiate response.",
  smb2_response = "The endpoint answered with SMB2 instead of SMB1.",
  observed = "Read the security mode from the SMB1 negotiate response.",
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

local function to_hex(data)
  return (data:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then return nil end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

-- SMB1 header (smb.lua smb_encode_header): deterministic PID 0x5349, MID 1.
-- Flags 0x18, Flags2 0x6045 (32-bit status, signing, long names).
local function build_request()
  local header = string.pack("<c4 B I4 B I2 I2 I8 I2 I2 I2 I2 I2",
    "\xffSMB", 0x72, 0, 0x18, 0x6045, 0, 0, 0, 0, 0x5349, 0, 1)
  local dialect = string.pack("<BzBz", 2, "NT LM 0.12", 2, "")
  local body = header .. string.pack("<B", 0) .. string.pack("<I2", #dialect) .. dialect
  local nbss = string.char(0, (#body >> 16) & 0xff, (#body >> 8) & 0xff, #body & 0xff)
  return nbss .. body
end

local function parse(data)
  if #data < 4 then return "response_incomplete" end
  if data:byte(1) ~= 0x00 then return "invalid_response" end
  local nbss_len = (data:byte(2) << 16) | (data:byte(3) << 8) | data:byte(4)
  if nbss_len > #data - 4 then return "response_incomplete" end
  if nbss_len < #data - 4 then return "invalid_response" end
  if #data < 36 then return "invalid_response" end
  local magic = data:sub(5, 8)
  if magic == "\xfeSMB" then return "smb2_response" end
  if magic ~= "\xffSMB" then return "invalid_response" end
  if data:byte(9) ~= 0x72 then return "invalid_response" end
  if string.unpack("<I4", data, 10) ~= 0 then return "invalid_response" end
  if (data:byte(14) & 0x80) == 0 then return "invalid_response" end
  if #data < 37 then return "invalid_response" end
  if data:byte(37) ~= 17 then return "invalid_response" end
  -- Word count 17 means 34 parameter bytes, then a 2-byte byte count.
  if #data < 37 + 34 + 2 then return "invalid_response" end
  if string.unpack("<I2", data, 38) ~= 0 then return "invalid_response" end
  -- Parameters after dialect_index: "<BI2 I2 I4 I4 I4 I4" (smb.lua:979);
  -- the first byte is security_mode.
  local sec_mode = data:byte(40)
  local byte_count = string.unpack("<I2", data, 72)
  if byte_count ~= #data - 73 then return "invalid_response" end
  return "observed", {
    smb1_security_mode = sec_mode & 0x0f,
    authentication_level_user = (sec_mode & 1) ~= 0,
    challenge_response_supported = (sec_mode & 2) ~= 0,
    message_signing = ((sec_mode & 8) ~= 0) and 2 or (((sec_mode & 4) ~= 0) and 1 or 0),
  }
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "tcp"
    or math.type(target.port) ~= "integer"
    or target.port < 1 or target.port > 65535 then
    return assessment("endpoint_mismatch")
  end

  local req_hex = to_hex(build_request())
  local ok, res = pcall(sirius.call, "tcp.exchange", req_hex, nil, { encoding = "hex" })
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
