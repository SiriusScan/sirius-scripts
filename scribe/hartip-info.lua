-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- HART-IP session-initiate plus Command 0 (Read Unique Identifier) observation.
-- It sends no Command 20 or Command 84 request and returns verdict "unknown"
-- with no findings. Only numeric Command 0 codes are reported.

local INIT_HEX = "010000000001000d0100004e20"
local CMD0_HEX = "010003000002000d0280000082"

local reasons = {
  invalid_args = "The HART-IP observation accepts no arguments.",
  tls_forbidden = "The HART-IP observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a TCP endpoint.",
  transport_error = "The HART-IP session or Command 0 exchange could not run.",
  response_incomplete = "The HART-IP reply was truncated or incomplete.",
  invalid_response = "The HART-IP reply was malformed.",
  observed = "Observed the HART-IP Command 0 numeric device codes.",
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

-- Validates the 8-byte HART-IP header. byte_count is the total message length,
-- as in the NSE requests (13-byte messages carry byte_count 0x000d).
local function check_header(reply, want_id, want_seq)
  if #reply < 8 then return "response_incomplete" end
  local version, msg_type, msg_id, status = reply:byte(1), reply:byte(2), reply:byte(3), reply:byte(4)
  local seq, byte_count = string.unpack(">I2I2", reply, 5)
  if version ~= 1 or msg_type ~= 1 or msg_id ~= want_id or status ~= 0 or seq ~= want_seq then
    return "invalid_response"
  end
  if byte_count > #reply then return "response_incomplete" end
  if byte_count ~= #reply then return "invalid_response" end
  return nil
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

  local ok, res = pcall(sirius.call, "tcp.exchange",
    { { INIT_HEX }, { CMD0_HEX } }, { encoding = "hex" })
  if not ok then return assessment("transport_error") end
  if type(res) ~= "table" or type(res.replies) ~= "table"
    or type(res.replies[1]) ~= "table" or type(res.replies[2]) ~= "table" then
    return assessment("invalid_response")
  end
  local reply1 = decode_hex(res.replies[1].data_hex)
  local reply2 = decode_hex(res.replies[2].data_hex)
  if not reply1 or not reply2 then return assessment("invalid_response") end
  if #reply1 == 0 or #reply2 == 0 then return assessment("transport_error") end

  local err = check_header(reply1, 0, 1)
  if err then return assessment(err) end
  err = check_header(reply2, 3, 2)
  if err then return assessment(err) end

  -- HART short-frame ACK for Command 0 plus 1-byte XOR checksum.
  if #reply2 < 37 then return assessment("response_incomplete") end
  if reply2:byte(9) ~= 0x06 or reply2:byte(11) ~= 0
    or reply2:byte(12) ~= #reply2 - 13 or reply2:byte(13) ~= 0
    or reply2:byte(15) ~= 0xFE then
    return assessment("invalid_response")
  end
  local lrc = 0
  for i = 9, #reply2 - 1 do
    lrc = lrc ~ reply2:byte(i)
  end
  if lrc ~= reply2:byte(#reply2) then return assessment("invalid_response") end

  -- Command 0 fields at the offsets used by hartip-info.nse: expanded device
  -- type at byte 16, then preamble, revision bytes, device ID and counters.
  local expanded = string.unpack(">I2", reply2, 16)
  local manufacturer = string.unpack(">I2", reply2, 32)
  return assessment("observed", {
    hart_protocol_major_revision = reply2:byte(19),
    expanded_device_type_code = expanded,
    manufacturer_id_code = manufacturer,
    device_revision = reply2:byte(20),
    software_revision = reply2:byte(21),
  })
end

return { api_version = 1, action = action }
