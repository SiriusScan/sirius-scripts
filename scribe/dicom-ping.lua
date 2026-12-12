-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- Sends one DICOM A-ASSOCIATE-RQ to the selected cleartext TCP endpoint
-- and reports only whether the association was accepted or rejected.
-- Emits verdict "unknown" and zero findings. It never claims a Called
-- AET check on a reject, and omits both AETs, the implementation UID
-- and version, and all presentation contexts.

local reasons = {
  invalid_args = "The DICOM observation requires valid calling_aet and called_aet arguments.",
  tls_forbidden = "The DICOM observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a cleartext TCP endpoint.",
  transport_error = "The DICOM association request could not run.",
  response_incomplete = "The DICOM reply was shorter than its PDU length.",
  invalid_response = "The DICOM reply had an invalid PDU header.",
  unexpected_pdu = "The DICOM reply was not an association accept or reject.",
  observed = "Read the DICOM association response PDU type.",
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

local function valid_aet(value)
  return type(value) == "string" and #value >= 1 and #value <= 16
    and value:match("^[A-Za-z0-9][A-Za-z0-9%._%-]*$") ~= nil
end

-- A-ASSOCIATE-RQ as in dicom.lua associate(): 68-byte fixed part plus
-- application, presentation, and user-information items (211 bytes).
local function build_request(calling_aet, called_aet)
  local application_context = string.pack(">B B s2",
    0x10, 0x0, "1.2.840.10008.3.1.1.1")
  local presentation_context = string.pack(">B B I2 B B B B B B s2 B B s2",
    0x20, 0x0, 0x2e, 0x1, 0x0, 0x0, 0x0,
    0x30, 0x0, "1.2.840.10008.1.1",
    0x40, 0x0, "1.2.840.10008.1.2")
  local userinfo_context = string.pack(">B B I2 B B I2 I4 B B s2 B B s2",
    0x50, 0x0, 0x3a,
    0x51, 0x0, 0x04, 0x4000,
    0x52, 0x0, "1.2.276.0.7230010.3.0.3.6.2",
    0x55, 0x0, "OFFIS_DCMTK_362")
  local body = string.pack(">I2 I2 c16 c16 c32",
      0x1, 0x0, ("%-16s"):format(called_aet), ("%-16s"):format(calling_aet), "")
    .. application_context .. presentation_context .. userinfo_context
  return string.pack(">B B I4", 0x01, 0x0, #body) .. body
end

local function parse(data)
  if #data < 6 then return "response_incomplete" end
  local pdu_type, _, pdu_len = string.unpack(">B B I4", data)
  if pdu_len < 4 or pdu_len > 128000 then return "invalid_response" end
  if pdu_len > #data - 6 then return "response_incomplete" end
  if pdu_len < #data - 6 then return "invalid_response" end
  if pdu_type == 0x02 then
    if pdu_len < 68 then return "invalid_response" end
  elseif pdu_type == 0x03 then
    if pdu_len ~= 4 then return "invalid_response" end
  else
    return "unexpected_pdu"
  end
  return "observed", {
    dicom_association_accepted = pdu_type == 0x02,
    association_rejected = pdu_type == 0x03,
    pdu_type = pdu_type,
  }
end

local function action(target, args)
  if type(args) ~= "table" then return assessment("invalid_args") end
  for key in pairs(args) do
    if key ~= "calling_aet" and key ~= "called_aet" then
      return assessment("invalid_args")
    end
  end
  if not valid_aet(args.calling_aet) or not valid_aet(args.called_aet) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "tcp"
    or math.type(target.port) ~= "integer"
    or target.port < 1 or target.port > 65535 then
    return assessment("endpoint_mismatch")
  end

  local req_hex = to_hex(build_request(args.calling_aet, args.called_aet))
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
