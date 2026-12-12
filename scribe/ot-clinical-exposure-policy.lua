-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true, endpoint_port = true, check = true, policy_id = true,
  vantage_class = true, disallow_exposure = true, unit_id = true,
  calling_aet = true, called_aet = true,
}
local valid_checks = { modbus = true, hartip = true, dicom = true }
local valid_vantages = { internal = true, external = true, loopback = true }
local ALLOWED_STATES = { [""] = true, open = true, unfiltered = true, ["open|filtered"] = true }

local HART_INIT_HEX = "010000000001000d0100004e20"
local HART_CMD0_HEX = "010003000002000d0280000082"
local ICS_REFERENCE = "https://www.cisa.gov/resources-tools/resources/ics-recommended-practices"

local function not_assessed(reason)
  return {
    verdict = "unknown",
    data = { outcome = "not_assessed", reason = reason, observation_complete = false },
  }
end

local function inconclusive(reason, extra)
  local data = extra or {}
  data.outcome = "inconclusive"
  data.reason = reason
  data.observation_complete = false
  return { verdict = "unknown", data = data }
end

local function not_matched(protocol, reason, extra)
  local data = extra or {}
  data.outcome = "not_matched"
  data.reason = reason
  data.protocol = protocol
  data.observation_complete = true
  return { verdict = "not_vulnerable", data = data }
end

-- Observations contain only the protocol and explicitly retained numeric/boolean fields.
local function matched(args, observations, finding, condition_id)
  local metadata = {
    condition_id = condition_id,
    authenticated = false,
    transport_encrypted = false,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
    observation_complete = true,
  }
  for key, value in pairs(observations) do metadata[key] = value end
  observations.outcome = "matched"
  observations.observation_complete = true
  finding.severity = "high"
  finding.metadata = metadata
  return { verdict = "vulnerable", data = observations, findings = { finding } }
end

local function valid_identifier(value)
  return type(value) == "string" and #value >= 1 and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function valid_aet(value)
  return type(value) == "string" and #value >= 1 and #value <= 16
    and value:match("^[A-Za-z0-9][A-Za-z0-9%._%-]*$") ~= nil
end

local function valid_integer_range(value, lo, hi)
  if type(value) ~= "number" then return nil end
  local n = math.tointeger(value)
  if n == nil or n < lo or n > hi then return nil end
  return n
end

local function valid_endpoint_ip(value)
  if type(value) ~= "string" or #value < 1 or #value > 253 then return false end
  for i = 1, #value do
    local byte = value:byte(i)
    if byte <= 32 or byte >= 127 then return false end
  end
  return true
end

local function to_hex(data)
  return (data:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function decode_hex(hex)
  if type(hex) ~= "string" or #hex % 2 ~= 0 or not hex:match("^%x*$") then return nil end
  return (hex:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

local function check_modbus(target, args, unit_id)
  local req_hex = string.format("000000000005%02x2b0e0100", unit_id)
  local ok, res = pcall(sirius.call, "tcp.exchange", req_hex, nil, { encoding = "hex" })
  if not ok then return inconclusive("transport_error") end
  if type(res) ~= "table" then return inconclusive("invalid_response") end
  local data = decode_hex(res.data_hex)
  if data == nil then return inconclusive("invalid_response") end
  if #data == 0 then return inconclusive("transport_error") end
  if #data < 9 then return inconclusive("response_incomplete") end

  local tx_id, proto_id, mbap_len, unit_byte, func = string.unpack(">I2I2I2BB", data, 1)
  if tx_id ~= 0 or proto_id ~= 0 or mbap_len < 2 then return inconclusive("invalid_response") end
  if mbap_len > #data - 6 then return inconclusive("response_incomplete") end
  if mbap_len < #data - 6 or unit_byte ~= unit_id then return inconclusive("invalid_response") end

  if func == 0xAB then
    if #data ~= 9 then return inconclusive("invalid_response") end
    local exc = data:byte(9)
    if exc == 0 then return inconclusive("invalid_response") end
    return not_matched("modbus_tcp", "modbus_exception", {
      unit_id = unit_id, exception_code = exc, basic_object_count = 0,
    })
  end
  if func ~= 0x2B then return inconclusive("invalid_response") end
  if #data < 14 then return inconclusive("response_incomplete") end
  local mei_type, read_code, more_byte, num_objects = data:byte(9), data:byte(10), data:byte(12), data:byte(14)
  if mei_type ~= 0x0E or read_code ~= 0x01 then return inconclusive("invalid_response") end
  if more_byte ~= 0x00 and more_byte ~= 0xFF then return inconclusive("invalid_response") end

  local seen_basic = {}
  local basic_count = 0
  local offset = 15
  for _ = 1, num_objects do
    if offset + 1 > #data then return inconclusive("invalid_response") end
    local obj_id, obj_len = data:byte(offset), data:byte(offset + 1)
    if offset + 2 + obj_len > #data + 1 then return inconclusive("invalid_response") end
    if obj_id == 0x00 or obj_id == 0x01 or obj_id == 0x02 then
      if seen_basic[obj_id] then return inconclusive("invalid_response") end
      seen_basic[obj_id] = true
      basic_count = basic_count + 1
    end
    -- Skip the contents of every object, including basic device identifiers.
    offset = offset + 2 + obj_len
  end
  if offset ~= #data + 1 then return inconclusive("invalid_response") end

  local observations = {
    protocol = "modbus_tcp",
    unit_id = unit_id,
    basic_object_count = basic_count,
    total_object_count = num_objects,
    more_follows = more_byte == 0xFF,
  }
  if basic_count == 0 then return not_matched("modbus_tcp", "no_device_id_objects", observations) end
  return matched(args, observations, {
    id = "modbus-mei-exposed",
    title = "Unauthenticated Modbus TCP device identification exposed",
    evidence = "The cleartext Modbus TCP endpoint answered an unauthenticated MEI Read Device Identification (0x2B/0x0E) request for the configured unit ID; vendor, product, firmware, and extended object strings were omitted.",
    references = {
      "https://modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf",
      ICS_REFERENCE,
    },
  }, "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-MODBUS-MEI-EXPOSED")
end

-- HART-IP's byte_count includes the eight-byte header.
local function check_hart_header(reply, want_id, want_seq)
  if #reply < 8 then return "response_incomplete", nil end
  local version, msg_type, msg_id, status = reply:byte(1, 4)
  local seq, byte_count = string.unpack(">I2I2", reply, 5)
  if byte_count > #reply then return "response_incomplete", nil end
  if byte_count ~= #reply then return "invalid_response", nil end
  if version ~= 1 or msg_type ~= 1 or msg_id ~= want_id or seq ~= want_seq then
    return "invalid_response", nil
  end
  return nil, status
end

local function check_hartip(target, args)
  local ok, res = pcall(sirius.call, "tcp.exchange",
    { { HART_INIT_HEX }, { HART_CMD0_HEX } }, { encoding = "hex" })
  if not ok then return inconclusive("transport_error") end
  if type(res) ~= "table" or type(res.replies) ~= "table"
    or type(res.replies[1]) ~= "table" or type(res.replies[2]) ~= "table" then
    return inconclusive("invalid_response")
  end
  local reply1 = decode_hex(res.replies[1].data_hex)
  local reply2 = decode_hex(res.replies[2].data_hex)
  if not reply1 or not reply2 then return inconclusive("invalid_response") end
  if #reply1 == 0 or #reply2 == 0 then return inconclusive("transport_error") end

  local err1, status1 = check_hart_header(reply1, 0, 1)
  if err1 then return inconclusive(err1) end
  if status1 ~= 0 then
    return not_matched("hartip", "hartip_session_rejected", { session_initiated = false, hartip_status = status1 })
  end
  local err2, status2 = check_hart_header(reply2, 3, 2)
  if err2 then return inconclusive(err2) end
  if status2 ~= 0 then
    return not_matched("hartip", "hartip_command_rejected", {
      session_initiated = true, command0_ack = false, hartip_status = status2,
    })
  end

  -- HART short-frame Command 0 ACK plus its XOR checksum.
  if #reply2 < 37 then return inconclusive("response_incomplete") end
  if reply2:byte(9) ~= 0x06 or reply2:byte(11) ~= 0 or reply2:byte(12) ~= #reply2 - 13 then
    return inconclusive("invalid_response")
  end
  local lrc = 0
  for i = 9, #reply2 - 1 do lrc = lrc ~ reply2:byte(i) end
  if lrc ~= reply2:byte(#reply2) then return inconclusive("invalid_response") end
  local resp_code = reply2:byte(13)
  if resp_code ~= 0 then
    return not_matched("hartip", "hart_command_error", {
      session_initiated = true, command0_ack = false, response_code = resp_code,
    })
  end
  if reply2:byte(15) ~= 0xFE then return inconclusive("invalid_response") end

  return matched(args, {
    protocol = "hartip",
    session_initiated = true,
    command0_ack = true,
    hart_protocol_major_revision = reply2:byte(19),
  }, {
    id = "hartip-exposed",
    title = "Unauthenticated cleartext HART-IP session and Command 0 exposed",
    evidence = "The cleartext TCP HART-IP endpoint accepted an unauthenticated Session Initiate and returned a checksum-verified Command 0 short-frame ACK; device unique ID, tags, and hardware codes were omitted.",
    references = {
      "https://www.fieldcommgroup.org/technologies/hart",
      ICS_REFERENCE,
    },
  }, "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-HARTIP-EXPOSED")
end

-- A-ASSOCIATE-RQ: fixed part plus application, presentation, and user-information items.
local function build_dicom_request(calling_aet, called_aet)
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

local function check_dicom(target, args)
  local req_hex = to_hex(build_dicom_request(args.calling_aet, args.called_aet))
  local ok, res = pcall(sirius.call, "tcp.exchange", req_hex, nil, { encoding = "hex" })
  if not ok or type(res) ~= "table" or res.data_hex == nil then return inconclusive("transport_error") end
  local data = decode_hex(res.data_hex)
  if data == nil then return inconclusive("invalid_response") end
  if #data < 6 then return inconclusive("response_incomplete") end

  local pdu_type, _, pdu_len = string.unpack(">B B I4", data)
  if pdu_len < 4 or pdu_len > 128000 then return inconclusive("invalid_response") end
  if pdu_len > #data - 6 then return inconclusive("response_incomplete") end
  if pdu_len < #data - 6 then return inconclusive("invalid_response") end
  if pdu_type == 0x03 then
    if pdu_len ~= 4 then return inconclusive("invalid_response") end
    return not_matched("dicom", "association_rejected", {
      pdu_type = 3, association_accepted = false, association_rejected = true,
    })
  end
  if pdu_type ~= 0x02 then return inconclusive("unexpected_pdu") end
  if pdu_len < 68 then return inconclusive("invalid_response") end

  return matched(args, {
    protocol = "dicom",
    pdu_type = 2,
    association_accepted = true,
  }, {
    id = "dicom-unauth-associate",
    title = "Unauthenticated cleartext DICOM association accepted",
    evidence = "The cleartext TCP DICOM endpoint returned an A-ASSOCIATE-AC PDU accepting an unauthenticated association request without TLS or client authentication; AE titles, implementation UIDs, and presentation contexts were omitted.",
    references = {
      "https://dicom.nema.org/medical/dicom/current/output/html/part08.html",
      "https://dicom.nema.org/medical/dicom/current/output/html/part15.html",
    },
  }, "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-DICOM-UNAUTH-ASSOCIATE")
end

local function action(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then return not_assessed("invalid_args") end
  for key in pairs(args) do
    if not allowed_args[key] then return not_assessed("invalid_args") end
  end
  local check = args.check
  local endpoint_port = valid_integer_range(args.endpoint_port, 1, 65535)
  if not valid_checks[check] or not valid_identifier(args.policy_id)
    or not valid_vantages[args.vantage_class] or type(args.disallow_exposure) ~= "boolean"
    or not valid_endpoint_ip(args.endpoint_ip) or endpoint_port == nil then
    return not_assessed("invalid_args")
  end

  local unit_id
  if check == "modbus" then
    unit_id = valid_integer_range(args.unit_id, 1, 246)
    if unit_id == nil or args.calling_aet ~= nil or args.called_aet ~= nil then
      return not_assessed("invalid_args")
    end
  elseif check == "hartip" then
    if args.unit_id ~= nil or args.calling_aet ~= nil or args.called_aet ~= nil then
      return not_assessed("invalid_args")
    end
  elseif not valid_aet(args.calling_aet) or not valid_aet(args.called_aet) or args.unit_id ~= nil then
    return not_assessed("invalid_args")
  end

  local state = type(target.state) == "string" and target.state:lower() or ""
  if not ALLOWED_STATES[state] then return not_assessed("endpoint_not_open") end
  if target.tls ~= false then return not_assessed("tls_forbidden") end
  if target.protocol ~= "tcp" then return not_assessed("protocol_mismatch") end
  if type(target.ip) ~= "string" or target.ip == "" or target.ip ~= args.endpoint_ip
    or type(target.port) ~= "number" or target.port ~= endpoint_port then
    return not_assessed("endpoint_mismatch")
  end
  if args.disallow_exposure == false then return not_assessed("policy_disabled") end

  if check == "modbus" then return check_modbus(target, args, unit_id) end
  if check == "hartip" then return check_hartip(target, args) end
  return check_dicom(target, args)
end

return { api_version = 1, action = action }
