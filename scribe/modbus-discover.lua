-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- Single-unit Modbus Read Device Identification observation. It sends one
-- MEI 0x2B / 0x0E request for the caller-selected unit only and never
-- enumerates unit IDs. It returns verdict "unknown" with no findings.

local reasons = {
  invalid_args = "The Modbus observation requires exactly one unit_id argument in 1..246.",
  tls_forbidden = "The Modbus observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a TCP endpoint.",
  transport_error = "The Modbus Read Device Identification exchange could not run.",
  response_incomplete = "The Modbus reply was truncated or incomplete.",
  invalid_response = "The Modbus reply was malformed.",
  observed = "Observed the Modbus device identification reply for the selected unit.",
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

local function sanitize_ascii(value)
  local cleaned = value:gsub("[^ -~]", " "):gsub("  +", " "):match("^%s*(.-)%s*$")
  if #cleaned > 128 then cleaned = cleaned:sub(1, 128) end
  return cleaned
end

local BASIC_FIELDS = { [0x00] = "vendor_name", [0x01] = "product_code", [0x02] = "firmware_revision" }

local function action(target, args)
  if type(args) ~= "table" then return assessment("invalid_args") end
  for key in pairs(args) do
    if key ~= "unit_id" then return assessment("invalid_args") end
  end
  if type(args.unit_id) ~= "number" then return assessment("invalid_args") end
  local unit_id = math.tointeger(args.unit_id)
  if unit_id == nil or unit_id < 1 or unit_id > 246 then return assessment("invalid_args") end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "tcp"
    or math.type(target.port) ~= "integer"
    or target.port < 1 or target.port > 65535 then
    return assessment("endpoint_mismatch")
  end

  local req_hex = string.format("000000000005%02x2b0e0100", unit_id)
  local ok, res = pcall(sirius.call, "tcp.exchange", req_hex, nil, { encoding = "hex" })
  if not ok then return assessment("transport_error") end
  if type(res) ~= "table" then return assessment("invalid_response") end
  local data = decode_hex(res.data_hex)
  if data == nil then return assessment("invalid_response") end
  if #data == 0 then return assessment("transport_error") end
  if #data < 9 then return assessment("response_incomplete") end

  local tx_id, proto_id, mbap_len, unit_byte, func = string.unpack(">I2I2I2BB", data, 1)
  if tx_id ~= 0 or proto_id ~= 0 then return assessment("invalid_response") end
  if mbap_len < 2 then return assessment("invalid_response") end
  if mbap_len > #data - 6 then return assessment("response_incomplete") end
  if mbap_len < #data - 6 then return assessment("invalid_response") end
  if unit_byte ~= unit_id then return assessment("invalid_response") end

  if func == 0xAB then
    if #data ~= 9 then return assessment("invalid_response") end
    return assessment("observed", {
      modbus_device_id_objects = 0,
      unit_id = unit_id,
      exception_code = data:byte(9),
    })
  end
  if func ~= 0x2B then return assessment("invalid_response") end
  if #data < 14 then return assessment("response_incomplete") end
  local mei_type, read_code, more_byte = data:byte(9), data:byte(10), data:byte(12)
  local num_objects = data:byte(14)
  if mei_type ~= 0x0E or read_code ~= 0x01 then return assessment("invalid_response") end
  if more_byte ~= 0x00 and more_byte ~= 0xFF then return assessment("invalid_response") end

  local observations = { unit_id = unit_id, more_follows = more_byte == 0xFF }
  local seen_basic = {}
  local count = 0
  local offset = 15
  for _ = 1, num_objects do
    if offset + 1 > #data then return assessment("invalid_response") end
    local obj_id, obj_len = data:byte(offset), data:byte(offset + 1)
    if offset + 2 + obj_len > #data + 1 then return assessment("invalid_response") end
    local field = BASIC_FIELDS[obj_id]
    if field then
      if seen_basic[obj_id] then return assessment("invalid_response") end
      seen_basic[obj_id] = true
      local value = sanitize_ascii(data:sub(offset + 2, offset + 1 + obj_len))
      count = count + 1
      if value ~= "" then observations[field] = value end
    end
    offset = offset + 2 + obj_len
  end
  if offset ~= #data + 1 then return assessment("invalid_response") end
  observations.modbus_device_id_objects = count
  return assessment("observed", observations)
end

return { api_version = 1, action = action }
