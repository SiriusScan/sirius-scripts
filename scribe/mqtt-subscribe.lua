-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- Anonymous MQTT 3.1.1 broker version observation over cleartext TCP or TLS.
-- One session sends a fixed CONNECT with no credentials, a fixed SUBSCRIBE to
-- the literal topic "$SYS/broker/version" (never a wildcard), and DISCONNECT.
-- Only the payload of that one topic is used. Payloads of other topics are
-- discarded and counted. The module accepts no arguments and emits no findings.

-- CONNECT: MQTT level 4, CleanSession, KeepAlive 30, empty ClientID, no credentials.
local CONNECT_HEX = "100c00044d5154540402001e0000"
-- SUBSCRIBE: packet id 1, "$SYS/broker/version", requested QoS 0.
local SUBSCRIBE_HEX = "821800010013245359532f62726f6b65722f76657273696f6e00"
local DISCONNECT_HEX = "e000"
local VERSION_TOPIC = "$SYS/broker/version"
local MAX_REPLY = 16384

local REFUSALS = {
  [1] = "unacceptable_protocol_version",
  [2] = "identifier_rejected",
  [3] = "server_unavailable",
  [4] = "bad_username_or_password",
  [5] = "not_authorized",
}

local SUBACK_CODES = { [0] = true, [1] = true, [2] = true, [0x80] = true }

local reasons = {
  invalid_args = "The MQTT observation accepts no arguments.",
  endpoint_mismatch = "The target is not a TCP endpoint.",
  transport_error = "The MQTT session could not run.",
  not_mqtt = "The endpoint did not return an MQTT CONNACK.",
  subscribe_session_incomplete = "The broker accepted the connection but the subscribe session did not complete.",
  response_incomplete = "The MQTT reply was truncated or lacked a SUBACK.",
  invalid_response = "The MQTT reply was malformed.",
  connection_refused = "The MQTT broker refused the anonymous connection.",
  observed = "Observed an anonymous MQTT subscribe session.",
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
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then
    return nil
  end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

local function reply_bytes(res, index)
  if type(res) ~= "table" or type(res.replies) ~= "table" or type(res.replies[index]) ~= "table" then
    return nil
  end
  return decode_hex(res.replies[index].data_hex)
end

-- Classifies a 4-byte CONNACK. Returns the return code or nil.
local function connack_code(data)
  if not data or #data ~= 4 then return nil end
  local b1, b2, b3, rc = data:byte(1, 4)
  if b1 ~= 0x20 or b2 ~= 0x02 or b3 ~= 0x00 then return nil end
  if rc ~= 0 and not REFUSALS[rc] then return nil end
  return rc
end

local function refused(rc)
  return assessment("connection_refused", {
    connection_accepted = false,
    connack_return_code = rc,
    refusal_reason = REFUSALS[rc],
    credentials_sent = false,
  })
end

local function fallback()
  local ok, res = pcall(sirius.call, "tcp.exchange",
    { { CONNECT_HEX, 4 }, { DISCONNECT_HEX, 0 } }, { encoding = "hex" })
  if not ok then return assessment("transport_error") end
  local rc = connack_code(reply_bytes(res, 1))
  if rc == nil then return assessment("not_mqtt") end
  if rc == 0 then return assessment("subscribe_session_incomplete") end
  return refused(rc)
end

-- Keeps printable ASCII only, trimmed and capped at 256 bytes.
local function clean_version(payload)
  if not utf8.len(payload) then return nil end
  local s = payload:gsub("[^\32-\126]", " "):gsub("  +", " "):match("^%s*(.-)%s*$")
  s = s:sub(1, 256)
  if s == "" then return nil end
  return s
end

-- Walks the packets after CONNACK. Returns a result table or a reason code.
local function walk(buf)
  local pos, len = 1, #buf
  local state = { unexpected_topic_count = 0 }
  while pos <= len do
    if pos + 1 > len then return "response_incomplete" end
    local first = buf:byte(pos)
    local ptype, flags = first >> 4, first & 0x0F
    local remaining, multiplier, cursor = 0, 1, pos + 1
    local done = false
    for step = 1, 4 do
      if cursor > len then return "response_incomplete" end
      local b = buf:byte(cursor)
      if step > 1 and b == 0 then return "invalid_response" end
      cursor = cursor + 1
      remaining = remaining + (b & 0x7F) * multiplier
      multiplier = multiplier * 128
      if b & 0x80 == 0 then
        done = true
        break
      end
    end
    if not done then return "invalid_response" end
    local body_start, body_end = cursor, cursor + remaining - 1
    if body_end > len then return "response_incomplete" end

    if ptype == 9 then
      if state.suback_rc ~= nil or first ~= 0x90 or remaining ~= 3 then
        return "invalid_response"
      end
      local packet_id, rc = string.unpack(">I2 B", buf, body_start)
      if packet_id ~= 1 or not SUBACK_CODES[rc] then return "invalid_response" end
      state.suback_rc = rc
    elseif ptype == 3 then
      local qos = (flags >> 1) & 0x03
      if qos == 3 then return "invalid_response" end
      if body_start + 1 > body_end then return "invalid_response" end
      local topic_len = string.unpack(">I2", buf, body_start)
      if topic_len == 0 then return "invalid_response" end
      local topic_start = body_start + 2
      local payload_start = topic_start + topic_len
      if qos > 0 then
        if topic_start + topic_len + 1 > body_end then return "invalid_response" end
        if string.unpack(">I2", buf, topic_start + topic_len) == 0 then
          return "invalid_response"
        end
        payload_start = payload_start + 2
      end
      if payload_start - 1 > body_end then return "invalid_response" end
      local topic = buf:sub(topic_start, topic_start + topic_len - 1)
      if topic ~= VERSION_TOPIC then
        -- Other topics: the payload is discarded unread and only counted.
        state.unexpected_topic_count = state.unexpected_topic_count + 1
      elseif state.suback_rc ~= nil and state.broker_version == nil then
        state.broker_version = clean_version(buf:sub(payload_start, body_end))
      end
      -- A version PUBLISH before SUBACK is ignored.
    else
      return "invalid_response"
    end
    pos = body_end + 1
  end
  if state.suback_rc == nil then return "response_incomplete" end
  return state
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then return assessment("invalid_args") end
  if target.protocol ~= "tcp" then return assessment("endpoint_mismatch") end

  -- TLS follows target.tls; the capability verifies the server certificate.
  local ok, res = pcall(sirius.call, "tcp.exchange",
    { { CONNECT_HEX, 4 }, { SUBSCRIBE_HEX, 5 }, { DISCONNECT_HEX, -1 } }, { encoding = "hex" })
  if not ok then return fallback() end

  local connack = reply_bytes(res, 1)
  local reply2, reply3 = reply_bytes(res, 2), reply_bytes(res, 3)
  if not connack or not reply2 or not reply3 then return assessment("invalid_response") end
  local rc = connack_code(connack)
  if rc == nil then return assessment("not_mqtt") end
  if rc ~= 0 then return refused(rc) end

  local buf = reply2 .. reply3
  if #buf > MAX_REPLY then return assessment("invalid_response") end
  local state = walk(buf)
  if type(state) == "string" then return assessment(state) end

  local observations = {
    connection_accepted = true,
    connack_return_code = 0,
    subscription_granted = state.suback_rc ~= 0x80,
    version_observed = state.broker_version ~= nil,
    broker_version = state.broker_version,
    credentials_sent = false,
    unexpected_topic_count = state.unexpected_topic_count,
  }
  if state.suback_rc ~= 0x80 then observations.granted_qos = state.suback_rc end
  return assessment("observed", observations)
end

return { api_version = 1, action = action }
