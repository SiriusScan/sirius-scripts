-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  vantage_class = true,
  require_authentication = true,
  protocol_level = true,
}

local valid_vantages = {
  internal = true,
  external = true,
  loopback = true,
}

-- CleanSession/CleanStart = 1, Will = 0, Username = 0, Password = 0, KeepAlive = 10s, ClientId = "siriusprobe"
local CONNECT_V311 = "\x10\x17\x00\x04MQTT\x04\x02\x00\x0a\x00\x0bsiriusprobe"
local CONNECT_V500 = "\x10\x18\x00\x04MQTT\x05\x02\x00\x0a\x00\x00\x0bsiriusprobe"

local function valid_policy_id(value)
  return type(value) == "string"
    and #value >= 1
    and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function action(target, args)
  if type(args) ~= "table" then return {} end
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if target.protocol ~= "tcp"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or target.port ~= args.endpoint_port
    or args.require_authentication ~= true
    or not valid_policy_id(args.policy_id)
    or not valid_vantages[args.vantage_class] then
    return {}
  end

  local level = 4
  if args.protocol_level ~= nil then
    if type(args.protocol_level) ~= "number"
      or math.type(args.protocol_level) ~= "integer"
      or (args.protocol_level ~= 4 and args.protocol_level ~= 5) then
      return {}
    end
    level = args.protocol_level
  end

  local probe = CONNECT_V311
  if level == 5 then
    probe = CONNECT_V500
  end

  local ok, response = pcall(sirius.call, "tcp.exchange", probe, 4)
  if not ok or type(response) ~= "table" or type(response.data) ~= "string" or #response.data ~= 4 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local b1, b2, b3, b4 = response.data:byte(1, 4)
  if b1 ~= 0x20 or b3 ~= 0x00 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if level == 4 and b2 ~= 0x02 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if level == 5 and (b2 < 2 or b2 > 127) then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  if b4 ~= 0x00 then
    if level == 4 and b4 >= 1 and b4 <= 5 then
      return {
        verdict = "not_vulnerable",
        data = {
          outcome = "not_matched",
          observation = {
            protocol_level = level,
            session_accepted = false,
            return_code = b4,
            username_sent = false,
            client_cert_used = false,
            policy_id = args.policy_id,
            vantage_class = args.vantage_class,
          },
        },
      }
    end
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local metadata = {
    protocol_level = level,
    session_accepted = true,
    username_sent = false,
    client_cert_used = false,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
  }

  return {
    verdict = "vulnerable",
    findings = {{
      id = "anonymous-connect",
      title = "MQTT broker accepts a connection without authentication",
      severity = "medium",
      evidence = "The MQTT broker returned a zero CONNACK reason code to a credentialless CONNECT probe with no username, password, or client certificate under a policy requiring client authentication.",
      metadata = metadata,
      references = {
        "https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html",
      },
    }},
  }
end

return { api_version = 1, action = action }
