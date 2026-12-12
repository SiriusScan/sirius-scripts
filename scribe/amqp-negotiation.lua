-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local function unknown(reason)
  return { verdict = "unknown", data = { observation_complete = false, reason = reason } }
end

return {
  api_version = 1,
  action = function(target, args)
    local service = (target.service or ""):lower()
    if target.protocol ~= "tcp" or target.port < 1 or target.state == "closed"
        or target.state == "filtered"
        or (service ~= "amqp" and service ~= "amqps" and service ~= "ssl/amqp") then
      return unknown("broker_endpoint_required")
    end

    if type(args.policy_id) ~= "string" or #args.policy_id > 64
        or not args.policy_id:match("^[A-Za-z0-9][A-Za-z0-9_.%-]*$")
        or args.require_transport_protection ~= true then
      return unknown("transport_policy_required")
    end
    for key in pairs(args) do
      if key ~= "policy_id" and key ~= "require_transport_protection" then
        return unknown("unexpected_policy_argument")
      end
    end

    local ok, greeting = pcall(sirius.call, "amqp.negotiate")
    if not ok or type(greeting) ~= "table" or greeting.observation_complete ~= true
        or greeting.protocol_version ~= "0-9-1" or type(greeting.transport_encrypted) ~= "boolean"
        or type(greeting.offered_mechanisms) ~= "table" or #greeting.offered_mechanisms < 1 then
      return unknown("greeting_unavailable")
    end

    local plain = false
    for _, mechanism in ipairs(greeting.offered_mechanisms) do
      if mechanism == "PLAIN" then plain = true end
    end

    local evidence = {
      protocol_version = greeting.protocol_version,
      transport_encrypted = greeting.transport_encrypted,
      offered_mechanisms = greeting.offered_mechanisms,
      observation_complete = true,
      policy_id = args.policy_id,
      prerequisite_met = plain and not greeting.transport_encrypted,
      impact_demonstrated = false,
    }
    local result = { verdict = "unknown", data = evidence }
    if evidence.prerequisite_met then
      result.findings = {{
        id = "plain",
        title = "AMQP advertises SASL PLAIN on an unencrypted transport",
        severity = "low",
        evidence = "The selected broker advertised PLAIN in AMQP 0-9-1 Connection.Start over plaintext TCP, contrary to the selected transport policy. Observation ended before the SASL response.",
        metadata = evidence,
        references = { "https://www.rabbitmq.com/docs/access-control" },
      }}
    end
    return result
  end,
}
