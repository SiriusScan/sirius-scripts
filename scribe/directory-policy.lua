-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  disallow_plain_sasl = true,
}

local function action(target, args)
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if target.protocol ~= "tcp" or target.tls ~= false
    or target.ip == "" or target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port
    or args.disallow_plain_sasl ~= true or type(args.policy_id) ~= "string"
    or #args.policy_id > 253 or not args.policy_id:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") then
    return {}
  end

  local ok, response = pcall(sirius.call, "ldap.rootdse")
  if not ok or type(response) ~= "table" or response.complete ~= true
    or type(response.advertised_sasl) ~= "table" or #response.advertised_sasl == 0 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local plain = false
  for _, mechanism in ipairs(response.advertised_sasl) do
    if mechanism == "PLAIN" then plain = true end
  end
  local metadata = {
    bind_state = "anonymous",
    attribute_class = "supportedSASLMechanisms",
    advertised_sasl = response.advertised_sasl,
    transport_encrypted = false,
    prerequisite_met = plain,
    impact_demonstrated = false,
    policy_id = args.policy_id,
  }
  if not plain then return { verdict = "not_vulnerable", data = { outcome = "not_matched", observation = metadata } } end

  return {
    verdict = "vulnerable",
    findings = {{
      id = "ldap-plain-sasl",
      title = "LDAP advertises SASL PLAIN on a cleartext connection",
      severity = "low",
      evidence = "The anonymous cleartext Root DSE search returned PLAIN in supportedSASLMechanisms, which the selected policy disallows.",
      metadata = metadata,
      references = { "https://www.rfc-editor.org/rfc/rfc4513.html" },
    }},
  }
end

return { api_version = 1, action = action }
