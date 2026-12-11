-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp","tcp"]}}

local owners = {
  ["gc-tcp"] = "_gc._tcp",
  ["autodiscover-tcp"] = "_autodiscover._tcp",
  ["kerberos-tcp"] = "_kerberos._tcp",
  ["kerberos-udp"] = "_kerberos._udp",
  ["kpasswd-tcp"] = "_kpasswd._tcp",
  ["kpasswd-udp"] = "_kpasswd._udp",
  ["ldap-tcp"] = "_ldap._tcp",
  ["sip-tcp"] = "_sip._tcp",
  ["sip-udp"] = "_sip._udp",
  ["xmpp-server-tcp"] = "_xmpp-server._tcp",
  ["xmpp-client-tcp"] = "_xmpp-client._tcp",
}

local allowed_args = {
  service = true, domain = true, endpoint_ip = true, endpoint_port = true,
  resolver_transport = true,
}

local reasons = {
  invalid_args = "The SRV observation requires a supported service, domain, and resolver endpoint.",
  tls_forbidden = "The SRV observation requires a cleartext resolver endpoint.",
  endpoint_mismatch = "The target does not match the selected resolver endpoint.",
  transport_error = "The SRV request could not run.",
  incomplete_reply = "The DNS reply did not establish a complete authoritative SRV count.",
  observed = "Counted the SRV records in a complete authoritative DNS reply.",
}

local function assessment(code, count)
  local observed = code == "observed"
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = observed and "observed" or "inconclusive",
        confidence = observed and "high" or "none",
        summary = reasons[code],
        observations = observed and { srv_record_count = count } or nil,
      },
      reason = { status = "unknown", code = code, detail = reasons[code] },
    },
  }
end

local function valid_domain(domain)
  if type(domain) ~= "string" or #domain == 0 or #domain > 253
    or domain:sub(1, 1) == "." or domain:sub(-1) == "."
    or domain:find("..", 1, true) or domain:find("[^A-Za-z0-9.%-]") then
    return false
  end
  local final_label
  for label in domain:gmatch("[^.]+") do
    if #label > 63 or label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return false
    end
    final_label = label
  end
  return not final_label:match("^[0-9]+$")
end

local function action(target, args)
  if type(args) ~= "table" then return assessment("invalid_args") end
  for key in pairs(args) do
    if not allowed_args[key] then return assessment("invalid_args") end
  end
  local owner = owners[args.service]
  local transport = args.resolver_transport
  if not owner or not valid_domain(args.domain)
    or type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or math.type(args.endpoint_port) ~= "integer"
    or args.endpoint_port < 1 or args.endpoint_port > 65535
    or (transport ~= "udp" and transport ~= "tcp") then
    return assessment("invalid_args")
  end
  local qname = owner .. "." .. args.domain:lower()
  if #qname > 253 then return assessment("invalid_args") end
  if target.tls == true then return assessment("tls_forbidden") end
  -- The Scribe runtime validates target.ip as an IP literal when populated.
  if target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port or target.protocol ~= transport then
    return assessment("endpoint_mismatch")
  end

  local ok, res = pcall(sirius.call, "dns.query", qname, "SRV")
  if not ok then return assessment("transport_error") end
  if type(res) ~= "table" or res.complete ~= true
    or math.type(res.srv_record_count) ~= "integer" or res.srv_record_count < 0
    or res.srv_record_count > 64 then
    return assessment("incomplete_reply")
  end
  return assessment("observed", res.srv_record_count)
end

return { api_version = 1, action = action }
