-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local reasons = {
  invalid_args = "Expected only the selected endpoint IP and port.",
  tls_forbidden = "The LDAP observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target does not match the selected TCP endpoint.",
  transport_error = "The LDAP Root DSE request could not run.",
  incomplete_reply = "The LDAP reply did not contain a complete Root DSE result.",
  observed = "Counted the naming contexts in the LDAP Root DSE result.",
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
        observations = observed and { naming_contexts_count = count } or nil,
      },
      reason = { code = code, detail = reasons[code] },
    },
  }
end

local function action(target, args)
  for key in pairs(args) do
    if key ~= "endpoint_ip" and key ~= "endpoint_port" then
      return assessment("invalid_args")
    end
  end
  if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or math.type(args.endpoint_port) ~= "integer"
    or args.endpoint_port < 1 or args.endpoint_port > 65535 then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "tcp" or target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port then
    return assessment("endpoint_mismatch")
  end

  local ok, res = pcall(sirius.call, "ldap.rootdse", "naming_contexts_count")
  if not ok then return assessment("transport_error") end
  if type(res) ~= "table" or res.complete ~= true
    or type(res.naming_contexts_count) ~= "number"
    or math.type(res.naming_contexts_count) ~= "integer"
    or res.naming_contexts_count < 0 or res.naming_contexts_count > 1048576 then
    return assessment("incomplete_reply")
  end
  return assessment("observed", res.naming_contexts_count)
end

return { api_version = 1, action = action }
