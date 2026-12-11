local MAX_PATH_BYTES = 1024
local FETCH = "https://fetch.spec.whatwg.org/"

-- Passive http-cors classifiers

local POLICY_ARGUMENTS = {
  policy_id = true,
  vantage_class = true,
  resource_class = true,
  resource_host = true,
  resource_port = true,
  resource_scheme = true,
  resource_path = true,
}

local function policy_label(value)
  return type(value) == "string" and #value <= 128 and value:match("^[A-Za-z0-9][A-Za-z0-9._%-]*$") ~= nil
end

local function selected_policy(args, target)
  for key in pairs(args) do
    if not POLICY_ARGUMENTS[key] then return nil end
  end
  if not policy_label(args.policy_id) or not policy_label(args.vantage_class)
    or args.resource_class ~= "private"
    or type(args.resource_host) ~= "string" or args.resource_host:lower() ~= target.host:lower()
    or args.resource_port ~= target.port
    or args.resource_scheme ~= (target.tls and "https" or "http")
    or not validate_path_value(args.resource_path)
    or args.resource_path:find("?", 1, true) then
    return nil
  end
  return args
end

local function inconclusive(code, summary, status, unavailable)
  return {
    assessment = {
      verdict = "unknown",
      outcome = unavailable and "unavailable" or "inconclusive",
      confidence = "none",
      summary = summary,
      observations = { cors_null = "unknown", cors_wildcard = "unknown", response_status = status },
    },
    reason = { code = code, detail = summary },
  }
end

local function observe(ctx)
  local policy = selected_policy(ctx.args, ctx.target)
  if not policy then
    return inconclusive("protected_resource_policy_required", "The selected resource needs an explicit private-resource policy and observation vantage.")
  end

  local response = ctx.http_get_selected_origin(policy.resource_path)
  if not response.ok then
    return inconclusive("http_observation_unavailable", "The single GET did not yield a complete HTTP response.", nil, true)
  end
  if not response.headers_complete or response.origin_scheme ~= policy.resource_scheme
    or not response.origin_class or response.status < 200 or response.status >= 300 or response.status == 206 then
    return inconclusive("resource_response_inconclusive", "The GET did not yield complete headers from a successful response for the selected private resource.", response.status)
  end

  local diagnostics, seen = {}, {}
  local origin = classify_allow_origin(response, diagnostics, seen)
  local credential = classify_allow_credentials(response, diagnostics, seen)
  local origin_known = origin.state == "valid" or origin.state == "wildcard" or origin.state == "absent"
  local credential_known = credential.state == "valid" or credential.state == "absent"
  if not origin_known or not credential_known then
    return inconclusive("cors_declaration_ambiguous", "The response has ambiguous, malformed, or truncated CORS declaration fields.", response.status)
  end

  local evidence = {
    origin_class = origin.category,
    credential_support = credential.category == "true",
    resource_class = policy.resource_class,
    credentialless = true,
    policy_id = policy.policy_id,
    vantage_class = policy.vantage_class,
    resource_path = policy.resource_path,
    response_scheme = response.origin_scheme,
    response_status = response.status,
    evidence_class = "ordinary_http_response_declaration",
  }
  local finding
  if origin.category == "null_origin" and evidence.credential_support then
    evidence.prerequisite_met = true
    evidence.impact_demonstrated = false
    finding = {
      id = "cors-null",
      title = "Sensitive endpoint explicitly authorizes the null origin with credentials",
      severity = "info",
      evidence = "One credential-free GET returned a literal null allow-origin and a true allow-credentials declaration.",
      references = { FETCH },
      metadata = evidence,
    }
  elseif origin.category == "wildcard" then
    evidence.policy_match = true
    evidence.impact_demonstrated = false
    finding = {
      id = "cors-wildcard",
      title = "Non-public resource declares wildcard browser read access",
      severity = "low",
      evidence = "One credential-free GET returned a wildcard allow-origin on a resource designated private by policy.",
      references = { FETCH },
      metadata = evidence,
    }
  end

  local observations = {
    cors_null = finding and finding.id == "cors-null" and "matched" or "not_matched",
    cors_wildcard = finding and finding.id == "cors-wildcard" and "matched" or "not_matched",
    declaration = evidence,
  }
  return {
    identity = { service = response.origin_scheme, confidence = "high" },
    assessment = {
      verdict = evidence.policy_match and "vulnerable" or "unknown",
      outcome = finding and "matched" or "not_matched",
      confidence = "high",
      summary = finding and finding.evidence or "The scoped GET response declared neither selected CORS condition.",
      observations = observations,
    },
    findings = finding and { finding } or {},
  }
end

local MODULE_SPEC = {
  id = "web-origin-policy",
  name = "Protected Resource CORS Policy",
  transport = "tcp",
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_findings = 1, max_path_bytes = MAX_PATH_BYTES },
  observe = observe,
}
