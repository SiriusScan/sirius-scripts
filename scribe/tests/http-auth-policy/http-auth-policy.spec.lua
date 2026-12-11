-- Evaluate one selected-origin GET against authentication transport policy.
-- Challenge values, form controls and destination URLs stay out of findings.
-- scribe-include: http-auth-parser.lua policy

local function selected_policy(args)
  if args.disallow_digest_md5 ~= true or type(args.policy_id) ~= "string"
      or #args.policy_id > 64 or not args.policy_id:match("^[a-zA-Z0-9][a-zA-Z0-9_.%-]*$")
      or (args.vantage_class ~= "internal" and args.vantage_class ~= "external"
        and args.vantage_class ~= "loopback") then
    return nil
  end
  return { policy_id = args.policy_id, vantage_class = args.vantage_class, policy_match = true }
end

local function valid_qop(value)
  if value == nil then return false end
  local pos = 1
  while pos <= #value do
    local token, ending = scan_token(value, skip_ows(value, pos, #value), #value)
    if token == "" then return false end
    ending = skip_ows(value, ending, #value)
    if ending > #value then return true end
    if value:byte(ending) ~= 44 then return false end
    pos = ending + 1
  end
  return false
end

local function digest_algorithm(challenge)
  local form = challenge.param_forms
  local params = challenge.params
  if form.realm ~= "quoted" or params.realm == nil or form.nonce ~= "quoted"
      or not challenge.nonce_nonempty then
    return nil
  end
  -- RFC 7616 section 3.3 specifies the syntax of registered parameters.
  for _, name in ipairs({ "domain", "opaque", "qop" }) do
    if form[name] and form[name] ~= "quoted" then return nil end
  end
  for _, name in ipairs({ "charset", "stale", "userhash" }) do
    if form[name] and (form[name] ~= "token" or params[name] == nil) then return nil end
  end
  if (form.qop and not valid_qop(params.qop)) or (form.charset and params.charset:lower() ~= "utf-8") then return nil end
  if not form.algorithm then return "MD5", true end
  if form.algorithm ~= "token" or not params.algorithm then return nil end
  local token = params.algorithm:upper()
  if token == "MD5" or token == "MD5-SESS" or token == "SHA-256" or token == "SHA-256-SESS"
      or token == "SHA-512-256" or token == "SHA-512-256-SESS" then
    return token, false
  end
end

local function challenge_policy(resp, encrypted)
  local status = resp.status
  if status ~= 401 then
    if status == 407 or (status == 200 and not resp.has_header("www-authenticate")) then
      return "not_matched", "not_matched"
    end
    return "unknown", "unknown"
  end
  local header = "www-authenticate"
  if resp.header_truncated(header) then return "unknown", "unknown" end
  local values = resp.header_values(header)
  for _, value in ipairs(values) do
    -- The scanner substitutes U+FFFD for invalid UTF-8 received on the wire.
    if value:find("\239\191\189", 1, true) then return "unknown", "unknown" end
  end
  local parsed = parse_header_values(values)
  if parsed.malformed or parsed.ambiguous or #parsed.challenges == 0 then
    return "unknown", "unknown"
  end

  local basic, digest, defaulted = "not_matched", "not_matched", nil
  for _, challenge in ipairs(parsed.challenges) do
    if challenge.scheme_lower == "basic" and not encrypted then
      if challenge.param_forms.realm ~= "quoted" or challenge.params.realm == nil then
        if basic ~= "matched" then basic = "unknown" end
      else
        basic = "matched"
      end
    elseif challenge.scheme_lower == "digest" then
      local algorithm, used_default = digest_algorithm(challenge)
      if algorithm == "MD5" then
        if digest ~= "matched" or not used_default then defaulted = used_default end
        digest = "matched"
      elseif algorithm == nil and digest ~= "matched" then
        digest = "unknown"
      end
    end
  end
  return basic, digest, defaulted
end

local function observe(ctx)
  local resp = ctx.http_get_selected_origin(ctx.args.path or "/", "password-form")
  local status = resp.status
  local complete = resp.ok and resp.headers_complete and resp.origin_scheme and resp.origin_class
    and resp.body_available and not resp.body_truncated and status >= 200 and status <= 599 and status ~= 421
  local basic, form, digest, defaulted = "unknown", "unknown", "unknown", nil
  local findings = {}
  local encrypted = resp.origin_scheme and (resp.origin_scheme == "https")
  local policy = selected_policy(ctx.args)

  local function add(id, title, reference, metadata)
    metadata.evidence_class = id == "digest-md5" and "policy" or "observed"
    metadata.observation_complete = true
    metadata.transport_encrypted = encrypted
    metadata.response_status = status
    metadata.scope = "origin"
    findings[#findings + 1] = {
      id = id, title = title, severity = "low", references = { reference }, metadata = metadata,
    }
  end

  if complete then
    basic, digest, defaulted = challenge_policy(resp, encrypted)
    if not policy then digest = "unknown" end
    if resp.password_form_action == "http" then
      form = "matched"
    elseif resp.password_form_action == "absent" then
      form = "not_matched"
    end
    if basic == "matched" then
      add("basic-over-http", "HTTP Basic challenge over cleartext",
        "https://www.rfc-editor.org/rfc/rfc7617.html", { challenge_scheme = "Basic" })
    end
    if form == "matched" then
      add("password-http", "Password form declares a cleartext HTTP action",
        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        { form_action_scheme = "http" })
    end
    if digest == "matched" then
      policy.challenge_scheme = "Digest"
      policy.algorithm = "MD5"
      policy.algorithm_defaulted = defaulted
      add("digest-md5", "HTTP Digest challenge permits legacy MD5",
        "https://www.rfc-editor.org/rfc/rfc7616.html", policy)
    end
  end

  local all_negative = basic == "not_matched" and form == "not_matched" and digest == "not_matched"
  return {
    identity = { service = resp.origin_scheme, confidence = complete and "high" or "none" },
    assessment = {
      verdict = "unknown",
      outcome = #findings > 0 and "matched" or all_negative and "not_matched" or "inconclusive",
      confidence = (#findings > 0 or all_negative) and "high" or "none",
      summary = #findings > 0 and "Observed an origin authentication policy condition."
        or "No origin authentication policy finding established.",
      observations = {
        transport_encrypted = encrypted,
        response_status = status,
        conditions = { basic_over_http = basic, password_http = form, digest_md5 = digest },
      },
    },
    findings = findings,
  }
end

local MODULE_SPEC = {
  id = "http-auth-policy",
  name = "HTTP Origin Authentication Policy",
  transport = "tcp",
  dispatch = { default_mode = "permissive", allowed_modes = { "permissive", "disabled" } },
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_read_bytes = 16384, max_path_bytes = 1024, max_findings = 3 },
  validate_args = function(args)
    if args.path ~= nil and (type(args.path) ~= "string" or args.path:find("[?#]")) then
      return false, "path must be an origin-form path without a query or fragment"
    end
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" and key ~= "path"
          and key ~= "policy_id" and key ~= "vantage_class" and key ~= "disallow_digest_md5" then
        return false, "unsupported policy argument"
      end
    end
    return true
  end,
  observe = observe,
}
