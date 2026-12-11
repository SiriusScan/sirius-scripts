-- scribe-include: http-auth-parser.lua policy
-- One origin-form request to the selected HTTP proxy listener.
local TITLE = "HTTP proxy requests Basic credentials on a cleartext client connection"
local REFERENCE = "https://www.rfc-editor.org/rfc/rfc7617.html"
local CHALLENGE_HEADER = "proxy-authenticate"

local function assessment(verdict, outcome, code, summary, obs)
  return {
    assessment = {
      verdict = verdict,
      outcome = outcome,
      confidence = (outcome == "matched" or outcome == "not_matched") and "high" or "none",
      summary = summary,
      observations = obs,
    },
    reason = { code = code, detail = summary },
  }
end

local function observe(ctx)
  local resp = ctx.http_get_selected_origin("/")
  local obs = { status = resp.status, observation_complete = false }
  if not resp.ok then
    return assessment("unknown", "unavailable", "request_failed",
      "The selected listener yielded no HTTP response.", obs)
  end
  if not resp.origin_scheme or not resp.headers_complete or resp.status < 200 or resp.status > 599 then
    return assessment("unknown", "inconclusive", "incomplete_response",
      "The selected listener response lacks confirmed transport, final status or complete headers.", obs)
  end

  obs.client_hop_encrypted = resp.origin_scheme == "https"
  if obs.client_hop_encrypted or resp.status ~= 407 then
    obs.observation_complete = true
    if obs.client_hop_encrypted then
      return assessment("unknown", "not_matched", "encrypted_client_hop",
        "The selected listener answered over TLS.", obs)
    end
    return assessment("unknown", "not_matched", "status_not_proxy_auth_required",
      "The selected listener returned a final status other than HTTP 407.", obs)
  end

  local parsed = parse_header_values(resp.header_values(CHALLENGE_HEADER))
  if parsed.header_count == 0 or parsed.malformed or parsed.ambiguous or resp.header_truncated(CHALLENGE_HEADER) then
    return assessment("unknown", "inconclusive", "incomplete_proxy_challenge",
      "HTTP 407 requires a complete, well-formed Proxy-Authenticate challenge.", obs)
  end

  local valid_basic, invalid_basic = false, false
  for _, challenge in ipairs(parsed.challenges) do
    if challenge.scheme_lower == "basic" then
      local charset = challenge.params.charset
      if challenge.param_forms.realm == "quoted" and challenge.params.realm ~= nil
          and (not challenge.param_forms.charset or (charset and charset:lower() == "utf-8")) then
        valid_basic = true
      else
        invalid_basic = true
      end
    end
  end

  if not valid_basic then
    if invalid_basic then
      return assessment("unknown", "inconclusive", "invalid_basic_challenge",
        "The Basic challenge lacks a valid realm or charset.", obs)
    end
    obs.observation_complete = true
    return assessment("unknown", "not_matched", "non_basic_challenge",
      "The selected listener advertised other proxy authentication schemes.", obs)
  end

  obs.scheme = "basic"
  obs.observation_complete = true
  local result = assessment("vulnerable", "matched", "cleartext_proxy_basic",
    "The selected listener returned HTTP 407 with a valid Basic challenge over cleartext HTTP.", obs)
  result.findings = {{
    id = "proxy-basic",
    title = TITLE,
    severity = "medium",
    evidence = result.assessment.summary,
    references = { REFERENCE },
    metadata = obs,
  }}
  return result
end

local MODULE_SPEC = {
  id = "http-proxy-policy",
  name = TITLE,
  transport = "tcp",
  identity = { services = { "http-proxy", "https-proxy", "http", "https", "ssl/http", "ssl/http-proxy" } },
  capabilities = { "http.get" },
  limits = { max_requests = 1 },
  observe = observe,
}
