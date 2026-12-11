-- Native Sirius-dialect HTTP authentication challenge observer (http-auth).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded, unauthenticated observation of HTTP 401 (WWW-Authenticate) and
-- HTTP 407 (Proxy-Authenticate) authentication challenges:
--   * Wire budget: strictly 1 native HTTP call per assessment ("http.get" by
--     default, or "http.head" when args.method == "HEAD"). Never retries,
--     never falls back between methods, never follows redirects.
--   * Zero credentials: never reads, acquires, forwards, or synthesizes
--     credentials, cookies, Authorization, or Proxy-Authorization headers.
--   * Secret omission: only allowlisted non-secret challenge metadata
--     parameters (realm, charset, algorithm, qop, stale, userhash, scope,
--     error, sanitized domain) are emitted; token68 blobs, nonces, opaque
--     values, unknown parameters, response bodies, and raw malformed header
--     values are never echoed.
--   * Observational only: always returns verdict = "unknown" and no findings.
--     Never infers login ability, account validity, auth bypass, or a CVE.
--
-- Supported arguments (args):
--   * args.path (or fallback alias args["http-auth.path"]):
--       Origin-form request path starting with "/" (default "/"), <= 1024 bytes.
--   * args.method:
--       "GET" (default, uses ctx.http_get -> "http.get") or
--       "HEAD" (uses ctx.http_head -> "http.head").
--       Any other method fails validate_args before any wire call.
--   * args.dispatch_mode:
--       "identity-filtered" (opt-in; requires matching supplied HTTP service),
--       "permissive" (default, including unknown service on nonstandard ports),
--       or "disabled" (zero-wire skip).
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MAX_PATH_BYTES = 1024
-- scribe-include: http-auth-parser.lua

local function build_summary(obs)
  local req_desc = obs.method .. " " .. obs.path
  if obs.challenge_state == "request_failed" then
    return "HTTP " .. req_desc .. " failed; no HTTP response observed."
  end
  local status_str = tostring(obs.status)
  if obs.challenge_state == "not_challenged" then
    return "HTTP " .. status_str .. " response observed via " .. req_desc .. " without an authentication challenge."
  end
  local header_label = obs.challenge_header == "proxy-authenticate" and "Proxy-Authenticate" or "WWW-Authenticate"
  if obs.challenge_state == "missing_header" then
    return "HTTP " .. status_str .. " response observed via " .. req_desc .. " without a " .. header_label .. " header."
  end
  local scheme_suffix = ""
  if obs.schemes and #obs.schemes > 0 then
    scheme_suffix = " (schemes: " .. table.concat(obs.schemes, ", ") .. ")"
  end
  if obs.challenge_state == "malformed" then
    return "HTTP " .. status_str .. " response observed via " .. req_desc .. " with malformed " .. header_label .. " header(s)" .. scheme_suffix .. "; raw challenge values omitted."
  end
  if obs.challenge_state == "ambiguous" then
    return "HTTP " .. status_str .. " response observed via " .. req_desc .. " with ambiguous " .. header_label .. " observation" .. scheme_suffix .. "."
  end
  return "HTTP " .. status_str .. " authentication challenge observed via " .. req_desc .. scheme_suffix .. "."
end

local function observe_http_auth(ctx)
  local path, path_err = resolve_path_arg(ctx.args)
  if path_err then
    error(path_err)
  end
  local method, method_err = resolve_method_arg(ctx.args)
  if method_err then
    error(method_err)
  end
  local tls = ctx.target.tls == true

  -- Strictly one unauthenticated native HTTP call; no request headers or credentials sent.
  local res
  if method == "HEAD" then
    res = ctx.http_head(path)
  else
    res = ctx.http_get(path)
  end

  path = path:match("^[^?]+") or "/"

  if not res.ok then
    local obs = {
      method = method,
      path = path,
      tls = tls,
      requests_sent = 1,
      credentials_sent = false,
      auth_required = false,
      challenge_scope = "none",
      challenge_state = "request_failed",
      header_count = 0,
      challenge_count = 0,
      omitted_secret_count = 0,
      diagnostics = { "http_request_failed" },
    }
    return {
      identity = {
        confidence = "none",
        basis = "Single bounded HTTP request failed before an HTTP status was observed.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = build_summary(obs),
        observations = obs,
      },
      reason = {
        code = "http_request_failed",
        detail = "Single bounded HTTP request did not yield a usable HTTP response.",
      },
    }
  end

  local status = res.status
  local auth_required = false
  local challenge_scope = "none"
  local challenge_header = nil
  local header_values = nil

  if status == 401 then
    auth_required = true
    challenge_scope = "origin"
    challenge_header = "www-authenticate"
    header_values = res.header_values("www-authenticate")
  elseif status == 407 then
    auth_required = true
    challenge_scope = "proxy"
    challenge_header = "proxy-authenticate"
    header_values = res.header_values("proxy-authenticate")
  else
    if res.has_header("www-authenticate") then
      challenge_header = "www-authenticate"
      header_values = res.header_values("www-authenticate")
    elseif res.has_header("proxy-authenticate") then
      challenge_header = "proxy-authenticate"
      header_values = res.header_values("proxy-authenticate")
    end
  end

  local parsed = parse_header_values(header_values)
  if challenge_header and res.header_truncated(challenge_header) then
    parsed.ambiguous = true
    add_unique(parsed.diagnostics, parsed.diag_seen, "challenge_header_truncated")
  end
  local challenge_state
  local outcome
  local confidence
  local reason_code
  local reason_detail

  if auth_required then
    if parsed.header_count == 0 then
      challenge_state = "missing_header"
      outcome = "inconclusive"
      confidence = "low"
      reason_code = "missing_challenge_header"
      reason_detail = "HTTP " .. tostring(status) .. " response omitted its authentication challenge header."
      local missing_code = challenge_header == "proxy-authenticate"
        and "missing_proxy_authenticate_header"
        or "missing_www_authenticate_header"
      add_unique(parsed.diagnostics, parsed.diag_seen, missing_code)
    elseif parsed.malformed then
      challenge_state = "malformed"
      outcome = "inconclusive"
      confidence = "low"
      reason_code = "malformed_challenge"
      reason_detail = "HTTP authentication challenge header was malformed; raw challenge values were omitted."
    elseif parsed.ambiguous then
      challenge_state = "ambiguous"
      outcome = "inconclusive"
      confidence = "medium"
      reason_code = "ambiguous_challenge"
      reason_detail = "HTTP authentication challenge observation was ambiguous; secrets were omitted."
    else
      challenge_state = "observed"
      outcome = "observed"
      confidence = "high"
      reason_code = "observation_only"
      reason_detail = "Observed HTTP authentication challenge metadata without sending credentials; login ability and vulnerabilities are not inferred."
    end
  else
    if parsed.header_count == 0 then
      challenge_state = "not_challenged"
      outcome = "not_matched"
      confidence = "high"
      reason_code = "not_challenged"
      reason_detail = "HTTP response did not require authentication on the requested path; authentication requirements elsewhere and vulnerabilities are not inferred."
    else
      add_unique(parsed.diagnostics, parsed.diag_seen, "challenge_header_without_401_or_407")
      if parsed.malformed then
        challenge_state = "malformed"
        outcome = "inconclusive"
        confidence = "low"
        reason_code = "malformed_challenge"
        reason_detail = "Non-401/407 HTTP response included a malformed challenge header; raw values were omitted."
      else
        challenge_state = "ambiguous"
        outcome = "inconclusive"
        confidence = "medium"
        reason_code = "ambiguous_challenge"
        reason_detail = "Non-401/407 HTTP response included an unexpected challenge header; secrets were omitted."
      end
    end
  end

  local obs = {
    method = method,
    path = path,
    tls = tls,
    requests_sent = 1,
    credentials_sent = false,
    status = status,
    auth_required = auth_required,
    challenge_scope = challenge_scope,
    challenge_state = challenge_state,
    header_count = parsed.header_count,
    challenge_count = #parsed.challenges,
    omitted_secret_count = parsed.omitted_secret_count,
  }
  if challenge_header ~= nil then
    obs.challenge_header = challenge_header
  end
  if #parsed.schemes > 0 then
    obs.schemes = parsed.schemes
  end
  if #parsed.challenges > 0 then
    obs.challenges = parsed.challenges
  end
  if #parsed.diagnostics > 0 then
    obs.diagnostics = parsed.diagnostics
  end

  local observed_service = tls and "https" or "http"
  local signals = { "http_status_" .. tostring(status) }
  if challenge_header ~= nil and parsed.header_count > 0 then
    signals[#signals + 1] = "header_" .. challenge_header
  end

  return {
    identity = {
      service = observed_service,
      confidence = "medium",
      signals = signals,
      basis = "Observed valid HTTP status " .. tostring(status) .. " over " .. (tls and "TLS" or "plaintext TCP") .. ".",
    },
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = build_summary(obs),
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = reason_detail,
    },
  }
end

local MODULE_SPEC = {
  id = "http-auth",
  name = "HTTP Authentication Challenge Observer",
  transport = "tcp",
  capabilities = { "http.get", "http.head" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http",
      "https",
      "http-alt",
      "https-alt",
      "http-proxy",
      "https-proxy",
      "ssl/http",
      "http-mgmt",
      "ipp",
    },
    products = {},
    advisory_ports = { 80, 443, 631, 8000, 8008, 8080, 8081, 8088, 8180, 8443, 8888, 9080, 9090 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 1024,
    max_read_bytes = 4096,
    max_string_bytes = 256,
    max_list_items = 32,
    max_output_nodes = 512,
    max_output_bytes = 16384,
    max_output_depth = 6,
  },
  validate_args = function(args)
    local _, path_err = resolve_path_arg(args)
    if path_err then
      return false, path_err
    end
    local _, method_err = resolve_method_arg(args)
    if method_err then
      return false, method_err
    end
    return true
  end,
  observe = observe_http_auth,
}
