local PRODUCTS = {
  haproxy = {
    name = "HAProxy",
    id = "haproxy-eol",
    references = {
      "https://www.haproxy.org/#down",
      "https://www.haproxy.org/download/2.7/src/CHANGELOG",
    },
    rules = {
      { id = "3.1", ranges = {{ min = "3.1.0", max = "3.1.17" }} },
      { id = "2.9", ranges = {{ min = "2.9.0", max = "2.9.15" }} },
      { id = "2.7", ranges = {{ min = "2.7.0", max = "2.7.12" }} },
      { id = "3.2", ranges = {{ min = "3.2.0", max = "3.2.28" }} },
    },
    schedule = {
      ["3.1"] = { window = "2026-Q1", eol_by = "2026-04-01" },
      ["2.9"] = { window = "2025-Q1", eol_by = "2025-04-01" },
      ["2.7"] = { window = "2024-Q1", eol_by = "2024-04-06" },
      ["3.2"] = { maintained_from = "2025-05-29", maintained_before = "2030-04-01" },
    },
  },
  squid = {
    name = "Squid",
    id = "squid-eol",
    references = {
      "https://www.squid-cache.org/Versions/",
      "https://wiki.squid-cache.org/ReleaseSchedule",
      "https://endoflife.date/squid",
    },
    rules = {
      { id = "4", ranges = {{ min = "4.1", max = "4.17" }} },
      { id = "5", ranges = {{ min = "5.1", max = "5.10" }} },
      { id = "6", ranges = {{ min = "6.1", max = "6.14" }} },
      { id = "7", ranges = {{ min = "7.1", max = "7.8" }} },
    },
    schedule = {
      ["4"] = { window = "2021-10-04", end_date = "2021-10-04", eol_by = "2021-10-05" },
      ["5"] = { window = "2023-07-06", eol_by = "2024-10-02" },
      ["6"] = { window = "2025-07-10", end_date = "2025-07-10", eol_by = "2025-07-11" },
      ["7"] = { maintained_from = "2025-07-11", maintained_before = "2027-07-04" },
    },
  },
}

local function assessment(outcome, code, summary, obs)
  return {
    assessment = {
      verdict = "unknown",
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
    return assessment("unavailable", "request_failed", "The selected endpoint yielded no HTTP response.", obs)
  end
  if not resp.origin_scheme or not resp.headers_complete or resp.status < 200 or resp.status > 599 then
    return assessment("inconclusive", "incomplete_response", "The selected endpoint did not yield complete final response headers.", obs)
  end

  local role, header = ctx.args.proxy_role, ctx.args.proxy_release_header
  if (role ~= "forward-proxy" and role ~= "reverse-proxy") or type(header) ~= "string" or
      #header > 64 or not header:lower():match("^x%-%a[%w%-]*$") then
    return assessment("inconclusive", "proxy_source_unconfigured",
      "The profile must identify the proxy role and a release field generated exclusively by that listener.", obs)
  end
  obs.proxy_role = role
  if ctx.args.attest_proxy_release_header ~= true then
    return assessment("inconclusive", "proxy_source_unattested",
      "The operator has supplied no attribution attestation for the configured release field.", obs)
  end
  local values = resp.header_values(header)
  if #values ~= 1 or resp.header_truncated(header) then
    return assessment("inconclusive", "proxy_release_unavailable",
      "The selected listener lacked a single complete value in its configured release field.", obs)
  end

  local token, version = values[1]:match("^([%a]+)/([%d%.]+)$")
  local product = token and PRODUCTS[token:lower()]
  if not product or (product.id == "haproxy-eol" and role ~= "reverse-proxy") then
    return assessment("inconclusive", "proxy_identity_unverified",
      "The configured field did not declare an exact release in the upstream format applicable to the specified proxy role.", obs)
  end
  local shape = product.id == "haproxy-eol" and "^%d+%.%d+%.%d+$" or "^%d+%.%d+$"
  if #version > 32 or not version:match(shape) then
    return assessment("inconclusive", "proxy_release_incomplete",
      "The product's full stable upstream release is required.", obs)
  end
  if type(release) ~= "table" or type(release.match_rules) ~= "function" then
    return assessment("unavailable", "release_matcher_unavailable", "The runtime lacks the shared release matcher.", obs)
  end
  local batch = release.match_rules(version, product.rules, { scheme = "numeric" })
  if not batch then
    return assessment("inconclusive", "invalid_release", "The configured field supplied an invalid release identifier.", obs)
  end

  obs.declared_product = product.name
  obs.declared_release = version
  obs.edition = "unknown"
  obs.source_kind = "operator_attested_listener_release_declaration"
  obs.release_provenance = "operator_attested"
  obs.deployment_source_verified = false
  obs.patch_state = "unknown"
  obs.prerequisites_verified = false
  obs.evaluated_support_tier = "upstream_security"
  obs.deployment_support_state = "unknown"
  obs.evidence_class = "lifecycle"
  local evaluated_at = resp.observed_at
  local date = evaluated_at and evaluated_at:match("^(%d%d%d%d%-%d%d%-%d%d)T")
  if not date then
    return assessment("inconclusive", "observation_time_unavailable", "The scanner supplied no UTC response observation time.", obs)
  end
  obs.evaluated_at = evaluated_at

  for _, match in ipairs(batch.results) do
    if match.outcome == "matched" then
      local schedule = product.schedule[match.id]
      obs.declared_branch = match.id
      if schedule.eol_by and date >= schedule.eol_by then
        obs.end_of_support_date = schedule.end_date
        obs.evaluation_cutoff_date = schedule.eol_by
        obs.published_lifecycle_window = schedule.window
        obs.observation_complete = true
        local title = "Declared " .. product.name .. " release is past upstream security support"
        local result = assessment("matched", "upstream_security_support_ended",
          "The listener declared " .. product.name .. " " .. version .. " through an operator-attested field. The declared branch is past the upstream security support cutoff. Deployment edition, patch state, source and support remain unverified.", obs)
        result.findings = {{
          id = product.id, title = title, severity = "medium",
          evidence = result.assessment.summary, references = product.references, metadata = obs,
        }}
        return result
      end
      if schedule.maintained_from and date >= schedule.maintained_from and date < schedule.maintained_before then
        obs.observation_complete = true
        return assessment("not_matched", "upstream_branch_maintained",
          "The declared branch is within its published upstream maintenance window.", obs)
      end
      break
    end
  end
  return assessment("inconclusive", "support_calendar_inconclusive",
    "The local upstream calendar does not establish this release's security support state at observation time.", obs)
end

local MODULE_SPEC = {
  id = "http-proxy-release",
  name = "HTTP proxy upstream release lifecycle",
  transport = "tcp",
  identity = { services = { "http-proxy", "https-proxy", "http", "https", "ssl/http", "ssl/http-proxy" } },
  capabilities = { "http.get" },
  limits = { max_requests = 1 },
  observe = observe,
}
