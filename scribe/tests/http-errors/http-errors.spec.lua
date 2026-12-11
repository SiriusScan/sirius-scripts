-- Inventory the status of one credential-free GET / at the supplied endpoint.
-- The retained NSE script crawls pages and supports a caller-selected error list.
local MODULE_SPEC = {
  id = "http-errors",
  name = "HTTP Root Status Inventory",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = { default_mode = "permissive" },
  identity = {
    services = { "http", "https", "http-alt", "https-alt", "http-proxy", "ssl/http", "ssl/https" },
    advisory_ports = { 80, 443 },
  },
  limits = { max_requests = 1, max_path_bytes = 1, max_read_bytes = 1 },

  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported argument for HTTP root status inventory"
      end
    end
    local cutoff = args.skip_conflicting_product_at
    if cutoff ~= nil and (type(cutoff) ~= "number" or not (cutoff > 0 and cutoff <= 1)) then
      return false, "skip_conflicting_product_at must be a number greater than zero and at most one"
    end
    return true
  end,

  observe = function(ctx)
    local response = ctx.http_get("/")
    if not response.ok then
      return {
        assessment = {
          verdict = "unknown",
          outcome = "unavailable",
          summary = "HTTP status for GET / was unavailable.",
        },
        reason = {
          code = response.error_code,
          detail = "The HTTP client did not provide a response status for GET /.",
        },
      }
    end

    local status = response.status
    local assessment = {
      verdict = "unknown",
      outcome = "inconclusive",
      summary = "GET / returned an HTTP status outside the 100 through 599 range.",
      observations = { http_status = status },
    }
    if status < 100 or status > 599 then
      return {
        assessment = assessment,
        reason = { code = "nonstandard_status", detail = assessment.summary },
      }
    end

    assessment.observations.http_status_class = status // 100
    local reason
    if status >= 400 then
      assessment.outcome = "observed"
      assessment.summary = "GET / returned a client or server error status."
    elseif status >= 200 then
      assessment.outcome = "not_matched"
      assessment.summary = "GET / returned a status in the 200 through 399 range."
    else
      assessment.summary = "GET / yielded an informational status."
      reason = { code = "informational_status", detail = assessment.summary }
    end
    if not reason then
      assessment.confidence = "high"
      reason = { code = "root_status_observed", detail = "The status describes only GET /." }
    end

    return {
      identity = {
        service = ctx.target.tls and "https" or "http",
        confidence = "medium",
      },
      assessment = assessment,
      reason = reason,
    }
  end,
}
