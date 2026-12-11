-- Observe the response's declared User-Agent selection on one fixed HEAD /.
-- RFC 9110 sections 5.6.1, 5.6.2, and 12.5.5 define list parsing, tokens, and Vary.
local FIELD_NAME = "^[!#$%%&'*+%.%^_`|~0-9A-Za-z%-]+$"

local function inspect_vary(response)
  if not response.ok then return nil, "transport_error" end
  if response.status < 200 or response.status >= 300 then return nil, "http_status_ineligible" end
  if response.body_truncated or response.header_truncated("vary") then
    return nil, "vary_truncated"
  end
  local fields = response.header_values("vary")
  if #fields == 0 then return nil, "vary_absent" end

  local names, wildcards = 0, 0
  local varies_by_user_agent = false
  -- Each field line adds members to the same list. Ignore empty elements within
  -- the bounded capture. Only SP and HTAB are optional whitespace.
  for _, field in ipairs(fields) do
    for item in (field .. ","):gmatch("([^,]*),") do
      local name = item:match("^[ \t]*(.-)[ \t]*$")
      if name == "*" then
        wildcards = wildcards + 1
      elseif name ~= "" then
        if not name:match(FIELD_NAME) then return nil, "vary_malformed" end
        names = names + 1
        varies_by_user_agent = varies_by_user_agent or name:lower() == "user-agent"
      end
    end
  end

  if wildcards == 1 and names == 0 then return nil, "vary_wildcard" end
  if wildcards > 0 then return nil, "vary_ambiguous" end
  if names == 0 then return nil, "vary_empty" end
  if varies_by_user_agent then return true, "vary_user_agent_listed" end
  return false, "vary_user_agent_unlisted"
end

local DETAILS = {
  transport_error = "HEAD did not return a usable HTTP response.",
  http_status_ineligible = "HEAD did not return a final 2xx response.",
  vary_truncated = "Vary could not be evaluated within the bounded response capture.",
  vary_absent = "The HTTP response omitted Vary.",
  vary_empty = "Vary contained only empty list elements.",
  vary_malformed = "Vary contained an invalid field-name token.",
  vary_wildcard = "Vary contained a wildcard that leaves the selection fields unspecified.",
  vary_ambiguous = "Vary combined a wildcard with other selections.",
  vary_user_agent_listed = "Vary explicitly listed User-Agent as a representation-selection field.",
  vary_user_agent_unlisted = "The complete Vary field-name list omitted User-Agent.",
}

local MODULE_SPEC = {
  id = "http-useragent-tester",
  name = "HTTP Vary User-Agent Observer",
  transport = "tcp",
  capabilities = { "http.head" },
  dispatch = { default_mode = "permissive" },
  identity = {
    services = {
      "http", "https", "http-alt", "https-alt", "http-proxy", "https-proxy",
      "ssl/http", "ssl/https", "http-mgmt", "https-mgmt", "www", "www-http",
    },
  },
  limits = { max_requests = 1, max_path_bytes = 1, max_read_bytes = 1 },

  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the Vary User-Agent observation."
      end
    end
    local cutoff = args.skip_conflicting_product_at
    if cutoff ~= nil and (type(cutoff) ~= "number" or not (cutoff > 0 and cutoff <= 1)) then
      return false, "skip_conflicting_product_at must be a number greater than zero and at most one"
    end
    return true
  end,

  observe = function(ctx)
    local response = ctx.http_head("/")
    local varies_by_user_agent, code = inspect_vary(response)
    local observed = varies_by_user_agent ~= nil
    local identity, observations
    if response.ok then
      local tls_version = response.tls_parameters()
      identity = {
        service = tls_version and "https" or "http",
        confidence = "medium",
        basis = "Received an HTTP response to HEAD.",
      }
      observations = {
        http_status = response.status,
        vary_lists_user_agent = varies_by_user_agent,
      }
    end
    return {
      identity = identity,
      assessment = {
        verdict = "unknown",
        outcome = observed and "observed" or "inconclusive",
        confidence = observed and "high" or "none",
        summary = DETAILS[code],
        observations = observations,
      },
      reason = { code = code, detail = DETAILS[code] },
    }
  end,
}
