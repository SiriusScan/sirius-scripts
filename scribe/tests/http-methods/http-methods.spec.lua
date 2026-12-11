-- Native Sirius-dialect passive HTTP Allow metadata observer (http-methods).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Narrow passive equivalent of retained/nse/http-methods.nse:
--   * Wire budget: strictly 1 same-endpoint, credential-free HTTP request to
--     fixed path "/" using HEAD by default (or GET when args.method == "GET").
--     Never sends OPTIONS, never tests or retests methods, never attempts
--     writes, never sends custom outbound headers, and never follows redirects.
--   * Metadata only: inspects only the response Allow header (repeated lines
--     and comma-separated lists). Normalizes exact-case standard HTTP methods
--     into categories, suppresses case-variants, nonstandard tokens, malformed
--     tokens, and secret-like values, and records counts only.
--   * Inventory only: always returns verdict = "unknown" and zero findings.
--     Never infers that advertised methods actually work or establish a
--     vulnerability.
--   * Dispatch: static TCP match, permissive default (including missing,
--     conflicting, and nonstandard-port identity), with optional
--     "identity-filtered" and "disabled" modes that send zero packets on skip.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local FIXED_PATH = "/"
local MAX_TOKEN_BYTES = 64

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

-- RFC 9110 / RFC 5789 / RFC 4918 standard HTTP methods (case-sensitive).
local STANDARD_METHODS = {
  GET = "safe_read",
  HEAD = "safe_read",
  OPTIONS = "safe_read",
  POST = "write",
  PUT = "write",
  DELETE = "write",
  PATCH = "write",
  TRACE = "diagnostic",
  CONNECT = "tunnel",
  PROPFIND = "webdav",
  PROPPATCH = "webdav",
  MKCOL = "webdav",
  COPY = "webdav",
  MOVE = "webdav",
  LOCK = "webdav",
  UNLOCK = "webdav",
  REPORT = "webdav",
  MKCALENDAR = "webdav",
  SEARCH = "webdav",
  ACL = "webdav",
}

local CATEGORY_ORDER = { "safe_read", "write", "diagnostic", "tunnel", "webdav" }

local TCHAR_BYTES = {}
do
  local chars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
  for i = 1, #chars do
    TCHAR_BYTES[chars:byte(i)] = true
  end
end

local function trim_ows(text)
  local s, e = 1, #text
  while s <= e and (text:byte(s) == 32 or text:byte(s) == 9) do
    s = s + 1
  end
  while e >= s and (text:byte(e) == 32 or text:byte(e) == 9) do
    e = e - 1
  end
  return s > e and "" or text:sub(s, e)
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function has_invalid_bytes(s)
  if type(s) ~= "string" or utf8.len(s) == nil then
    return true
  end
  for i = 1, #s do
    local b = s:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then
      return true
    end
  end
  return false
end

local function is_valid_token(s)
  if type(s) ~= "string" or #s == 0 or #s > MAX_TOKEN_BYTES then
    return false
  end
  for i = 1, #s do
    if not TCHAR_BYTES[s:byte(i)] then
      return false
    end
  end
  return true
end

local function resolve_method_arg(args)
  local raw = args.method
  if raw == nil then
    return "HEAD", nil
  end
  if type(raw) ~= "string" then
    return nil, "method must be 'HEAD' or 'GET'"
  end
  local upper = raw:upper()
  if upper == "HEAD" or upper == "GET" then
    return upper, nil
  end
  return nil, "unsupported method (only 'HEAD' and 'GET' are permitted; OPTIONS and write methods are disallowed)"
end

local function parse_allow_headers(resp)
  local lines = resp.header_values("allow")
  local truncated = resp.header_truncated("allow")
  local present = (#lines > 0) or truncated

  local methods, method_seen = {}, {}
  local category_counts = {}
  local diagnostics, diag_seen = {}, {}
  local counts = {
    allow_lines = #lines,
    invalid_lines = 0,
    total_tokens = 0,
    empty_items = 0,
    standard_methods = 0,
    duplicate_standard_tokens = 0,
    case_mismatch_tokens = 0,
    nonstandard_tokens = 0,
    malformed_tokens = 0,
    suppressed_tokens = 0,
    truncated_fragments = 0,
  }

  if not present then
    return {
      present = false,
      truncated = false,
      methods = methods,
      categories = {},
      category_counts = category_counts,
      counts = counts,
      diagnostics = diagnostics,
    }
  end

  if truncated then
    add_unique(diagnostics, diag_seen, "allow_header_truncated")
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "allow_repeated_lines")
  end

  for _, line in ipairs(lines) do
    local segment = line
    if truncated and #segment >= 512 then
      -- Drop trailing potentially cut-off token on a 512-byte sliced line.
      local last_comma = segment:match(".*(),")
      counts.truncated_fragments = counts.truncated_fragments + 1
      if last_comma then
        segment = segment:sub(1, last_comma - 1)
      else
        segment = ""
      end
    end

    if has_invalid_bytes(segment) then
      counts.invalid_lines = counts.invalid_lines + 1
      add_unique(diagnostics, diag_seen, "allow_invalid_bytes")
    else
      local start_idx = 1
      local len = #segment
      local idx = 1
      while idx <= len + 1 do
        if idx > len or segment:byte(idx) == 44 then
          local item = trim_ows(segment:sub(start_idx, idx - 1))
          if item == "" then
            counts.empty_items = counts.empty_items + 1
          else
            counts.total_tokens = counts.total_tokens + 1
            local exact_cat = STANDARD_METHODS[item]
            if exact_cat then
              if not method_seen[item] then
                method_seen[item] = true
                methods[#methods + 1] = item
                counts.standard_methods = counts.standard_methods + 1
                category_counts[exact_cat] = (category_counts[exact_cat] or 0) + 1
              else
                counts.duplicate_standard_tokens = counts.duplicate_standard_tokens + 1
                add_unique(diagnostics, diag_seen, "allow_duplicate_tokens")
              end
            elseif is_valid_token(item) then
              counts.suppressed_tokens = counts.suppressed_tokens + 1
              if STANDARD_METHODS[item:upper()] then
                counts.case_mismatch_tokens = counts.case_mismatch_tokens + 1
                add_unique(diagnostics, diag_seen, "allow_case_mismatch_tokens")
              else
                counts.nonstandard_tokens = counts.nonstandard_tokens + 1
                add_unique(diagnostics, diag_seen, "allow_nonstandard_tokens")
              end
            else
              counts.malformed_tokens = counts.malformed_tokens + 1
              counts.suppressed_tokens = counts.suppressed_tokens + 1
              add_unique(diagnostics, diag_seen, "allow_malformed_tokens")
            end
          end
          start_idx = idx + 1
        end
        idx = idx + 1
      end
    end
  end

  table.sort(methods)
  local categories = {}
  for _, cat in ipairs(CATEGORY_ORDER) do
    if category_counts[cat] and category_counts[cat] > 0 then
      categories[#categories + 1] = cat
    end
  end

  return {
    present = true,
    truncated = truncated,
    methods = methods,
    categories = categories,
    category_counts = category_counts,
    counts = counts,
    diagnostics = diagnostics,
  }
end

local function observe_http_methods(ctx)
  local method = resolve_method_arg(ctx.args)
  local tls = ctx.target.tls == true
  local resp = (method == "GET") and ctx.http_get(FIXED_PATH) or ctx.http_head(FIXED_PATH)

  if not resp.ok then
    return {
      identity = {
        confidence = "none",
        basis = "No valid HTTP response was received from fixed path '/'.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "Passive HTTP " .. method .. " / failed before Allow metadata could be observed.",
        observations = {
          method = method,
          request_path = FIXED_PATH,
          tls = tls,
          requests_sent = ctx.io_stats().requests_attempted,
          credentials_sent = false,
          options_sent = false,
          allow_present = false,
          allow_truncated = false,
          advertised_policy = "unavailable",
        },
      },
      reason = {
        code = resp.error_code or "transport_error",
        detail = "Endpoint did not return a valid HTTP response.",
      },
    }
  end

  local status = resp.status
  local redirect_not_followed = REDIRECT_STATUSES[status] == true
  local auth_challenge = (status == 401 or status == 407)
  local access_denied = (status == 403)
  local method_not_allowed = (status == 405)
  local parsed = parse_allow_headers(resp)
  local c = parsed.counts

  local advertised_policy, outcome, confidence, reason_code, reason_detail, summary
  if not parsed.present then
    advertised_policy = "unknown"
    outcome = "inconclusive"
    confidence = "none"
    if redirect_not_followed then
      reason_code = "redirect_not_followed_allow_absent"
      reason_detail = "No Allow header present on HTTP redirect response; redirects are not followed and advertised policy is unknown."
    elseif auth_challenge then
      reason_code = "auth_challenge_allow_absent"
      reason_detail = "No Allow header present on HTTP authentication challenge; credentials are never sent and advertised policy is unknown."
    elseif access_denied then
      reason_code = "access_denied_allow_absent"
      reason_detail = "No Allow header present on HTTP 403 response; advertised method policy is unknown."
    else
      reason_code = "allow_header_absent"
      reason_detail = "No Allow header was present on the passive response; advertised method policy is unknown."
    end
    summary = "Passive HTTP " .. method .. " / returned " .. tostring(status) .. " without an Allow header; advertised policy is unknown."
  elseif parsed.truncated then
    advertised_policy = "truncated"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "allow_header_truncated"
    reason_detail = "Allow response header exceeded bounded capture limits; advertised method list is incomplete and raw values were omitted."
    summary = "Passive HTTP " .. method .. " / returned " .. tostring(status) .. " with a truncated Allow header."
  elseif c.invalid_lines > 0 or c.malformed_tokens > 0 then
    advertised_policy = "malformed"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "allow_header_malformed"
    reason_detail = "Allow response header contained invalid bytes or malformed tokens; nonstandard and malformed values were suppressed."
    summary = "Passive HTTP " .. method .. " / returned " .. tostring(status) .. " with a malformed Allow header."
  elseif c.total_tokens == 0 then
    advertised_policy = "empty"
    outcome = "observed"
    confidence = "medium"
    reason_code = "allow_header_empty"
    reason_detail = "Observed an empty Allow header; no methods were advertised on this response."
    summary = "Passive HTTP " .. method .. " / returned " .. tostring(status) .. " with an empty Allow header."
  elseif c.standard_methods == 0 then
    advertised_policy = "nonstandard_only"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "allow_no_standard_methods"
    reason_detail = "Allow header contained only case-variant or nonstandard tokens, which were suppressed; no standard methods were observed."
    summary = "Passive HTTP " .. method .. " / returned " .. tostring(status) .. " with only suppressed nonstandard or case-variant Allow tokens."
  else
    advertised_policy = "observed"
    outcome = "observed"
    confidence = (c.suppressed_tokens > 0) and "medium" or "high"
    reason_code = "allow_metadata_observed"
    reason_detail = "Observed advertised Allow metadata on passive response; methods were not tested and do not establish capability or vulnerability."
    summary = "Passive HTTP " .. method .. " / returned " .. tostring(status) .. " advertising " .. tostring(c.standard_methods) .. " standard method(s) across " .. tostring(#parsed.categories) .. " category(ies)."
  end

  local obs = {
    method = method,
    request_path = FIXED_PATH,
    tls = tls,
    requests_sent = 1,
    credentials_sent = false,
    options_sent = false,
    http_status = status,
    allow_present = parsed.present,
    allow_truncated = parsed.truncated,
    advertised_policy = advertised_policy,
    redirect_not_followed = redirect_not_followed,
    access_denied = access_denied,
    auth_challenge = auth_challenge,
    method_not_allowed = method_not_allowed,
    counts = c,
  }
  if #parsed.methods > 0 then
    obs.standard_methods = parsed.methods
  end
  if #parsed.categories > 0 then
    obs.categories = parsed.categories
    obs.category_counts = parsed.category_counts
  end
  if #parsed.diagnostics > 0 then
    obs.diagnostics = parsed.diagnostics
  end

  local signals = { "http_status_" .. tostring(status), "allow_policy_" .. advertised_policy }
  if redirect_not_followed then
    signals[#signals + 1] = "redirect_not_followed"
  end
  if auth_challenge then
    signals[#signals + 1] = "auth_challenge"
  end
  if access_denied then
    signals[#signals + 1] = "access_denied"
  end

  return {
    identity = {
      service = tls and "https" or "http",
      confidence = "medium",
      signals = signals,
      basis = "Observed valid HTTP status " .. tostring(status) .. " over " .. (tls and "TLS" or "plaintext TCP") .. ".",
    },
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = summary,
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = reason_detail,
    },
  }
end

local MODULE_SPEC = {
  id = "http-methods",
  name = "HTTP Advertised Allow Metadata Observer",
  transport = "tcp",
  capabilities = { "http.head", "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http", "https", "http-alt", "https-alt",
      "http-proxy", "https-proxy", "ssl/http", "ssl/https",
      "http-mgmt", "https-mgmt", "www", "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8180, 8443, 8888, 9080, 9090 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 64,
    max_read_bytes = 1024,
    max_string_bytes = 256,
    max_list_items = 32,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_nodes = 200,
    max_output_bytes = 8192,
    max_output_depth = 6,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" and k ~= "method" then
        return false, "unsupported argument for advertised method inventory"
      end
    end
    local _, method_err = resolve_method_arg(args)
    if method_err then
      return false, method_err
    end
    return true
  end,
  observe = observe_http_methods,
}
