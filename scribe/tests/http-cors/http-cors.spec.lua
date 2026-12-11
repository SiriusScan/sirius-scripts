-- Native Sirius-dialect passive HTTP CORS header observer (http-cors).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Partial-parity passive observation of declared CORS response metadata from a
-- single ordinary, credential-free HTTP GET or HEAD request:
--   * Wire budget: strictly 1 same-endpoint read-only HTTP call ("http.get" by
--     default, or "http.head" when args.method == "HEAD"). Never retries, never
--     follows redirects, never sends OPTIONS, Origin, Access-Control-Request-*,
--     cookies, Authorization, or custom outbound headers.
--   * Categories and counts only: classifies standard Access-Control-* response
--     headers as absent, valid, wildcard, duplicate, invalid, or truncated, and
--     reports counts/categories without emitting raw header values, cookies,
--     origin URLs, Location URLs, or response bodies.
--   * Inventory only: always returns verdict = "unknown" with zero findings.
--     Never performs origin reflection tests, method sweeps, or vulnerability
--     inference. Wildcard Access-Control-Allow-Origin paired with
--     Access-Control-Allow-Credentials: true is recorded as declared metadata
--     only (rejected by compliant browsers) and never treated as a credential
--     leak.
--   * Dispatch: defaults to "permissive" (runs on unknown, conflicting, and
--     nonstandard-port endpoints), with operator-selectable "disabled" and
--     "identity-filtered" modes.
--
-- Scope differences from nse/http-cors.nse:
--   1. Omits the 9-method OPTIONS preflight sweep (HEAD/GET/POST/PUT/DELETE/
--      TRACE/OPTIONS/CONNECT/PATCH) and omits sending Origin or
--      Access-Control-Request-Method headers.
--   2. Rejects active-probing arguments (origin, http-cors.origin, methods,
--      headers, request_headers, credentials) before any network I/O.
--   3. Inspects one ordinary GET / or HEAD / response for declared CORS
--      metadata across all six standard Access-Control-* response headers,
--      distinguishing absent, valid, wildcard, duplicate, invalid, and
--      truncated states without echoing origin URLs or raw headers.
--
-- Supported arguments (args):
--   * args.path (or NSE alias args["http-cors.path"]):
--       Origin-form request path starting with "/" (default "/"), <= 1024 bytes.
--   * args.method:
--       "GET" (default, uses ctx.http_get) or "HEAD" (uses ctx.http_head).
--   * args.dispatch_mode:
--       "permissive" (default), "disabled" (zero-wire skip), or
--       "identity-filtered" (zero-wire skip unless supplied service matches).
--   * args.skip_conflicting_product_at:
--       Optional confidence cutoff in (0, 1] handled by ObservationCore.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MAX_PATH_BYTES = 1024
local MAX_TOKEN_BYTES = 128

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

local SAFELISTED_METHODS = {
  GET = true,
  HEAD = true,
  POST = true,
}

local STANDARD_CORS_HEADERS = {
  ["access-control-allow-origin"] = true,
  ["access-control-allow-credentials"] = true,
  ["access-control-allow-methods"] = true,
  ["access-control-allow-headers"] = true,
  ["access-control-expose-headers"] = true,
  ["access-control-max-age"] = true,
}

local DISALLOWED_ACTIVE_ARGS = {
  "origin",
  "http-cors.origin",
  "methods",
  "headers",
  "request_headers",
  "credentials",
}

local TCHAR_BYTES = {}
do
  local chars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
  for i = 1, #chars do
    TCHAR_BYTES[chars:byte(i)] = true
  end
end

local function trim_ows(text)
  local start_idx = 1
  local end_idx = #text
  while start_idx <= end_idx do
    local b = text:byte(start_idx)
    if b == 32 or b == 9 then
      start_idx = start_idx + 1
    else
      break
    end
  end
  while end_idx >= start_idx do
    local b = text:byte(end_idx)
    if b == 32 or b == 9 then
      end_idx = end_idx - 1
    else
      break
    end
  end
  if start_idx > end_idx then
    return ""
  end
  return text:sub(start_idx, end_idx)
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

local function split_csv(s)
  local parts = {}
  local start_idx = 1
  local len = #s
  for i = 1, len do
    if s:byte(i) == 44 then -- ','
      parts[#parts + 1] = s:sub(start_idx, i - 1)
      start_idx = i + 1
    end
  end
  parts[#parts + 1] = s:sub(start_idx)
  return parts
end

local function validate_path_value(raw_path)
  if type(raw_path) ~= "string" or #raw_path == 0 or #raw_path > MAX_PATH_BYTES then
    return nil, "path must be a non-empty string of at most 1024 bytes"
  end
  if raw_path:sub(1, 1) ~= "/" or raw_path:sub(1, 2) == "//" then
    return nil, "path must be an origin-form path starting with a single '/'"
  end
  for i = 1, #raw_path do
    local b = raw_path:byte(i)
    if b <= 32 or b == 127 or b == 35 or b == 92 then
      return nil, "path contains disallowed whitespace, control, fragment, or backslash characters"
    end
  end
  return raw_path, nil
end

local function resolve_path_arg(args)
  local primary = args.path
  local alias = args["http-cors.path"]
  if primary ~= nil then
    local ok_p, err_p = validate_path_value(primary)
    if not ok_p then
      return nil, err_p
    end
  end
  if alias ~= nil then
    local ok_a, err_a = validate_path_value(alias)
    if not ok_a then
      return nil, err_a
    end
  end
  if primary ~= nil and alias ~= nil and primary ~= alias then
    return nil, "conflicting path and http-cors.path arguments"
  end
  return primary or alias or "/", nil
end

local function resolve_method_arg(args)
  local raw_method = args.method
  if raw_method == nil then
    return "GET", nil
  end
  if type(raw_method) ~= "string" then
    return nil, "method must be a string ('GET' or 'HEAD')"
  end
  local upper = raw_method:upper()
  if upper == "GET" or upper == "HEAD" then
    return upper, nil
  end
  return nil, "unsupported method (only 'GET' and 'HEAD' are permitted; OPTIONS sweeps are not supported)"
end

local function check_disallowed_args(args)
  for _, name in ipairs(DISALLOWED_ACTIVE_ARGS) do
    if args[name] ~= nil then
      return false, "active CORS probing argument '" .. name .. "' is not supported in passive observation mode"
    end
  end
  return true, nil
end

local function is_valid_port_str(port_str)
  if #port_str == 0 or #port_str > 5 then
    return false
  end
  if port_str:byte(1) == 48 then
    return false
  end
  if not port_str:match("^%d+$") then
    return false
  end
  local n = tonumber(port_str)
  return n ~= nil and n >= 1 and n <= 65535
end

local function is_valid_ipv4(host)
  local a, b, c, d = host:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return false
  end
  for _, oct in ipairs({ a, b, c, d }) do
    if #oct > 3 or (#oct > 1 and oct:byte(1) == 48) then
      return false
    end
    local n = tonumber(oct)
    if not n or n > 255 then
      return false
    end
  end
  return true
end

local function is_valid_hostname(host)
  local len = #host
  if len == 0 or len > 253 then
    return false
  end
  if host:byte(1) == 46 or host:byte(len) == 46 then
    return false
  end
  local all_numeric = true
  local start_idx = 1
  for i = 1, len + 1 do
    if i > len or host:byte(i) == 46 then -- '.'
      local label = host:sub(start_idx, i - 1)
      if #label == 0 or #label > 63 then
        return false
      end
      if label:byte(1) == 45 or label:byte(#label) == 45 then
        return false
      end
      if not label:match("^[A-Za-z0-9%-]+$") then
        return false
      end
      if not label:match("^%d+$") then
        all_numeric = false
      end
      start_idx = i + 1
    end
  end
  if all_numeric then
    return is_valid_ipv4(host)
  end
  return true
end

local function is_valid_serialized_origin(s)
  if #s == 0 or #s > 512 then
    return false
  end
  local scheme, authority = s:match("^([A-Za-z][A-Za-z0-9%+%-%.]*)://(.+)$")
  if not scheme or not authority then
    return false
  end
  local scheme_lower = scheme:lower()
  if scheme_lower ~= "http" and scheme_lower ~= "https" then
    return false
  end
  if authority:find("[/%?#@\\%s]") then
    return false
  end
  if authority:sub(1, 1) == "[" then
    local close = nil
    for i = 2, #authority do
      if authority:byte(i) == 93 then -- ']'
        close = i
        break
      end
    end
    if not close then
      return false
    end
    local ipv6 = authority:sub(2, close - 1)
    local rest = authority:sub(close + 1)
    if #ipv6 < 2 or not ipv6:find(":", 1, true) or not ipv6:match("^[0-9A-Fa-f:%.]+$") then
      return false
    end
    if rest == "" then
      return true
    end
    if rest:sub(1, 1) ~= ":" then
      return false
    end
    return is_valid_port_str(rest:sub(2))
  end
  local colon = nil
  for i = 1, #authority do
    if authority:byte(i) == 58 then -- ':'
      if colon ~= nil then
        return false
      end
      colon = i
    end
  end
  local host = authority
  if colon then
    host = authority:sub(1, colon - 1)
    if not is_valid_port_str(authority:sub(colon + 1)) then
      return false
    end
  end
  return is_valid_hostname(host)
end

local function is_valid_origin_atom(atom)
  return atom == "*" or atom == "null" or is_valid_serialized_origin(atom)
end

local function is_valid_delta_seconds(s)
  if #s == 0 or #s > 10 or not s:match("^%d+$") then
    return false
  end
  local n = tonumber(s)
  return n ~= nil and n >= 0 and n <= 2147483647
end

local function classify_allow_origin(resp, diagnostics, diag_seen)
  local name = "access-control-allow-origin"
  local lines = resp.header_values(name)
  if resp.header_truncated(name) then
    add_unique(diagnostics, diag_seen, "allow_origin_truncated")
    return { state = "truncated", category = "truncated", line_count = #lines, has_wildcard = false }
  end
  if #lines == 0 then
    return { state = "absent", category = "absent", line_count = 0, has_wildcard = false }
  end
  local any_invalid_bytes = false
  local any_wildcard = false
  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      any_invalid_bytes = true
    elseif trim_ows(line) == "*" then
      any_wildcard = true
    end
  end
  if any_invalid_bytes then
    add_unique(diagnostics, diag_seen, "allow_origin_invalid_bytes")
    return { state = "invalid", category = "invalid", line_count = #lines, has_wildcard = any_wildcard }
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "allow_origin_duplicate_lines")
    return { state = "duplicate", category = "duplicate_lines", line_count = #lines, has_wildcard = any_wildcard }
  end
  local val = trim_ows(lines[1])
  if val == "" then
    add_unique(diagnostics, diag_seen, "allow_origin_empty")
    return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = false }
  end
  if val == "*" then
    return { state = "wildcard", category = "wildcard", line_count = 1, has_wildcard = true }
  end
  if val == "null" then
    return { state = "valid", category = "null_origin", line_count = 1, has_wildcard = false }
  end
  if val:find(",", 1, true) then
    local parts = split_csv(val)
    local all_valid = #parts >= 2
    local folded_wildcard = false
    for _, part in ipairs(parts) do
      local atom = trim_ows(part)
      if atom == "*" then
        folded_wildcard = true
      end
      if not is_valid_origin_atom(atom) then
        all_valid = false
      end
    end
    if all_valid then
      add_unique(diagnostics, diag_seen, "allow_origin_duplicate_folded")
      return { state = "duplicate", category = "duplicate_folded", line_count = 1, has_wildcard = folded_wildcard }
    end
    add_unique(diagnostics, diag_seen, "allow_origin_invalid")
    return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = folded_wildcard }
  end
  if is_valid_serialized_origin(val) then
    return { state = "valid", category = "specific_origin", line_count = 1, has_wildcard = false }
  end
  add_unique(diagnostics, diag_seen, "allow_origin_invalid")
  return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = false }
end

local function classify_allow_credentials(resp, diagnostics, diag_seen)
  local name = "access-control-allow-credentials"
  local lines = resp.header_values(name)
  if resp.header_truncated(name) then
    add_unique(diagnostics, diag_seen, "allow_credentials_truncated")
    return { state = "truncated", category = "truncated", line_count = #lines }
  end
  if #lines == 0 then
    return { state = "absent", category = "absent", line_count = 0 }
  end
  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      add_unique(diagnostics, diag_seen, "allow_credentials_invalid_bytes")
      return { state = "invalid", category = "invalid", line_count = #lines }
    end
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "allow_credentials_duplicate_lines")
    return { state = "duplicate", category = "duplicate_lines", line_count = #lines }
  end
  local val = trim_ows(lines[1])
  if val == "true" then
    return { state = "valid", category = "true", line_count = 1 }
  end
  if val:find(",", 1, true) then
    local parts = split_csv(val)
    local all_true = #parts >= 2
    for _, part in ipairs(parts) do
      if trim_ows(part) ~= "true" then
        all_true = false
      end
    end
    if all_true then
      add_unique(diagnostics, diag_seen, "allow_credentials_duplicate_folded")
      return { state = "duplicate", category = "duplicate_folded", line_count = 1 }
    end
  end
  add_unique(diagnostics, diag_seen, "allow_credentials_invalid")
  return { state = "invalid", category = "invalid", line_count = 1 }
end

local function classify_max_age(resp, diagnostics, diag_seen)
  local name = "access-control-max-age"
  local lines = resp.header_values(name)
  if resp.header_truncated(name) then
    add_unique(diagnostics, diag_seen, "max_age_truncated")
    return { state = "truncated", category = "truncated", line_count = #lines }
  end
  if #lines == 0 then
    return { state = "absent", category = "absent", line_count = 0 }
  end
  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      add_unique(diagnostics, diag_seen, "max_age_invalid_bytes")
      return { state = "invalid", category = "invalid", line_count = #lines }
    end
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "max_age_duplicate_lines")
    return { state = "duplicate", category = "duplicate_lines", line_count = #lines }
  end
  local val = trim_ows(lines[1])
  if is_valid_delta_seconds(val) then
    local n = tonumber(val)
    return {
      state = "valid",
      category = n == 0 and "zero" or "positive",
      line_count = 1,
      seconds = n,
    }
  end
  if val:find(",", 1, true) then
    local parts = split_csv(val)
    local all_valid = #parts >= 2
    for _, part in ipairs(parts) do
      if not is_valid_delta_seconds(trim_ows(part)) then
        all_valid = false
      end
    end
    if all_valid then
      add_unique(diagnostics, diag_seen, "max_age_duplicate_folded")
      return { state = "duplicate", category = "duplicate_folded", line_count = 1 }
    end
  end
  add_unique(diagnostics, diag_seen, "max_age_invalid")
  return { state = "invalid", category = "invalid", line_count = 1 }
end

local function classify_token_list_header(resp, header_name, short_name, is_methods, diagnostics, diag_seen)
  local lines = resp.header_values(header_name)
  local base = {
    state = "absent",
    category = "absent",
    line_count = #lines,
    item_count = 0,
    duplicate_item_count = 0,
    invalid_item_count = 0,
    has_wildcard = false,
  }
  if is_methods then
    base.safelisted_count = 0
    base.non_safelisted_count = 0
  end
  if resp.header_truncated(header_name) then
    base.state = "truncated"
    base.category = "truncated"
    add_unique(diagnostics, diag_seen, short_name .. "_truncated")
    return base
  end
  if #lines == 0 then
    return base
  end

  local seen = {}
  local has_invalid = false

  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      has_invalid = true
      base.invalid_item_count = base.invalid_item_count + 1
    else
      local trimmed_line = trim_ows(line)
      for _, raw_part in ipairs(split_csv(trimmed_line)) do
        local tok = trim_ows(raw_part)
        if tok == "*" then
          if base.has_wildcard then
            base.duplicate_item_count = base.duplicate_item_count + 1
          else
            base.has_wildcard = true
            base.item_count = base.item_count + 1
          end
        elseif is_valid_token(tok) then
          local key = is_methods and tok or tok:lower()
          if seen[key] then
            base.duplicate_item_count = base.duplicate_item_count + 1
          else
            seen[key] = true
            base.item_count = base.item_count + 1
            if is_methods then
              if SAFELISTED_METHODS[tok] then
                base.safelisted_count = base.safelisted_count + 1
              else
                base.non_safelisted_count = base.non_safelisted_count + 1
              end
            end
          end
        elseif tok ~= "" then
          has_invalid = true
          base.invalid_item_count = base.invalid_item_count + 1
        end
      end
    end
  end

  if has_invalid then
    base.state = "invalid"
    base.category = "invalid"
    add_unique(diagnostics, diag_seen, short_name .. "_invalid")
  elseif base.has_wildcard then
    base.state = "wildcard"
    base.category = base.item_count > 1 and "wildcard_with_items" or "wildcard"
  else
    base.state = "valid"
    if is_methods then
      base.category = base.non_safelisted_count > 0 and "includes_non_safelisted" or "safelisted_only"
    else
      base.category = "named_list"
    end
  end

  return base
end

local function inspect_vary_origin(resp, diagnostics, diag_seen)
  if resp.header_truncated("vary") then
    add_unique(diagnostics, diag_seen, "vary_header_truncated")
    return "truncated"
  end
  local lines = resp.header_values("vary")
  if #lines == 0 then
    return "absent"
  end
  local saw_origin = false
  local saw_wildcard = false
  for _, line in ipairs(lines) do
    if not has_invalid_bytes(line) then
      for _, part in ipairs(split_csv(line)) do
        local tok = trim_ows(part):lower()
        if tok == "origin" then
          saw_origin = true
        elseif tok == "*" then
          saw_wildcard = true
        end
      end
    end
  end
  if saw_origin then
    return "present"
  end
  if saw_wildcard then
    return "wildcard"
  end
  return "absent"
end

local function count_other_cors_headers(resp)
  local count = 0
  for _, name in ipairs(resp.header_names()) do
    if name:sub(1, 15) == "access-control-" and not STANDARD_CORS_HEADERS[name] then
      count = count + 1
    end
  end
  return count
end

local function build_summary(obs)
  local req_desc = obs.method .. " " .. obs.checked_path
  if obs.cors_state == "request_failed" then
    return "HTTP " .. req_desc .. " failed; no HTTP response observed."
  end
  local status = obs.http_status
  local c = obs.counts
  if obs.cors_state == "truncated" then
    return string.format(
      "HTTP %d at %s returned truncated CORS header(s) (%d truncated, %d present); observation is inconclusive and raw values are omitted.",
      status, obs.checked_path, c.truncated_headers, c.standard_headers_present
    )
  end
  if obs.cors_state == "invalid" then
    return string.format(
      "HTTP %d at %s returned invalid CORS header(s) (%d invalid, %d present); observation is inconclusive and raw values are omitted.",
      status, obs.checked_path, c.invalid_headers, c.standard_headers_present
    )
  end
  if obs.cors_state == "duplicate" then
    return string.format(
      "HTTP %d at %s returned duplicate CORS header(s) (%d duplicate, %d present); observation is inconclusive and raw values are omitted.",
      status, obs.checked_path, c.duplicate_headers, c.standard_headers_present
    )
  end
  if obs.wildcard_with_credentials_declared then
    return string.format(
      "HTTP %d at %s declared wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true (%d CORS header(s)); browsers reject this combination and it is not treated as a credential leak.",
      status, obs.checked_path, c.standard_headers_present
    )
  end
  if obs.cors_state == "wildcard" then
    return string.format(
      "HTTP %d at %s declared wildcard CORS metadata across %d standard CORS header(s); inventory observation only, raw values omitted.",
      status, obs.checked_path, c.standard_headers_present
    )
  end
  if obs.cors_state == "observed" then
    if c.standard_headers_present > 0 then
      return string.format(
        "HTTP %d at %s declared valid CORS metadata across %d standard CORS header(s); inventory observation only, raw values omitted.",
        status, obs.checked_path, c.standard_headers_present
      )
    end
    return string.format(
      "HTTP %d at %s declared %d nonstandard Access-Control-* header(s) without standard CORS headers; raw values omitted.",
      status, obs.checked_path, c.other_cors_headers
    )
  end
  if obs.redirect_not_followed then
    return string.format(
      "HTTP %d redirect at %s declared no CORS response headers; redirects were not followed.",
      status, obs.checked_path
    )
  end
  if obs.auth_challenge then
    return string.format(
      "HTTP %d authentication challenge at %s declared no CORS response headers; no credentials were sent.",
      status, obs.checked_path
    )
  end
  return string.format(
    "HTTP %d at %s declared no CORS response headers.",
    status, obs.checked_path
  )
end

local function observe_http_cors(ctx)
  local path, path_err = resolve_path_arg(ctx.args)
  if path_err then
    error(path_err)
  end
  local method, method_err = resolve_method_arg(ctx.args)
  if method_err then
    error(method_err)
  end
  local ok_active, active_err = check_disallowed_args(ctx.args)
  if not ok_active then
    error(active_err)
  end

  local tls = ctx.target.tls == true
  local safe_path = path:match("^[^?]+") or "/"

  -- Strictly one ordinary credential-free HTTP call; no Origin or custom headers.
  local resp = method == "HEAD" and ctx.http_head(path) or ctx.http_get(path)
  if not resp.ok then
    local obs = {
      method = method,
      checked_path = safe_path,
      tls = tls,
      requests_sent = 1,
      credentials_sent = false,
      origin_header_sent = false,
      redirect_not_followed = false,
      auth_challenge = false,
      cors_state = "request_failed",
      cors_headers_present = false,
      wildcard_with_credentials_declared = false,
      vary_origin_state = "absent",
      counts = {
        standard_headers_present = 0,
        standard_headers_absent = 6,
        valid_headers = 0,
        wildcard_headers = 0,
        duplicate_headers = 0,
        invalid_headers = 0,
        truncated_headers = 0,
        total_cors_header_lines = 0,
        other_cors_headers = 0,
        allow_methods_items = 0,
        allow_headers_items = 0,
        expose_headers_items = 0,
      },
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
        code = resp.error_code or "http_request_failed",
        detail = "Single bounded HTTP request did not yield a usable HTTP response.",
      },
    }
  end

  local status = resp.status
  local redirect_not_followed = REDIRECT_STATUSES[status] == true
  local auth_challenge = (status == 401 or status == 407)
  local diagnostics = {}
  local diag_seen = {}

  if redirect_not_followed then
    add_unique(diagnostics, diag_seen, "redirect_not_followed")
  end
  if auth_challenge then
    add_unique(diagnostics, diag_seen, "auth_challenge_response")
  end

  local acao = classify_allow_origin(resp, diagnostics, diag_seen)
  local acac = classify_allow_credentials(resp, diagnostics, diag_seen)
  local acam = classify_token_list_header(resp, "access-control-allow-methods", "allow_methods", true, diagnostics, diag_seen)
  local acah = classify_token_list_header(resp, "access-control-allow-headers", "allow_headers", false, diagnostics, diag_seen)
  local aceh = classify_token_list_header(resp, "access-control-expose-headers", "expose_headers", false, diagnostics, diag_seen)
  local acma = classify_max_age(resp, diagnostics, diag_seen)
  local vary_origin_state = inspect_vary_origin(resp, diagnostics, diag_seen)
  local other_cors = count_other_cors_headers(resp)

  local all_fields = { acao, acac, acam, acah, aceh, acma }
  local present_count = 0
  local absent_count = 0
  local valid_count = 0
  local wildcard_count = 0
  local duplicate_count = 0
  local invalid_count = 0
  local truncated_count = 0
  local total_lines = 0

  for _, f in ipairs(all_fields) do
    total_lines = total_lines + f.line_count
    if f.state == "absent" then
      absent_count = absent_count + 1
    else
      present_count = present_count + 1
      if f.state == "valid" then
        valid_count = valid_count + 1
      elseif f.state == "wildcard" then
        wildcard_count = wildcard_count + 1
      elseif f.state == "duplicate" then
        duplicate_count = duplicate_count + 1
      elseif f.state == "invalid" then
        invalid_count = invalid_count + 1
      elseif f.state == "truncated" then
        truncated_count = truncated_count + 1
      end
    end
  end

  local wildcard_with_credentials_declared = (acao.state == "wildcard" and acac.state == "valid" and acac.category == "true")
  if wildcard_with_credentials_declared then
    add_unique(diagnostics, diag_seen, "wildcard_with_allow_credentials_declared")
  end
  if other_cors > 0 then
    add_unique(diagnostics, diag_seen, "other_cors_headers_present")
  end

  local cors_headers_present = (present_count > 0 or other_cors > 0)
  local cors_state
  local outcome
  local confidence
  local reason_code
  local reason_detail

  if truncated_count > 0 then
    cors_state = "truncated"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "cors_header_truncated"
    reason_detail = "One or more CORS response headers were truncated at ObservationCore bounds; raw values were omitted."
  elseif invalid_count > 0 then
    cors_state = "invalid"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "cors_header_invalid"
    reason_detail = "One or more CORS response headers had invalid syntax or disallowed bytes; raw values were omitted."
  elseif duplicate_count > 0 then
    cors_state = "duplicate"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "cors_header_duplicate"
    reason_detail = "One or more CORS response headers contained duplicate lines or folded entries; raw values were omitted."
  elseif wildcard_count > 0 then
    cors_state = "wildcard"
    outcome = "observed"
    confidence = "high"
    if wildcard_with_credentials_declared then
      reason_code = "cors_wildcard_with_credentials_declared"
      reason_detail = "Observed wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true; browsers reject this combination for credentialed requests and it is not treated as a credential leak."
    else
      reason_code = "cors_wildcard_observed"
      reason_detail = "Observed declared wildcard CORS response metadata via passive request; inventory only without vulnerability inference."
    end
  elseif present_count > 0 then
    cors_state = "observed"
    outcome = "observed"
    confidence = "high"
    reason_code = "cors_headers_observed"
    reason_detail = "Observed declared CORS response metadata via passive request; inventory only without origin reflection or vulnerability inference."
  elseif other_cors > 0 then
    cors_state = "observed"
    outcome = "observed"
    confidence = "medium"
    reason_code = "nonstandard_cors_headers_observed"
    reason_detail = "Observed nonstandard Access-Control-* response header(s) without standard CORS headers; raw values were omitted."
  elseif redirect_not_followed then
    cors_state = "absent"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "redirect_not_followed"
    reason_detail = "No CORS response headers observed on HTTP redirect response; redirects are deliberately not followed."
  elseif auth_challenge then
    cors_state = "absent"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "auth_challenge_no_cors"
    reason_detail = "No CORS response headers observed on HTTP authentication challenge; credentials are never sent."
  else
    cors_state = "absent"
    outcome = "not_matched"
    confidence = status >= 500 and "medium" or "high"
    reason_code = "no_cors_headers"
    reason_detail = "No declared CORS response headers were observed on the passive HTTP response; preflight and origin-conditional policies are not probed."
  end

  local obs = {
    method = method,
    checked_path = safe_path,
    tls = tls,
    requests_sent = 1,
    credentials_sent = false,
    origin_header_sent = false,
    http_status = status,
    redirect_not_followed = redirect_not_followed,
    auth_challenge = auth_challenge,
    cors_state = cors_state,
    cors_headers_present = cors_headers_present,
    wildcard_with_credentials_declared = wildcard_with_credentials_declared,
    vary_origin_state = vary_origin_state,
    counts = {
      standard_headers_present = present_count,
      standard_headers_absent = absent_count,
      valid_headers = valid_count,
      wildcard_headers = wildcard_count,
      duplicate_headers = duplicate_count,
      invalid_headers = invalid_count,
      truncated_headers = truncated_count,
      total_cors_header_lines = total_lines,
      other_cors_headers = other_cors,
      allow_methods_items = acam.item_count,
      allow_headers_items = acah.item_count,
      expose_headers_items = aceh.item_count,
    },
    cors_fields = {
      allow_origin = acao,
      allow_credentials = acac,
      allow_methods = acam,
      allow_headers = acah,
      expose_headers = aceh,
      max_age = acma,
    },
  }
  if #diagnostics > 0 then
    obs.diagnostics = diagnostics
  end

  local signals = { "http_status_" .. tostring(status) }
  if cors_headers_present then
    signals[#signals + 1] = "cors_state_" .. cors_state
  end
  if wildcard_with_credentials_declared then
    signals[#signals + 1] = "cors_wildcard_with_credentials_declared"
  end
  if redirect_not_followed then
    signals[#signals + 1] = "redirect_not_followed"
  end
  if auth_challenge then
    signals[#signals + 1] = "auth_challenge"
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
  id = "http-cors",
  name = "HTTP CORS Response Metadata Observer",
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
      "ssl/https",
      "http-mgmt",
      "https-mgmt",
      "www",
      "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8180, 8443, 8888, 9080, 9090 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 1024,
    max_string_bytes = 256,
    max_list_items = 32,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_nodes = 256,
    max_output_bytes = 8192,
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
    local ok_active, active_err = check_disallowed_args(args)
    if not ok_active then
      return false, active_err
    end
    return true
  end,
  observe = observe_http_cors,
}
