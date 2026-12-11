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
local MAX_HEADER_LINES = 16
local MAX_HEADER_LINE_BYTES = 512
local MAX_CHALLENGES = 16
local MAX_PARAMS_PER_CHALLENGE = 16
local MAX_SCHEME_BYTES = 64
local MAX_PARAM_NAME_BYTES = 64

-- RFC 9110 / RFC 7616 / RFC 7617 / RFC 6750 parameter names whose values are
-- non-secret challenge metadata. Every other parameter (nonce, opaque, cnonce,
-- salt, token, secret, password, error_description, custom parameters, etc.)
-- has its value omitted and only its name recorded.
local SAFE_PARAM_LIMITS = {
  realm = 256,
  charset = 64,
  algorithm = 64,
  qop = 128,
  stale = 16,
  userhash = 16,
  scope = 256,
  error = 64,
  domain = 256,
}

-- Known auth-param names used to disambiguate malformed empty params
-- (e.g. "Basic realm=") from base64 token68 padding ("Negotiate YWJj=").
local KNOWN_PARAM_NAMES = {
  realm = true,
  charset = true,
  algorithm = true,
  qop = true,
  stale = true,
  userhash = true,
  scope = true,
  error = true,
  error_description = true,
  error_uri = true,
  domain = true,
  nonce = true,
  opaque = true,
  cnonce = true,
  snonce = true,
  nextnonce = true,
  response = true,
  rspauth = true,
  salt = true,
  sid = true,
  token = true,
  secret = true,
}

local PARAM_ONLY_SCHEMES = {
  basic = true,
  digest = true,
}

local TCHAR_BYTES = {}
do
  local chars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
  for i = 1, #chars do
    TCHAR_BYTES[chars:byte(i)] = true
  end
end

local TOKEN68_BODY_BYTES = {}
do
  local chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/"
  for i = 1, #chars do
    TOKEN68_BODY_BYTES[chars:byte(i)] = true
  end
end

local function is_ows(b)
  return b == 32 or b == 9
end

local function is_tchar(b)
  return b ~= nil and TCHAR_BYTES[b] == true
end

local function is_token68_body(b)
  return b ~= nil and TOKEN68_BODY_BYTES[b] == true
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function resolve_path_arg(args)
  local raw_path = args.path
  if raw_path == nil then
    raw_path = args["http-auth.path"]
  end
  if raw_path == nil then
    return "/", nil
  end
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
  return nil, "unsupported method (only 'GET' and 'HEAD' are permitted)"
end

local function sanitize_domain(raw_value, diagnostics, diag_seen)
  -- RFC 7616 domain is a space-separated list of URI references.
  -- Strip userinfo, query strings, and fragments so embedded tokens/credentials
  -- can never leak into observation output.
  local cleaned = {}
  local sanitized = false
  for uri in raw_value:gmatch("%S+") do
    local out = uri
    local hash_idx = out:find("#", 1, true)
    if hash_idx then
      out = out:sub(1, hash_idx - 1)
      sanitized = true
    end
    local q_idx = out:find("?", 1, true)
    if q_idx then
      out = out:sub(1, q_idx - 1)
      sanitized = true
    end
    local scheme, rest = out:match("^([A-Za-z][A-Za-z0-9%+%-%.]*://)(.+)$")
    if scheme and rest then
      local slash_idx = rest:find("/", 1, true)
      local authority = slash_idx and rest:sub(1, slash_idx - 1) or rest
      local suffix = slash_idx and rest:sub(slash_idx) or ""
      local at_idx = authority:find("@", 1, true)
      if at_idx then
        out = scheme .. authority:sub(at_idx + 1) .. suffix
        sanitized = true
      end
    end
    if out ~= "" then
      cleaned[#cleaned + 1] = out
    end
  end
  if sanitized then
    add_unique(diagnostics, diag_seen, "sanitized_domain_uri")
  end
  return table.concat(cleaned, " "), sanitized
end

local function sanitize_safe_param(name, value, diagnostics, diag_seen)
  local limit = SAFE_PARAM_LIMITS[name]
  if not limit then
    return nil, false
  end
  if utf8.len(value) == nil then
    add_unique(diagnostics, diag_seen, "non_utf8_param_value")
    return nil, true
  end
  for i = 1, #value do
    local b = value:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then
      add_unique(diagnostics, diag_seen, "control_character_in_param_value")
      return nil, true
    end
  end

  local cleaned = value
  local redacted_part = false
  if name == "domain" then
    cleaned, redacted_part = sanitize_domain(cleaned, diagnostics, diag_seen)
  elseif name == "stale" or name == "userhash" then
    local lower = cleaned:lower()
    if lower ~= "true" and lower ~= "false" then
      add_unique(diagnostics, diag_seen, "non_boolean_" .. name .. "_value")
      return nil, true
    end
    cleaned = lower
  elseif name == "error" then
    if not cleaned:match("^[A-Za-z0-9_%-%.]+$") then
      add_unique(diagnostics, diag_seen, "nonstandard_error_param")
      return nil, true
    end
  end

  if #cleaned > limit then
    local cut = limit
    while cut > 0 and utf8.len(cleaned:sub(1, cut)) == nil do
      cut = cut - 1
    end
    cleaned = cleaned:sub(1, cut)
    add_unique(diagnostics, diag_seen, "truncated_safe_param_value")
  end
  return cleaned, redacted_part
end

local function skip_ows(s, pos, len)
  while pos <= len and is_ows(s:byte(pos)) do
    pos = pos + 1
  end
  return pos
end

local function scan_token(s, pos, len)
  local start = pos
  while pos <= len and is_tchar(s:byte(pos)) do
    pos = pos + 1
  end
  return s:sub(start, pos - 1), pos
end

local function scan_token68(s, pos, len)
  local start = pos
  while pos <= len and is_token68_body(s:byte(pos)) do
    pos = pos + 1
  end
  if pos == start then
    return nil, start
  end
  while pos <= len and s:byte(pos) == 61 do -- '='
    pos = pos + 1
  end
  return s:sub(start, pos - 1), pos
end

local function parse_quoted_string(s, pos, len)
  pos = pos + 1
  local parts = {}
  while pos <= len do
    local b = s:byte(pos)
    if b == 92 then -- '\'
      if pos + 1 > len then
        return nil, pos, "unterminated_escape_sequence"
      end
      parts[#parts + 1] = s:sub(pos + 1, pos + 1)
      pos = pos + 2
    elseif b == 34 then -- '"'
      return table.concat(parts), pos + 1, nil
    else
      parts[#parts + 1] = s:sub(pos, pos)
      pos = pos + 1
    end
  end
  return nil, pos, "unterminated_quoted_string"
end

-- Parse a single WWW-Authenticate / Proxy-Authenticate header line per RFC 9110
-- Section 11.2 / 11.6.1 without echoing raw header bytes or secrets.
local function parse_challenge_line(raw, state)
  if type(raw) ~= "string" then
    state.malformed = true
    add_unique(state.diagnostics, state.diag_seen, "non_string_header_value")
    return
  end
  local len = #raw
  if len > MAX_HEADER_LINE_BYTES then
    state.malformed = true
    add_unique(state.diagnostics, state.diag_seen, "header_line_too_long")
    return
  end
  for i = 1, len do
    local b = raw:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then
      state.malformed = true
      add_unique(state.diagnostics, state.diag_seen, "control_character_in_header")
      return
    end
  end

  local pos = skip_ows(raw, 1, len)
  if pos > len then
    state.malformed = true
    add_unique(state.diagnostics, state.diag_seen, "empty_challenge_header")
    return
  end

  local parsed_in_line = 0
  while pos <= len do
    while pos <= len do
      pos = skip_ows(raw, pos, len)
      if pos <= len and raw:byte(pos) == 44 then -- ','
        pos = pos + 1
      else
        break
      end
    end
    if pos > len then
      break
    end

    if #state.challenges >= MAX_CHALLENGES then
      state.ambiguous = true
      add_unique(state.diagnostics, state.diag_seen, "challenge_limit_reached")
      break
    end

    local scheme, next_pos = scan_token(raw, pos, len)
    if #scheme == 0 then
      state.malformed = true
      add_unique(state.diagnostics, state.diag_seen, "invalid_scheme_token")
      break
    end
    if #scheme > MAX_SCHEME_BYTES then
      state.malformed = true
      add_unique(state.diagnostics, state.diag_seen, "oversized_scheme_token")
      break
    end

    local after_scheme = skip_ows(raw, next_pos, len)
    local had_space = after_scheme > next_pos

    if after_scheme <= len and raw:byte(after_scheme) == 61 then -- '='
      state.malformed = true
      add_unique(state.diagnostics, state.diag_seen, "missing_auth_scheme")
      break
    end

    local scheme_lower = scheme:lower()
    local challenge = {
      scheme = scheme,
      scheme_lower = scheme_lower,
      params = {},
      has_token68 = false,
      omitted_set = {},
      omitted_list = {},
      seen_params = {},
      param_count = 0,
    }

    local function commit_challenge()
      if #challenge.omitted_list > 1 then
        table.sort(challenge.omitted_list)
      end
      local entry = {
        scheme = challenge.scheme,
        scheme_lower = challenge.scheme_lower,
        params = challenge.params,
        has_token68 = challenge.has_token68,
      }
      if #challenge.omitted_list > 0 then
        entry.omitted_params = challenge.omitted_list
      end
      state.challenges[#state.challenges + 1] = entry
      if not state.scheme_seen[challenge.scheme_lower] then
        state.scheme_seen[challenge.scheme_lower] = true
        state.schemes[#state.schemes + 1] = challenge.scheme
      end
      parsed_in_line = parsed_in_line + 1
    end

    if after_scheme > len then
      commit_challenge()
      pos = after_scheme
      break
    end

    if raw:byte(after_scheme) == 44 then -- ','
      commit_challenge()
      pos = after_scheme + 1
    else
      if not had_space then
        state.malformed = true
        add_unique(state.diagnostics, state.diag_seen, "missing_space_after_scheme")
        break
      end

      pos = after_scheme
      local key_cand, key_end = scan_token(raw, pos, len)
      local eq_pos = skip_ows(raw, key_end, len)
      local is_auth_param = false
      local is_t68 = false

      if #key_cand > 0 and eq_pos <= len and raw:byte(eq_pos) == 61 then
        local had_bws = eq_pos > key_end
        local val_start = skip_ows(raw, eq_pos + 1, len)
        local t68_val, t68_end = scan_token68(raw, pos, len)
        local after_t68 = skip_ows(raw, t68_end, len)
        local looks_like_padded_token68 = (not had_bws)
          and t68_val ~= nil
          and t68_end > eq_pos
          and (after_t68 > len or raw:byte(after_t68) == 44)
          and (not PARAM_ONLY_SCHEMES[scheme_lower])
          and (not KNOWN_PARAM_NAMES[key_cand:lower()])

        if looks_like_padded_token68 then
          is_t68 = true
          pos = after_t68
        elseif val_start > len or raw:byte(val_start) == 44 then
          state.malformed = true
          add_unique(state.diagnostics, state.diag_seen, "empty_param_value")
          break
        else
          is_auth_param = true
        end
      else
        local t68_val, t68_end = scan_token68(raw, pos, len)
        local after_t68 = skip_ows(raw, t68_end, len)
        if t68_val ~= nil and (after_t68 > len or raw:byte(after_t68) == 44) and not PARAM_ONLY_SCHEMES[scheme_lower] then
          is_t68 = true
          pos = after_t68
        else
          state.malformed = true
          add_unique(state.diagnostics, state.diag_seen, "malformed_challenge_parameter")
          break
        end
      end

      if is_t68 then
        challenge.has_token68 = true
        state.omitted_secret_count = state.omitted_secret_count + 1
        commit_challenge()
        if pos <= len and raw:byte(pos) == 44 then
          pos = pos + 1
        end
      elseif is_auth_param then
        local line_aborted = false
        while pos <= len do
          local pname, p_end = scan_token(raw, pos, len)
          if #pname == 0 then
            state.malformed = true
            add_unique(state.diagnostics, state.diag_seen, "invalid_param_name")
            line_aborted = true
            break
          end
          local p_eq = skip_ows(raw, p_end, len)
          if p_eq > len or raw:byte(p_eq) ~= 61 then
            state.malformed = true
            add_unique(state.diagnostics, state.diag_seen, "missing_param_equals")
            line_aborted = true
            break
          end
          local v_start = skip_ows(raw, p_eq + 1, len)
          if v_start > len or raw:byte(v_start) == 44 then
            state.malformed = true
            add_unique(state.diagnostics, state.diag_seen, "empty_param_value")
            line_aborted = true
            break
          end

          local pval
          if raw:byte(v_start) == 34 then -- '"'
            local err_code
            pval, pos, err_code = parse_quoted_string(raw, v_start, len)
            if err_code then
              state.malformed = true
              add_unique(state.diagnostics, state.diag_seen, err_code)
              line_aborted = true
              break
            end
          else
            if raw:byte(v_start) == 61 then
              state.malformed = true
              add_unique(state.diagnostics, state.diag_seen, "invalid_param_value")
              line_aborted = true
              break
            end
            local v_tok, v_end = scan_token(raw, v_start, len)
            if v_end <= len and (raw:byte(v_end) == 47 or (#v_tok > 0 and raw:byte(v_end) == 61)) then
              local ext_end = v_end
              while ext_end <= len do
                local b = raw:byte(ext_end)
                if is_tchar(b) or b == 47 or b == 61 then
                  ext_end = ext_end + 1
                else
                  break
                end
              end
              pval = raw:sub(v_start, ext_end - 1)
              pos = ext_end
              state.ambiguous = true
              add_unique(state.diagnostics, state.diag_seen, "nonstandard_unquoted_param_value")
            elseif #v_tok > 0 then
              pval = v_tok
              pos = v_end
            else
              state.malformed = true
              add_unique(state.diagnostics, state.diag_seen, "invalid_param_value")
              line_aborted = true
              break
            end
          end

          if challenge.param_count >= MAX_PARAMS_PER_CHALLENGE then
            state.ambiguous = true
            add_unique(state.diagnostics, state.diag_seen, "param_limit_reached")
          else
            challenge.param_count = challenge.param_count + 1
            local pname_lower = pname:lower()
            if #pname_lower > MAX_PARAM_NAME_BYTES then
              state.ambiguous = true
              add_unique(state.diagnostics, state.diag_seen, "oversized_param_name")
              state.omitted_secret_count = state.omitted_secret_count + 1
            elseif challenge.seen_params[pname_lower] then
              state.ambiguous = true
              add_unique(state.diagnostics, state.diag_seen, "duplicate_auth_param")
            else
              challenge.seen_params[pname_lower] = true
              if SAFE_PARAM_LIMITS[pname_lower] then
                local safe_val, had_redaction = sanitize_safe_param(pname_lower, pval, state.diagnostics, state.diag_seen)
                if safe_val ~= nil then
                  challenge.params[pname_lower] = safe_val
                  if had_redaction then
                    state.omitted_secret_count = state.omitted_secret_count + 1
                  end
                else
                  add_unique(challenge.omitted_list, challenge.omitted_set, pname_lower)
                  state.omitted_secret_count = state.omitted_secret_count + 1
                end
              else
                add_unique(challenge.omitted_list, challenge.omitted_set, pname_lower)
                state.omitted_secret_count = state.omitted_secret_count + 1
              end
            end
          end

          pos = skip_ows(raw, pos, len)
          if pos > len then
            break
          end
          if raw:byte(pos) == 44 then -- ','
            pos = pos + 1
            while pos <= len do
              pos = skip_ows(raw, pos, len)
              if pos <= len and raw:byte(pos) == 44 then
                pos = pos + 1
              else
                break
              end
            end
            if pos > len then
              break
            end
            local next_word, w_end = scan_token(raw, pos, len)
            if #next_word == 0 then
              state.malformed = true
              add_unique(state.diagnostics, state.diag_seen, "unexpected_token_after_comma")
              line_aborted = true
              break
            end
            local after_word = skip_ows(raw, w_end, len)
            if after_word <= len and raw:byte(after_word) == 61 then
              -- Another auth-param belonging to this challenge; continue inner loop.
            else
              -- New challenge starts at pos; commit current challenge and exit inner loop.
              break
            end
          else
            state.malformed = true
            add_unique(state.diagnostics, state.diag_seen, "missing_comma_separator")
            line_aborted = true
            break
          end
        end

        if not line_aborted then
          commit_challenge()
        else
          break
        end
      end
    end
  end

  if parsed_in_line == 0 and not state.malformed then
    state.malformed = true
    add_unique(state.diagnostics, state.diag_seen, "empty_challenge_header")
  end
end

local function parse_header_values(values)
  local state = {
    challenges = {},
    schemes = {},
    scheme_seen = {},
    diagnostics = {},
    diag_seen = {},
    malformed = false,
    ambiguous = false,
    omitted_secret_count = 0,
    header_count = 0,
  }
  if type(values) ~= "table" then
    return state
  end
  local count = #values
  if count > MAX_HEADER_LINES then
    state.ambiguous = true
    add_unique(state.diagnostics, state.diag_seen, "header_line_limit_reached")
    count = MAX_HEADER_LINES
  end
  state.header_count = count
  for i = 1, count do
    parse_challenge_line(values[i], state)
  end
  return state
end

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
