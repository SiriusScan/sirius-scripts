-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- AJP13 authentication challenge observation over cleartext TCP.
--
-- One TCP exchange sends a single fixed AJP13 Forward Request for "GET /" with
-- one Host header and no request attributes (never 0x0A javax.servlet.include
-- attributes), no Authorization header, and no cookies. The reply is read
-- through the first END_RESPONSE prefix (41 42 00 02 05). Only the status and
-- WWW-Authenticate challenge metadata are kept. Body chunks, Set-Cookie, and
-- all other headers are discarded. The module accepts no arguments, never
-- sends credentials, returns verdict "unknown", and emits no findings.
--
-- The WWW-Authenticate parser and safe-parameter allowlist below are copied
-- verbatim from scribe/http-auth.lua.

local END_RESPONSE = "\x41\x42\x00\x02\x05"
local END_RESPONSE_HEX = "4142000205"
local MAX_REPLY = 65536
local MAX_HOST_BYTES = 255

-- AJP13 response coded header names (nselib ajp.lua AJP.Response.Header).
local RESPONSE_HEADERS = {
  [0xA001] = "content-type",
  [0xA002] = "content-language",
  [0xA003] = "content-length",
  [0xA004] = "date",
  [0xA005] = "last-modified",
  [0xA006] = "location",
  [0xA007] = "set-cookie",
  [0xA008] = "set-cookie2",
  [0xA009] = "servlet-engine",
  [0xA00A] = "status",
  [0xA00B] = "www-authenticate",
}

local reasons = {
  invalid_args = "The AJP authentication observation accepts no arguments.",
  tls_forbidden = "The AJP observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a TCP endpoint.",
  invalid_target = "The target host, address, or port cannot be encoded in an AJP request.",
  transport_error = "The AJP request could not run.",
  response_incomplete = "The AJP reply was truncated or lacked response headers.",
  invalid_response = "The AJP reply was malformed.",
  observed = "Observed the AJP response status and authentication challenge metadata.",
}

local function assessment(code, observations, summary)
  local observed = observations ~= nil
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = observed and "observed" or "inconclusive",
        confidence = observed and "high" or "none",
        summary = summary or reasons[code],
        observations = observations,
      },
      reason = { status = "unknown", code = code, detail = reasons[code] },
    },
  }
end

-- Mirrors is_valid_host in scribe/authoring/observation_template.lua.
local function is_valid_host(host)
  if type(host) ~= "string" or host == "" or #host > MAX_HOST_BYTES then
    return false
  end
  if host:match("^%s") or host:match("%s$") then
    return false
  end
  if host:find("[/%?#@\\%[%]%%]") then
    return false
  end
  for i = 1, #host do
    local b = host:byte(i)
    if b <= 32 or b == 127 then
      return false
    end
  end
  return true
end

-- --- BEGIN http-auth.lua WWW-Authenticate parser (verbatim) ---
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

-- --- END http-auth.lua WWW-Authenticate parser ---

-- AJP string: u16 length, bytes, NUL. Length 0xFFFF encodes a null string.
local function ajp_string(s)
  return string.pack(">s2x", s)
end

local function to_hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function from_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then
    return nil
  end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

-- Builds the fixed GET / Forward Request (ajp.lua AJP.ForwardRequest layout).
local function forward_request(remote_addr, server_name, port)
  local body = table.concat({
    string.pack(">BB", 0x02, 0x02), -- FORWARD_REQUEST, GET
    ajp_string("HTTP/1.1"),
    ajp_string("/"),
    ajp_string(remote_addr),
    "\xFF\xFF", -- remote_host: null
    ajp_string(server_name),
    string.pack(">I2BI2", port, 0, 1), -- port, is_ssl = 0, one header
    string.pack(">I2", 0xA00B), ajp_string(server_name), -- Host
    "\xFF", -- ARE_DONE: no request attributes
  })
  return string.pack(">I2s2", 0x1234, body)
end

-- Reads an AJP string bounded by last. Returns value (nil for 0xFFFF) and next pos.
local function read_string(buf, pos, last)
  if pos + 1 > last then return false end
  local len = string.unpack(">I2", buf, pos)
  pos = pos + 2
  if len == 0xFFFF then return nil, pos end
  if pos + len > last or buf:byte(pos + len) ~= 0 then return false end
  return buf:sub(pos, pos + len - 1), pos + len + 1
end

-- Decodes SEND_HEADERS spanning buf[pos..last] after the code byte.
local function parse_send_headers(buf, pos, last)
  if pos + 1 > last then return nil end
  local status = string.unpack(">I2", buf, pos)
  pos = pos + 2
  if status < 100 or status > 599 then return nil end
  local msg
  msg, pos = read_string(buf, pos, last)
  if msg == false then return nil end
  if pos + 1 > last then return nil end
  local count = string.unpack(">I2", buf, pos)
  pos = pos + 2
  local challenges = {}
  for _ = 1, count do
    if pos + 1 > last then return nil end
    local code = string.unpack(">I2", buf, pos)
    local name
    if code >= 0xA000 then
      name = RESPONSE_HEADERS[code]
      if not name then return nil end
      pos = pos + 2
    else
      name, pos = read_string(buf, pos, last)
      if not name then return nil end
      name = name:lower()
    end
    local value
    value, pos = read_string(buf, pos, last)
    if value == false then return nil end
    if name == "www-authenticate" then
      challenges[#challenges + 1] = value or ""
    end
    -- Set-Cookie and every other header value is discarded.
  end
  if pos ~= last + 1 then return nil end
  return status, challenges
end

-- Walks packets up to the END_RESPONSE delimiter. Returns status, values or a reason code.
local function walk(buf)
  local stop = #buf - 4 -- first byte of the END_RESPONSE delimiter
  local pos = 1
  local status, values
  while pos < stop do
    if pos + 3 >= stop then return "response_incomplete" end
    if buf:sub(pos, pos + 1) ~= "AB" then return "invalid_response" end
    local len = string.unpack(">I2", buf, pos + 2)
    local first, last = pos + 4, pos + 3 + len
    if len == 0 then return "invalid_response" end
    if last >= stop then return "response_incomplete" end
    local code = buf:byte(first)
    if code == 0x04 then
      if status then return "invalid_response" end
      status, values = parse_send_headers(buf, first + 1, last)
      if not status then return "invalid_response" end
    elseif code == 0x03 then
      if not status or len < 3 then return "invalid_response" end
      local chunk_len = string.unpack(">I2", buf, first + 1)
      if chunk_len == 0 then
        if len ~= 3 and not (len == 4 and buf:byte(last) == 0) then
          return "invalid_response"
        end
      elseif len ~= 3 + chunk_len + 1 or buf:byte(last) ~= 0 then
        return "invalid_response"
      end
    else
      -- 0x06 GET_BODY_CHUNK and unknown codes are not part of a GET reply.
      return "invalid_response"
    end
    -- SEND_BODY_CHUNK bytes are skipped without inspection.
    pos = last + 1
  end
  if pos ~= stop then return "response_incomplete" end
  if not status then return "response_incomplete" end
  return status, values
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then return assessment("invalid_args") end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "tcp" then return assessment("endpoint_mismatch") end

  local ip = target.ip
  if ip ~= nil and ip ~= "" and not is_valid_host(ip) then return assessment("invalid_target") end
  if target.host ~= nil and target.host ~= "" and not is_valid_host(target.host) then
    return assessment("invalid_target")
  end
  local remote_addr = (ip ~= nil and ip ~= "") and ip or target.host
  local server_name = (target.host ~= nil and target.host ~= "") and target.host or ip
  if not is_valid_host(remote_addr) or not is_valid_host(server_name)
    or math.type(target.port) ~= "integer" or target.port < 1 or target.port > 65535 then
    return assessment("invalid_target")
  end

  local req_hex = to_hex(forward_request(remote_addr, server_name, target.port))
  local ok, res = pcall(sirius.call, "tcp.exchange", req_hex, END_RESPONSE_HEX, { encoding = "hex" })
  if not ok then return assessment("transport_error") end
  if type(res) ~= "table" then return assessment("invalid_response") end
  local buf = from_hex(res.data_hex)
  if not buf then return assessment("invalid_response") end
  if #buf < 5 or #buf > MAX_REPLY or buf:sub(-5) ~= END_RESPONSE then
    return assessment("response_incomplete")
  end

  local status, values = walk(buf)
  if type(status) == "string" then return assessment(status) end

  -- Same classification as http-auth.lua for WWW-Authenticate (no proxy scope over AJP).
  local auth_required = status == 401
  local parsed = parse_header_values(values)
  local challenge_scope = auth_required and "origin" or "none"
  local challenge_state
  if parsed.header_count == 0 then
    challenge_state = auth_required and "missing_header" or "not_challenged"
  elseif parsed.malformed then
    challenge_state = "malformed"
  elseif parsed.ambiguous or not auth_required then
    challenge_state = "ambiguous"
  else
    challenge_state = "observed"
  end

  local obs = {
    auth_required = auth_required,
    status = status,
    challenge_scope = challenge_scope,
    challenge_state = challenge_state,
    omitted_secret_count = parsed.omitted_secret_count,
    credentials_sent = false,
  }
  if #parsed.schemes > 0 then obs.schemes = parsed.schemes end
  if #parsed.challenges > 0 then obs.challenges = parsed.challenges end
  local summary = "AJP GET / returned status " .. status .. " with challenge state " .. challenge_state .. "."
  return assessment("observed", obs, summary)
end

return { api_version = 1, action = action }
