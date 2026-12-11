-- Native Sirius-dialect passive HTTP content negotiation metadata observer
-- (http-apache-negotiation).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Narrow passive inventory port of nse/http-apache-negotiation.nse:
--   * Wire budget: strictly 1 same-endpoint, credential-free HTTP HEAD request
--     to fixed path "/". Never guesses extensionless resources (robots, index,
--     home, blog), never enumerates alternates, never sends Negotiate/Accept-*
--     or other custom outbound headers, and never follows links or redirects.
--   * Metadata only: inspects only response Vary, TCN, and Content-Location
--     headers volunteered on HEAD /. Recognizes exact case-insensitive Vary
--     negotiation tokens ("negotiate" and RFC 9110 proactive Accept* tokens)
--     plus wildcard "*", and RFC 2295 standard TCN response types ("choice",
--     "list", "adhoc") and override directives ("keep", "re-choose"). Reports
--     Content-Location presence only without emitting paths, filenames, URLs,
--     non-allowlisted header names, or raw header values.
--   * No vendor inference & inventory only: never identifies Apache httpd or
--     mod_negotiation from generic negotiation headers, always returns
--     verdict = "unknown" and zero findings. Absent, partial, nonstandard-only,
--     proactive-only, malformed, or truncated declarations leave transparent
--     content negotiation unknown (inconclusive).
--   * Dispatch: static TCP match, permissive default (including missing,
--     conflicting, and nonstandard-port identity), with optional
--     "identity-filtered" and "disabled" modes that send zero packets on skip.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local FIXED_PATH = "/"

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

-- RFC 9110 Section 12.5 standard proactive content-negotiation Vary field names.
local PROACTIVE_VARY_TOKENS = {
  accept = true,
  ["accept-charset"] = true,
  ["accept-encoding"] = true,
  ["accept-language"] = true,
}

-- RFC 2295 Section 8.5 standard TCN response-type and override directives.
local STANDARD_TCN_RESPONSE_TYPES = {
  adhoc = true,
  choice = true,
  list = true,
}

local STANDARD_TCN_DIRECTIVES = {
  keep = true,
  ["re-choose"] = true,
}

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
  if type(s) ~= "string" or #s == 0 then
    return false
  end
  for i = 1, #s do
    if not TCHAR_BYTES[s:byte(i)] then
      return false
    end
  end
  return true
end

local function is_valid_quoted_string(s)
  if type(s) ~= "string" or #s < 2 then
    return false
  end
  if s:byte(1) ~= 34 or s:byte(#s) ~= 34 then
    return false
  end
  local i = 2
  local last = #s - 1
  while i <= last do
    local b = s:byte(i)
    if b == 92 then
      if i == last then
        return false
      end
      local next_b = s:byte(i + 1)
      if not (next_b == 9 or next_b == 32 or (next_b >= 33 and next_b <= 126)) then
        return false
      end
      i = i + 2
    elseif b == 34 then
      return false
    elseif b == 9 or b == 32 or (b >= 33 and b <= 126) then
      i = i + 1
    else
      return false
    end
  end
  return true
end

-- RFC 2295 Section 8.5: tcn-extension = token [ "=" ( token | quoted-string ) ]
local function is_valid_tcn_extension_param(s)
  local eq = s:find("=", 1, true)
  if not eq or eq == 1 or eq == #s then
    return false
  end
  local name = s:sub(1, eq - 1)
  local value = s:sub(eq + 1)
  if not is_valid_token(name) then
    return false
  end
  return is_valid_token(value) or is_valid_quoted_string(value)
end

-- RFC 9110 Section 8.7: Content-Location = absolute-URI / partial-URI (no fragment/whitespace).
local function is_valid_content_location_syntax(s)
  if type(s) ~= "string" or #s == 0 or #s > 512 then
    return false
  end
  for i = 1, #s do
    local b = s:byte(i)
    if b <= 32 or b >= 127 or b == 34 or b == 35 or b == 60 or b == 62
        or b == 92 or b == 94 or b == 96 or b == 123 or b == 124 or b == 125 then
      return false
    end
  end
  return true
end

local function last_unquoted_comma(segment)
  local in_quote = false
  local escaped = false
  local last_comma = nil
  for i = 1, #segment do
    local b = segment:byte(i)
    if in_quote then
      if escaped then
        escaped = false
      elseif b == 92 then
        escaped = true
      elseif b == 34 then
        in_quote = false
      end
    else
      if b == 34 then
        in_quote = true
      elseif b == 44 then
        last_comma = i
      end
    end
  end
  return last_comma
end

local function parse_vary_headers(resp, diagnostics, diag_seen)
  local lines = resp.header_values("vary")
  local truncated = resp.header_truncated("vary")
  local present = (#lines > 0) or truncated

  local recognized, recognized_seen = {}, {}
  local proactive, proactive_seen = {}, {}
  local negotiate_present = false
  local wildcard = false
  local counts = {
    lines = #lines,
    total_tokens = 0,
    negotiate_tokens = 0,
    proactive_tokens = 0,
    wildcard_tokens = 0,
    other_tokens = 0,
    duplicate_tokens = 0,
    malformed_tokens = 0,
    invalid_lines = 0,
    empty_items = 0,
    truncated_fragments = 0,
  }

  if not present then
    return {
      present = false,
      truncated = false,
      empty = false,
      negotiate_present = false,
      wildcard = false,
      recognized_tokens = recognized,
      proactive_tokens = proactive,
      counts = counts,
    }
  end

  if truncated then
    add_unique(diagnostics, diag_seen, "vary_header_truncated")
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "vary_repeated_lines")
  end

  for _, line in ipairs(lines) do
    local segment = line
    if truncated and #segment >= 512 then
      local last_comma = segment:match(".*(),")
      counts.truncated_fragments = counts.truncated_fragments + 1
      segment = last_comma and segment:sub(1, last_comma - 1) or ""
    end

    if has_invalid_bytes(segment) then
      counts.invalid_lines = counts.invalid_lines + 1
      add_unique(diagnostics, diag_seen, "vary_invalid_bytes")
    else
      local len = #segment
      local start_idx = 1
      for idx = 1, len + 1 do
        if idx > len or segment:byte(idx) == 44 then
          local item = trim_ows(segment:sub(start_idx, idx - 1))
          if item == "" then
            counts.empty_items = counts.empty_items + 1
          else
            counts.total_tokens = counts.total_tokens + 1
            if item == "*" then
              if not wildcard then
                wildcard = true
                counts.wildcard_tokens = counts.wildcard_tokens + 1
                add_unique(diagnostics, diag_seen, "vary_wildcard_present")
              else
                counts.duplicate_tokens = counts.duplicate_tokens + 1
                add_unique(diagnostics, diag_seen, "vary_duplicate_tokens")
              end
            elseif is_valid_token(item) then
              local lower = item:lower()
              if lower == "negotiate" then
                if not negotiate_present then
                  negotiate_present = true
                  counts.negotiate_tokens = counts.negotiate_tokens + 1
                  add_unique(recognized, recognized_seen, "negotiate")
                else
                  counts.duplicate_tokens = counts.duplicate_tokens + 1
                  add_unique(diagnostics, diag_seen, "vary_duplicate_tokens")
                end
              elseif PROACTIVE_VARY_TOKENS[lower] then
                if not proactive_seen[lower] then
                  proactive_seen[lower] = true
                  proactive[#proactive + 1] = lower
                  counts.proactive_tokens = counts.proactive_tokens + 1
                  add_unique(recognized, recognized_seen, lower)
                else
                  counts.duplicate_tokens = counts.duplicate_tokens + 1
                  add_unique(diagnostics, diag_seen, "vary_duplicate_tokens")
                end
              else
                counts.other_tokens = counts.other_tokens + 1
                add_unique(diagnostics, diag_seen, "vary_other_tokens_suppressed")
              end
            else
              counts.malformed_tokens = counts.malformed_tokens + 1
              add_unique(diagnostics, diag_seen, "vary_malformed_tokens")
            end
          end
          start_idx = idx + 1
        end
      end
    end
  end

  table.sort(recognized)
  table.sort(proactive)

  local empty = (not truncated) and counts.invalid_lines == 0
      and counts.malformed_tokens == 0 and counts.total_tokens == 0
  if empty then
    add_unique(diagnostics, diag_seen, "vary_header_empty")
  end

  return {
    present = true,
    truncated = truncated,
    empty = empty,
    negotiate_present = negotiate_present,
    wildcard = wildcard,
    recognized_tokens = recognized,
    proactive_tokens = proactive,
    counts = counts,
  }
end

local function parse_tcn_headers(resp, diagnostics, diag_seen)
  local lines = resp.header_values("tcn")
  local truncated = resp.header_truncated("tcn")
  local present = (#lines > 0) or truncated

  local response_types, rt_seen = {}, {}
  local directives, dir_seen = {}, {}
  local counts = {
    lines = #lines,
    total_tokens = 0,
    standard_response_types = 0,
    standard_directives = 0,
    extension_tokens = 0,
    duplicate_tokens = 0,
    malformed_tokens = 0,
    invalid_lines = 0,
    empty_items = 0,
    truncated_fragments = 0,
  }

  if not present then
    return {
      present = false,
      truncated = false,
      empty = false,
      conflicting_response_types = false,
      conflicting_directives = false,
      missing_response_type = false,
      nonstandard_only = false,
      response_types = response_types,
      directives = directives,
      counts = counts,
    }
  end

  if truncated then
    add_unique(diagnostics, diag_seen, "tcn_header_truncated")
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "tcn_repeated_lines")
  end

  for _, line in ipairs(lines) do
    local segment = line
    if truncated and #segment >= 512 then
      local cut = last_unquoted_comma(segment)
      counts.truncated_fragments = counts.truncated_fragments + 1
      segment = cut and segment:sub(1, cut - 1) or ""
    end

    if has_invalid_bytes(segment) then
      counts.invalid_lines = counts.invalid_lines + 1
      add_unique(diagnostics, diag_seen, "tcn_invalid_bytes")
    else
      local len = #segment
      local start_idx = 1
      local in_quote = false
      local escaped = false
      for idx = 1, len + 1 do
        local b = idx <= len and segment:byte(idx) or nil
        if b ~= nil and in_quote then
          if escaped then
            escaped = false
          elseif b == 92 then
            escaped = true
          elseif b == 34 then
            in_quote = false
          end
        elseif b == 34 then
          in_quote = true
        elseif b == nil or b == 44 then
          local item = trim_ows(segment:sub(start_idx, idx - 1))
          if item == "" then
            counts.empty_items = counts.empty_items + 1
          else
            counts.total_tokens = counts.total_tokens + 1
            if in_quote then
              counts.malformed_tokens = counts.malformed_tokens + 1
              add_unique(diagnostics, diag_seen, "tcn_malformed_tokens")
            elseif is_valid_token(item) then
              local lower = item:lower()
              if STANDARD_TCN_RESPONSE_TYPES[lower] then
                if not rt_seen[lower] then
                  rt_seen[lower] = true
                  response_types[#response_types + 1] = lower
                  counts.standard_response_types = counts.standard_response_types + 1
                else
                  counts.duplicate_tokens = counts.duplicate_tokens + 1
                  add_unique(diagnostics, diag_seen, "tcn_duplicate_tokens")
                end
              elseif STANDARD_TCN_DIRECTIVES[lower] then
                if not dir_seen[lower] then
                  dir_seen[lower] = true
                  directives[#directives + 1] = lower
                  counts.standard_directives = counts.standard_directives + 1
                else
                  counts.duplicate_tokens = counts.duplicate_tokens + 1
                  add_unique(diagnostics, diag_seen, "tcn_duplicate_tokens")
                end
              else
                counts.extension_tokens = counts.extension_tokens + 1
                add_unique(diagnostics, diag_seen, "tcn_extension_tokens_suppressed")
              end
            elseif is_valid_tcn_extension_param(item) then
              counts.extension_tokens = counts.extension_tokens + 1
              add_unique(diagnostics, diag_seen, "tcn_extension_tokens_suppressed")
            else
              counts.malformed_tokens = counts.malformed_tokens + 1
              add_unique(diagnostics, diag_seen, "tcn_malformed_tokens")
            end
          end
          start_idx = idx + 1
        end
      end
    end
  end

  table.sort(response_types)
  table.sort(directives)

  local conflicting_rt = (#response_types > 1)
  local conflicting_dir = (#directives > 1)
  if conflicting_rt then
    add_unique(diagnostics, diag_seen, "tcn_conflicting_response_types")
  end
  if conflicting_dir then
    add_unique(diagnostics, diag_seen, "tcn_conflicting_directives")
  end

  local well_formed = (not truncated) and counts.invalid_lines == 0
      and counts.malformed_tokens == 0 and (not conflicting_rt) and (not conflicting_dir)
  local empty = well_formed and counts.total_tokens == 0
  local missing_rt = well_formed and (#response_types == 0) and (#directives > 0)
  local nonstandard_only = well_formed and (#response_types == 0) and (#directives == 0) and counts.extension_tokens > 0

  if empty then
    add_unique(diagnostics, diag_seen, "tcn_header_empty")
  end
  if missing_rt then
    add_unique(diagnostics, diag_seen, "tcn_missing_response_type")
  end

  return {
    present = true,
    truncated = truncated,
    empty = empty,
    conflicting_response_types = conflicting_rt,
    conflicting_directives = conflicting_dir,
    missing_response_type = missing_rt,
    nonstandard_only = nonstandard_only,
    response_types = response_types,
    directives = directives,
    counts = counts,
  }
end

-- Content-Location is reported as presence/validity only; its value is never emitted.
local function parse_content_location(resp, diagnostics, diag_seen)
  local lines = resp.header_values("content-location")
  local truncated = resp.header_truncated("content-location")
  local present = (#lines > 0) or truncated

  local invalid_lines = 0
  local malformed_lines = 0
  local empty_lines = 0
  local repeated_lines = (#lines > 1)

  if not present then
    return {
      present = false,
      truncated = false,
      repeated_lines = false,
      lines = 0,
      invalid_lines = 0,
      malformed_lines = 0,
      empty_lines = 0,
    }
  end

  if truncated then
    add_unique(diagnostics, diag_seen, "content_location_header_truncated")
  end
  if repeated_lines then
    add_unique(diagnostics, diag_seen, "content_location_repeated_lines")
  end

  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      invalid_lines = invalid_lines + 1
      add_unique(diagnostics, diag_seen, "content_location_invalid_bytes")
    else
      local trimmed = trim_ows(line)
      if trimmed == "" then
        empty_lines = empty_lines + 1
        add_unique(diagnostics, diag_seen, "content_location_empty")
      elseif not truncated and not is_valid_content_location_syntax(trimmed) then
        malformed_lines = malformed_lines + 1
        add_unique(diagnostics, diag_seen, "content_location_malformed")
      end
    end
  end

  return {
    present = true,
    truncated = truncated,
    repeated_lines = repeated_lines,
    lines = #lines,
    invalid_lines = invalid_lines,
    malformed_lines = malformed_lines,
    empty_lines = empty_lines,
  }
end

local function observe_http_negotiation(ctx)
  local tls = ctx.target.tls == true
  local resp = ctx.http_head(FIXED_PATH)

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
        summary = "Passive HTTP HEAD / failed before content negotiation headers could be observed.",
        observations = {
          method = "HEAD",
          request_path = FIXED_PATH,
          tls = tls,
          requests_sent = ctx.io_stats().requests_attempted,
          credentials_sent = false,
          negotiation_headers_sent = false,
          redirect_followed = false,
          negotiation_state = "unavailable",
          transparent_negotiation_declared = false,
          vary_present = false,
          vary_truncated = false,
          tcn_present = false,
          tcn_truncated = false,
          content_location_present = false,
          content_location_truncated = false,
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

  local diagnostics, diag_seen = {}, {}
  local vary = parse_vary_headers(resp, diagnostics, diag_seen)
  local tcn = parse_tcn_headers(resp, diagnostics, diag_seen)
  local cl = parse_content_location(resp, diagnostics, diag_seen)

  local any_present = vary.present or tcn.present or cl.present
  local any_truncated = vary.truncated or tcn.truncated or cl.truncated
  local any_malformed = (vary.counts.invalid_lines > 0 or vary.counts.malformed_tokens > 0)
      or (tcn.counts.invalid_lines > 0 or tcn.counts.malformed_tokens > 0
          or tcn.conflicting_response_types or tcn.conflicting_directives)
      or (cl.invalid_lines > 0 or cl.malformed_lines > 0 or cl.repeated_lines)
  local any_incomplete = vary.empty or tcn.empty or tcn.missing_response_type or (cl.empty_lines > 0)

  local has_vary_negotiate = vary.negotiate_present
  local has_tcn_standard = (#tcn.response_types == 1) and (not tcn.conflicting_response_types)
      and (not tcn.conflicting_directives)
  local has_proactive_vary = (#vary.proactive_tokens > 0)

  local negotiation_state, outcome, confidence, reason_code, reason_detail, summary
  local transparent_declared = false

  if not any_present then
    negotiation_state = "unknown"
    outcome = "inconclusive"
    confidence = "none"
    if redirect_not_followed then
      reason_code = "redirect_not_followed_negotiation_absent"
      reason_detail = "No Vary, TCN, or Content-Location headers were present on HTTP redirect response; redirects are not followed and content negotiation is unknown."
    elseif auth_challenge then
      reason_code = "auth_challenge_negotiation_absent"
      reason_detail = "No Vary, TCN, or Content-Location headers were present on HTTP authentication challenge; credentials are never sent and content negotiation is unknown."
    elseif access_denied then
      reason_code = "access_denied_negotiation_absent"
      reason_detail = "No Vary, TCN, or Content-Location headers were present on HTTP 403 response; content negotiation is unknown."
    elseif method_not_allowed then
      reason_code = "method_not_allowed_negotiation_absent"
      reason_detail = "No Vary, TCN, or Content-Location headers were present on HTTP 405 response to HEAD /; no fallback method was sent and content negotiation is unknown."
    else
      reason_code = "negotiation_headers_absent"
      reason_detail = "No Vary, TCN, or Content-Location headers were volunteered on passive HEAD /; absence does not rule out content negotiation on other resources or with negotiation request headers."
    end
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " without content negotiation headers; negotiation state is unknown."
  elseif any_truncated then
    negotiation_state = "truncated"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "negotiation_headers_truncated"
    reason_detail = "One or more negotiation response headers exceeded bounded capture limits; declaration is incomplete and negotiation state remains unknown."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with truncated negotiation header(s); negotiation state is unknown."
  elseif any_malformed then
    negotiation_state = "malformed"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "negotiation_headers_malformed"
    reason_detail = "One or more negotiation response headers contained invalid bytes, malformed syntax, repeated singleton values, or conflicting TCN directives; negotiation state remains unknown."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with malformed negotiation header(s); negotiation state is unknown."
  elseif any_incomplete or tcn.nonstandard_only then
    negotiation_state = "incomplete"
    outcome = "inconclusive"
    confidence = "low"
    if tcn.missing_response_type then
      reason_code = "tcn_missing_response_type"
      reason_detail = "TCN header declared an override directive without a standard RFC 2295 response type; negotiation state remains unknown."
    elseif tcn.nonstandard_only then
      reason_code = "tcn_no_standard_response_type"
      reason_detail = "TCN header contained only nonstandard extension tokens, which were suppressed; negotiation state remains unknown."
    else
      reason_code = "negotiation_headers_incomplete"
      reason_detail = "One or more volunteered negotiation headers were empty or incomplete; negotiation state remains unknown."
    end
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with incomplete negotiation header(s); negotiation state is unknown."
  elseif has_tcn_standard then
    negotiation_state = "declared"
    transparent_declared = true
    outcome = "observed"
    local corroborated = has_vary_negotiate or cl.present
    confidence = (corroborated and tcn.counts.extension_tokens == 0) and "high" or "medium"
    reason_code = "transparent_negotiation_declared"
    reason_detail = "Observed volunteered HTTP transparent content negotiation metadata on passive HEAD /; no vendor or module was inferred and no alternate resources were probed."
    local parts = {}
    if has_vary_negotiate then
      parts[#parts + 1] = "Vary: negotiate"
    end
    if has_tcn_standard then
      parts[#parts + 1] = "TCN: " .. tcn.response_types[1]
    end
    if cl.present then
      parts[#parts + 1] = "Content-Location present"
    end
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " declaring transparent content negotiation (" .. table.concat(parts, ", ") .. ")."
  elseif has_vary_negotiate then
    negotiation_state = "vary_negotiate_only"
    outcome = "inconclusive"
    confidence = "none"
    reason_code = "vary_negotiate_only"
    reason_detail = "Vary identifies the Negotiate request field as a cache selection key. A TCN response type was absent."
    summary = "The response varies on Negotiate. Transparent negotiation remains unconfirmed."
  elseif has_proactive_vary then
    negotiation_state = "proactive_vary_only"
    outcome = "inconclusive"
    confidence = "none"
    reason_code = "proactive_vary_only_inconclusive"
    reason_detail = "Observed proactive Vary token(s) without Vary: negotiate or a standard TCN response type; transparent content negotiation remains unknown."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with proactive Vary token(s) only; transparent content negotiation is unknown."
  elseif cl.present then
    negotiation_state = "unknown"
    outcome = "inconclusive"
    confidence = "none"
    reason_code = "content_location_only_inconclusive"
    reason_detail = "Content-Location presence without Vary: negotiate or a standard TCN response type does not establish content negotiation."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with Content-Location present but no transparent negotiation declaration; negotiation state is unknown."
  else
    negotiation_state = "unknown"
    outcome = "inconclusive"
    confidence = "none"
    reason_code = "no_negotiation_tokens_observed"
    reason_detail = "Vary header contained only wildcard or non-negotiation tokens, which were suppressed; content negotiation remains unknown."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " without recognized content negotiation tokens; negotiation state is unknown."
  end

  local counts = {
    vary_lines = vary.counts.lines,
    vary_total_tokens = vary.counts.total_tokens,
    vary_negotiate_tokens = vary.counts.negotiate_tokens,
    vary_proactive_tokens = vary.counts.proactive_tokens,
    vary_wildcard_tokens = vary.counts.wildcard_tokens,
    vary_other_tokens = vary.counts.other_tokens,
    vary_duplicate_tokens = vary.counts.duplicate_tokens,
    vary_malformed_tokens = vary.counts.malformed_tokens,
    vary_invalid_lines = vary.counts.invalid_lines,
    vary_empty_items = vary.counts.empty_items,
    vary_truncated_fragments = vary.counts.truncated_fragments,
    tcn_lines = tcn.counts.lines,
    tcn_total_tokens = tcn.counts.total_tokens,
    tcn_standard_response_types = tcn.counts.standard_response_types,
    tcn_standard_directives = tcn.counts.standard_directives,
    tcn_extension_tokens = tcn.counts.extension_tokens,
    tcn_duplicate_tokens = tcn.counts.duplicate_tokens,
    tcn_malformed_tokens = tcn.counts.malformed_tokens,
    tcn_invalid_lines = tcn.counts.invalid_lines,
    tcn_empty_items = tcn.counts.empty_items,
    tcn_truncated_fragments = tcn.counts.truncated_fragments,
    content_location_lines = cl.lines,
    content_location_invalid_lines = cl.invalid_lines,
    content_location_malformed_lines = cl.malformed_lines,
    content_location_empty_lines = cl.empty_lines,
  }

  local obs = {
    method = "HEAD",
    request_path = FIXED_PATH,
    tls = tls,
    requests_sent = 1,
    credentials_sent = false,
    negotiation_headers_sent = false,
    redirect_followed = false,
    http_status = status,
    negotiation_state = negotiation_state,
    transparent_negotiation_declared = transparent_declared,
    vary_present = vary.present,
    vary_truncated = vary.truncated,
    vary_negotiate_present = vary.negotiate_present,
    vary_wildcard = vary.wildcard,
    tcn_present = tcn.present,
    tcn_truncated = tcn.truncated,
    content_location_present = cl.present,
    content_location_truncated = cl.truncated,
    redirect_not_followed = redirect_not_followed,
    auth_challenge = auth_challenge,
    access_denied = access_denied,
    method_not_allowed = method_not_allowed,
    counts = counts,
  }
  if #vary.recognized_tokens > 0 then
    obs.vary_tokens = vary.recognized_tokens
  end
  if #vary.proactive_tokens > 0 then
    obs.vary_proactive_tokens = vary.proactive_tokens
  end
  if has_tcn_standard then
    obs.tcn_response_type = tcn.response_types[1]
  end
  if #tcn.directives > 0 and not tcn.conflicting_directives then
    obs.tcn_directives = tcn.directives
  end
  if #diagnostics > 0 then
    obs.diagnostics = diagnostics
  end

  local signals = { "http_status_" .. tostring(status), "negotiation_state_" .. negotiation_state }
  if transparent_declared then
    signals[#signals + 1] = "transparent_negotiation_declared"
  end
  if cl.present and not cl.truncated and cl.invalid_lines == 0 and cl.malformed_lines == 0
      and cl.empty_lines == 0 and not cl.repeated_lines then
    signals[#signals + 1] = "content_location_present"
  end
  if redirect_not_followed then
    signals[#signals + 1] = "redirect_not_followed"
  end
  if auth_challenge then
    signals[#signals + 1] = "auth_challenge"
  end
  if access_denied then
    signals[#signals + 1] = "access_denied"
  end
  if method_not_allowed then
    signals[#signals + 1] = "method_not_allowed"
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
  id = "http-apache-negotiation",
  name = "HTTP Content Negotiation Metadata Observer",
  transport = "tcp",
  capabilities = { "http.head" },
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
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument (strictly fixed credential-free HEAD '/', no custom paths, methods, or headers)"
      end
    end
    return true
  end,
  observe = observe_http_negotiation,
}
