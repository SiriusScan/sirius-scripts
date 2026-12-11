-- Native Sirius-dialect passive HTTP DAV metadata observer (http-webdav-scan).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Narrow passive equivalent of the ordinary response-metadata portion of
-- retained/nse/http-webdav-scan.nse:
--   * Wire budget: strictly 1 same-endpoint, credential-free HTTP HEAD request
--     to fixed path "/". Never sends OPTIONS, PROPFIND, GET, or write methods,
--     never queries alternate paths or directories, never sends custom outbound
--     headers, and never follows redirects.
--   * Metadata only: inspects only the response DAV header (repeated lines and
--     comma-separated lists, preserving commas inside <Coded-URL> entries).
--     Reports allowlisted RFC standard compliance classes and counts/categories
--     for other entries, omitting private identifiers, URLs, and raw values.
--   * Inventory only: always returns verdict = "unknown" and zero findings.
--     An absent DAV header is inconclusive; declared metadata never establishes
--     write support, directory listing, or any vulnerability/CVE.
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

-- Allowlisted standard IETF WebDAV compliance classes (exact match).
-- Core: RFC 4918 ("1", "2", "3").
-- Extensions: RFC 3253, 3648, 3744, 4791, 5689, 5842, 5995, 6352, 6578, 6638, 7953.
local STANDARD_CLASSES = {
  ["1"] = "core",
  ["2"] = "core",
  ["3"] = "core",
  ["access-control"] = "extension",
  ["version-control"] = "extension",
  ["checkout-in-place"] = "extension",
  ["version-history"] = "extension",
  ["workspace"] = "extension",
  ["update"] = "extension",
  ["label"] = "extension",
  ["working-resource"] = "extension",
  ["merge"] = "extension",
  ["baseline"] = "extension",
  ["activity"] = "extension",
  ["version-controlled-collection"] = "extension",
  ["ordered-collections"] = "extension",
  ["bind"] = "extension",
  ["extended-mkcol"] = "extension",
  ["add-member"] = "extension",
  ["sync-collection"] = "extension",
  ["calendar-access"] = "extension",
  ["calendar-auto-schedule"] = "extension",
  ["calendar-availability"] = "extension",
  ["addressbook"] = "extension",
}

local OTHER_CATEGORY_ORDER = { "coded_url", "custom_token", "case_variant", "malformed" }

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
  if #s == 0 then
    return false
  end
  for i = 1, #s do
    if not TCHAR_BYTES[s:byte(i)] then
      return false
    end
  end
  return true
end

-- RFC 4918 Section 10.1 Coded-URL = "<" absolute-URI ">" (RFC 3986 Section 4.3).
local function is_valid_coded_url(s)
  if type(s) ~= "string" or #s < 5 or #s > 512 then
    return false
  end
  if s:byte(1) ~= 60 or s:byte(#s) ~= 62 then
    return false
  end
  local inner = s:sub(2, #s - 1)
  local _, colon_end = inner:find("^[A-Za-z][A-Za-z0-9%+%.%-]*:")
  if not colon_end or colon_end >= #inner then
    return false
  end
  if inner:sub(colon_end + 1) == "//" then
    return false
  end
  for i = 1, #inner do
    local b = inner:byte(i)
    if b == 37 and not inner:sub(i + 1, i + 2):match("^%x%x$") then
      return false
    end
    if b <= 32 or b >= 127 or b == 34 or b == 35 or b == 60 or b == 62
        or b == 92 or b == 94 or b == 96 or b == 123 or b == 124 or b == 125 then
      return false
    end
  end
  return true
end

-- Find the last comma outside angle-bracketed <Coded-URL> spans.
local function last_outer_comma(segment)
  local in_angle = false
  local last_comma = nil
  for i = 1, #segment do
    local b = segment:byte(i)
    if b == 60 then
      in_angle = true
    elseif b == 62 then
      in_angle = false
    elseif b == 44 and not in_angle then
      last_comma = i
    end
  end
  return last_comma
end

local function parse_dav_headers(resp)
  local lines = resp.header_values("dav")
  local truncated = resp.header_truncated("dav")
  local present = (#lines > 0) or truncated

  local standard_classes, class_seen = {}, {}
  local other_category_counts = {}
  local diagnostics, diag_seen = {}, {}
  local counts = {
    dav_lines = #lines,
    invalid_lines = 0,
    total_entries = 0,
    empty_items = 0,
    standard_classes = 0,
    core_classes = 0,
    standard_extension_classes = 0,
    duplicate_standard_classes = 0,
    other_entries = 0,
    coded_url_entries = 0,
    custom_token_entries = 0,
    case_variant_entries = 0,
    malformed_entries = 0,
    truncated_fragments = 0,
  }

  if not present then
    return {
      present = false,
      truncated = false,
      standard_classes = standard_classes,
      other_categories = {},
      other_category_counts = other_category_counts,
      counts = counts,
      diagnostics = diagnostics,
    }
  end

  if truncated then
    add_unique(diagnostics, diag_seen, "dav_header_truncated")
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "dav_repeated_lines")
  end

  for _, line in ipairs(lines) do
    local segment = line
    if truncated and #segment >= 512 then
      -- Drop trailing potentially cut-off item on a 512-byte sliced header line.
      local cut = last_outer_comma(segment)
      counts.truncated_fragments = counts.truncated_fragments + 1
      segment = cut and segment:sub(1, cut - 1) or ""
    end

    if has_invalid_bytes(segment) then
      counts.invalid_lines = counts.invalid_lines + 1
      add_unique(diagnostics, diag_seen, "dav_invalid_bytes")
    else
      local len = #segment
      local start_idx = 1
      local in_angle = false
      for idx = 1, len + 1 do
        local b = idx <= len and segment:byte(idx) or nil
        if b == 60 then
          in_angle = true
        elseif b == 62 then
          in_angle = false
        elseif b == nil or (b == 44 and not in_angle) then
          local item = trim_ows(segment:sub(start_idx, idx - 1))
          if item == "" then
            counts.empty_items = counts.empty_items + 1
          else
            counts.total_entries = counts.total_entries + 1
            local std_group = STANDARD_CLASSES[item]
            if std_group then
              if not class_seen[item] then
                class_seen[item] = true
                standard_classes[#standard_classes + 1] = item
                counts.standard_classes = counts.standard_classes + 1
                if std_group == "core" then
                  counts.core_classes = counts.core_classes + 1
                else
                  counts.standard_extension_classes = counts.standard_extension_classes + 1
                end
              else
                counts.duplicate_standard_classes = counts.duplicate_standard_classes + 1
                add_unique(diagnostics, diag_seen, "dav_duplicate_classes")
              end
            elseif is_valid_coded_url(item) then
              counts.other_entries = counts.other_entries + 1
              counts.coded_url_entries = counts.coded_url_entries + 1
              other_category_counts.coded_url = (other_category_counts.coded_url or 0) + 1
              add_unique(diagnostics, diag_seen, "dav_coded_url_suppressed")
            elseif is_valid_token(item) then
              counts.other_entries = counts.other_entries + 1
              if STANDARD_CLASSES[item:lower()] then
                counts.case_variant_entries = counts.case_variant_entries + 1
                other_category_counts.case_variant = (other_category_counts.case_variant or 0) + 1
                add_unique(diagnostics, diag_seen, "dav_case_variant_suppressed")
              else
                counts.custom_token_entries = counts.custom_token_entries + 1
                other_category_counts.custom_token = (other_category_counts.custom_token or 0) + 1
                add_unique(diagnostics, diag_seen, "dav_custom_token_suppressed")
              end
            else
              counts.other_entries = counts.other_entries + 1
              counts.malformed_entries = counts.malformed_entries + 1
              other_category_counts.malformed = (other_category_counts.malformed or 0) + 1
              add_unique(diagnostics, diag_seen, "dav_malformed_entries")
            end
          end
          start_idx = idx + 1
        end
      end
    end
  end

  table.sort(standard_classes)
  local other_categories = {}
  for _, cat in ipairs(OTHER_CATEGORY_ORDER) do
    if other_category_counts[cat] and other_category_counts[cat] > 0 then
      other_categories[#other_categories + 1] = cat
    end
  end

  return {
    present = true,
    truncated = truncated,
    standard_classes = standard_classes,
    other_categories = other_categories,
    other_category_counts = other_category_counts,
    counts = counts,
    diagnostics = diagnostics,
  }
end

local function observe_http_webdav(ctx)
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
        summary = "Passive HTTP HEAD / failed before DAV response metadata could be observed.",
        observations = {
          method = "HEAD",
          request_path = FIXED_PATH,
          tls = tls,
          requests_sent = ctx.io_stats().requests_attempted,
          credentials_sent = false,
          redirect_followed = false,
          dav_present = false,
          dav_truncated = false,
          dav_state = "unavailable",
          core_webdav_declared = false,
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
  local parsed = parse_dav_headers(resp)
  local c = parsed.counts

  local dav_state, outcome, confidence, reason_code, reason_detail, summary
  if not parsed.present then
    dav_state = "absent"
    outcome = "inconclusive"
    confidence = "none"
    if redirect_not_followed then
      reason_code = "redirect_not_followed_dav_absent"
      reason_detail = "No DAV header present on HTTP redirect response; redirects are not followed and WebDAV support is inconclusive."
    elseif auth_challenge then
      reason_code = "auth_challenge_dav_absent"
      reason_detail = "No DAV header present on HTTP authentication challenge; credentials are never sent and WebDAV support is inconclusive."
    elseif access_denied then
      reason_code = "access_denied_dav_absent"
      reason_detail = "No DAV header present on HTTP 403 response; WebDAV support is inconclusive."
    else
      reason_code = "dav_header_absent"
      reason_detail = "No DAV header was present on passive HEAD /; absence does not rule out WebDAV on OPTIONS or subpaths."
    end
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " without a DAV header; WebDAV status is inconclusive."
  elseif parsed.truncated then
    dav_state = "truncated"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "dav_header_truncated"
    reason_detail = "DAV response header exceeded bounded capture limits; compliance list is incomplete and raw values were omitted."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with a truncated DAV header."
  elseif c.invalid_lines > 0 or c.malformed_entries > 0 then
    dav_state = "malformed"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "dav_header_malformed"
    reason_detail = "DAV response header contained invalid bytes or malformed entries; non-allowlisted and malformed values were omitted."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with a malformed DAV header."
  elseif c.total_entries == 0 then
    dav_state = "empty"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "dav_header_empty"
    reason_detail = "DAV response header was present but contained no compliance-class entries."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with an empty DAV header."
  elseif c.standard_classes == 0 then
    dav_state = "other_only"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "dav_no_standard_classes"
    reason_detail = "DAV header contained only non-allowlisted tokens or coded URLs, which were categorized and omitted."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " with only non-allowlisted DAV entries."
  else
    dav_state = "observed"
    outcome = "observed"
    confidence = (c.core_classes > 0 and c.other_entries == 0) and "high" or "medium"
    reason_code = "dav_metadata_observed"
    reason_detail = "Observed advertised DAV compliance metadata on passive HEAD /; declared classes never establish write support or a vulnerability."
    summary = "Passive HTTP HEAD / returned " .. tostring(status) .. " advertising " .. tostring(c.standard_classes) .. " standard DAV compliance class(es)."
  end

  local obs = {
    method = "HEAD",
    request_path = FIXED_PATH,
    tls = tls,
    requests_sent = 1,
    credentials_sent = false,
    redirect_followed = false,
    http_status = status,
    dav_present = parsed.present,
    dav_truncated = parsed.truncated,
    dav_state = dav_state,
    core_webdav_declared = (dav_state == "observed" and c.core_classes > 0),
    redirect_not_followed = redirect_not_followed,
    auth_challenge = auth_challenge,
    access_denied = access_denied,
    counts = c,
  }
  if #parsed.standard_classes > 0 then
    obs.standard_classes = parsed.standard_classes
  end
  if #parsed.other_categories > 0 then
    obs.other_categories = parsed.other_categories
    obs.other_category_counts = parsed.other_category_counts
  end
  if #parsed.diagnostics > 0 then
    obs.diagnostics = parsed.diagnostics
  end

  local signals = { "http_status_" .. tostring(status), "dav_state_" .. dav_state }
  if dav_state == "observed" and c.core_classes > 0 then
    signals[#signals + 1] = "webdav_core_declared"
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
  id = "http-webdav-scan",
  name = "HTTP Advertised WebDAV Metadata Observer",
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
      "webdav", "dav",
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
        return false, "unsupported argument for DAV compliance inventory"
      end
    end
    return true
  end,
  observe = observe_http_webdav,
}
