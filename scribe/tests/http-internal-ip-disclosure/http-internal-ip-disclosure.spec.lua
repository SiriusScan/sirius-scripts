-- Native Sirius-dialect passive HTTP redirect RFC1918 IPv4 observer (http-internal-ip-disclosure).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Limited native observation for nse/http-internal-ip-disclosure.nse:
--   * Wire budget: strictly 1 ordinary, endpoint-bound, credential-free HTTP
--     HEAD / (default) or GET / (when args.method == "GET") via Scribe's host
--     HTTP capability. Never reproduces NSE's raw-socket HTTP/1.0 missing-Host
--     trigger, never probes /images or custom paths, never alters framing or
--     overrides Host, never follows redirects, and never resolves DNS names.
--   * Classification only: inspects only the Location field of an HTTP redirect
--     response (300/301/302/303/307/308) and reports whether a complete,
--     unambiguous absolute (http/https) or network-path (//) redirect declares
--     a private RFC1918 IPv4 literal distinct from the original endpoint's own
--     address. Explicitly distinguishes relative redirects, same-endpoint
--     addresses, non-RFC1918 targets (DNS names, IPv6 literals, non-RFC1918
--     IPv4 scopes), malformed, ambiguous, truncated, and absent evidence.
--   * Zero secret/address/URL retention: never emits backend IP addresses,
--     hostnames, URLs, paths, queries, cookies, credentials, raw headers, or
--     response bodies anywhere in output, summaries, reasons, or logs.
--   * Inventory only: always returns verdict = "unknown" with zero findings;
--     never infers a CVE or proves impact from redirect metadata.
--   * Dispatch: static TCP match, permissive default (eligible on unknown,
--     conflicting, and nonstandard-port targets), with opt-in
--     "identity-filtered" and "disabled" modes that send zero connects on skip.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local FIXED_PATH = "/"

local REDIRECT_STATUSES = {
  [300] = true,
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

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

local function has_invalid_uri_chars(s)
  if type(s) ~= "string" or utf8.len(s) == nil then
    return true
  end
  for i = 1, #s do
    local b = s:byte(i)
    -- Allow only printable ASCII visible chars (0x21..0x7E) excluding backslash (0x5C).
    if b <= 32 or b >= 127 or b == 92 then
      return true
    end
  end
  return false
end

local function split_char(s, sep_byte)
  local parts = {}
  local start_idx = 1
  for i = 1, #s do
    if s:byte(i) == sep_byte then
      parts[#parts + 1] = s:sub(start_idx, i - 1)
      start_idx = i + 1
    end
  end
  parts[#parts + 1] = s:sub(start_idx)
  return parts
end

local function parse_canonical_octet(label)
  if #label == 0 or #label > 3 then
    return nil
  end
  if #label > 1 and label:byte(1) == 48 then
    return nil
  end
  if not label:match("^%d+$") then
    return nil
  end
  local n = tonumber(label)
  if not n or n < 0 or n > 255 then
    return nil
  end
  return n
end

local function parse_canonical_ipv4(host)
  if type(host) ~= "string" or #host < 7 or #host > 15 then
    return nil
  end
  local labels = split_char(host, 46) -- '.'
  if #labels ~= 4 then
    return nil
  end
  local o1 = parse_canonical_octet(labels[1])
  local o2 = parse_canonical_octet(labels[2])
  local o3 = parse_canonical_octet(labels[3])
  local o4 = parse_canonical_octet(labels[4])
  if not (o1 and o2 and o3 and o4) then
    return nil
  end
  return string.format("%d.%d.%d.%d", o1, o2, o3, o4), o1, o2, o3, o4
end

local function classify_ipv4_scope(o1, o2, o3)
  if o1 == 10 or (o1 == 172 and o2 >= 16 and o2 <= 31) or (o1 == 192 and o2 == 168) then
    return "rfc1918_private", true
  end
  if o1 == 127 then
    return "loopback", false
  end
  if o1 == 169 and o2 == 254 then
    return "link_local", false
  end
  if o1 == 100 and o2 >= 64 and o2 <= 127 then
    return "cgnat_shared", false
  end
  if (o1 == 192 and o2 == 0 and o3 == 2)
    or (o1 == 198 and o2 == 51 and o3 == 100)
    or (o1 == 203 and o2 == 0 and o3 == 113) then
    return "documentation", false
  end
  if o1 == 0 or o1 >= 224 then
    return "reserved", false
  end
  return "public", false
end

local function is_valid_port(port_str)
  if #port_str == 0 or #port_str > 5 or not port_str:match("^[1-9]%d*$") then
    return false
  end
  local n = tonumber(port_str)
  return n ~= nil and n >= 1 and n <= 65535
end

local function validate_ipv6_literal(literal)
  if #literal < 2 or #literal > 45 or not literal:find(":", 1, true) then
    return false, false
  end
  if not literal:match("^[0-9A-Fa-f:%.]+$") then
    return false, false
  end
  if literal:find(":::", 1, true) then
    return false, false
  end
  local dcolon_s, dcolon_e = literal:find("::", 1, true)
  local has_dcolon = dcolon_s ~= nil
  if has_dcolon and literal:sub(dcolon_e + 1):find("::", 1, true) then
    return false, false
  end
  if (literal:sub(1, 1) == ":" and literal:sub(1, 2) ~= "::")
    or (literal:sub(-1) == ":" and literal:sub(-2) ~= "::") then
    return false, false
  end

  local left = has_dcolon and literal:sub(1, dcolon_s - 1) or literal
  local right = has_dcolon and literal:sub(dcolon_e + 1) or ""
  local groups = 0
  local has_embedded_ipv4 = false

  local function count_side(side, allow_v4_tail)
    if side == "" then
      return true
    end
    local parts = split_char(side, 58) -- ':'
    for i, part in ipairs(parts) do
      if part == "" then
        return false
      end
      if part:find(".", 1, true) then
        if not allow_v4_tail or i ~= #parts or not parse_canonical_ipv4(part) then
          return false
        end
        has_embedded_ipv4 = true
        groups = groups + 2
      else
        if #part > 4 or not part:match("^[0-9A-Fa-f]+$") then
          return false
        end
        groups = groups + 1
      end
    end
    return true
  end

  if not count_side(left, not has_dcolon) then
    return false, false
  end
  if has_dcolon and not count_side(right, true) then
    return false, false
  end
  local ok = has_dcolon and (groups < 8) or (groups == 8)
  return ok, has_embedded_ipv4
end

local function is_numeric_like_label(label)
  return label:match("^%d+$") ~= nil or label:match("^0[xX][0-9A-Fa-f]+$") ~= nil
end

local function is_valid_dns_hostname(core, labels)
  if #core == 0 or #core > 253 then
    return false
  end
  local last = labels[#labels]
  if last:match("^%d+$") then
    return false
  end
  for _, label in ipairs(labels) do
    if #label == 0 or #label > 63 then
      return false
    end
    if not label:match("^[A-Za-z0-9]$") and not label:match("^[A-Za-z0-9][A-Za-z0-9%-]*[A-Za-z0-9]$") then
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
  return nil, "unsupported method (only 'HEAD' and 'GET' are permitted)"
end

local function classify_authority(authority, redirect_form, location_scheme, target_ctx)
  if authority == "" then
    return {
      classification = "malformed",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      detail_code = "empty_authority",
    }
  end
  if authority:find("@", 1, true) then
    return {
      classification = "ambiguous",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      detail_code = "location_userinfo_ambiguous",
    }
  end

  if authority:sub(1, 1) == "[" then
    local close_pos = authority:find("]", 1, true)
    if not close_pos then
      return {
        classification = "malformed",
        redirect_form = redirect_form,
        location_scheme = location_scheme,
        detail_code = "malformed_ip_literal",
      }
    end
    local literal = authority:sub(2, close_pos - 1)
    local tail = authority:sub(close_pos + 1)
    if tail ~= "" then
      if tail:sub(1, 1) ~= ":" or not is_valid_port(tail:sub(2)) then
        return {
          classification = "malformed",
          redirect_form = redirect_form,
          location_scheme = location_scheme,
          detail_code = "invalid_port",
        }
      end
    end
    local ok_v6, has_v4 = validate_ipv6_literal(literal)
    if not ok_v6 then
      return {
        classification = "malformed",
        redirect_form = redirect_form,
        location_scheme = location_scheme,
        detail_code = "malformed_ip_literal",
      }
    end
    if has_v4 then
      return {
        classification = "ambiguous",
        redirect_form = redirect_form,
        location_scheme = location_scheme,
        location_host_kind = "ipv6_literal",
        detail_code = "ipv4_embedded_ipv6_literal",
      }
    end
    local lower_lit = literal:lower()
    if lower_lit == target_ctx.raw_host_lower or (target_ctx.raw_ip_lower ~= "" and lower_lit == target_ctx.raw_ip_lower) then
      return {
        classification = "same_endpoint_address",
        redirect_form = redirect_form,
        location_scheme = location_scheme,
        location_host_kind = "ipv6_literal",
        same_endpoint_address = true,
        detail_code = "redirect_matches_endpoint_address",
      }
    end
    return {
      classification = "non_rfc1918_target",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      location_host_kind = "ipv6_literal",
      detail_code = "ipv6_literal_redirect",
    }
  end

  if authority:find("[", 1, true) or authority:find("]", 1, true) then
    return {
      classification = "malformed",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      detail_code = "malformed_host",
    }
  end

  local host = authority
  local colon_pos = authority:find(":", 1, true)
  if colon_pos then
    if authority:sub(colon_pos + 1):find(":", 1, true) then
      return {
        classification = "malformed",
        redirect_form = redirect_form,
        location_scheme = location_scheme,
        detail_code = "invalid_port",
      }
    end
    host = authority:sub(1, colon_pos - 1)
    if not is_valid_port(authority:sub(colon_pos + 1)) then
      return {
        classification = "malformed",
        redirect_form = redirect_form,
        location_scheme = location_scheme,
        detail_code = "invalid_port",
      }
    end
  end

  if host == "" then
    return {
      classification = "malformed",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      detail_code = "empty_host",
    }
  end
  if host:find("%", 1, true) then
    return {
      classification = "ambiguous",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      detail_code = "percent_encoded_host",
    }
  end
  if not host:match("^[A-Za-z0-9%.%-]+$") then
    return {
      classification = "malformed",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      detail_code = "malformed_host",
    }
  end

  local has_trailing_dot = host:sub(-1) == "."
  local core = has_trailing_dot and host:sub(1, -2) or host
  if core == "" or core:sub(1, 1) == "." or core:find("..", 1, true) then
    return {
      classification = "malformed",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      detail_code = "malformed_host",
    }
  end

  -- 1. Strict canonical RFC 3986 IPv4 literal (4 decimal octets, no leading zeros, no trailing dot).
  if not has_trailing_dot then
    local canonical_ip, o1, o2, o3 = parse_canonical_ipv4(core)
    if canonical_ip then
      local scope, is_rfc1918 = classify_ipv4_scope(o1, o2, o3)
      local same_endpoint = (target_ctx.ip ~= nil and canonical_ip == target_ctx.ip)
        or (target_ctx.host_ip ~= nil and canonical_ip == target_ctx.host_ip)
      if same_endpoint then
        return {
          classification = "same_endpoint_address",
          redirect_form = redirect_form,
          location_scheme = location_scheme,
          location_host_kind = "ipv4_literal",
          address_scope = scope,
          same_endpoint_address = true,
          endpoint_ip_known = target_ctx.endpoint_ip_known,
          detail_code = "redirect_matches_endpoint_address",
        }
      end
      if is_rfc1918 then
        return {
          classification = "rfc1918_ipv4_literal",
          rfc1918_disclosed = target_ctx.endpoint_ip_known,
          redirect_form = redirect_form,
          location_scheme = location_scheme,
          location_host_kind = "ipv4_literal",
          address_scope = scope,
          endpoint_ip_known = target_ctx.endpoint_ip_known,
          detail_code = "rfc1918_redirect_observed",
        }
      end
      return {
        classification = "non_rfc1918_target",
        redirect_form = redirect_form,
        location_scheme = location_scheme,
        location_host_kind = "ipv4_literal",
        address_scope = scope,
        endpoint_ip_known = target_ctx.endpoint_ip_known,
        detail_code = "non_rfc1918_ipv4_redirect",
      }
    end
  end

  -- 2. Distinguish non-canonical/malformed numeric hosts from DNS hostnames.
  local labels = split_char(core, 46)
  local all_numeric_like = true
  for _, label in ipairs(labels) do
    if not is_numeric_like_label(label) then
      all_numeric_like = false
      break
    end
  end

  if all_numeric_like then
    if #labels > 4 then
      return {
        classification = "malformed",
        redirect_form = redirect_form,
        location_scheme = location_scheme,
        detail_code = "invalid_ipv4_literal",
      }
    end
    if #labels == 4 then
      for _, label in ipairs(labels) do
        if label:match("^%d+$") then
          local n = tonumber(label)
          if not n or n > 255 then
            return {
              classification = "malformed",
              redirect_form = redirect_form,
              location_scheme = location_scheme,
              detail_code = "invalid_ipv4_literal",
            }
          end
        end
      end
    end
    return {
      classification = "ambiguous",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      detail_code = "noncanonical_ipv4_host",
    }
  end

  if is_valid_dns_hostname(core, labels) then
    return {
      classification = "non_rfc1918_target",
      redirect_form = redirect_form,
      location_scheme = location_scheme,
      location_host_kind = "dns_name",
      detail_code = "dns_hostname_redirect",
    }
  end

  return {
    classification = "malformed",
    redirect_form = redirect_form,
    location_scheme = location_scheme,
    detail_code = "malformed_host",
  }
end

local function classify_location_value(raw_value, target_ctx)
  local val = trim_ows(raw_value)
  if val == "" then
    return { classification = "malformed", detail_code = "location_empty" }
  end
  if has_invalid_uri_chars(val) then
    return { classification = "malformed", detail_code = "location_invalid_chars" }
  end

  -- Network-path reference: //authority...
  if val:sub(1, 2) == "//" then
    if val:sub(1, 3) == "///" then
      return {
        classification = "ambiguous",
        redirect_form = "network_path",
        detail_code = "network_path_empty_authority",
      }
    end
    local rest = val:sub(3)
    local delim = rest:find("[/%?#]")
    local authority = delim and rest:sub(1, delim - 1) or rest
    return classify_authority(authority, "network_path", nil, target_ctx)
  end

  -- Root-relative, query-only, or fragment-only relative reference.
  local first = val:sub(1, 1)
  if first == "/" or first == "?" or first == "#" then
    return {
      classification = "relative_redirect",
      redirect_form = "relative",
      detail_code = "relative_redirect_observed",
    }
  end

  -- Inspect first structural delimiter to distinguish scheme vs path-relative reference.
  local delim_pos = val:find("[:/%?#]")
  if not delim_pos or val:sub(delim_pos, delim_pos) ~= ":" then
    return {
      classification = "relative_redirect",
      redirect_form = "relative",
      detail_code = "relative_redirect_observed",
    }
  end

  local scheme_raw = val:sub(1, delim_pos - 1)
  if not scheme_raw:match("^[A-Za-z][A-Za-z0-9%+%-%.]*$") then
    return { classification = "malformed", detail_code = "invalid_scheme_or_relative_colon" }
  end

  local scheme = scheme_raw:lower()
  if scheme ~= "http" and scheme ~= "https" then
    return { classification = "ambiguous", detail_code = "non_http_redirect_scheme" }
  end

  local after_colon = val:sub(delim_pos + 1)
  if after_colon:sub(1, 2) ~= "//" then
    return {
      classification = "ambiguous",
      location_scheme = scheme,
      detail_code = "http_scheme_without_authority_prefix",
    }
  end

  local rest = after_colon:sub(3)
  local auth_delim = rest:find("[/%?#]")
  local authority = auth_delim and rest:sub(1, auth_delim - 1) or rest
  return classify_authority(authority, "absolute", scheme, target_ctx)
end

local function observe_http_internal_ip(ctx)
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
        summary = "Passive HTTP " .. method .. " / failed before redirect headers could be observed.",
        observations = {
          method = method,
          request_path = FIXED_PATH,
          tls = tls,
          requests_sent = ctx.io_stats().requests_attempted,
          credentials_sent = false,
          redirect_followed = false,
          redirect_status = false,
          location_present = false,
          location_truncated = false,
          classification = "unavailable",
          rfc1918_disclosed = false,
        },
      },
      reason = {
        code = resp.error_code or "transport_error",
        detail = "Endpoint did not return a valid HTTP response.",
      },
    }
  end

  local status = resp.status
  local is_redirect = REDIRECT_STATUSES[status] == true
  local lines = resp.header_values("location")
  local truncated = resp.header_truncated("location")
  local location_present = (#lines > 0) or truncated

  local target_host_ip = parse_canonical_ipv4(ctx.target.host)
  local target_ip = parse_canonical_ipv4(ctx.target.ip)
  local target_ctx = {
    host_ip = target_host_ip,
    ip = target_ip,
    endpoint_ip_known = (target_host_ip ~= nil) or (target_ip ~= nil),
    raw_host_lower = type(ctx.target.host) == "string" and ctx.target.host:lower() or "",
    raw_ip_lower = type(ctx.target.ip) == "string" and ctx.target.ip:lower() or "",
  }

  local parsed
  if not is_redirect then
    parsed = { classification = "absent", detail_code = "no_redirect_response" }
  elseif not location_present then
    parsed = { classification = "absent", detail_code = "location_header_absent" }
  elseif truncated then
    parsed = { classification = "truncated", detail_code = "location_header_truncated" }
  elseif #lines > 1 then
    parsed = { classification = "ambiguous", detail_code = "multiple_location_headers" }
  else
    parsed = classify_location_value(lines[1], target_ctx)
  end

  local classification = parsed.classification
  local rfc1918_disclosed = parsed.rfc1918_disclosed == true
  local detail_code = parsed.detail_code or classification
  local outcome, confidence, summary, reason_detail

  if classification == "rfc1918_ipv4_literal" and not parsed.endpoint_ip_known then
    outcome = "inconclusive"
    confidence = "medium"
    detail_code = "endpoint_address_unknown"
    summary = "The redirect declares a private IPv4 literal. The endpoint address is unavailable for comparison."
    reason_detail = "Comparing this literal with the selected endpoint requires an IPv4 address."
  elseif classification == "rfc1918_ipv4_literal" then
    outcome = "observed"
    confidence = parsed.endpoint_ip_known and "high" or "medium"
    summary = "HTTP " .. method .. " / returned " .. tostring(status) .. " redirecting to a private RFC1918 IPv4 literal distinct from the endpoint address (raw address and URL omitted)."
    reason_detail = "Observed a complete unambiguous redirect declaring a private RFC1918 IPv4 literal; observational metadata only and no vulnerability or CVE is inferred."
  elseif classification == "same_endpoint_address" then
    outcome = "observed"
    confidence = "high"
    summary = "HTTP " .. method .. " / returned " .. tostring(status) .. " redirecting to the original endpoint's own address."
    reason_detail = "Redirect target matches the original endpoint address; no separate internal address disclosure was observed."
  elseif classification == "non_rfc1918_target" then
    outcome = "observed"
    confidence = "high"
    summary = "HTTP " .. method .. " / returned " .. tostring(status) .. " redirecting to a non-RFC1918 host target."
    reason_detail = "Redirect target is a DNS hostname, IPv6 literal, or non-RFC1918 IPv4 address; no private RFC1918 IPv4 literal was declared."
  elseif classification == "relative_redirect" then
    outcome = "observed"
    confidence = "high"
    summary = "HTTP " .. method .. " / returned " .. tostring(status) .. " with a relative Location redirect."
    reason_detail = "Observed a relative redirect without a host authority; no private RFC1918 IPv4 literal was declared."
  elseif classification == "truncated" then
    outcome = "inconclusive"
    confidence = "low"
    summary = "HTTP " .. method .. " / returned " .. tostring(status) .. " with a truncated Location header."
    reason_detail = "Location header exceeded bounded capture limits; redirect target is incomplete and cannot be classified reliably."
  elseif classification == "ambiguous" then
    outcome = "inconclusive"
    confidence = "low"
    summary = "HTTP " .. method .. " / returned " .. tostring(status) .. " with an ambiguous Location redirect."
    reason_detail = "Location header was ambiguous across parsers or contained multiple values, userinfo, non-HTTP scheme, or non-canonical numeric host syntax."
  elseif classification == "malformed" then
    outcome = "inconclusive"
    confidence = "low"
    summary = "HTTP " .. method .. " / returned " .. tostring(status) .. " with a malformed Location header."
    reason_detail = "Location header could not be parsed as a valid RFC 3986 URI reference."
  else
    outcome = "inconclusive"
    confidence = "none"
    if not is_redirect then
      summary = "HTTP " .. method .. " / returned non-redirect status " .. tostring(status) .. "; no redirect Location evidence."
      reason_detail = "Response status is not an HTTP redirect; redirect Location evidence is absent."
    else
      summary = "HTTP " .. method .. " / returned redirect status " .. tostring(status) .. " without a Location header."
      reason_detail = "Redirect response did not include a Location header."
    end
  end

  local obs = {
    method = method,
    request_path = FIXED_PATH,
    tls = tls,
    requests_sent = 1,
    credentials_sent = false,
    redirect_followed = false,
    http_status = status,
    redirect_status = is_redirect,
    location_present = location_present,
    location_lines = #lines,
    location_truncated = truncated,
    classification = classification,
    rfc1918_disclosed = rfc1918_disclosed,
    detail_code = detail_code,
  }
  if parsed.redirect_form then
    obs.redirect_form = parsed.redirect_form
  end
  if parsed.location_scheme then
    obs.location_scheme = parsed.location_scheme
  end
  if parsed.location_host_kind then
    obs.location_host_kind = parsed.location_host_kind
  end
  if parsed.address_scope then
    obs.address_scope = parsed.address_scope
  end
  if parsed.same_endpoint_address ~= nil then
    obs.same_endpoint_address = parsed.same_endpoint_address
  elseif parsed.endpoint_ip_known and parsed.location_host_kind == "ipv4_literal" then
    obs.same_endpoint_address = false
  end
  if parsed.endpoint_ip_known ~= nil then
    obs.endpoint_ip_known = parsed.endpoint_ip_known
  end

  local signals = { "http_status_" .. tostring(status), "redirect_" .. classification }
  if is_redirect then
    signals[#signals + 1] = "redirect_not_followed"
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
      code = detail_code,
      detail = reason_detail,
    },
  }
end

local MODULE_SPEC = {
  id = "http-internal-ip-disclosure",
  name = "HTTP Redirect RFC1918 IPv4 Literal Observer",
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
    max_list_items = 24,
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
        return false, "unsupported argument for redirect address scope observation"
      end
    end
    local _, method_err = resolve_method_arg(args)
    if method_err then
      return false, method_err
    end
    return true
  end,
  observe = observe_http_internal_ip,
}
