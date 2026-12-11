-- Native Sirius-dialect F5 BIG-IP persistence cookie passive observer (http-bigip-cookie).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Native observation of the passive HTTP Set-Cookie observation from
-- nse/http-bigip-cookie.nse (F5 K6917 IPv4 default-route-domain persistence
-- cookie format: BIGipServer<pool>=<uint32_le_ip>.<uint16_le_port>.0000):
--   * Wire budget: strictly 1 same-endpoint read-only HTTP GET request
--     ("http.get"). Never retries, never follows redirects, never sends Cookie
--     or Authorization headers, and never makes cross-target requests.
--   * No secret decoding or raw cookie retention: encrypted/opaque BIG-IP
--     cookies (e.g. "!...") are never decoded; raw cookie values are never
--     retained or echoed anywhere in output, summaries, or logs; unrelated
--     cookies are excluded (only an aggregate excluded count is kept).
--   * Validated disclosure vs. truncated vs. unrecognized evidence:
--     decodes only validated K6917 IPv4 default-route-domain values and
--     explicitly distinguishes truncated and unrecognized/out-of-range/encrypted
--     BIGipServer cookie values as well as ObservationCore header truncation.
--   * Passive observation only: always returns verdict = "unknown" (never
--     asserts a vulnerability verdict from identity or cookie observation alone).
--
-- Key differences from nse/http-bigip-cookie.nse:
--   1. Anchors cookie names to exact prefix "BIGipServer" (RFC 6265 token)
--      instead of unanchored substring cookie.name:find("BIGipServer"),
--      excluding prefix-spoofed and case-mismatched lookalikes.
--   2. Requires exact K6917 ".0000" reserved third field, canonical unsigned
--      decimal integers, and nonzero IPv4/port (1..65535), instead of NSE's
--      looser "^(%d+)%.(%d+)%." match.
--   3. Preserves multiple/duplicate BIGipServer Set-Cookie entries in order
--      (up to the 16-header cap) instead of overwriting output[cookie.name].
--   4. Explicitly reports truncated and unrecognized BIGipServer cookies and
--      Set-Cookie header truncation, without retaining raw cookie values.
--   5. Report address scopes and counts. Omit backend endpoints and pool names.
--   6. Uses ObservationCore structured output (verdict="unknown", supplied vs.
--      observed identity, io stats, explicit dispatch modes: permissive
--      default, disabled, identity-filtered, and skip_conflicting_product_at).
--
-- Supported arguments (args):
--   * args.path (or NSE alias args["http-bigip-cookie.path"]):
--       Origin-form request path starting with "/" (default "/"), <= 1024 bytes.
--   * args.dispatch_mode:
--       "permissive" (default; eligible on unknown service / nonstandard port),
--       "disabled" (zero-wire skip), or
--       "identity-filtered" (zero-wire skip unless supplied service/product match).
--   * args.skip_conflicting_product_at:
--       Optional confidence cutoff in (0, 1] handled by ObservationCore.

local BIGIP_PREFIX = "BIGipServer"
local MAX_PATH_BYTES = 1024
local MAX_HEADER_LINE_BYTES = 512
local MAX_COOKIE_NAME_BYTES = 128
local MAX_BIGIP_ENTRIES = 16

local TCHAR_BYTES = {}
do
  local chars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
  for i = 1, #chars do
    TCHAR_BYTES[chars:byte(i)] = true
  end
end

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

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

local function is_valid_token(name)
  if type(name) ~= "string" or #name == 0 then
    return false
  end
  for i = 1, #name do
    if not TCHAR_BYTES[name:byte(i)] then
      return false
    end
  end
  return true
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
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
  local alias = args["http-bigip-cookie.path"]
  if primary ~= nil then
    local ok_primary, err_primary = validate_path_value(primary)
    if not ok_primary then
      return nil, err_primary
    end
  end
  if alias ~= nil then
    local ok_alias, err_alias = validate_path_value(alias)
    if not ok_alias then
      return nil, err_alias
    end
  end
  if primary ~= nil and alias ~= nil and primary ~= alias then
    return nil, "conflicting path and http-bigip-cookie.path arguments"
  end
  return primary or alias or "/", nil
end

local function is_canonical_decimal(s, max_digits)
  if #s == 0 or #s > max_digits then
    return false
  end
  if #s > 1 and s:byte(1) == 48 then -- leading '0'
    return false
  end
  return s:match("^%d+$") ~= nil
end

local function classify_ipv4_scope(o1, o2, o3)
  if o1 == 10 or (o1 == 172 and o2 >= 16 and o2 <= 31) or (o1 == 192 and o2 == 168) then
    return "rfc1918_private", true
  end
  if o1 == 127 then
    return "loopback", true
  end
  if o1 == 169 and o2 == 254 then
    return "link_local", true
  end
  if o1 == 100 and o2 >= 64 and o2 <= 127 then
    return "cgnat_shared", true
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

local function has_disallowed_value_bytes(s)
  if utf8.len(s) == nil then
    return true
  end
  for i = 1, #s do
    local b = s:byte(i)
    if b <= 32 or b >= 127 then
      return true
    end
  end
  return false
end

local function classify_bigip_value(raw_value, pair_truncated_by_header_cap)
  if pair_truncated_by_header_cap then
    return {
      status = "truncated",
      detail_code = "header_line_truncated",
    }
  end

  local val = trim_ows(raw_value)
  if val == "" then
    return {
      status = "truncated",
      detail_code = "empty_cookie_value",
    }
  end

  if val:sub(1, 1) == "\"" then
    if #val < 2 or val:sub(#val, #val) ~= "\"" then
      return {
        status = "truncated",
        detail_code = "unterminated_quoted_value",
      }
    end
    val = val:sub(2, #val - 1)
    if val == "" then
      return {
        status = "truncated",
        detail_code = "empty_cookie_value",
      }
    end
  end

  if has_disallowed_value_bytes(val) then
    return {
      status = "unrecognized",
      detail_code = "malformed_cookie_value",
    }
  end

  -- Exact K6917 IPv4 default-route-domain format: <uint32_le>.<uint16_le>.0000
  local ip_str, port_str, suffix = val:match("^(%d+)%.(%d+)%.(%d+)$")
  if ip_str and port_str and suffix then
    if suffix == "0000" then
      if not is_canonical_decimal(ip_str, 10) or not is_canonical_decimal(port_str, 5) then
        return {
          status = "unrecognized",
          detail_code = "non_canonical_integer",
        }
      end
      local ip_num = tonumber(ip_str)
      local port_num = tonumber(port_str)
      if not ip_num or ip_num < 0 or ip_num >= 0x100000000 then
        return {
          status = "unrecognized",
          detail_code = "ipv4_out_of_range",
        }
      end
      if not port_num or port_num < 0 or port_num >= 0x10000 then
        return {
          status = "unrecognized",
          detail_code = "port_out_of_range",
        }
      end
      if ip_num == 0 or port_num == 0 then
        return {
          status = "unrecognized",
          detail_code = "zero_address_or_port",
        }
      end

      local o1 = ip_num & 0xFF
      local o2 = (ip_num >> 8) & 0xFF
      local o3 = (ip_num >> 16) & 0xFF
      local scope, is_internal = classify_ipv4_scope(o1, o2, o3)
      return {
        status = "decoded",
        scope = scope,
        internal_address_disclosed = is_internal,
      }
    end

    if suffix:match("^0+$") and #suffix < 4 then
      if not is_canonical_decimal(ip_str, 10) or not is_canonical_decimal(port_str, 5) then
        return {
          status = "unrecognized",
          detail_code = "non_canonical_integer",
        }
      end
      local ip_num = tonumber(ip_str)
      local port_num = tonumber(port_str)
      if not ip_num or ip_num < 0 or ip_num >= 0x100000000 then
        return {
          status = "unrecognized",
          detail_code = "ipv4_out_of_range",
        }
      end
      if not port_num or port_num < 0 or port_num >= 0x10000 then
        return {
          status = "unrecognized",
          detail_code = "port_out_of_range",
        }
      end
      if ip_num == 0 or port_num == 0 then
        return {
          status = "unrecognized",
          detail_code = "zero_address_or_port",
        }
      end
      return {
        status = "truncated",
        detail_code = "truncated_reserved_suffix",
      }
    end

    return {
      status = "unrecognized",
      detail_code = "invalid_reserved_suffix",
    }
  end

  -- Syntactically truncated IPv4 K6917 prefixes (verify present numeric fields are in range)
  local trunc_ip, trunc_port = val:match("^(%d+)%.(%d+)%.?$")
  if trunc_ip and trunc_port then
    if not is_canonical_decimal(trunc_ip, 10) or not is_canonical_decimal(trunc_port, 5) then
      return {
        status = "unrecognized",
        detail_code = "non_canonical_integer",
      }
    end
    local ip_num = tonumber(trunc_ip)
    local port_num = tonumber(trunc_port)
    if not ip_num or ip_num < 0 or ip_num >= 0x100000000 then
      return {
        status = "unrecognized",
        detail_code = "ipv4_out_of_range",
      }
    end
    if not port_num or port_num < 0 or port_num >= 0x10000 then
      return {
        status = "unrecognized",
        detail_code = "port_out_of_range",
      }
    end
    if ip_num == 0 or port_num == 0 then
      return {
        status = "unrecognized",
        detail_code = "zero_address_or_port",
      }
    end
    return {
      status = "truncated",
      detail_code = "truncated_missing_reserved_suffix",
    }
  end

  local only_ip_dot = val:match("^(%d+)%.$")
  if only_ip_dot then
    if is_canonical_decimal(only_ip_dot, 10) then
      local ip_num = tonumber(only_ip_dot)
      if ip_num and ip_num > 0 and ip_num < 0x100000000 then
        return {
          status = "truncated",
          detail_code = "truncated_missing_port_and_reserved",
        }
      end
    end
    return {
      status = "unrecognized",
      detail_code = "ipv4_out_of_range",
    }
  end

  if val:match("^%d+$") then
    if is_canonical_decimal(val, 10) then
      local ip_num = tonumber(val)
      if ip_num and ip_num > 0 and ip_num < 0x100000000 then
        return {
          status = "truncated",
          detail_code = "truncated_ipv4_value",
        }
      end
    end
    return {
      status = "unrecognized",
      detail_code = "ipv4_out_of_range",
    }
  end

  -- Encrypted/opaque BIG-IP persistence cookies ("!...") are never decoded or retained.
  if val:sub(1, 1) == "!" then
    return {
      status = "unrecognized",
      detail_code = "encrypted_or_opaque_value",
    }
  end

  -- K6917 IPv6 or non-default route-domain variants (outside IPv4 default-RD port scope)
  if val:match("^vi" .. string.rep("%x", 32) .. "%.%d+$")
    or val:match("^rd%d+o" .. string.rep("%x", 32) .. "o%d+$") then
    return {
      status = "unrecognized",
      detail_code = "unsupported_k6917_variant",
    }
  end
  if val:match("^vi%x%x%x%x%x%x%x%x+%.?$")
    or val:match("^rd%d+o%x%x%x%x%x%x%x%x+o?$") then
    return {
      status = "truncated",
      detail_code = "truncated_k6917_variant",
    }
  end

  return {
    status = "unrecognized",
    detail_code = "unrecognized_format",
  }
end

local function sanitize_cookie_name(raw_name)
  if #raw_name > MAX_COOKIE_NAME_BYTES then
    return raw_name:sub(1, MAX_COOKIE_NAME_BYTES), true
  end
  return raw_name, false
end

local function build_summary(obs)
  local path = obs.checked_path
  local status = obs.http_status
  if obs.decoded_count > 0 then
    local parts = {
      string.format(
        "HTTP %d at %s disclosed %d validated F5 BIG-IP IPv4 persistence cookie endpoint(s)",
        status,
        path,
        obs.decoded_count
      ),
    }
    if obs.truncated_count > 0 then
      parts[#parts + 1] = string.format("%d truncated BIGipServer entry(ies)", obs.truncated_count)
    end
    if obs.unrecognized_count > 0 then
      parts[#parts + 1] = string.format("%d unrecognized BIGipServer entry(ies)", obs.unrecognized_count)
    end
    if obs.set_cookie_header_truncated then
      parts[#parts + 1] = "Set-Cookie header view was truncated"
    end
    return table.concat(parts, "; ") .. ". Passive observation only; raw values omitted."
  end
  if obs.truncated_count > 0 then
    return string.format(
      "HTTP %d at %s contained %d truncated BIGipServer Set-Cookie entry(ies) and 0 decoded endpoints; raw values omitted.",
      status,
      path,
      obs.truncated_count
    )
  end
  if obs.unrecognized_count > 0 then
    return string.format(
      "HTTP %d at %s contained %d unrecognized or encrypted BIGipServer Set-Cookie entry(ies) and 0 decoded endpoints; raw values omitted.",
      status,
      path,
      obs.unrecognized_count
    )
  end
  if obs.set_cookie_header_truncated then
    return string.format(
      "HTTP %d at %s had truncated Set-Cookie headers with 0 decoded BIGipServer entries; absence cannot be confirmed.",
      status,
      path
    )
  end
  if obs.redirect_not_followed then
    return string.format(
      "HTTP %d redirect at %s contained no BIGipServer Set-Cookie header; redirects were not followed.",
      status,
      path
    )
  end
  return string.format(
    "HTTP %d at %s contained no BIGipServer Set-Cookie header (%d unrelated excluded).",
    status,
    path,
    obs.unrelated_excluded_count
  )
end

local function observe_bigip_cookie(ctx)
  local path = resolve_path_arg(ctx.args)
  local tls = ctx.target.tls == true
  local observed_service = tls and "https" or "http"

  local resp = ctx.http_get(path)
  path = path:match("^[^?]+") or "/"
  if not resp.ok then
    return {
      identity = {
        confidence = "none",
        basis = "No HTTP response received from endpoint.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "HTTP GET request to " .. path .. " failed to obtain a response.",
        observations = {
          checked_path = path,
          requests_sent = 1,
          cookies_sent = false,
          redirect_not_followed = false,
          set_cookie_header_count = 0,
          set_cookie_header_truncated = false,
          unrelated_excluded_count = 0,
          bigip_entries_seen = 0,
          decoded_count = 0,
          truncated_count = 0,
          unrecognized_count = 0,
        },
      },
      reason = {
        code = resp.error_code or "request_failed",
        detail = resp.error or "HTTP request failed.",
      },
    }
  end

  local status = resp.status
  local redirect_not_followed = REDIRECT_STATUSES[status] == true
  local set_cookie_lines = resp.header_values("set-cookie")
  local set_cookie_truncated = resp.header_truncated("set-cookie")

  local diagnostics = {}
  local diag_seen = {}
  if redirect_not_followed then
    add_unique(diagnostics, diag_seen, "redirect_not_followed")
  end
  if set_cookie_truncated then
    add_unique(diagnostics, diag_seen, "set_cookie_header_truncated")
  end

  local address_scopes = {}
  local internal_address_disclosed = false
  local non_decoded_entries = {}
  local seen_bigip_names = {}
  local unrelated_excluded = 0
  local bigip_seen = 0
  local decoded_count = 0
  local truncated_count = 0
  local unrecognized_count = 0

  for _, raw_line in ipairs(set_cookie_lines) do
    local semi_idx = raw_line:find(";", 1, true)
    local pair = semi_idx and raw_line:sub(1, semi_idx - 1) or raw_line
    local pair_hit_cap = set_cookie_truncated and (#raw_line >= MAX_HEADER_LINE_BYTES) and (semi_idx == nil)

    local eq_idx = pair:find("=", 1, true)
    local raw_name
    local raw_value
    if eq_idx then
      raw_name = trim_ows(pair:sub(1, eq_idx - 1))
      raw_value = pair:sub(eq_idx + 1)
    else
      raw_name = trim_ows(pair)
      raw_value = nil
    end

    if raw_name:sub(1, #BIGIP_PREFIX) == BIGIP_PREFIX then
      bigip_seen = bigip_seen + 1
      if bigip_seen <= MAX_BIGIP_ENTRIES then
        local valid_name = is_valid_token(raw_name)
        local safe_name, name_clipped
        if valid_name then
          safe_name, name_clipped = sanitize_cookie_name(raw_name)
        else
          safe_name = "BIGipServer<invalid>"
          name_clipped = false
        end

        if seen_bigip_names[safe_name] then
          add_unique(diagnostics, diag_seen, "duplicate_bigip_cookie_name")
        else
          seen_bigip_names[safe_name] = true
        end

        if name_clipped then
          add_unique(diagnostics, diag_seen, "bigip_cookie_name_truncated")
        end

        if not valid_name then
          unrecognized_count = unrecognized_count + 1
          add_unique(diagnostics, diag_seen, "bigip_cookie_unrecognized")
          local entry = {
            status = "unrecognized",
            detail_code = "invalid_cookie_name",
          }
          non_decoded_entries[#non_decoded_entries + 1] = entry
        elseif raw_value == nil then
          truncated_count = truncated_count + 1
          add_unique(diagnostics, diag_seen, "bigip_cookie_truncated")
          local entry = {
            status = "truncated",
            detail_code = pair_hit_cap and "header_line_truncated" or "missing_value_separator",
          }
          non_decoded_entries[#non_decoded_entries + 1] = entry
        else
          local classified = classify_bigip_value(raw_value, pair_hit_cap)
          if classified.status == "decoded" then
            decoded_count = decoded_count + 1
            add_unique(diagnostics, diag_seen, "bigip_cookie_decoded")
            address_scopes[classified.scope] = (address_scopes[classified.scope] or 0) + 1
            internal_address_disclosed = internal_address_disclosed or classified.internal_address_disclosed
          elseif classified.status == "truncated" then
            truncated_count = truncated_count + 1
            add_unique(diagnostics, diag_seen, "bigip_cookie_truncated")
            local entry = {
              status = "truncated",
              detail_code = classified.detail_code,
            }
            non_decoded_entries[#non_decoded_entries + 1] = entry
          else
            unrecognized_count = unrecognized_count + 1
            add_unique(diagnostics, diag_seen, "bigip_cookie_unrecognized")
            local entry = {
              status = "unrecognized",
              detail_code = classified.detail_code,
            }
            non_decoded_entries[#non_decoded_entries + 1] = entry
          end
        end
      end
    else
      unrelated_excluded = unrelated_excluded + 1
    end
  end

  local obs = {
    checked_path = path,
    requests_sent = 1,
    cookies_sent = false,
    http_status = status,
    redirect_not_followed = redirect_not_followed,
    set_cookie_header_count = #set_cookie_lines,
    set_cookie_header_truncated = set_cookie_truncated,
    unrelated_excluded_count = unrelated_excluded,
    bigip_entries_seen = bigip_seen,
    decoded_count = decoded_count,
    truncated_count = truncated_count,
    unrecognized_count = unrecognized_count,
  }
  if decoded_count > 0 then
    obs.address_scopes = address_scopes
    obs.internal_address_disclosed = internal_address_disclosed
  end
  if #non_decoded_entries > 0 then
    obs.non_decoded_entries = non_decoded_entries
  end
  if #diagnostics > 0 then
    obs.diagnostics = diagnostics
  end

  local signals = { "http_status_" .. tostring(status) }
  local outcome
  local confidence
  local reason_code
  local reason_detail
  local observed_identity

  if decoded_count > 0 then
    signals[#signals + 1] = "bigip_persistence_cookie_ipv4"
    if truncated_count > 0 then
      signals[#signals + 1] = "bigip_cookie_truncated"
    end
    if unrecognized_count > 0 then
      signals[#signals + 1] = "bigip_cookie_unrecognized"
    end
    outcome = "observed"
    confidence = "high"
    reason_code = "bigip_cookie_decoded"
    reason_detail = "Validated unencrypted F5 BIG-IP IPv4 persistence cookie decoded; passive disclosure observation does not assert a vulnerability verdict."
    observed_identity = {
      service = observed_service,
      product = "F5 BIG-IP",
      confidence = "high",
      signals = signals,
      basis = "Observed validated unencrypted F5 BIG-IP IPv4 persistence cookie in HTTP Set-Cookie header.",
    }
  elseif truncated_count > 0 then
    signals[#signals + 1] = "bigip_cookie_truncated"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "bigip_cookie_truncated"
    reason_detail = "BIGipServer Set-Cookie header was truncated before a complete K6917 IPv4 value could be validated; raw value omitted."
    observed_identity = {
      service = observed_service,
      confidence = "medium",
      signals = signals,
      basis = "Observed HTTP " .. tostring(status) .. " response with truncated BIGipServer Set-Cookie value.",
    }
  elseif unrecognized_count > 0 then
    signals[#signals + 1] = "bigip_cookie_unrecognized"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "bigip_cookie_unrecognized"
    reason_detail = "BIGipServer Set-Cookie header value was encrypted, unrecognized, unsupported, or out of range; raw value was not decoded or retained."
    observed_identity = {
      service = observed_service,
      confidence = "medium",
      signals = signals,
      basis = "Observed HTTP " .. tostring(status) .. " response with unrecognized or encrypted BIGipServer Set-Cookie value.",
    }
  elseif set_cookie_truncated then
    signals[#signals + 1] = "set_cookie_header_truncated"
    outcome = "inconclusive"
    confidence = "none"
    reason_code = "set_cookie_truncated"
    reason_detail = "Set-Cookie response headers were truncated at ObservationCore bounds; absence of BIG-IP cookies could not be confirmed."
    observed_identity = {
      service = observed_service,
      confidence = "medium",
      signals = signals,
      basis = "Observed HTTP " .. tostring(status) .. " response with truncated Set-Cookie headers.",
    }
  elseif redirect_not_followed then
    signals[#signals + 1] = "redirect_not_followed"
    outcome = "not_matched"
    confidence = "low"
    reason_code = "no_bigip_cookie_on_redirect"
    reason_detail = "No BIGipServer Set-Cookie header observed on HTTP redirect response; redirects are not followed."
    observed_identity = {
      service = observed_service,
      confidence = "medium",
      signals = signals,
      basis = "Observed HTTP " .. tostring(status) .. " redirect response without BIGipServer Set-Cookie headers.",
    }
  else
    outcome = "not_matched"
    confidence = "high"
    reason_code = "no_bigip_cookie"
    reason_detail = "No BIGipServer Set-Cookie header observed in the HTTP response."
    observed_identity = {
      service = observed_service,
      confidence = "medium",
      signals = signals,
      basis = "Observed HTTP " .. tostring(status) .. " response without BIGipServer Set-Cookie headers.",
    }
  end

  return {
    identity = observed_identity,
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
  id = "http-bigip-cookie",
  name = "F5 BIG-IP Persistence Cookie Passive Observer",
  transport = "tcp",
  capabilities = { "http.get" },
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
    products = {
      "f5 big-ip",
      "big-ip",
      "bigip",
      "f5 bigip",
      "f5 big-ip ltm",
      "big-ip ltm",
      "f5-big-ip",
    },
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8443 },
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
    max_output_nodes = 384,
    max_output_bytes = 12288,
    max_output_depth = 6,
  },
  validate_args = function(args)
    local _, path_err = resolve_path_arg(args)
    if path_err then
      return false, path_err
    end
    return true
  end,
  observe = observe_bigip_cookie,
}
