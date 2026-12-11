-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp","tcp"]}}

local MODULE_ID = "dns-policy"
local MODULE_NAME = "DNS Policy"
local MAX_REQUESTS = 2

local REFERENCES = {
  dnssec = "https://www.rfc-editor.org/rfc/rfc4035.html",
}

local VALID_DISPATCH_MODES = {
  disabled = true,
  permissive = true,
  ["identity-filtered"] = true,
}

local ALLOWED_STATES = {
  [""] = "allow",
  open = "allow",
  unfiltered = "allow",
  ["open|filtered"] = "allow",
  closed = "endpoint_closed",
  filtered = "endpoint_filtered",
  ["closed|filtered"] = "endpoint_closed_or_filtered",
}

local DNS_SERVICES = {
  dns = true,
  domain = true,
}

local VALID_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local VALID_RRTYPES = {
  SOA = true,
  NS = true,
  A = true,
  AAAA = true,
  MX = true,
  TXT = true,
  DNSKEY = true,
  CAA = true,
}

local OUT_OF_WINDOW_STATES = {
  expired = true,
  not_yet_valid = true,
  out_of_window = true,
}

local DEFAULT_CLOCK_UNCERTAINTY_SECONDS = 300
local MAX_CLOCK_UNCERTAINTY_SECONDS = 86400

local function is_integer(value)
  return type(value) == "number" and math.type(value) == "integer"
end

local function trim(text)
  return text:match("^%s*(.-)%s*$") or ""
end

local function non_empty_string(value)
  if type(value) ~= "string" then return nil end
  local cleaned = trim(value)
  if cleaned == "" then return nil end
  return cleaned
end

local function is_valid_target_host(host)
  if type(host) ~= "string" or host == "" or trim(host) ~= host then return false end
  if host:find("[/%?#@\\%[%]%%]") then return false end
  for i = 1, #host do
    local b = host:byte(i)
    if b <= 32 or b == 127 then return false end
  end
  return true
end

local function is_valid_optional_ip(ip)
  if ip == nil or ip == "" then return true end
  if type(ip) ~= "string" then return false end
  for i = 1, #ip do
    local b = ip:byte(i)
    if b <= 32 or b == 127 then return false end
  end
  return true
end

local function normalize_dns_name(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 253 then return nil end
  if raw:sub(1, 1) == "." or raw:sub(#raw, #raw) == "." or raw:find(":", 1, true) then return nil end
  local labels = {}
  for label in (raw .. "."):gmatch("([^.]*)%.") do
    if #label == 0 or #label > 63 then return nil end
    if label:sub(1, 1) == "-" or label:sub(#label, #label) == "-" then return nil end
    if not label:match("^[A-Za-z0-9_%-]+$") then return nil end
    labels[#labels + 1] = label:lower()
  end
  if #labels == 0 then return nil end
  if labels[#labels]:match("^[0-9]+$") then return nil end
  return table.concat(labels, ".")
end

local function is_zone_or_subdomain(rrset_name, zone_name)
  if rrset_name == zone_name then return true end
  local suffix = "." .. zone_name
  if #rrset_name <= #suffix then return false end
  return rrset_name:sub(#rrset_name - #suffix + 1, #rrset_name) == suffix
end

local function parse_canonical_uint(s, min_val, max_val)
  if type(s) ~= "string" or #s == 0 or #s > 5 then return nil end
  if #s > 1 and s:sub(1, 1) == "0" then return nil end
  if not s:match("^[0-9]+$") then return nil end
  local n = tonumber(s)
  if not is_integer(n) or n < min_val or n > max_val then return nil end
  return n
end

local function validate_ds_anchor(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 256 or trim(raw) ~= raw then
    return nil
  end
  local tag_s, alg_s, dtype_s, digest_s = raw:match("^([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+)$")
  if not tag_s then return nil end
  if raw:find("  ", 1, true) then return nil end
  local key_tag = parse_canonical_uint(tag_s, 0, 65535)
  local alg = parse_canonical_uint(alg_s, 1, 254)
  local dtype = parse_canonical_uint(dtype_s, 1, 254)
  if not key_tag or not alg or not dtype then return nil end
  local want_len = nil
  if dtype == 2 then
    want_len = 64
  elseif dtype == 4 then
    want_len = 96
  else
    return nil
  end
  if #digest_s ~= want_len or not digest_s:match("^[0-9A-Fa-f]+$") then
    return nil
  end
  return string.format("%d %d %d %s", key_tag, alg, dtype, digest_s:lower())
end

local function selected_policy(args)
  if type(args) ~= "table" then return nil, "policy_missing" end

  local zone_name = normalize_dns_name(args.zone_name)
  if not zone_name then return nil, "zone_name_missing_or_invalid" end

  local rrset_name = zone_name
  if args.rrset_name ~= nil then
    rrset_name = normalize_dns_name(args.rrset_name)
    if not rrset_name or not is_zone_or_subdomain(rrset_name, zone_name) then
      return nil, "rrset_name_invalid_or_outside_zone"
    end
  end

  if type(args.rrtype) ~= "string" or not VALID_RRTYPES[args.rrtype] then
    return nil, "rrtype_missing_or_unsupported"
  end

  local anchor1 = validate_ds_anchor(args.trust_anchor_ds)
  if not anchor1 then return nil, "trust_anchor_ds_missing_or_invalid" end
  local anchors = { anchor1 }
  if args.trust_anchor_ds_alt ~= nil then
    local anchor2 = validate_ds_anchor(args.trust_anchor_ds_alt)
    if not anchor2 then return nil, "trust_anchor_ds_alt_invalid" end
    if anchor2 ~= anchor1 then
      anchors[#anchors + 1] = anchor2
    end
  end

  if not VALID_VANTAGES[args.vantage_class] then
    return nil, "vantage_class_missing_or_invalid"
  end

  local uncertainty = DEFAULT_CLOCK_UNCERTAINTY_SECONDS
  if args.clock_uncertainty_seconds ~= nil then
    if not is_integer(args.clock_uncertainty_seconds)
        or args.clock_uncertainty_seconds < 0
        or args.clock_uncertainty_seconds > MAX_CLOCK_UNCERTAINTY_SECONDS then
      return nil, "clock_uncertainty_invalid"
    end
    uncertainty = args.clock_uncertainty_seconds
  end

  if args.clock_reliable ~= true then
    return nil, "clock_not_reliable"
  end

  return {
    zone_name = zone_name,
    rrset_name = rrset_name,
    rrtype = args.rrtype,
    trust_anchors = anchors,
    vantage_class = args.vantage_class,
    clock_uncertainty_seconds = uncertainty,
    clock_reliable = true,
  }, nil
end

local function evaluate_dispatch(target, args)
  if args ~= nil and type(args) ~= "table" then
    error("script args must be a table")
  end
  local mode = "permissive"
  if args and args.dispatch_mode ~= nil then
    if type(args.dispatch_mode) ~= "string" or not VALID_DISPATCH_MODES[args.dispatch_mode] then
      error("unsupported dispatch_mode: " .. tostring(args.dispatch_mode))
    end
    mode = args.dispatch_mode
  end
  if mode == "disabled" then
    return { allow = false, mode = mode, code = "dispatch_disabled", detail = "Module dispatch mode is explicitly disabled." }
  end
  if type(target) ~= "table" then
    return { allow = false, mode = mode, code = "invalid_target", detail = "Target descriptor must be a table." }
  end
  if not is_valid_target_host(target.host) then
    return { allow = false, mode = mode, code = "invalid_host", detail = "Target host is missing or malformed." }
  end
  if not is_valid_optional_ip(target.ip) then
    return { allow = false, mode = mode, code = "invalid_ip", detail = "Target IP is malformed." }
  end
  local raw_state = type(target.state) == "string" and trim(target.state):lower() or ""
  local state_action = ALLOWED_STATES[raw_state]
  if not state_action then
    return { allow = false, mode = mode, code = "invalid_endpoint_state", detail = "Unrecognized endpoint state." }
  end
  if state_action ~= "allow" then
    return { allow = false, mode = mode, code = state_action, detail = "Endpoint state is not runnable." }
  end
  if not is_integer(target.port) or target.port < 1 or target.port > 65535 then
    return { allow = false, mode = mode, code = "invalid_port", detail = "DNSSEC observation requires an explicit port in 1..65535." }
  end
  local proto = type(target.protocol) == "string" and trim(target.protocol):lower() or ""
  if proto ~= "udp" and proto ~= "tcp" then
    return { allow = false, mode = mode, code = "protocol_mismatch", detail = "DNSSEC observation requires udp or tcp transport." }
  end
  if target.tls == true then
    return { allow = false, mode = mode, code = "tls_forbidden", detail = "Plaintext authoritative DNSSEC observation declines TLS targets." }
  end
  if mode == "identity-filtered" then
    local service = type(target.service) == "string" and trim(target.service):lower() or ""
    if not DNS_SERVICES[service] then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Identity-filtered dispatch requires a dns or domain service label." }
    end
  end
  return { allow = true, mode = mode, code = "allowed", detail = "Target satisfied endpoint and dispatch guards." }
end

local function build_supplied_identity(target)
  local supplied = {
    protocol = type(target.protocol) == "string" and trim(target.protocol):lower() or "",
    port = is_integer(target.port) and target.port or 0,
    tls = target.tls == true,
  }
  local service = non_empty_string(target.service)
  if service then supplied.service = service:sub(1, 64) end
  local product = non_empty_string(target.product)
  if product then supplied.product = product:sub(1, 96) end
  local version = non_empty_string(target.version)
  if version then supplied.version = version:sub(1, 64) end
  local st = non_empty_string(target.state)
  if st then supplied.state = st:sub(1, 32) end
  return supplied
end

local function copy_int_array(value)
  if type(value) ~= "table" then return nil end
  local out = {}
  for i = 1, #value do
    if is_integer(value[i]) then
      out[#out + 1] = value[i]
    end
  end
  if #out == 0 then return nil end
  return out
end

local function build_skipped_output(target, decision)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      module = {
        id = MODULE_ID,
        name = MODULE_NAME,
        transport = "any",
        dispatch_mode = decision.mode,
      },
      identity = {
        supplied = build_supplied_identity(type(target) == "table" and target or {}),
        observed = { confidence = "none" },
      },
      assessment = {
        verdict = "unknown",
        outcome = "skipped",
        confidence = "none",
        summary = "Observation skipped before any DNS lookup.",
      },
      reason = {
        status = "skipped",
        code = decision.code,
        detail = decision.detail,
      },
      io = {
        requests_attempted = 0,
        requests_succeeded = 0,
        requests_failed = 0,
        bytes_received = 0,
        max_requests = MAX_REQUESTS,
      },
    },
  }
end

local admitted_mode

return {
  api_version = 1,
  rule = function(target, args)
    local decision = evaluate_dispatch(target, args)
    if not decision.allow then
      log("dispatch_skip module=" .. MODULE_ID .. " mode=" .. decision.mode .. " code=" .. decision.code)
      return false
    end
    admitted_mode = decision.mode
    return true
  end,
  action = function(target, args)
    local mode = admitted_mode
    admitted_mode = nil
    if not mode then
      local decision = evaluate_dispatch(target, args)
      if not decision.allow then
        return build_skipped_output(target, decision)
      end
      mode = decision.mode
    end

    local io_state = {
      requests_attempted = 0,
      requests_succeeded = 0,
      requests_failed = 0,
      bytes_received = 0,
      max_requests = MAX_REQUESTS,
    }

    local policy, policy_err = selected_policy(args)
    if not policy then
      return {
        verdict = "unknown",
        data = {
          schema_version = 1,
          module = { id = MODULE_ID, name = MODULE_NAME, transport = target.protocol, dispatch_mode = mode },
          identity = { supplied = build_supplied_identity(target), observed = { confidence = "none" } },
          assessment = {
            verdict = "unknown",
            outcome = "inconclusive",
            confidence = "none",
            summary = "DNSSEC policy scope, trust anchor, or clock reliability attestation is absent or invalid; no DNS query was sent.",
            observations = {
              observation_complete = false,
              conditions = {
                dnssec_expired = "unknown",
              },
            },
          },
          reason = {
            status = "unknown",
            code = policy_err,
            detail = "Explicit zone_name, rrtype, trust_anchor_ds, vantage_class, and clock_reliable=true are required before live DNSSEC assessment.",
          },
          io = io_state,
        },
      }
    end

    local ok, resp = pcall(sirius.call, "dns.dnssec_rrset", {
      zone_name = policy.zone_name,
      rrset_name = policy.rrset_name,
      rrtype = policy.rrtype,
      trust_anchors = policy.trust_anchors,
      clock_uncertainty_seconds = policy.clock_uncertainty_seconds,
    })
    if not ok or type(resp) ~= "table" then
      io_state.requests_attempted = 1
      io_state.requests_failed = 1
      return {
        verdict = "unknown",
        data = {
          schema_version = 1,
          module = { id = MODULE_ID, name = MODULE_NAME, transport = target.protocol, dispatch_mode = mode },
          identity = { supplied = build_supplied_identity(target), observed = { confidence = "none" } },
          assessment = {
            verdict = "unknown",
            outcome = "unavailable",
            confidence = "none",
            summary = "DNSSEC authoritative lookup failed or host runtime does not expose dns.dnssec_rrset.",
            observations = {
              zone_name = policy.zone_name,
              rrset_name = policy.rrset_name,
              rrtype = policy.rrtype,
              vantage_class = policy.vantage_class,
              observation_complete = false,
              conditions = {
                dnssec_expired = "unknown",
              },
            },
          },
          reason = {
            status = "unavailable",
            code = "dnssec_capability_or_transport_error",
            detail = "Bounded non-recursive DNSSEC lookup could not complete.",
          },
          io = io_state,
        },
      }
    end

    local queries_sent = is_integer(resp.queries_sent) and resp.queries_sent or 1
    io_state.requests_attempted = queries_sent
    io_state.requests_succeeded = queries_sent
    if is_integer(resp.wire_bytes) and resp.wire_bytes > 0 then
      io_state.bytes_received = resp.wire_bytes
    end

    local validation_state = type(resp.validation_state) == "string" and resp.validation_state or "unknown"
    local authoritative = resp.authoritative == true
    local rrset_complete = resp.rrset_complete == true
    local observation_complete = resp.observation_complete == true
    local trust_anchor_matched = resp.trust_anchor_matched == true
    local clock_sane = resp.clock_sane == true
    local record_count = is_integer(resp.record_count) and resp.record_count or 0
    local signature_count = is_integer(resp.signature_count) and resp.signature_count or 0
    local verified_sig_count = is_integer(resp.verified_signature_count) and resp.verified_signature_count or 0
    local valid_sig_count = is_integer(resp.valid_signature_count) and resp.valid_signature_count or 0
    local expired_sig_count = is_integer(resp.expired_signature_count) and resp.expired_signature_count or 0
    local not_yet_valid_sig_count = is_integer(resp.not_yet_valid_signature_count) and resp.not_yet_valid_signature_count or 0
    local invalid_window_sig_count = is_integer(resp.invalid_window_signature_count) and resp.invalid_window_signature_count or 0
    local clock_uncertain_sig_count = is_integer(resp.clock_uncertain_signature_count) and resp.clock_uncertain_signature_count or 0
    local unsupported_alg_sig_count = is_integer(resp.unsupported_algorithm_signature_count) and resp.unsupported_algorithm_signature_count or 0
    local untrusted_or_invalid_sig_count = is_integer(resp.untrusted_or_invalid_signature_count) and resp.untrusted_or_invalid_signature_count or 0
    local valid_alternate_present = resp.valid_alternate_present == true

    local observed_identity = {
      service = authoritative and "dns" or nil,
      confidence = authoritative and "high" or "none",
    }

    local observations = {
      zone_name = policy.zone_name,
      rrset_name = policy.rrset_name,
      rrtype = policy.rrtype,
      vantage_class = policy.vantage_class,
      authoritative = authoritative,
      rrset_complete = rrset_complete,
      observation_complete = observation_complete,
      record_count = record_count,
      trust_anchor_matched = trust_anchor_matched,
      dnskey_validated = resp.dnskey_validated == true,
      validation_state = validation_state,
      signature_count = signature_count,
      verified_signature_count = verified_sig_count,
      valid_signature_count = valid_sig_count,
      expired_signature_count = expired_sig_count,
      not_yet_valid_signature_count = not_yet_valid_sig_count,
      invalid_window_signature_count = invalid_window_sig_count,
      clock_uncertain_signature_count = clock_uncertain_sig_count,
      unsupported_algorithm_signature_count = unsupported_alg_sig_count,
      untrusted_or_invalid_signature_count = untrusted_or_invalid_sig_count,
      valid_alternate_present = valid_alternate_present,
      clock_sane = clock_sane,
      clock_reliable = policy.clock_reliable,
      clock_uncertainty_seconds = policy.clock_uncertainty_seconds,
      conditions = {
        dnssec_expired = "unknown",
      },
    }
    if is_integer(resp.observed_at_unix) then
      observations.observed_at_unix = resp.observed_at_unix
    end
    if type(resp.dnskey_validation_state) == "string" then
      observations.dnskey_validation_state = resp.dnskey_validation_state
    end

    local findings = {}
    local verdict = "unknown"
    local outcome = "inconclusive"
    local confidence = "none"
    local reason_code = validation_state
    local summary = "DNSSEC signature validity could not be definitively established from complete trust-anchored authoritative evidence."

    if not clock_sane then
      observations.validation_state = "clock_insane"
      reason_code = "clock_insane"
      summary = "Host observation clock failed sanity verification; DNSSEC validity window remains unknown."
    elseif observation_complete and rrset_complete and authoritative and trust_anchor_matched then
      if (validation_state == "valid" or validation_state == "valid_with_alternate") and valid_sig_count >= 1 then
        observations.conditions.dnssec_expired = "not_matched"
        outcome = "not_matched"
        confidence = "high"
        reason_code = validation_state
        if valid_alternate_present then
          summary = "Designated trust-anchored RRset retains at least one currently valid DNSSEC signature alongside an expired alternate signature."
        else
          summary = "Designated trust-anchored RRset is covered by a currently valid DNSSEC signature."
        end
      elseif OUT_OF_WINDOW_STATES[validation_state]
          and verified_sig_count >= 1
          and valid_sig_count == 0
          and clock_uncertain_sig_count == 0
          and unsupported_alg_sig_count == 0 then
        observations.conditions.dnssec_expired = "matched"
        verdict = "vulnerable"
        outcome = "matched"
        confidence = "high"
        reason_code = "dnssec_signatures_out_of_window"
        summary = "Every applicable trust-anchored DNSSEC signature for the designated RRset is strictly outside its validity window."

        local meta = {
          schema_version = 1,
          evidence_class = "observed",
          zone_name = policy.zone_name,
          rrset_name = policy.rrset_name,
          rrtype = policy.rrtype,
          authoritative = true,
          validation_state = validation_state,
          vantage_class = policy.vantage_class,
          rrset_complete = true,
          observation_complete = true,
          record_count = record_count,
          signature_count = signature_count,
          verified_signature_count = verified_sig_count,
          valid_signature_count = 0,
          expired_signature_count = expired_sig_count,
          not_yet_valid_signature_count = not_yet_valid_sig_count,
          invalid_window_signature_count = invalid_window_sig_count,
          clock_uncertain_signature_count = 0,
          unsupported_algorithm_signature_count = 0,
          untrusted_or_invalid_signature_count = untrusted_or_invalid_sig_count,
          trust_anchor_matched = true,
          clock_uncertainty_seconds = policy.clock_uncertainty_seconds,
          clock_reliable = true,
          transport = target.protocol,
        }
        if is_integer(resp.observed_at_unix) then
          meta.observed_at_unix = resp.observed_at_unix
        end
        local anchor_tags = copy_int_array(resp.trust_anchor_key_tags)
        if anchor_tags then meta.trust_anchor_key_tags = anchor_tags end
        local verified_tags = copy_int_array(resp.verified_key_tags)
        if verified_tags then meta.verified_key_tags = verified_tags end
        local verified_algs = copy_int_array(resp.verified_algorithms)
        if verified_algs then meta.verified_algorithms = verified_algs end
        if is_integer(resp.latest_expiration_unix) then
          meta.latest_expiration_unix = resp.latest_expiration_unix
        end
        if is_integer(resp.earliest_inception_unix) then
          meta.earliest_inception_unix = resp.earliest_inception_unix
        end

        findings[1] = {
          id = "dnssec-expired",
          title = "Published DNSSEC signatures cannot establish a currently valid signed RRset",
          severity = "medium",
          evidence = "Every cryptographically verified trust-anchored DNSSEC signature covering the designated RRset is outside its validity window beyond configured clock uncertainty.",
          references = { REFERENCES.dnssec },
          metadata = meta,
        }
      end
    end

    local output = {
      verdict = verdict,
      data = {
        schema_version = 1,
        module = {
          id = MODULE_ID,
          name = MODULE_NAME,
          transport = target.protocol,
          dispatch_mode = mode,
        },
        identity = {
          supplied = build_supplied_identity(target),
          observed = observed_identity,
        },
        assessment = {
          verdict = verdict,
          outcome = outcome,
          confidence = confidence,
          summary = summary,
          observations = observations,
        },
        reason = {
          status = verdict == "vulnerable" and "none" or "unknown",
          code = reason_code,
          detail = summary,
        },
        io = io_state,
      },
    }
    if #findings > 0 then
      output.findings = findings
    end
    return output
  end,
}
