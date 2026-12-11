-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local ALLOWED_ARGS = {
  endpoint_ip = true,
  endpoint_port = true,
  sni = true,
  require_tls12_min = true,
  policy_id = true,
  vantage_class = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local ALLOWED_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local REMAINING_PROFILES = {
  "ssl3",
  "ssl2",
  "ssl3_cbc",
  "tls_64bit_block",
  "tls_rc4",
  "tls_medium",
  "tls_null",
  "tls_anon",
  "tls_dhe",
  "tls_compression",
  "tls_export",
}

local ALL_PROFILE_ORDER = {
  "tls_modern",
  "ssl3",
  "ssl2",
  "ssl3_cbc",
  "tls_64bit_block",
  "tls_rc4",
  "tls_medium",
  "tls_null",
  "tls_anon",
  "tls_dhe",
  "tls_compression",
  "tls_export",
  "tls_legacy",
}

local function is_valid_host_arg(s)
  if type(s) ~= "string" or s == "" or #s > 253 then
    return false
  end
  for i = 1, #s do
    local b = string.byte(s, i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function is_valid_identifier(s)
  if type(s) ~= "string" or s == "" or #s > 253 then
    return false
  end
  return s:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function validate_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not ALLOWED_ARGS[key] then
      return false
    end
  end
  if target.protocol ~= "tcp" then
    return false
  end
  local state = type(target.state) == "string" and target.state:lower() or ""
  if not ALLOWED_STATES[state] then
    return false
  end
  if type(target.ip) ~= "string" or target.ip == "" then
    return false
  end
  if not is_valid_host_arg(args.endpoint_ip) or target.ip ~= args.endpoint_ip then
    return false
  end
  if type(args.endpoint_port) ~= "number"
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or math.floor(args.endpoint_port) ~= args.endpoint_port
    or target.port ~= args.endpoint_port then
    return false
  end
  if args.sni ~= nil and not is_valid_host_arg(args.sni) then
    return false
  end
  if args.require_tls12_min ~= nil and type(args.require_tls12_min) ~= "boolean" then
    return false
  end
  if args.policy_id ~= nil and not is_valid_identifier(args.policy_id) then
    return false
  end
  if args.vantage_class ~= nil and not ALLOWED_VANTAGES[args.vantage_class] then
    return false
  end
  return true
end

local function is_capability_unavailable(err)
  if type(err) ~= "string" then
    return false
  end
  local lower = err:lower()
  if lower:find("unregistered sirius capability", 1, true)
    or lower:find('capability "tls.wire_probe" denied', 1, true)
    or lower:find("not granted", 1, true)
    or lower:find("not registered", 1, true)
    or lower:find("unregistered", 1, true)
    or lower:find("unknown function", 1, true)
    or lower:find("unsupported function", 1, true)
    or lower:find("no such function", 1, true) then
    return true
  end
  return false
end

local function classify_probe_error(err)
  if type(err) ~= "string" then
    return "probe_error"
  end
  local lower = err:lower()
  if lower:find("timeout", 1, true) or lower:find("deadline exceeded", 1, true) then
    return "timeout"
  end
  if lower:find("non-tls", 1, true)
    or lower:find("non-ssl", 1, true)
    or lower:find("unexpected tls record", 1, true) then
    return "non_tls_response"
  end
  if lower:find("dial", 1, true)
    or lower:find("refused", 1, true)
    or lower:find("reset", 1, true)
    or lower:find("eof", 1, true) then
    return "connection_error"
  end
  return "probe_error"
end

local function wire_probe(profile, sni)
  if type(sirius) ~= "table" or type(sirius.call) ~= "function" then
    return nil, "capability_unavailable", true
  end
  local opts = { profile = profile }
  if type(sni) == "string" and sni ~= "" then
    opts.sni = sni
  end
  local ok, res = pcall(sirius.call, "tls.wire_probe", opts)
  if not ok then
    local err_str = type(res) == "string" and res or "probe_error"
    if is_capability_unavailable(err_str) then
      return nil, "capability_unavailable", true
    end
    return nil, classify_probe_error(err_str), false
  end
  if type(res) ~= "table" then
    return nil, "invalid_probe_response", false
  end
  return res, nil, false
end

local function unknown_result(reason, extra)
  local data = {
    outcome = "inconclusive",
    reason = reason,
    observation_complete = false,
  }
  if type(extra) == "table" then
    for k, v in pairs(extra) do
      data[k] = v
    end
  end
  return {
    verdict = "unknown",
    data = data,
  }
end

local function unavailable_result()
  return {
    verdict = "unknown",
    data = {
      outcome = "unavailable",
      reason = "capability_unavailable",
    },
  }
end

local function safe_str(v, fallback)
  if type(v) == "string" and v ~= "" then
    return v
  end
  return fallback or "unknown"
end

local function find_matching_probe(results, primary_profile, predicate)
  if primary_profile and results[primary_profile] then
    local primary = results[primary_profile]
    if primary.accepted == true and predicate(primary) then
      return primary_profile, primary
    end
  end
  for _, name in ipairs(ALL_PROFILE_ORDER) do
    if name ~= primary_profile then
      local r = results[name]
      if r and r.accepted == true and predicate(r) then
        return name, r
      end
    end
  end
  return nil, nil
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local sni = args.sni
  local results = {}
  local probe_status = {}
  local attempted = 0
  local completed = 0
  local failed = 0

  local function run_profile(name)
    if probe_status[name] ~= nil then
      return results[name], nil, false
    end
    attempted = attempted + 1
    local res, err_tag, cap_unavail = wire_probe(name, sni)
    if cap_unavail then
      return nil, err_tag, true
    end
    if res == nil then
      failed = failed + 1
      probe_status[name] = err_tag or "probe_error"
      return nil, err_tag, false
    end
    completed = completed + 1
    results[name] = res
    if res.accepted == true then
      probe_status[name] = "accepted"
    elseif res.alert_received == true then
      probe_status[name] = "alert"
    else
      probe_status[name] = "rejected"
    end
    return res, nil, false
  end

  -- Probe tls_modern first to establish TLS listener presence.
  local modern_res, modern_err, cap_unavail = run_profile("tls_modern")
  if cap_unavail then
    return unavailable_result()
  end

  local tls_responsive = modern_res ~= nil and (modern_res.accepted == true or modern_res.alert_received == true)
  if not tls_responsive then
    -- Probe ssl2 once in case an SSLv2-only legacy listener rejects TLS ClientHellos.
    local ssl2_res, ssl2_err, ssl2_cap_unavail = run_profile("ssl2")
    if ssl2_cap_unavail then
      return unavailable_result()
    end
    local ssl2_responsive = ssl2_res ~= nil and (ssl2_res.accepted == true or ssl2_res.alert_received == true)
    if not ssl2_responsive then
      local reason = "not_tls_service"
      if modern_err == "timeout" or ssl2_err == "timeout" then
        reason = "probe_timeout"
      elseif modern_err == "non_tls_response" or ssl2_err == "non_tls_response" then
        reason = "non_tls_response"
      elseif modern_err == "connection_error" and ssl2_err == "connection_error" then
        reason = "connection_error"
      end
      return unknown_result(reason, {
        probes_attempted = attempted,
        probes_completed = completed,
        probes_failed = failed,
        probe_status = probe_status,
      })
    end
  end

  -- Probe remaining standard profiles.
  for _, profile in ipairs(REMAINING_PROFILES) do
    local _, _, unavail = run_profile(profile)
    if unavail then
      return unavailable_result()
    end
  end

  local check_tls12_min = (args.require_tls12_min == true)
    and type(args.policy_id) == "string" and args.policy_id ~= ""
    and type(args.vantage_class) == "string" and args.vantage_class ~= ""
  local policy_scope_missing = (args.require_tls12_min == true) and (not check_tls12_min)

  if check_tls12_min then
    local _, _, unavail = run_profile("tls_legacy")
    if unavail then
      return unavailable_result()
    end
  end

  local findings = {}

  -- 1. Rank 14: SSL 3.0 accepted
  do
    local prof, r = find_matching_probe(results, "ssl3", function(x)
      return x.protocol_code == 0x0300 or x.protocol_version == "SSL 3.0"
    end)
    if r then
      local proto = safe_str(r.protocol_version, "SSL 3.0")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "ssl3",
        title = "TLS service accepts SSL 3.0",
        severity = "medium",
        evidence = string.format(
          "Completed wire negotiation accepted %s with cipher suite %s (profile %s).",
          proto, suite, prof
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc7568.html",
          "https://www.tenable.com/plugins/nessus/20007",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-SSL3",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          profile = prof,
          observation_complete = true,
        },
      }
    end
  end

  -- 2. Rank 15: SSL 2.0 accepted
  do
    local r = results["ssl2"]
    if r and r.accepted == true and (r.protocol_code == 0x0002 or r.protocol_version == "SSL 2.0") then
      local proto = safe_str(r.protocol_version, "SSL 2.0")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "ssl2",
        title = "TLS service accepts SSL 2.0",
        severity = "high",
        evidence = string.format(
          "Completed wire negotiation accepted %s with cipher suite %s (profile ssl2).",
          proto, suite
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc6176.html",
          "https://www.tenable.com/plugins/nessus/20007",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-SSL2",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          profile = "ssl2",
          observation_complete = true,
        },
      }
    end
  end

  -- 3. Rank 16: CVE-2014-3566 (POODLE prerequisite: SSL 3.0 + CBC in same session)
  do
    local prof, r = find_matching_probe(results, "ssl3_cbc", function(x)
      return x.protocol_code == 0x0300 and x.is_cbc == true
    end)
    if r then
      local proto = safe_str(r.protocol_version, "SSL 3.0")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "CVE-2014-3566",
        title = "SSLv3 CBC support meets the protocol prerequisite for POODLE",
        severity = "low",
        evidence = string.format(
          "Completed %s negotiation selected CBC cipher suite %s (profile %s); protocol prerequisite met without impact demonstration.",
          proto, suite, prof
        ),
        references = {
          "https://www.rapid7.com/db/vulnerabilities/cve-2014-3566/",
          "https://www.tenable.com/plugins/nessus/78479",
        },
        metadata = {
          condition_id = "CVE-2014-3566",
          evidence_class = "prerequisite",
          protocol = proto,
          suite = suite,
          profile = prof,
          prerequisite_met = true,
          impact_demonstrated = false,
          observation_complete = true,
        },
      }
    end
  end

  -- 4. Rank 17: CVE-2016-2183 (SWEET32 prerequisite: 64-bit block cipher)
  do
    local prof, r = find_matching_probe(results, "tls_64bit_block", function(x)
      return x.is_64bit_block == true
    end)
    if r then
      local proto = safe_str(r.protocol_version, "TLS")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "CVE-2016-2183",
        title = "TLS accepts a cipher with a 64-bit block (SWEET32)",
        severity = "medium",
        evidence = string.format(
          "Completed %s negotiation selected 64-bit block cipher suite %s (profile %s); protocol prerequisite met without impact demonstration.",
          proto, suite, prof
        ),
        references = {
          "https://sweet32.info/",
          "https://www.tenable.com/plugins/nessus/94437",
        },
        metadata = {
          condition_id = "CVE-2016-2183",
          evidence_class = "prerequisite",
          protocol = proto,
          suite = suite,
          block_bits = 64,
          profile = prof,
          prerequisite_met = true,
          impact_demonstrated = false,
          observation_complete = true,
        },
      }
    end
  end

  -- 5. Rank 18: RC4 accepted
  do
    local prof, r = find_matching_probe(results, "tls_rc4", function(x)
      return x.is_rc4 == true
    end)
    if r then
      local proto = safe_str(r.protocol_version, "TLS")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "rc4",
        title = "TLS accepts RC4",
        severity = "medium",
        evidence = string.format(
          "Completed %s negotiation selected RC4 cipher suite %s (profile %s).",
          proto, suite, prof
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc7465.html",
          "https://www.tenable.com/plugins/nessus/65821",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-RC4",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          profile = prof,
          observation_complete = true,
        },
      }
    end
  end

  -- 6. Rank 19: Medium-strength cipher suite accepted
  do
    local prof, r = find_matching_probe(results, "tls_medium", function(x)
      return x.is_medium == true
    end)
    if r then
      local proto = safe_str(r.protocol_version, "TLS")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "medium",
        title = "TLS accepts a medium-strength suite",
        severity = "medium",
        evidence = string.format(
          "Completed %s negotiation selected medium-strength cipher suite %s (profile %s).",
          proto, suite, prof
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc9325.html",
          "https://www.tenable.com/plugins/nessus/42873",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-MEDIUM",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          profile = prof,
          observation_complete = true,
        },
      }
    end
  end

  -- 7. Rank 20: NULL-encryption cipher suite accepted
  do
    local prof, r = find_matching_probe(results, "tls_null", function(x)
      return x.is_null_encryption == true
    end)
    if r then
      local proto = safe_str(r.protocol_version, "TLS")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "null-encryption",
        title = "TLS accepts a NULL-encryption suite",
        severity = "high",
        evidence = string.format(
          "Completed %s negotiation selected NULL-encryption cipher suite %s (profile %s).",
          proto, suite, prof
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc9325.html",
          "https://www.tenable.com/plugins/nessus/66848",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-NULL-ENCRYPTION",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          profile = prof,
          observation_complete = true,
        },
      }
    end
  end

  -- 8. Rank 21: Anonymous-authentication cipher suite accepted
  do
    local prof, r = find_matching_probe(results, "tls_anon", function(x)
      return x.is_anonymous == true
    end)
    if r then
      local proto = safe_str(r.protocol_version, "TLS")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "anonymous",
        title = "TLS accepts an anonymous-authentication suite",
        severity = "high",
        evidence = string.format(
          "Completed %s negotiation selected anonymous-authentication cipher suite %s (profile %s).",
          proto, suite, prof
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc9325.html",
          "https://www.tenable.com/plugins/nessus/31705",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-ANONYMOUS",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          profile = prof,
          observation_complete = true,
        },
      }
    end
  end

  -- 9. Rank 22: Short finite-field DHE modulus (<= 1024 bits)
  do
    local prof, r = find_matching_probe(results, "tls_dhe", function(x)
      return type(x.dhe_modulus_bits) == "number"
        and x.dhe_modulus_bits > 0
        and x.dhe_modulus_bits <= 1024
    end)
    if r then
      local proto = safe_str(r.protocol_version, "TLS")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      local dh_bits = math.floor(r.dhe_modulus_bits)
      findings[#findings + 1] = {
        id = "short-dh",
        title = "Finite-field DHE modulus at most 1024 bits",
        severity = "medium",
        evidence = string.format(
          "Completed %s DHE negotiation selected cipher suite %s with %d-bit DH modulus (profile %s).",
          proto, suite, dh_bits, prof
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc7919.html",
          "https://www.tenable.com/plugins/nessus/83875",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-SHORT-DH",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          dh_bits = dh_bits,
          profile = prof,
          observation_complete = true,
        },
      }
    end
  end

  -- 10. Rank 54: Non-null pre-TLS-1.3 record compression accepted
  do
    local prof, r = find_matching_probe(results, "tls_compression", function(x)
      return x.protocol_version ~= "TLS 1.3"
        and x.protocol_code ~= 0x0304
        and type(x.compression_method) == "number"
        and x.compression_method > 0
    end)
    if r then
      local proto = safe_str(r.protocol_version, "TLS")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      local comp = math.floor(r.compression_method)
      findings[#findings + 1] = {
        id = "compression",
        title = "Non-null TLS record compression accepted",
        severity = "medium",
        evidence = string.format(
          "Completed %s negotiation accepted non-null compression method %d with cipher suite %s (profile %s).",
          proto, comp, suite, prof
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc9325.html",
          "https://www.tenable.com/plugins/nessus/62563",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-COMPRESSION",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          compression_method = comp,
          profile = prof,
          observation_complete = true,
        },
      }
    end
  end

  -- 11. Rank 56: Export-grade cipher suite accepted
  do
    local prof, r = find_matching_probe(results, "tls_export", function(x)
      return x.is_export == true
    end)
    if r then
      local proto = safe_str(r.protocol_version, "TLS")
      local suite = safe_str(r.cipher_suite_name, "unknown")
      findings[#findings + 1] = {
        id = "export-suite",
        title = "TLS export-grade cipher accepted",
        severity = "high",
        evidence = string.format(
          "Completed %s negotiation selected export-grade cipher suite %s (profile %s).",
          proto, suite, prof
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc9325.html",
          "https://www.tenable.com/plugins/nessus/26928",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-EXPORT-SUITE",
          evidence_class = "observed",
          protocol = proto,
          suite = suite,
          profile = prof,
          observation_complete = true,
        },
      }
    end
  end

  -- 12. Rank 92: Endpoint fails minimum TLS 1.2 support policy
  -- Requires explicit policy scope, legacy acceptance, and explicit modern TLS alert rejection (never timeout).
  if check_tls12_min then
    local legacy_res = results["tls_legacy"]
    local modern_explicit_reject = (modern_res ~= nil)
      and (modern_res.accepted == false)
      and (modern_res.alert_received == true)
    local legacy_accepted = (legacy_res ~= nil)
      and (legacy_res.accepted == true)
      and (type(legacy_res.protocol_code) ~= "number" or legacy_res.protocol_code < 0x0303)
    if modern_explicit_reject and legacy_accepted then
      local proto = safe_str(legacy_res.protocol_version, "TLS")
      local suite = safe_str(legacy_res.cipher_suite_name, "unknown")
      local alert_level = type(modern_res.alert_level) == "number" and math.floor(modern_res.alert_level) or 0
      local alert_desc = type(modern_res.alert_description) == "number" and math.floor(modern_res.alert_description) or 0
      findings[#findings + 1] = {
        id = "no-tls12plus",
        title = "Endpoint fails a minimum TLS 1.2 support policy",
        severity = "medium",
        evidence = string.format(
          "Policy %s (%s): legacy negotiation accepted %s (%s) while modern TLS 1.2/1.3 offer was explicitly rejected with TLS alert level=%d description=%d.",
          args.policy_id, args.vantage_class, proto, suite, alert_level, alert_desc
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc8996.html",
        },
        metadata = {
          condition_id = "SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS",
          evidence_class = "policy",
          protocol = proto,
          suite = suite,
          policy_id = args.policy_id,
          vantage_class = args.vantage_class,
          policy_match = true,
          modern_alert_level = alert_level,
          modern_alert_description = alert_desc,
          profile = "tls_legacy",
          observation_complete = true,
        },
      }
    end
  end

  -- Rank 55 (CVE-2009-3555) is evidence-limited: record renegotiation_info_present
  -- strictly as diagnostic telemetry and never emit a CVE-2009-3555 finding.
  local reneg_info = nil
  for _, name in ipairs(ALL_PROFILE_ORDER) do
    if name ~= "ssl2" then
      local r = results[name]
      if r and r.accepted == true and type(r.renegotiation_info_present) == "boolean" then
        reneg_info = r.renegotiation_info_present
        break
      end
    end
  end

  local observed_dh_bits = nil
  if results["tls_dhe"] and results["tls_dhe"].accepted == true
    and type(results["tls_dhe"].dhe_modulus_bits) == "number"
    and results["tls_dhe"].dhe_modulus_bits > 0 then
    observed_dh_bits = math.floor(results["tls_dhe"].dhe_modulus_bits)
  end

  local data = {
    observation_complete = (failed == 0) and (not policy_scope_missing),
    probes_attempted = attempted,
    probes_completed = completed,
    probes_failed = failed,
    probe_status = probe_status,
    finding_count = #findings,
  }
  if modern_res and modern_res.accepted == true then
    data.modern_protocol = safe_str(modern_res.protocol_version, "")
    data.modern_suite = safe_str(modern_res.cipher_suite_name, "")
  end
  if reneg_info ~= nil then
    data.renegotiation_info_present = reneg_info
  end
  if observed_dh_bits ~= nil then
    data.dhe_modulus_bits = observed_dh_bits
  end
  if check_tls12_min then
    data.policy_tls12_checked = true
    data.policy_id = args.policy_id
    data.vantage_class = args.vantage_class
  elseif policy_scope_missing then
    data.policy_tls12_checked = false
    data.policy_scope_missing = true
  end

  if #findings > 0 then
    data.outcome = "matched"
    return {
      verdict = "vulnerable",
      data = data,
      findings = findings,
    }
  end

  if failed > 0 then
    data.outcome = "inconclusive"
    data.reason = "incomplete_observation"
    return {
      verdict = "unknown",
      data = data,
    }
  end

  if policy_scope_missing then
    data.outcome = "inconclusive"
    data.reason = "missing_policy_scope"
    return {
      verdict = "unknown",
      data = data,
    }
  end

  data.outcome = "not_matched"
  return {
    verdict = "not_vulnerable",
    data = data,
  }
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
