-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp","udp"]}}

local ALLOWED_ARGS = {
  endpoint_ip = true,
  endpoint_port = true,
  zone = true,
  check = true,
  vantage_class = true,
  disallow_axfr = true,
  parent_ds = true,
  parent_ds_rollover = true,
  ds_validated = true,
  zonemd_authenticated = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local VALID_CHECKS = {
  axfr = true,
  ds_mismatch = true,
  zonemd = true,
}

local VALID_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local function is_integer(value)
  return type(value) == "number" and math.floor(value) == value
end

local function is_tls(target)
  return target.tls == true or target.TLS == true
end

local function is_valid_port(port)
  return is_integer(port) and port >= 1 and port <= 65535
end

local function parse_uint(raw, max_val)
  if type(raw) ~= "string" or #raw == 0 or #raw > 5 or not raw:match("^[0-9]+$") then
    return nil
  end
  local n = tonumber(raw, 10)
  if not is_integer(n) or n < 0 or n > max_val then
    return nil
  end
  return n
end

local function is_valid_hex(raw, min_bytes, max_bytes)
  if type(raw) ~= "string" or #raw == 0 or (#raw % 2) ~= 0 then
    return false
  end
  if not raw:match("^[0-9A-Fa-f]+$") then
    return false
  end
  local byte_len = #raw / 2
  return byte_len >= min_bytes and byte_len <= max_bytes
end

-- Plain substring search returning a 1-based absolute index in s.
-- Avoids relying on string.find(..., init, true) offset behavior across Lua VMs.
local function find_plain(s, needle, init)
  local start = init or 1
  local nlen = #needle
  if nlen == 0 then
    return start
  end
  if nlen == 1 then
    local target = needle:byte(1)
    for i = start, #s do
      if s:byte(i) == target then
        return i
      end
    end
    return nil
  end
  local limit = #s - nlen + 1
  for i = start, limit do
    if s:sub(i, i + nlen - 1) == needle then
      return i
    end
  end
  return nil
end

-- Strict DNS name validator matching dns.go validateDNSQueryName.
-- Rejects IPv4/IPv6 literals, leading/trailing dots, empty labels, and all-numeric final labels.
local function normalize_dns_name(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 253 then
    return nil
  end
  if raw:sub(1, 1) == "." or raw:sub(-1) == "." or find_plain(raw, ":", 1) then
    return nil
  end
  local labels = {}
  local pos = 1
  local len = #raw
  while pos <= len do
    local dot = find_plain(raw, ".", pos)
    local label = dot and raw:sub(pos, dot - 1) or raw:sub(pos)
    if #label == 0 or #label > 63 then
      return nil
    end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return nil
    end
    if not label:match("^[A-Za-z0-9_%-]+$") then
      return nil
    end
    labels[#labels + 1] = label:lower()
    if not dot then
      break
    end
    pos = dot + 1
  end
  if #labels == 0 then
    return nil
  end
  if labels[#labels]:match("^[0-9]+$") then
    return nil
  end
  return table.concat(labels, ".")
end

-- Parses "<keytag>-<alg>-<dtype>-<hex>" into "<keytag> <alg> <dtype> <hex>".
-- Rejects malformed syntax, out-of-range fields, and invalid SHA-256/SHA-384 digest lengths.
local function parse_ds_identifier(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 253 then
    return nil
  end
  local kt_s, alg_s, dt_s, hex_s = raw:match("^([0-9]+)%-([0-9]+)%-([0-9]+)%-([0-9A-Fa-f]+)$")
  if not kt_s then
    return nil
  end
  local kt = parse_uint(kt_s, 65535)
  local alg = parse_uint(alg_s, 255)
  local dt = parse_uint(dt_s, 255)
  if not kt or not alg or not dt or dt == 0 then
    return nil
  end
  if not is_valid_hex(hex_s, 1, 128) then
    return nil
  end
  if dt == 2 and #hex_s ~= 64 then
    return nil
  end
  if dt == 4 and #hex_s ~= 96 then
    return nil
  end
  return string.format("%d %d %d %s", kt, alg, dt, hex_s:lower())
end

local function validate_endpoint(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not ALLOWED_ARGS[key] then
      return false
    end
  end
  if is_tls(target) then
    return false
  end
  local check = args.check
  if not VALID_CHECKS[check] then
    return false
  end
  local proto = target.protocol
  if check == "axfr" or check == "zonemd" then
    if proto ~= "tcp" then
      return false
    end
  elseif check == "ds_mismatch" then
    if proto ~= "tcp" and proto ~= "udp" then
      return false
    end
  end
  local state = type(target.state) == "string" and target.state:lower() or ""
  if not ALLOWED_STATES[state] then
    return false
  end
  if type(target.ip) ~= "string" or target.ip == "" then
    return false
  end
  if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == "" or target.ip ~= args.endpoint_ip then
    return false
  end
  if not is_valid_port(args.endpoint_port) or target.port ~= args.endpoint_port then
    return false
  end
  return true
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

local function run_axfr_check(zone, vantage_class, args)
  if args.disallow_axfr ~= true then
    return unknown_result("axfr_policy_not_enforced", {
      check = "axfr",
      rrtype = "AXFR",
      authoritative = false,
      validation_state = "not_configured",
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = 0,
    })
  end

  local ok, res = pcall(sirius.call, "dns.axfr_summary", { zone = zone })
  if not ok or type(res) ~= "table" then
    return unknown_result("capability_unavailable_or_failed", {
      check = "axfr",
      rrtype = "AXFR",
      authoritative = false,
      validation_state = "capability_error",
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = 0,
    })
  end

  local complete = (res.complete == true)
  local transfer_completed = (res.transfer_completed == true)
  local truncated = (res.truncated == true)
  local rcode = type(res.rcode) == "string" and res.rcode or ""
  local record_count = is_integer(res.record_count) and res.record_count or 0

  if complete and transfer_completed and (not truncated) and record_count >= 2 then
    local data = {
      check = "axfr",
      outcome = "matched",
      rrtype = "AXFR",
      authoritative = true,
      validation_state = "transfer_permitted",
      vantage_class = vantage_class,
      rrset_complete = true,
      rcode = rcode,
      transfer_completed = true,
      record_count = record_count,
      truncated = false,
      observation_complete = true,
      finding_count = 1,
    }
    return {
      verdict = "vulnerable",
      data = data,
      findings = {
        {
          id = "transfer",
          title = "DNS zone transfer authorized across a restricted trust boundary",
          severity = "medium",
          evidence = string.format(
            "Unauthenticated TCP AXFR completed from %s vantage against policy (rcode=%s, record_count=%d); zone record contents were not retained.",
            vantage_class, rcode, record_count
          ),
          references = {
            "https://www.rfc-editor.org/rfc/rfc5936.html",
            "https://www.tenable.com/plugins/nessus/10595",
          },
          metadata = {
            condition_id = "SCRIBE-DNS-POLICY-TRANSFER",
            evidence_class = "observed",
            rrtype = "AXFR",
            authoritative = true,
            validation_state = "transfer_permitted",
            vantage_class = vantage_class,
            rrset_complete = true,
            record_count = record_count,
            observation_complete = true,
          },
        },
      },
    }
  end

  if complete and (not transfer_completed) and (not truncated) and (rcode == "REFUSED" or rcode == "NOTAUTH") then
    return {
      verdict = "not_vulnerable",
      data = {
        check = "axfr",
        outcome = "not_matched",
        rrtype = "AXFR",
        authoritative = false,
        validation_state = "transfer_refused",
        vantage_class = vantage_class,
        rrset_complete = true,
        rcode = rcode,
        transfer_completed = false,
        record_count = record_count,
        truncated = false,
        observation_complete = true,
        finding_count = 0,
      },
    }
  end

  local reason = "axfr_incomplete"
  if truncated then
    reason = "axfr_truncated"
  elseif rcode ~= "" and rcode ~= "NOERROR" then
    reason = "axfr_error_rcode"
  end

  return unknown_result(reason, {
    check = "axfr",
    rrtype = "AXFR",
    authoritative = false,
    validation_state = reason,
    vantage_class = vantage_class,
    rrset_complete = false,
    rcode = rcode,
    transfer_completed = transfer_completed,
    record_count = record_count,
    truncated = truncated,
  })
end

local function run_ds_mismatch_check(zone, vantage_class, args)
  if args.ds_validated ~= true then
    return unknown_result("ds_not_validated", {
      check = "ds_mismatch",
      rrtype = "DNSKEY",
      authoritative = false,
      validation_state = "unvalidated",
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = 0,
    })
  end

  local primary_ds = parse_ds_identifier(args.parent_ds)
  if not primary_ds then
    return unknown_result("invalid_parent_ds", {
      check = "ds_mismatch",
      rrtype = "DNSKEY",
      authoritative = false,
      validation_state = "invalid_policy_arg",
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = 0,
    })
  end

  local ds_list = { primary_ds }
  if args.parent_ds_rollover ~= nil then
    local rollover_ds = parse_ds_identifier(args.parent_ds_rollover)
    if not rollover_ds then
      return unknown_result("invalid_parent_ds_rollover", {
        check = "ds_mismatch",
        rrtype = "DNSKEY",
        authoritative = false,
        validation_state = "invalid_policy_arg",
        vantage_class = vantage_class,
        rrset_complete = false,
        record_count = 0,
      })
    end
    ds_list[#ds_list + 1] = rollover_ds
  end

  local ok, res = pcall(sirius.call, "dns.ds_check", {
    zone = zone,
    parent_ds = ds_list,
  })
  if not ok or type(res) ~= "table" then
    return unknown_result("capability_unavailable_or_failed", {
      check = "ds_mismatch",
      rrtype = "DNSKEY",
      authoritative = false,
      validation_state = "capability_error",
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = 0,
    })
  end

  local complete = (res.complete == true)
  local rcode = type(res.rcode) == "string" and res.rcode or ""
  local authoritative = (res.authoritative == true)
  local truncated = (res.truncated == true)
  local dnskey_count = is_integer(res.dnskey_count) and res.dnskey_count or 0
  local eligible_dnskey_count = is_integer(res.eligible_dnskey_count) and res.eligible_dnskey_count or 0
  local supported_ds_count = is_integer(res.supported_ds_count) and res.supported_ds_count or 0
  local matched_ds_count = is_integer(res.matched_ds_count) and res.matched_ds_count or 0
  local ds_mismatch = (res.ds_mismatch == true)

  if (not complete) or truncated or rcode ~= "NOERROR" or supported_ds_count <= 0 then
    local reason = "dnskey_incomplete"
    if truncated then
      reason = "dnskey_truncated"
    elseif rcode ~= "" and rcode ~= "NOERROR" then
      reason = "dnskey_error_rcode"
    elseif supported_ds_count <= 0 then
      reason = "unsupported_ds_algorithm"
    end
    return unknown_result(reason, {
      check = "ds_mismatch",
      rrtype = "DNSKEY",
      authoritative = authoritative,
      validation_state = reason,
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = dnskey_count,
      rcode = rcode,
      truncated = truncated,
      eligible_dnskey_count = eligible_dnskey_count,
      supported_ds_count = supported_ds_count,
      matched_ds_count = matched_ds_count,
    })
  end

  if ds_mismatch then
    local data = {
      check = "ds_mismatch",
      outcome = "matched",
      rrtype = "DNSKEY",
      authoritative = authoritative,
      validation_state = "ds_mismatch",
      vantage_class = vantage_class,
      rrset_complete = true,
      record_count = dnskey_count,
      eligible_dnskey_count = eligible_dnskey_count,
      supported_ds_count = supported_ds_count,
      matched_ds_count = matched_ds_count,
      ds_mismatch = true,
      rcode = rcode,
      truncated = false,
      observation_complete = true,
      finding_count = 1,
    }
    return {
      verdict = "vulnerable",
      data = data,
      findings = {
        {
          id = "dnssec-ds-mismatch",
          title = "Parent DS cannot authenticate any child DNSKEY",
          severity = "high",
          evidence = string.format(
            "Validated parent DS RRset (%d supported DS record(s)) matched 0 of %d eligible child DNSKEY record(s) (total DNSKEY=%d, rcode=%s, authoritative=%s).",
            supported_ds_count, eligible_dnskey_count, dnskey_count, rcode, tostring(authoritative)
          ),
          references = {
            "https://www.rfc-editor.org/rfc/rfc4035.html",
          },
          metadata = {
            condition_id = "SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH",
            evidence_class = "observed",
            rrtype = "DNSKEY",
            authoritative = authoritative,
            validation_state = "ds_mismatch",
            vantage_class = vantage_class,
            rrset_complete = true,
            record_count = dnskey_count,
            eligible_dnskey_count = eligible_dnskey_count,
            supported_ds_count = supported_ds_count,
            matched_ds_count = matched_ds_count,
            observation_complete = true,
          },
        },
      },
    }
  end

  if matched_ds_count >= 1 then
    return {
      verdict = "not_vulnerable",
      data = {
        check = "ds_mismatch",
        outcome = "not_matched",
        rrtype = "DNSKEY",
        authoritative = authoritative,
        validation_state = "ds_matched",
        vantage_class = vantage_class,
        rrset_complete = true,
        record_count = dnskey_count,
        eligible_dnskey_count = eligible_dnskey_count,
        supported_ds_count = supported_ds_count,
        matched_ds_count = matched_ds_count,
        ds_mismatch = false,
        rcode = rcode,
        truncated = false,
        observation_complete = true,
        finding_count = 0,
      },
    }
  end

  return unknown_result("ds_inconsistent_state", {
    check = "ds_mismatch",
    rrtype = "DNSKEY",
    authoritative = authoritative,
    validation_state = "inconclusive",
    vantage_class = vantage_class,
    rrset_complete = false,
    record_count = dnskey_count,
    rcode = rcode,
  })
end

local function run_zonemd_check(zone, vantage_class, args)
  if args.zonemd_authenticated ~= true then
    return unknown_result("zonemd_not_authenticated", {
      check = "zonemd",
      rrtype = "ZONEMD",
      authoritative = false,
      validation_state = "unauthenticated",
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = 0,
    })
  end

  local ok, res = pcall(sirius.call, "dns.zonemd_verify", { zone = zone })
  if not ok or type(res) ~= "table" then
    return unknown_result("capability_unavailable_or_failed", {
      check = "zonemd",
      rrtype = "ZONEMD",
      authoritative = false,
      validation_state = "capability_error",
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = 0,
    })
  end

  local complete = (res.complete == true)
  local rcode = type(res.rcode) == "string" and res.rcode or ""
  local same_serial = (res.same_serial == true)
  local zonemd_present = (res.zonemd_present == true)
  local supported_scheme = (res.supported_scheme == true)
  local digest_matched = (res.digest_matched == true)
  local record_count = is_integer(res.record_count) and res.record_count or 0

  if (not complete) or rcode ~= "NOERROR" or (not zonemd_present) or (not supported_scheme) or (not same_serial) then
    local reason = "zonemd_incomplete"
    if not complete then
      if rcode ~= "" and rcode ~= "NOERROR" then
        reason = "zonemd_transfer_error"
      else
        reason = "zonemd_incomplete_transfer"
      end
    elseif rcode ~= "NOERROR" then
      reason = "zonemd_error_rcode"
    elseif not zonemd_present then
      reason = "zonemd_absent"
    elseif not supported_scheme then
      reason = "zonemd_unsupported_scheme"
    elseif not same_serial then
      reason = "zonemd_serial_mismatch"
    end
    return unknown_result(reason, {
      check = "zonemd",
      rrtype = "ZONEMD",
      authoritative = false,
      validation_state = reason,
      vantage_class = vantage_class,
      rrset_complete = false,
      record_count = record_count,
      rcode = rcode,
      same_serial = same_serial,
      zonemd_present = zonemd_present,
      supported_scheme = supported_scheme,
      digest_matched = digest_matched,
    })
  end

  if not digest_matched then
    local data = {
      check = "zonemd",
      outcome = "matched",
      rrtype = "ZONEMD",
      authoritative = true,
      validation_state = "digest_mismatch",
      vantage_class = vantage_class,
      rrset_complete = true,
      record_count = record_count,
      rcode = rcode,
      same_serial = true,
      zonemd_present = true,
      supported_scheme = true,
      digest_matched = false,
      observation_complete = true,
      finding_count = 1,
    }
    return {
      verdict = "vulnerable",
      data = data,
      findings = {
        {
          id = "zonemd-failure",
          title = "Signed ZONEMD does not match the operator-owned DNS zone",
          severity = "high",
          evidence = string.format(
            "Authenticated ZONEMD digest verification failed against a complete same-serial AXFR snapshot (rcode=%s, record_count=%d); zone record contents were not retained.",
            rcode, record_count
          ),
          references = {
            "https://www.rfc-editor.org/rfc/rfc8976.html",
          },
          metadata = {
            condition_id = "SCRIBE-DNS-POLICY-ZONEMD-FAILURE",
            evidence_class = "observed",
            rrtype = "ZONEMD",
            authoritative = true,
            validation_state = "digest_mismatch",
            vantage_class = vantage_class,
            rrset_complete = true,
            record_count = record_count,
            same_serial = true,
            zonemd_present = true,
            supported_scheme = true,
            digest_matched = false,
            observation_complete = true,
          },
        },
      },
    }
  end

  return {
    verdict = "not_vulnerable",
    data = {
      check = "zonemd",
      outcome = "not_matched",
      rrtype = "ZONEMD",
      authoritative = true,
      validation_state = "digest_matched",
      vantage_class = vantage_class,
      rrset_complete = true,
      record_count = record_count,
      rcode = rcode,
      same_serial = true,
      zonemd_present = true,
      supported_scheme = true,
      digest_matched = true,
      observation_complete = true,
      finding_count = 0,
    },
  }
end

local function rule(target, args)
  return validate_endpoint(target, args)
end

local function action(target, args)
  if not validate_endpoint(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local check = args.check
  local vantage_class = args.vantage_class
  if not VALID_VANTAGES[vantage_class] then
    return unknown_result("invalid_vantage_class", { check = check })
  end

  local zone = normalize_dns_name(args.zone)
  if not zone then
    return unknown_result("invalid_zone_name", {
      check = check,
      vantage_class = vantage_class,
    })
  end

  if check == "axfr" then
    return run_axfr_check(zone, vantage_class, args)
  elseif check == "ds_mismatch" then
    return run_ds_mismatch_check(zone, vantage_class, args)
  elseif check == "zonemd" then
    return run_zonemd_check(zone, vantage_class, args)
  end

  return unknown_result("unsupported_check")
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
