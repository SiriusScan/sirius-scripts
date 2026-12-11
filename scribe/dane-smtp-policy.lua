-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local ALLOWED_ARGS = {
  endpoint_ip = true,
  endpoint_port = true,
  mail_host = true,
  tlsa_record = true,
  tlsa_record_rollover = true,
  tlsa_dnssec_validated = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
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
  if type(raw) ~= "string" or #raw == 0 or #raw > 3 or not raw:match("^[0-9]+$") then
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

-- Strict DNS host validator matching dns.go validateDNSQueryName.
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

-- Parses "<usage>-<selector>-<matching_type>-<hex>" into "<usage> <selector> <matching_type> <hex>".
-- Rejects malformed syntax, out-of-range fields, and invalid SHA-256/SHA-512 association digest lengths.
local function parse_tlsa_identifier(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 253 then
    return nil
  end
  local u_s, sel_s, mt_s, hex_s = raw:match("^([0-9]+)%-([0-9]+)%-([0-9]+)%-([0-9A-Fa-f]+)$")
  if not u_s then
    return nil
  end
  local usage = parse_uint(u_s, 255)
  local selector = parse_uint(sel_s, 255)
  local matching_type = parse_uint(mt_s, 255)
  if not usage or not selector or not matching_type then
    return nil
  end
  if not is_valid_hex(hex_s, 1, 65536) then
    return nil
  end
  local supported = (usage <= 3 and selector <= 1 and matching_type <= 2)
  if supported then
    if matching_type == 1 and #hex_s ~= 64 then
      return nil
    end
    if matching_type == 2 and #hex_s ~= 128 then
      return nil
    end
  end
  return string.format("%d %d %d %s", usage, selector, matching_type, hex_s:lower())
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
  if target.protocol ~= "tcp" or is_tls(target) then
    return false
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
    policy_kind = "dane",
    effective_mode = reason,
    scope = "smtp_starttls",
    rrset_complete = false,
    selector_supplied = false,
    key_bits = 0,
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

local function rule(target, args)
  return validate_endpoint(target, args)
end

local function action(target, args)
  if not validate_endpoint(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local mail_host = normalize_dns_name(args.mail_host)
  if not mail_host then
    return unknown_result("invalid_mail_host")
  end

  if args.tlsa_dnssec_validated ~= true then
    return unknown_result("tlsa_not_dnssec_validated")
  end

  local primary_tlsa = parse_tlsa_identifier(args.tlsa_record)
  if not primary_tlsa then
    return unknown_result("invalid_tlsa_record")
  end

  local tlsa_records = { primary_tlsa }
  if args.tlsa_record_rollover ~= nil then
    local rollover_tlsa = parse_tlsa_identifier(args.tlsa_record_rollover)
    if not rollover_tlsa then
      return unknown_result("invalid_tlsa_record_rollover")
    end
    tlsa_records[#tlsa_records + 1] = rollover_tlsa
  end

  local ok, res = pcall(sirius.call, "dns.dane_smtp_check", {
    mail_host = mail_host,
    tlsa_records = tlsa_records,
  })
  if not ok or type(res) ~= "table" then
    return unknown_result("capability_unavailable_or_failed", {
      selector_supplied = true,
    })
  end

  local complete = (res.complete == true)
  local starttls_supported = (res.starttls_supported == true)
  local peer_cert_count = is_integer(res.peer_cert_count) and res.peer_cert_count or 0
  local supported_tlsa_count = is_integer(res.supported_tlsa_count) and res.supported_tlsa_count or 0
  local matched_tlsa_count = is_integer(res.matched_tlsa_count) and res.matched_tlsa_count or 0
  local dane_mismatch = (res.dane_mismatch == true)

  if not starttls_supported then
    return unknown_result("starttls_not_supported", {
      selector_supplied = true,
      starttls_supported = false,
      peer_cert_count = peer_cert_count,
      supported_tlsa_count = supported_tlsa_count,
      matched_tlsa_count = matched_tlsa_count,
      dane_mismatch = false,
    })
  end

  if supported_tlsa_count <= 0 then
    return unknown_result("unsupported_tlsa_parameters", {
      selector_supplied = true,
      starttls_supported = true,
      peer_cert_count = peer_cert_count,
      supported_tlsa_count = 0,
      matched_tlsa_count = matched_tlsa_count,
      dane_mismatch = false,
    })
  end

  if (not complete) or peer_cert_count <= 0 then
    return unknown_result("incomplete_dane_observation", {
      selector_supplied = true,
      starttls_supported = true,
      peer_cert_count = peer_cert_count,
      supported_tlsa_count = supported_tlsa_count,
      matched_tlsa_count = matched_tlsa_count,
      dane_mismatch = false,
    })
  end

  if dane_mismatch then
    local data = {
      outcome = "matched",
      policy_kind = "dane",
      effective_mode = "mismatch",
      scope = "smtp_starttls",
      rrset_complete = true,
      selector_supplied = true,
      key_bits = 0,
      starttls_supported = true,
      peer_cert_count = peer_cert_count,
      supported_tlsa_count = supported_tlsa_count,
      matched_tlsa_count = matched_tlsa_count,
      dane_mismatch = true,
      observation_complete = true,
      finding_count = 1,
    }
    return {
      verdict = "vulnerable",
      data = data,
      findings = {
        {
          id = "dane-bogus",
          title = "Authenticated TLSA association mismatches the mail service certificate",
          severity = "high",
          evidence = string.format(
            "SMTP STARTTLS presented %d peer certificate(s), but 0 of %d DNSSEC-validated supported TLSA association(s) matched; certificate payloads were not retained.",
            peer_cert_count, supported_tlsa_count
          ),
          references = {
            "https://www.rfc-editor.org/rfc/rfc7672.html",
          },
          metadata = {
            condition_id = "SCRIBE-EMAIL-DOMAIN-POLICY-DANE-BOGUS",
            evidence_class = "observed",
            policy_kind = "dane",
            effective_mode = "mismatch",
            scope = "smtp_starttls",
            rrset_complete = true,
            selector_supplied = true,
            key_bits = 0,
            starttls_supported = true,
            peer_cert_count = peer_cert_count,
            supported_tlsa_count = supported_tlsa_count,
            matched_tlsa_count = matched_tlsa_count,
            observation_complete = true,
          },
        },
      },
    }
  end

  if matched_tlsa_count >= 1 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        policy_kind = "dane",
        effective_mode = "matched",
        scope = "smtp_starttls",
        rrset_complete = true,
        selector_supplied = true,
        key_bits = 0,
        starttls_supported = true,
        peer_cert_count = peer_cert_count,
        supported_tlsa_count = supported_tlsa_count,
        matched_tlsa_count = matched_tlsa_count,
        dane_mismatch = false,
        observation_complete = true,
        finding_count = 0,
      },
    }
  end

  return unknown_result("dane_inconsistent_state", {
    selector_supplied = true,
    starttls_supported = true,
    peer_cert_count = peer_cert_count,
    supported_tlsa_count = supported_tlsa_count,
    matched_tlsa_count = matched_tlsa_count,
    dane_mismatch = false,
  })
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
