-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  check_legacy_encryption = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local function is_tls(target)
  return target.tls == true or target.TLS == true
end

local function validate_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not allowed_args[key] then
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
  if type(args.endpoint_port) ~= "number"
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or math.floor(args.endpoint_port) ~= args.endpoint_port
    or target.port ~= args.endpoint_port then
    return false
  end
  if args.check_legacy_encryption ~= nil and type(args.check_legacy_encryption) ~= "boolean" then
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

local function describe_protocol(selected_protocol, failure_code)
  if selected_protocol == 0 then
    return "PROTOCOL_RDP"
  elseif selected_protocol == 1 then
    return "PROTOCOL_SSL"
  elseif selected_protocol == 2 then
    return "PROTOCOL_HYBRID"
  elseif selected_protocol == 8 then
    return "PROTOCOL_HYBRID_EX"
  end
  if failure_code == 1 then
    return "SSL_REQUIRED_BY_SERVER"
  elseif failure_code == 2 then
    return "SSL_NOT_ALLOWED_BY_SERVER"
  elseif failure_code == 3 then
    return "SSL_CERT_NOT_ON_SERVER"
  elseif failure_code == 4 then
    return "INCONSISTENT_FLAGS"
  elseif failure_code == 5 then
    return "HYBRID_REQUIRED_BY_SERVER"
  elseif failure_code == 6 then
    return "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"
  end
  return "UNKNOWN"
end

local function make_nla_finding(sec_proto_name, selected_protocol, has_neg_rsp)
  return {
    id = "nla-optional",
    title = "Remote Desktop accepts a security mode without NLA",
    severity = "medium",
    evidence = string.format(
      "Pre-authentication RDP X.224 negotiation accepted a non-CredSSP security mode (%s, selected_protocol=%d, has_neg_rsp=%s).",
      sec_proto_name, selected_protocol, tostring(has_neg_rsp)
    ),
    references = {
      "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/",
      "https://www.tenable.com/plugins/nessus/58453",
    },
    metadata = {
      condition_id = "SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL",
      evidence_class = "observed",
      security_protocol = sec_proto_name,
      selected_protocol = selected_protocol,
      has_neg_rsp = has_neg_rsp,
      nla_required = false,
      observation_complete = true,
    },
  }
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local check_legacy = args.check_legacy_encryption ~= false

  local ok1, res1 = pcall(sirius.call, "rdp.negotiate", { mode = "non_nla" })
  if not ok1 then
    return unknown_result("rdp_negotiate_unavailable")
  end
  if type(res1) ~= "table" or res1.complete ~= true then
    return unknown_result("non_nla_probe_incomplete")
  end
  if type(res1.nla_optional) ~= "boolean" then
    return unknown_result("invalid_non_nla_result")
  end

  local selected1 = type(res1.selected_protocol) == "number" and res1.selected_protocol or -1
  local failure1 = type(res1.failure_code) == "number" and res1.failure_code or 0
  local has_neg_rsp1 = res1.has_neg_rsp == true
  local proto_label1 = describe_protocol(selected1, failure1)

  local findings = {}
  local nla_finding_emitted = false
  local nla_required_confirmed = false

  if res1.nla_optional == true then
    findings[#findings + 1] = make_nla_finding(proto_label1, selected1, has_neg_rsp1)
    nla_finding_emitted = true
  elseif failure1 == 5 or selected1 == 2 or selected1 == 8 then
    nla_required_confirmed = true
  end

  local legacy_complete = false
  local legacy_clean = false
  local legacy_checked = false
  local legacy_enc_label = ""
  local legacy_enc_level = 0
  local legacy_enc_method = 0
  local legacy_selected = -1
  local legacy_failure = 0

  if check_legacy then
    local ok2, res2 = pcall(sirius.call, "rdp.negotiate", { mode = "legacy_encryption" })
    if ok2 and type(res2) == "table" and res2.complete == true then
      legacy_complete = true
      legacy_selected = type(res2.selected_protocol) == "number" and res2.selected_protocol or -1
      legacy_failure = type(res2.failure_code) == "number" and res2.failure_code or 0
      legacy_checked = res2.legacy_rdp_checked == true
      legacy_enc_label = type(res2.encryption_label) == "string" and res2.encryption_label or ""
      legacy_enc_level = type(res2.encryption_level) == "number" and res2.encryption_level or 0
      legacy_enc_method = type(res2.encryption_method) == "number" and res2.encryption_method or 0

      if res2.nla_optional == true and not nla_finding_emitted then
        local legacy_proto_label = describe_protocol(legacy_selected, legacy_failure)
        findings[#findings + 1] = make_nla_finding(legacy_proto_label, legacy_selected, res2.has_neg_rsp == true)
        nla_finding_emitted = true
        nla_required_confirmed = false
      end

      if legacy_checked and (legacy_enc_label == "low" or legacy_enc_label == "client_compatible") then
        findings[#findings + 1] = {
          id = "weak-encryption",
          title = "Legacy RDP negotiated Low or Client Compatible encryption",
          severity = "medium",
          evidence = string.format(
            "Legacy Standard RDP Security (PROTOCOL_RDP) MCS Connect-Response Server Security Data negotiated encryption level %q (level=%d, method=%d).",
            legacy_enc_label, legacy_enc_level, legacy_enc_method
          ),
          references = {
            "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/",
            "https://www.tenable.com/plugins/nessus/57690",
          },
          metadata = {
            condition_id = "SCRIBE-RDP-NEGOTIATION-WEAK-ENCRYPTION",
            evidence_class = "observed",
            security_protocol = "PROTOCOL_RDP",
            nla_required = false,
            encryption_level = legacy_enc_label,
            encryption_level_code = legacy_enc_level,
            encryption_method = legacy_enc_method,
            legacy_rdp_checked = true,
            observation_complete = true,
          },
        }
      elseif (legacy_checked and (legacy_enc_label == "high" or legacy_enc_label == "fips"))
        or (legacy_selected ~= 0 and (legacy_failure == 1 or legacy_failure == 5 or legacy_selected == 1 or legacy_selected == 2 or legacy_selected == 8)) then
        legacy_clean = true
      end
    end
  end

  local data = {
    security_protocol = proto_label1,
    selected_protocol = selected1,
    failure_code = failure1,
    has_neg_rsp = has_neg_rsp1,
    nla_required = nla_required_confirmed and (not nla_finding_emitted),
    nla_optional = nla_finding_emitted,
    check_legacy_encryption = check_legacy,
    legacy_rdp_checked = legacy_checked,
    encryption_level = legacy_enc_label,
    encryption_level_code = legacy_enc_level,
    encryption_method = legacy_enc_method,
    observation_complete = (not check_legacy) or legacy_complete,
    finding_count = #findings,
  }

  if #findings > 0 then
    data.outcome = "matched"
    return {
      verdict = "vulnerable",
      data = data,
      findings = findings,
    }
  end

  if nla_required_confirmed and ((not check_legacy) or legacy_clean) then
    data.outcome = "not_matched"
    data.observation_complete = true
    return {
      verdict = "not_vulnerable",
      data = data,
    }
  end

  data.outcome = "inconclusive"
  data.reason = (not nla_required_confirmed) and "nla_posture_inconclusive" or "legacy_encryption_inconclusive"
  data.observation_complete = false
  return {
    verdict = "unknown",
    data = data,
  }
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
