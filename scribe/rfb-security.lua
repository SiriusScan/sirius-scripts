-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  disallow_none_auth = true,
  disallow_cleartext = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local MAX_SECURITY_TYPES = 32

-- Recognized RFB security types capable of transport encryption/TLS negotiation.
local ENCRYPTED_TYPES = {
  [5] = true,  -- RA2
  [6] = true,  -- RA2ne
  [16] = true, -- Tight
  [18] = true, -- TLS
  [19] = true, -- VeNCrypt
  [20] = true, -- GTK-VNC SASL
  [30] = true, -- Apple Remote Desktop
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
  if args.disallow_none_auth ~= nil and type(args.disallow_none_auth) ~= "boolean" then
    return false
  end
  if args.disallow_cleartext ~= nil and type(args.disallow_cleartext) ~= "boolean" then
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

local function describe_unencrypted(has_none, has_vnc_auth)
  if has_none and has_vnc_auth then
    return "1 (None), 2 (VNC Authentication)"
  elseif has_none then
    return "1 (None)"
  end
  return "2 (VNC Authentication)"
end

local function perform_rfb_exchange(client_version_line)
  local ok, res = pcall(sirius.call, "tcp.exchange", {
    { "", "\n" },
    { client_version_line },
  })
  if not ok or type(res) ~= "table" or type(res.replies) ~= "table" or #res.replies ~= 2 then
    return nil, "tcp_exchange_failed"
  end
  return res, nil
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local disallow_none = args.disallow_none_auth ~= false
  local disallow_cleartext = args.disallow_cleartext ~= false
  local transport_tls = is_tls(target)

  if not disallow_none and not disallow_cleartext then
    return unknown_result("no_checks_enabled", { transport_encrypted = transport_tls })
  end

  local res, err = perform_rfb_exchange("RFB 003.008\n")
  if not res then
    return unknown_result(err, { transport_encrypted = transport_tls })
  end

  local banner_reply = res.replies[1]
  if type(banner_reply) ~= "table" or banner_reply.truncated == true or type(banner_reply.data) ~= "string" then
    return unknown_result("invalid_banner_reply", { transport_encrypted = transport_tls })
  end

  local banner = banner_reply.data
  if banner == "RFB 003.003\n" then
    return unknown_result("unsupported_rfb_3_3", {
      protocol_version = "3.3",
      transport_encrypted = transport_tls,
    })
  end

  local minor = banner:match("^RFB 003%.00([78])\n$")
  if not minor or #banner ~= 12 then
    return unknown_result("non_rfb_banner", { transport_encrypted = transport_tls })
  end

  local protocol_version = "3." .. minor
  local sec_reply = res.replies[2]

  -- Strict RFC 6143 3.7 servers may close or return N=0 when offered 3.8; retry once with 3.7.
  if minor == "7" then
    local need_37_retry = type(sec_reply) ~= "table"
      or type(sec_reply.data) ~= "string"
      or #sec_reply.data == 0
      or string.byte(sec_reply.data, 1) == 0
    if need_37_retry then
      local retry_res, retry_err = perform_rfb_exchange("RFB 003.007\n")
      if not retry_res then
        return unknown_result(retry_err, {
          protocol_version = protocol_version,
          transport_encrypted = transport_tls,
        })
      end
      local retry_banner = retry_res.replies[1]
      if type(retry_banner) ~= "table" or retry_banner.truncated == true or retry_banner.data ~= "RFB 003.007\n" then
        return unknown_result("inconsistent_rfb_banner", {
          protocol_version = protocol_version,
          transport_encrypted = transport_tls,
        })
      end
      res = retry_res
      sec_reply = retry_res.replies[2]
    end
  end

  if type(res.tls) == "table" then
    transport_tls = true
  end

  if type(sec_reply) ~= "table" or sec_reply.truncated == true or type(sec_reply.data) ~= "string" or #sec_reply.data == 0 then
    return unknown_result("rfb_empty_security_reply", {
      protocol_version = protocol_version,
      transport_encrypted = transport_tls,
    })
  end

  local sec_buf = sec_reply.data
  local count = string.byte(sec_buf, 1)
  if not count or count == 0 then
    return unknown_result("rfb_zero_security_types", {
      protocol_version = protocol_version,
      transport_encrypted = transport_tls,
    })
  end
  if count > MAX_SECURITY_TYPES then
    return unknown_result("rfb_excessive_security_types", {
      protocol_version = protocol_version,
      transport_encrypted = transport_tls,
    })
  end
  if #sec_buf < (1 + count) then
    return unknown_result("rfb_truncated_security_types", {
      protocol_version = protocol_version,
      transport_encrypted = transport_tls,
    })
  end
  if #sec_buf > (1 + count) then
    return unknown_result("rfb_trailing_bytes", {
      protocol_version = protocol_version,
      transport_encrypted = transport_tls,
    })
  end

  local offered_types = {}
  local seen_types = {}
  local has_none = false
  local has_vnc_auth = false
  local encryption_offered = transport_tls

  for i = 1, count do
    local sec_type = string.byte(sec_buf, 1 + i)
    if not sec_type or sec_type == 0 or sec_type >= 128 then
      return unknown_result("rfb_invalid_security_type", {
        protocol_version = protocol_version,
        transport_encrypted = transport_tls,
      })
    end
    if not seen_types[sec_type] then
      seen_types[sec_type] = true
      offered_types[#offered_types + 1] = sec_type
    end
    if sec_type == 1 then
      has_none = true
    elseif sec_type == 2 then
      has_vnc_auth = true
    end
    if ENCRYPTED_TYPES[sec_type] then
      encryption_offered = true
    end
  end

  local findings = {}

  if disallow_cleartext and (not transport_tls) and (has_none or has_vnc_auth) then
    local unencrypted_desc = describe_unencrypted(has_none, has_vnc_auth)
    findings[#findings + 1] = {
      id = "cleartext",
      title = "VNC offers an unencrypted security type",
      severity = "medium",
      evidence = string.format(
        "RFB %s pre-auth security offer over non-TLS transport included unencrypted security type(s): %s.",
        protocol_version, unencrypted_desc
      ),
      references = {
        "https://www.rfc-editor.org/rfc/rfc6143.html",
        "https://www.tenable.com/plugins/nessus/65792",
      },
      metadata = {
        condition_id = "SCRIBE-RFB-SECURITY-CLEARTEXT",
        evidence_class = "observed",
        protocol_version = protocol_version,
        offered_security_types = offered_types,
        encryption_offered = encryption_offered,
        transport_encrypted = false,
        observation_complete = true,
      },
    }
  end

  if disallow_none and has_none then
    findings[#findings + 1] = {
      id = "none",
      title = "VNC advertises the None authentication type",
      severity = "medium",
      evidence = string.format(
        "RFB %s pre-auth security offer explicitly advertised security type 1 (None); authentication completion was not attempted.",
        protocol_version
      ),
      references = {
        "https://www.rfc-editor.org/rfc/rfc6143.html",
        "https://www.tenable.com/plugins/nessus/19288",
      },
      metadata = {
        condition_id = "SCRIBE-RFB-SECURITY-NONE",
        evidence_class = "prerequisite",
        protocol_version = protocol_version,
        offered_security_types = offered_types,
        encryption_offered = encryption_offered,
        transport_encrypted = transport_tls,
        prerequisite_met = true,
        impact_demonstrated = false,
        observation_complete = true,
      },
    }
  end

  local data = {
    protocol_version = protocol_version,
    offered_security_types = offered_types,
    encryption_offered = encryption_offered,
    transport_encrypted = transport_tls,
    observation_complete = true,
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
