-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp","udp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  service = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local SERVICE_PROTOCOL = {
  telnet = "tcp",
  rexec = "tcp",
  xdmcp = "udp",
}

local function is_tls(target)
  return target.tls == true or target.TLS == true
end

local function is_valid_port(value)
  return type(value) == "number"
    and value >= 1
    and value <= 65535
    and math.floor(value) == value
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
  local expected_proto = SERVICE_PROTOCOL[args.service]
  if not expected_proto then
    return false
  end
  if target.protocol ~= expected_proto or is_tls(target) then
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

local function safe_integer(value, fallback)
  if type(value) == "number" and math.floor(value) == value then
    return value
  end
  return fallback
end

local function build_finding(service, res)
  if service == "telnet" then
    local iac_count = safe_integer(res.iac_count, 0)
    return {
      id = "telnet",
      title = "Unencrypted Telnet service",
      severity = "medium",
      evidence = string.format(
        "Recognizable cleartext Telnet IAC negotiation observed on TCP endpoint (iac_count=%d).",
        iac_count
      ),
      references = {
        "https://www.rfc-editor.org/rfc/rfc854.html",
        "https://www.tenable.com/plugins/nessus/42263",
      },
      metadata = {
        condition_id = "SCRIBE-CLEARTEXT-SERVICES-TELNET",
        evidence_class = "observed",
        protocol = "telnet",
        encrypted = false,
        identification_basis = "telnet_iac_negotiation",
        iac_count = iac_count,
        observation_complete = true,
      },
    }, "telnet_iac_negotiation", { iac_count = iac_count }
  elseif service == "rexec" then
    local error_byte = safe_integer(res.error_byte, -1)
    return {
      id = "rexec",
      title = "Legacy remote execution daemon enabled",
      severity = "high",
      evidence = string.format(
        "Recognizable cleartext rexecd protocol reply observed on TCP endpoint (error_byte=%d).",
        error_byte
      ),
      references = {
        "https://www.tenable.com/plugins/nessus/10203",
      },
      metadata = {
        condition_id = "SCRIBE-CLEARTEXT-SERVICES-REXEC",
        evidence_class = "observed",
        protocol = "rexec",
        encrypted = false,
        identification_basis = "rexec_protocol_error_reply",
        error_byte = error_byte,
        observation_complete = true,
      },
    }, "rexec_protocol_error_reply", { error_byte = error_byte }
  end

  local opcode = safe_integer(res.opcode, 0)
  local willing = res.willing == true
  local basis = willing and "xdmcp_willing_reply" or "xdmcp_unwilling_reply"
  return {
    id = "xdmcp",
    title = "Unencrypted X display manager service reachable",
    severity = "medium",
    evidence = string.format(
      "Valid XDMCP reply observed on UDP endpoint (opcode=%d, willing=%s).",
      opcode,
      willing and "true" or "false"
    ),
    references = {
      "https://www.x.org/releases/current/doc/libXdmcp/xdmcp.html",
      "https://www.tenable.com/plugins/nessus/10891",
    },
    metadata = {
      condition_id = "SCRIBE-CLEARTEXT-SERVICES-XDMCP",
      evidence_class = "observed",
      protocol = "xdmcp",
      encrypted = false,
      identification_basis = basis,
      opcode = opcode,
      willing = willing,
      observation_complete = true,
    },
  }, basis, { opcode = opcode, willing = willing }
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local service = args.service
  local ok, res = pcall(sirius.call, "net.legacy_probe", { protocol = service })
  if not ok or type(res) ~= "table" then
    return unknown_result("net_legacy_probe_unavailable", {
      protocol = service,
      encrypted = false,
    })
  end

  if res.complete ~= true then
    return unknown_result("probe_incomplete", {
      protocol = service,
      encrypted = false,
    })
  end

  if type(res.recognized) ~= "boolean" then
    return unknown_result("invalid_probe_result", {
      protocol = service,
      encrypted = false,
    })
  end

  if res.recognized == false then
    local data = {
      outcome = "not_matched",
      protocol = service,
      encrypted = false,
      identification_basis = "unrecognized_response",
      observation_complete = true,
      finding_count = 0,
    }
    if service == "telnet" then
      data.iac_count = safe_integer(res.iac_count, 0)
    elseif service == "rexec" then
      data.error_byte = safe_integer(res.error_byte, -1)
    elseif service == "xdmcp" then
      data.opcode = safe_integer(res.opcode, 0)
      data.willing = res.willing == true
    end
    return {
      verdict = "not_vulnerable",
      data = data,
    }
  end

  local finding, basis, extra = build_finding(service, res)
  local data = {
    outcome = "matched",
    protocol = service,
    encrypted = false,
    identification_basis = basis,
    observation_complete = true,
    finding_count = 1,
  }
  for k, v in pairs(extra) do
    data[k] = v
  end

  return {
    verdict = "vulnerable",
    data = data,
    findings = { finding },
  }
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
