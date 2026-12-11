-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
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

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local ok, res = pcall(sirius.call, "smb.negotiate_v1")
  if not ok then
    return unknown_result("smb_negotiate_v1_unavailable")
  end
  if type(res) ~= "table" or res.complete ~= true then
    return unknown_result("smb_negotiate_incomplete")
  end
  if type(res.smb1_accepted) ~= "boolean" then
    return unknown_result("invalid_smb_negotiate_result")
  end

  local dialect_index = -1
  if type(res.dialect_index) == "number" then
    dialect_index = res.dialect_index
  end
  local smb2_only = res.smb2_only == true

  if res.smb1_accepted == true then
    local findings = {
      {
        id = "smb1",
        title = "SMBv1 dialect accepted",
        severity = "high",
        evidence = string.format(
          "Pre-authentication SMBv1 COM_NEGOTIATE probe offering NT LM 0.12 was accepted (dialect_index=%d).",
          dialect_index
        ),
        references = {
          "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",
          "https://www.tenable.com/plugins/nessus/96982",
        },
        metadata = {
          condition_id = "SCRIBE-SMB-NEGOTIATE-SMB1",
          evidence_class = "observed",
          dialect = "NT LM 0.12",
          dialect_index = dialect_index,
          smb2_only = false,
          observation_complete = true,
        },
      },
    }
    return {
      verdict = "vulnerable",
      data = {
        outcome = "matched",
        dialect = "NT LM 0.12",
        dialect_index = dialect_index,
        smb1_accepted = true,
        smb2_only = false,
        observation_complete = true,
        finding_count = #findings,
      },
      findings = findings,
    }
  end

  return {
    verdict = "not_vulnerable",
    data = {
      outcome = "not_matched",
      dialect_index = dialect_index,
      smb1_accepted = false,
      smb2_only = smb2_only,
      observation_complete = true,
      finding_count = 0,
    },
  }
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
