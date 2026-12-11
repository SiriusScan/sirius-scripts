-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Native Sirius Scribe module for smb-negotiate:
--   - SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL (observed, policy-scoped)
--
-- Acquires one ordinary pre-session SMB2/3 NEGOTIATE response on only the
-- explicitly selected plaintext TCP endpoint via the bounded Go "smb.negotiate"
-- capability and evaluates the server's declared SMB2_NEGOTIATE_SIGNING_REQUIRED
-- bit under the configured signing policy.
--
-- Never performs login, SESSION_SETUP, share listing, TREE_CONNECT, relay,
-- downgrade, SMBv1 probing, exploitation, vulnerability reproduction, or
-- connections to additional targets. Never uses inventory, snapshots, or
-- caller-supplied evidence.
--
-- Dialect-specific limits:
--   - SMBv1 is never probed; SMBv1-only endpoints yield unknown.
--   - Only the single server-selected SMB2/3 dialect is observed per exchange.
--   - Pre-session NEGOTIATE cannot observe SMB 3.x session-level or share-level
--     encryption enforcement (RejectUnencryptedAccess / EncryptData).
--   - SMB 2.0.2 and 2.1 lack SMB encryption entirely.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MODULE_ID = "smb-negotiate"
local MODULE_NAME = "SMB2/3 Pre-Session Negotiate Observation"
local SMB_SIGNING_REF = "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview"
local MS_SMB2_REF = "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/"

local ALLOWED_ARGS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  require_signing = true,
  policy_id = true,
  vantage_class = true,
  endpoint_ip = true,
  endpoint_port = true,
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

local VALID_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local VALID_DIALECTS = {
  ["2.0.2"] = true,
  ["2.1"] = true,
  ["3.0"] = true,
  ["3.0.2"] = true,
  ["3.1.1"] = true,
}

local SMB_SERVICES = {
  ["microsoft-ds"] = true,
  smb = true,
  smbd = true,
  smb2 = true,
  smb3 = true,
  cifs = true,
  ["netbios-ssn"] = true,
}

local SMB_PRODUCTS = {
  samba = true,
  smbd = true,
  ksmbd = true,
  windows = true,
  ["microsoft windows"] = true,
  ["windows server"] = true,
  netapp = true,
  synology = true,
  truenas = true,
}

local MAX_STRING_BYTES = 256

local function is_integer(v)
  return type(v) == "number" and math.type(v) == "integer"
end

local function is_finite_number(v)
  return type(v) == "number" and v == v and v ~= math.huge and v ~= -math.huge
end

local function trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

local function sanitize_text(raw, max_bytes)
  local cap = max_bytes or MAX_STRING_BYTES
  local s = type(raw) == "string" and raw or tostring(raw or "")
  if #s > cap * 2 then
    s = s:sub(1, cap * 2)
  end
  local cleaned = trim(s:gsub("[\0-\31\127]+", " "):gsub("  +", " "))
  if #cleaned > cap then
    cleaned = cleaned:sub(1, cap - 3) .. "..."
  end
  return cleaned
end

local function is_valid_host(host)
  if type(host) ~= "string" then
    return false
  end
  local cleaned = trim(host)
  if cleaned == "" or cleaned ~= host or #host > 253 then
    return false
  end
  if host:find("[/%?#@\\%[%]%%]") then
    return false
  end
  for i = 1, #host do
    local b = host:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function is_valid_optional_ip(ip)
  if ip == nil or ip == "" then
    return true
  end
  if type(ip) ~= "string" or #ip > 64 then
    return false
  end
  for i = 1, #ip do
    local b = ip:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function is_valid_identifier(v, max_len)
  if type(v) ~= "string" or #v < 1 or #v > (max_len or 253) then
    return false
  end
  return v:match("^[A-Za-z0-9][A-Za-z0-9._%-]*$") ~= nil
end

local function validate_args(args)
  if args ~= nil and type(args) ~= "table" then
    error("script args must be a table")
  end
  args = args or {}
  for k, _ in pairs(args) do
    if type(k) ~= "string" or not ALLOWED_ARGS[k] then
      error("invalid args: unsupported argument '" .. tostring(k) .. "'")
    end
  end
  if args.dispatch_mode ~= nil then
    if type(args.dispatch_mode) ~= "string" or not VALID_DISPATCH_MODES[args.dispatch_mode] then
      error("unsupported dispatch_mode: " .. tostring(args.dispatch_mode))
    end
  end
  if args.skip_conflicting_product_at ~= nil then
    local c = args.skip_conflicting_product_at
    if not is_finite_number(c) or c <= 0 or c > 1 then
      error("invalid args: skip_conflicting_product_at must be in (0, 1]")
    end
  end
  if args.require_signing ~= nil and type(args.require_signing) ~= "boolean" then
    error("invalid args: require_signing must be a boolean")
  end
  if args.policy_id ~= nil and not is_valid_identifier(args.policy_id, 253) then
    error("invalid args: policy_id must be a valid identifier")
  end
  if args.vantage_class ~= nil and (type(args.vantage_class) ~= "string" or not VALID_VANTAGES[args.vantage_class]) then
    error("invalid args: vantage_class must be 'internal', 'external', or 'loopback'")
  end
  if args.endpoint_ip ~= nil and not is_valid_host(args.endpoint_ip) then
    error("invalid args: endpoint_ip must be a valid host or IP")
  end
  if args.endpoint_port ~= nil and (not is_integer(args.endpoint_port) or args.endpoint_port < 1 or args.endpoint_port > 65535) then
    error("invalid args: endpoint_port must be an integer in 1..65535")
  end
  return args.dispatch_mode or "permissive"
end

local function evaluate_dispatch(target, args)
  local mode = validate_args(args)
  if mode == "disabled" then
    return { allow = false, mode = mode, code = "dispatch_disabled", detail = "Module dispatch mode is explicitly disabled." }
  end
  if type(target) ~= "table" then
    return { allow = false, mode = mode, code = "invalid_target", detail = "Target descriptor must be a table." }
  end
  if not is_valid_host(target.host) then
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
    return { allow = false, mode = mode, code = state_action, detail = "Endpoint state '" .. raw_state .. "' is not runnable." }
  end
  if not is_integer(target.port) or target.port < 1 or target.port > 65535 then
    return { allow = false, mode = mode, code = "invalid_port", detail = "SMB negotiate requires an explicit TCP port in 1..65535." }
  end
  local proto = type(target.protocol) == "string" and trim(target.protocol):lower() or ""
  if proto ~= "tcp" then
    return { allow = false, mode = mode, code = "protocol_mismatch", detail = "Endpoint protocol '" .. proto .. "' does not match module transport 'tcp'." }
  end
  if target.tls == true then
    return { allow = false, mode = mode, code = "tls_forbidden", detail = "Pre-session SMB2/3 NEGOTIATE requires a plaintext Direct TCP endpoint." }
  end

  if args and args.endpoint_ip ~= nil then
    local target_addr = (type(target.ip) == "string" and target.ip ~= "") and target.ip or target.host
    if target_addr ~= args.endpoint_ip and target.host ~= args.endpoint_ip then
      return { allow = false, mode = mode, code = "endpoint_scope_mismatch", detail = "Target endpoint address does not match configured endpoint_ip scope." }
    end
  end
  if args and args.endpoint_port ~= nil and target.port ~= args.endpoint_port then
    return { allow = false, mode = mode, code = "endpoint_scope_mismatch", detail = "Target port does not match configured endpoint_port scope." }
  end

  local cutoff = args and args.skip_conflicting_product_at
  if cutoff ~= nil then
    local product = type(target.product) == "string" and trim(target.product):lower() or ""
    if (target.confidence or 0) >= cutoff and product ~= "" and product ~= "unknown" and not SMB_PRODUCTS[product] then
      return { allow = false, mode = mode, code = "conflicting_product", detail = "Supplied product conflicts with SMB at the configured identity confidence." }
    end
  end

  if mode == "identity-filtered" then
    local service = type(target.service) == "string" and trim(target.service):lower() or ""
    local product = type(target.product) == "string" and trim(target.product):lower() or ""
    local known_service = service ~= "" and service ~= "unknown"
    local known_product = product ~= "" and product ~= "unknown"
    local service_matched = known_service and SMB_SERVICES[service] == true
    local product_matched = known_product and SMB_PRODUCTS[product] == true
    if known_service and not service_matched then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Supplied service does not match SMB." }
    end
    if known_product and not product_matched then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Supplied product does not match SMB." }
    end
    if not service_matched and not product_matched then
      return { allow = false, mode = mode, code = "identity_missing", detail = "Identity-filtered dispatch requires matching SMB service or product facts." }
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
  if type(target.confidence) == "number" and target.confidence > 0 then
    supplied.confidence = target.confidence
  end
  if type(target.service) == "string" and trim(target.service) ~= "" then
    supplied.service = sanitize_text(target.service, 64)
  end
  if type(target.product) == "string" and trim(target.product) ~= "" then
    supplied.product = sanitize_text(target.product, 96)
  end
  if type(target.version) == "string" and trim(target.version) ~= "" then
    supplied.version = sanitize_text(target.version, 64)
  end
  if type(target.state) == "string" and trim(target.state) ~= "" then
    supplied.state = sanitize_text(target.state, 32)
  end
  return supplied
end

local function build_dialect_limits(dialect, encryption_capable)
  local limits = {
    "smb1_not_probed",
    "single_negotiated_dialect_only",
    "pre_session_negotiate_only",
  }
  if dialect == "2.0.2" or dialect == "2.1" then
    limits[#limits + 1] = "smb2_lacks_smb_encryption"
  elseif encryption_capable then
    limits[#limits + 1] = "session_or_share_encryption_enforcement_unobserved"
  else
    limits[#limits + 1] = "smb3_encryption_not_negotiated"
  end
  return limits
end

local function build_envelope(target, mode, observed_identity, assessment, reason, io_state, findings)
  local data = {
    schema_version = 1,
    module = {
      id = MODULE_ID,
      name = MODULE_NAME,
      transport = "tcp",
      dispatch_mode = mode,
    },
    identity = {
      supplied = build_supplied_identity(target),
      observed = observed_identity or { confidence = "none" },
    },
    assessment = assessment,
    reason = reason,
    io = io_state,
  }
  local out = {
    verdict = assessment.verdict,
    data = data,
  }
  if findings and #findings > 0 then
    out.findings = findings
  end
  return out
end

local function inconclusive(target, mode, io_state, code, detail, outcome, extra_obs)
  local obs = {
    observation_complete = false,
    negotiation_scope = "pre_session_smb2_3",
    dialect_limits = {
      "smb1_not_probed",
      "single_negotiated_dialect_only",
      "pre_session_negotiate_only",
    },
    conditions = { signing_optional = "unknown" },
  }
  if extra_obs then
    for k, v in pairs(extra_obs) do
      obs[k] = v
    end
  end
  return build_envelope(
    target,
    mode,
    { confidence = "none" },
    {
      verdict = "unknown",
      outcome = outcome or "inconclusive",
      confidence = "none",
      summary = sanitize_text(detail, MAX_STRING_BYTES),
      observations = obs,
    },
    {
      status = "unknown",
      code = sanitize_text(code, 64),
      detail = sanitize_text(detail, MAX_STRING_BYTES),
    },
    io_state,
    nil
  )
end

local admitted_mode

return {
  api_version = 1,

  rule = function(target, args)
    local decision = evaluate_dispatch(target, args)
    if not decision.allow then
      log("dispatch_skip module=" .. MODULE_ID .. " mode=" .. decision.mode .. " code=" .. decision.code .. " detail=" .. sanitize_text(decision.detail, 160))
      return false
    end
    admitted_mode = decision.mode
    return true
  end,

  action = function(target, args)
    args = args or {}
    local mode = admitted_mode
    admitted_mode = nil
    if not mode then
      local decision = evaluate_dispatch(target, args)
      if not decision.allow then
        return build_envelope(
          type(target) == "table" and target or {},
          decision.mode,
          { confidence = "none" },
          {
            verdict = "unknown",
            outcome = "skipped",
            confidence = "none",
            summary = "Observation skipped before any network request.",
          },
          {
            status = "skipped",
            code = sanitize_text(decision.code, 64),
            detail = sanitize_text(decision.detail, MAX_STRING_BYTES),
          },
          { requests_attempted = 0, requests_succeeded = 0, requests_failed = 0, bytes_received = 0, max_requests = 1 },
          nil
        )
      end
      mode = decision.mode
    end

    local io_state = {
      requests_attempted = 1,
      requests_succeeded = 0,
      requests_failed = 0,
      bytes_received = 0,
      max_requests = 1,
    }

    local call_ok, obs = pcall(sirius.call, "smb.negotiate")
    if not call_ok then
      io_state.requests_failed = 1
      return inconclusive(
        target,
        mode,
        io_state,
        "transport_error",
        "Failed to complete pre-session SMB2/3 NEGOTIATE: " .. sanitize_text(obs, 160),
        "unavailable"
      )
    end

    if type(obs) ~= "table"
        or type(obs.protocol_valid) ~= "boolean"
        or type(obs.observation_complete) ~= "boolean"
        or type(obs.truncated) ~= "boolean"
        or type(obs.signing_enabled) ~= "boolean"
        or type(obs.signing_required) ~= "boolean"
        or type(obs.encryption_capable) ~= "boolean" then
      io_state.requests_failed = 1
      return inconclusive(
        target,
        mode,
        io_state,
        "invalid_capability_response",
        "smb.negotiate returned an incomplete capability structure.",
        "inconclusive"
      )
    end

    io_state.requests_succeeded = 1
    if is_integer(obs.bytes_read) and obs.bytes_read >= 0 then
      io_state.bytes_received = obs.bytes_read
    end

    if obs.truncated then
      local code = (type(obs.error_code) == "string" and obs.error_code ~= "") and obs.error_code or "response_truncated"
      return inconclusive(
        target,
        mode,
        io_state,
        code,
        "SMB2/3 NEGOTIATE response was truncated or exceeded bounded frame limits.",
        "inconclusive",
        { truncated = true, protocol_valid = obs.protocol_valid }
      )
    end

    if not obs.protocol_valid then
      local code = (type(obs.error_code) == "string" and obs.error_code ~= "") and obs.error_code or "not_smb2_protocol"
      return inconclusive(
        target,
        mode,
        io_state,
        code,
        "Endpoint did not return a valid pre-session SMB2/3 NEGOTIATE response.",
        "inconclusive",
        { protocol_valid = false }
      )
    end

    if not obs.observation_complete then
      local code = (type(obs.error_code) == "string" and obs.error_code ~= "") and obs.error_code or "incomplete_negotiate"
      local extra = { protocol_valid = true }
      if is_integer(obs.status_code) and obs.status_code ~= 0 then
        extra.status_code = obs.status_code
      end
      return inconclusive(
        target,
        mode,
        io_state,
        code,
        "SMB2/3 NEGOTIATE response did not complete with an attributable dialect and security mode.",
        "inconclusive",
        extra
      )
    end

    local dialect = type(obs.dialect) == "string" and obs.dialect or ""
    if not VALID_DIALECTS[dialect] then
      return inconclusive(
        target,
        mode,
        io_state,
        "unexpected_dialect",
        "SMB2/3 NEGOTIATE response returned an unrecognized dialect.",
        "inconclusive",
        { protocol_valid = true }
      )
    end

    local dialect_revision = (type(obs.dialect_revision) == "string" and obs.dialect_revision ~= "") and sanitize_text(obs.dialect_revision, 16) or ""
    local dialect_limits = build_dialect_limits(dialect, obs.encryption_capable)

    local policy_scope_present = args.policy_id ~= nil and args.vantage_class ~= nil
    local policy_active = args.require_signing == true and policy_scope_present

    local observations = {
      dialect = dialect,
      dialect_revision = dialect_revision,
      signing_enabled = obs.signing_enabled,
      signing_required = obs.signing_required,
      encryption_capable = obs.encryption_capable,
      observation_complete = true,
      negotiation_scope = "pre_session_smb2_3",
      dialect_limits = dialect_limits,
      policy_evaluated = policy_active,
      conditions = { signing_optional = "unknown" },
    }
    if type(obs.preauth_integrity_hash) == "string" and obs.preauth_integrity_hash ~= "" then
      observations.preauth_integrity_hash = sanitize_text(obs.preauth_integrity_hash, 32)
    end
    if type(obs.encryption_cipher) == "string" and obs.encryption_cipher ~= "" then
      observations.encryption_cipher = sanitize_text(obs.encryption_cipher, 32)
    end
    if type(obs.signing_algorithm) == "string" and obs.signing_algorithm ~= "" then
      observations.signing_algorithm = sanitize_text(obs.signing_algorithm, 32)
    end
    if policy_active then
      observations.policy_id = args.policy_id
      observations.vantage_class = args.vantage_class
    end

    local signals = { "smb2_negotiate_response", "dialect_" .. dialect }
    if obs.signing_required then
      signals[#signals + 1] = "signing_required"
    elseif obs.signing_enabled then
      signals[#signals + 1] = "signing_enabled_not_required"
    else
      signals[#signals + 1] = "signing_disabled"
    end
    if obs.encryption_capable then
      signals[#signals + 1] = "encryption_capable"
    end

    local observed_identity = {
      service = "microsoft-ds",
      confidence = "high",
      signals = signals,
      basis = "Observed complete pre-session SMB2/3 NEGOTIATE response selecting dialect " .. dialect .. ".",
    }

    if not policy_active then
      local reason_code = "missing_policy"
      local detail = "Observed SMB " .. dialect .. " NEGOTIATE response, but no active signing policy (require_signing, policy_id, vantage_class) was configured."
      if args.require_signing == false then
        reason_code = "signing_not_required_by_policy"
        detail = "Configured policy has require_signing=false; signing-optional condition was not evaluated as a violation."
      elseif args.require_signing == true then
        reason_code = "missing_policy_scope"
        detail = "require_signing=true requires both policy_id and vantage_class to evaluate SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL."
      end
      return build_envelope(
        target,
        mode,
        observed_identity,
        {
          verdict = "unknown",
          outcome = "observed",
          confidence = "high",
          summary = detail,
          observations = observations,
        },
        {
          status = "unknown",
          code = reason_code,
          detail = detail,
        },
        io_state,
        nil
      )
    end

    if obs.signing_required then
      observations.policy_match = false
      observations.conditions.signing_optional = "not_matched"
      local summary = "Complete pre-session SMB " .. dialect .. " NEGOTIATE response set SMB2_NEGOTIATE_SIGNING_REQUIRED under policy " .. args.policy_id .. "."
      return build_envelope(
        target,
        mode,
        observed_identity,
        {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = summary,
          observations = observations,
        },
        {
          status = "unknown",
          code = "signing_required_observed",
          detail = summary,
        },
        io_state,
        nil
      )
    end

    observations.policy_match = true
    observations.conditions.signing_optional = "matched"

    local finding_meta = {
      schema_version = 1,
      evidence_class = "observed",
      dialect = dialect,
      dialect_revision = dialect_revision,
      signing_enabled = obs.signing_enabled,
      signing_required = false,
      encryption_capable = obs.encryption_capable,
      observation_complete = true,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
      policy_match = true,
      negotiation_scope = "pre_session_smb2_3",
      dialect_limits = dialect_limits,
    }
    if observations.preauth_integrity_hash ~= nil then
      finding_meta.preauth_integrity_hash = observations.preauth_integrity_hash
    end
    if observations.encryption_cipher ~= nil then
      finding_meta.encryption_cipher = observations.encryption_cipher
    end
    if observations.signing_algorithm ~= nil then
      finding_meta.signing_algorithm = observations.signing_algorithm
    end

    local evidence = "Complete pre-session SMB2/3 NEGOTIATE response (dialect " .. dialect .. ") did not set SMB2_NEGOTIATE_SIGNING_REQUIRED under policy " .. args.policy_id .. "."
    local findings = {
      {
        id = "signing-optional",
        title = "SMB signing optional",
        severity = "medium",
        evidence = evidence,
        references = { SMB_SIGNING_REF, MS_SMB2_REF },
        metadata = finding_meta,
      },
    }

    return build_envelope(
      target,
      mode,
      observed_identity,
      {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = evidence,
        observations = observations,
      },
      {
        status = "none",
        code = "signing_optional_matched",
        detail = evidence,
      },
      io_state,
      findings
    )
  end,
}
