-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Native Sirius Scribe module for smb-negotiate:
--   - SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL          (observed, policy-scoped)
--   - SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED (policy)
--   - SCRIBE-SMB-NEGOTIATE-SMB1                       (observed, opt-in check_smb1)
--
-- Acquires one ordinary pre-session SMB2/3 NEGOTIATE response on only the
-- explicitly selected plaintext TCP endpoint via the bounded Go "smb.negotiate"
-- capability using a full MS-SMB2 dialect offer (2.0.2, 2.1, 3.0, 3.0.2, 3.1.1)
-- with SMB2_GLOBAL_CAP_ENCRYPTION and all four MS-SMB2 SMB 3.1.1 encryption
-- ciphers, then independently evaluates:
--   1. Signing requirement (SMB2_NEGOTIATE_SIGNING_REQUIRED bit) under an
--      explicit signing policy (require_signing, policy_id, vantage_class).
--   2. Encryption-capable dialect support under an explicit encryption policy
--      (require_encryption, encryption_policy_id or policy_id, vantage_class).
--
-- Optional SMBv1 check (check_smb1=true, default off): before the SMB2/3
-- exchange, sends one pre-session SMBv1 COM_NEGOTIATE offering only the
-- "NT LM 0.12" dialect via the bounded Go "smb.negotiate_v1" capability on a
-- separate connection to the same endpoint, and reports
-- SCRIBE-SMB-NEGOTIATE-SMB1 when the server selects that dialect. Without
-- check_smb1 the module never calls smb.negotiate_v1, so its request budget and
-- results are unchanged and it still runs on scanners lacking that capability.
-- A scanner that does not grant smb.negotiate_v1 denies the check before any
-- connection is opened; the module stops there and reports nothing.
--
-- Never performs login, SESSION_SETUP, share listing, TREE_CONNECT, relay,
-- forced downgrade, dialect enumeration, SMBv1 probing beyond the single opt-in
-- COM_NEGOTIATE above, exploitation, vulnerability reproduction, or connections
-- to additional targets. Never uses inventory, snapshots, or caller-supplied
-- evidence.
--
-- MS-SMB2 dialect-selection rules & evidence limits:
--   - Per MS-SMB2 Section 3.3.5.4, a compliant server MUST select the greatest
--     common dialect between its implemented dialects and the client's offered
--     Dialects array. Against a verified complete SMB2/3 offer (including 3.0,
--     3.0.2, and 3.1.1), a complete pre-SMB3 selection (2.0.2 or 2.1) yields
--     only pre-SMB3 dialects, which cannot perform SMB encryption.
--   - A partial client offer (missing any SMB 3.x dialect or encryption offer)
--     is inconclusive and never emits SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED.
--   - When an SMB 3.x dialect (3.0, 3.0.2, 3.1.1) is negotiated with
--     encryption_capable=false (e.g. SMB 3.0/3.0.2 without
--     SMB2_GLOBAL_CAP_ENCRYPTION, or SMB 3.1.1 with CipherId=0 / omitted
--     SMB2_ENCRYPTION_CAPABILITIES), an SMB 3.x dialect IS present, so the
--     "only pre-SMB3 dialects" predicate is NOT established; the encryption
--     condition yields unknown with an explicit dialect_limits marker rather
--     than emitting an unsupported finding.
--   - Pre-session NEGOTIATE cannot observe SMB 3.x session-level or share-level
--     encryption enforcement (RejectUnencryptedAccess / EncryptData).
--   - SMBv1 is probed only when check_smb1=true; otherwise SMBv1-only
--     endpoints yield unknown. When it is probed, dialect_limits records
--     smb1_probed_separately instead of smb1_not_probed.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MODULE_ID = "smb-negotiate"
local MODULE_NAME = "SMB2/3 Pre-Session Negotiate Observation"
local SMB_SIGNING_REF = "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview"
local SMB_SECURITY_REF = "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security"
local MS_SMB2_REF = "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/"
local SMB1_REF = "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"
local MS_SMB_REF = "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb/"
local SMB1_DIALECT = "NT LM 0.12"
local SMB1_CAPABILITY = "smb.negotiate_v1"

local ALLOWED_ARGS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  require_signing = true,
  require_encryption = true,
  policy_id = true,
  encryption_policy_id = true,
  vantage_class = true,
  endpoint_ip = true,
  endpoint_port = true,
  check_smb1 = true,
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

local PRE_SMB3_DIALECTS = {
  ["2.0.2"] = true,
  ["2.1"] = true,
}

local REQUIRED_OFFERED_DIALECTS = { "2.0.2", "2.1", "3.0", "3.0.2", "3.1.1" }
local REQUIRED_OFFERED_CIPHERS = { "AES-128-GCM", "AES-128-CCM", "AES-256-GCM", "AES-256-CCM" }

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
  if args.require_encryption ~= nil and type(args.require_encryption) ~= "boolean" then
    error("invalid args: require_encryption must be a boolean")
  end
  if args.check_smb1 ~= nil and type(args.check_smb1) ~= "boolean" then
    error("invalid args: check_smb1 must be a boolean")
  end
  if args.policy_id ~= nil and not is_valid_identifier(args.policy_id, 253) then
    error("invalid args: policy_id must be a valid identifier")
  end
  if args.encryption_policy_id ~= nil and not is_valid_identifier(args.encryption_policy_id, 253) then
    error("invalid args: encryption_policy_id must be a valid identifier")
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

local function list_contains_all(list, required)
  if type(list) ~= "table" then
    return false, {}
  end
  local seen = {}
  local clean = {}
  for i = 1, #list do
    local item = list[i]
    if type(item) == "string" and item ~= "" and not seen[item] then
      seen[item] = true
      clean[#clean + 1] = sanitize_text(item, 32)
    end
  end
  for i = 1, #required do
    if not seen[required[i]] then
      return false, clean
    end
  end
  return true, clean
end

local function build_dialect_limits(dialect, encryption_capable, encryption_context_present, full_smb3_offer)
  local limits = {
    "smb1_not_probed",
    "single_negotiated_dialect_only",
    "pre_session_negotiate_only",
  }
  if PRE_SMB3_DIALECTS[dialect] then
    limits[#limits + 1] = "smb2_lacks_smb_encryption"
    limits[#limits + 1] = "ms_smb2_greatest_common_dialect_assumed"
  elseif encryption_capable then
    limits[#limits + 1] = "session_or_share_encryption_enforcement_unobserved"
  else
    limits[#limits + 1] = "smb3_encryption_not_negotiated"
    limits[#limits + 1] = "smb3_dialect_present_without_encryption_capability"
    if dialect == "3.1.1" then
      if encryption_context_present then
        limits[#limits + 1] = "smb311_encryption_cipher_none"
      else
        limits[#limits + 1] = "smb311_encryption_context_absent"
      end
    end
  end
  if not full_smb3_offer then
    limits[#limits + 1] = "partial_client_offer"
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
    conditions = {
      signing_optional = "unknown",
      smb_encryption_unsupported = "unknown",
    },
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

-- Performs the original single SMB2/3 NEGOTIATE exchange and evaluates the
-- signing and encryption policies. Its output is unchanged by check_smb1.
local function evaluate_smb2(target, args, mode)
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
  local dialects_complete, offered_dialects = list_contains_all(obs.offered_dialects, REQUIRED_OFFERED_DIALECTS)
  local ciphers_complete, offered_ciphers = list_contains_all(obs.offered_encryption_ciphers, REQUIRED_OFFERED_CIPHERS)
  local full_smb3_offer = dialects_complete and ciphers_complete
  local encryption_context_present = obs.encryption_context_present == true
  local dialect_limits = build_dialect_limits(dialect, obs.encryption_capable, encryption_context_present, full_smb3_offer)

  local signing_policy_id = args.policy_id
  local signing_policy_active = args.require_signing == true and signing_policy_id ~= nil and args.vantage_class ~= nil

  local encryption_policy_id = args.encryption_policy_id or args.policy_id
  local encryption_policy_active = args.require_encryption == true and encryption_policy_id ~= nil and args.vantage_class ~= nil

  local any_policy_active = signing_policy_active or encryption_policy_active

  local conditions = {
    signing_optional = "unknown",
    smb_encryption_unsupported = "unknown",
  }

  local observations = {
    dialect = dialect,
    dialect_revision = dialect_revision,
    signing_enabled = obs.signing_enabled,
    signing_required = obs.signing_required,
    encryption_capable = obs.encryption_capable,
    encryption_context_present = encryption_context_present,
    observation_complete = true,
    negotiation_scope = "pre_session_smb2_3",
    full_smb3_dialect_offer = full_smb3_offer,
    dialect_limits = dialect_limits,
    policy_evaluated = any_policy_active,
    signing_policy_evaluated = signing_policy_active,
    encryption_policy_evaluated = encryption_policy_active,
    conditions = conditions,
  }
  if #offered_dialects > 0 then
    observations.offered_dialects = offered_dialects
  end
  if #offered_ciphers > 0 then
    observations.offered_encryption_ciphers = offered_ciphers
  end
  if type(obs.preauth_integrity_hash) == "string" and obs.preauth_integrity_hash ~= "" then
    observations.preauth_integrity_hash = sanitize_text(obs.preauth_integrity_hash, 32)
  end
  if type(obs.encryption_cipher) == "string" and obs.encryption_cipher ~= "" then
    observations.encryption_cipher = sanitize_text(obs.encryption_cipher, 32)
  end
  if type(obs.signing_algorithm) == "string" and obs.signing_algorithm ~= "" then
    observations.signing_algorithm = sanitize_text(obs.signing_algorithm, 32)
  end
  if any_policy_active then
    observations.vantage_class = args.vantage_class
  end
  if signing_policy_active then
    observations.signing_policy_id = signing_policy_id
  end
  if encryption_policy_active then
    observations.encryption_policy_id = encryption_policy_id
  end
  -- The generic result can name one policy only when the active IDs agree.
  if not (signing_policy_active and encryption_policy_active and signing_policy_id ~= encryption_policy_id) then
    observations.policy_id = observations.signing_policy_id or observations.encryption_policy_id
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
  elseif PRE_SMB3_DIALECTS[dialect] then
    signals[#signals + 1] = "pre_smb3_dialect"
  else
    signals[#signals + 1] = "smb3_encryption_not_negotiated"
  end

  local observed_identity = {
    service = "microsoft-ds",
    confidence = "high",
    signals = signals,
    basis = "Observed complete pre-session SMB2/3 NEGOTIATE response selecting dialect " .. dialect .. ".",
  }

  local findings = {}

  if signing_policy_active then
    if obs.signing_required then
      conditions.signing_optional = "not_matched"
      observations.signing_policy_match = false
    else
      conditions.signing_optional = "matched"
      observations.signing_policy_match = true
      local signing_meta = {
        schema_version = 1,
        evidence_class = "observed",
        dialect = dialect,
        dialect_revision = dialect_revision,
        signing_enabled = obs.signing_enabled,
        signing_required = false,
        encryption_capable = obs.encryption_capable,
        observation_complete = true,
        policy_id = signing_policy_id,
        vantage_class = args.vantage_class,
        policy_match = true,
        negotiation_scope = "pre_session_smb2_3",
        dialect_limits = dialect_limits,
      }
      if observations.preauth_integrity_hash ~= nil then
        signing_meta.preauth_integrity_hash = observations.preauth_integrity_hash
      end
      if observations.encryption_cipher ~= nil then
        signing_meta.encryption_cipher = observations.encryption_cipher
      end
      if observations.signing_algorithm ~= nil then
        signing_meta.signing_algorithm = observations.signing_algorithm
      end
      findings[#findings + 1] = {
        id = "signing-optional",
        title = "SMB signing optional",
        severity = "medium",
        evidence = "Complete pre-session SMB2/3 NEGOTIATE response (dialect " .. dialect .. ") did not set SMB2_NEGOTIATE_SIGNING_REQUIRED under policy " .. signing_policy_id .. ".",
        references = { SMB_SIGNING_REF, MS_SMB2_REF },
        metadata = signing_meta,
      }
    end
  end

  if encryption_policy_active then
    if not full_smb3_offer then
      conditions.smb_encryption_unsupported = "unknown"
    elseif PRE_SMB3_DIALECTS[dialect] then
      conditions.smb_encryption_unsupported = "matched"
      observations.encryption_policy_match = true
      local enc_meta = {
        schema_version = 1,
        evidence_class = "policy",
        dialect = dialect,
        dialect_revision = dialect_revision,
        signing_enabled = obs.signing_enabled,
        signing_required = obs.signing_required,
        encryption_capable = false,
        observation_complete = true,
        policy_id = encryption_policy_id,
        vantage_class = args.vantage_class,
        policy_match = true,
        negotiation_scope = "pre_session_smb2_3",
        full_smb3_dialect_offer = true,
        offered_dialects = offered_dialects,
        dialect_limits = dialect_limits,
      }
      findings[#findings + 1] = {
        id = "smb-encryption-unsupported",
        title = "SMB service lacks an encryption-capable dialect under required-encryption policy",
        severity = "medium",
        evidence = "Complete pre-session SMB2/3 NEGOTIATE against a full SMB 2.0.2-3.1.1 dialect offer selected pre-SMB3 dialect " .. dialect .. " (no SMB encryption support) under policy " .. encryption_policy_id .. ".",
        references = { SMB_SECURITY_REF, MS_SMB2_REF },
        metadata = enc_meta,
      }
    elseif obs.encryption_capable then
      conditions.smb_encryption_unsupported = "not_matched"
      observations.encryption_policy_match = false
    else
      -- SMB 3.x dialect was selected without advertising encryption capability.
      -- Because an SMB 3.x dialect IS present, this does not establish the
      -- "only pre-SMB3 dialects" predicate; record unknown with explicit limits.
      conditions.smb_encryption_unsupported = "unknown"
    end
  end

  if not any_policy_active then
    local reason_code = "missing_policy"
    local detail = "Observed SMB " .. dialect .. " NEGOTIATE response, but no active signing or encryption policy was configured."
    if args.require_signing == true or args.require_encryption == true then
      reason_code = "missing_policy_scope"
      detail = "Configured SMB signing or encryption policy requires both a policy identifier and vantage_class."
    elseif args.require_signing == false and args.require_encryption == false then
      reason_code = "policies_not_required"
      detail = "Configured policy has require_signing=false and require_encryption=false."
    elseif args.require_signing == false then
      reason_code = "signing_not_required_by_policy"
      detail = "Configured policy has require_signing=false; signing-optional condition was not evaluated as a violation."
    elseif args.require_encryption == false then
      reason_code = "encryption_not_required_by_policy"
      detail = "Configured policy has require_encryption=false; SMB encryption dialect requirement was not evaluated as a violation."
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

  if #findings > 0 then
    if observations.policy_id then
      observations.policy_match = true
    end
    local reason_code
    local summary
    if conditions.signing_optional == "matched" and conditions.smb_encryption_unsupported == "matched" then
      reason_code = "signing_and_encryption_policy_matched"
      summary = "Complete pre-session SMB " .. dialect .. " NEGOTIATE response matched both signing-optional and unsupported-encryption-dialect policies."
    elseif conditions.signing_optional == "matched" then
      reason_code = "signing_optional_matched"
      summary = findings[1].evidence
    else
      reason_code = "smb_encryption_unsupported_matched"
      summary = findings[1].evidence
    end
    return build_envelope(
      target,
      mode,
      observed_identity,
      {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = summary,
        observations = observations,
      },
      {
        status = "none",
        code = reason_code,
        detail = summary,
      },
      io_state,
      findings
    )
  end

  if encryption_policy_active and conditions.smb_encryption_unsupported == "unknown" then
    local reason_code = (not full_smb3_offer) and "partial_client_offer" or "smb3_encryption_capability_unconfirmed"
    local detail
    if not full_smb3_offer then
      detail = "Client NEGOTIATE offer did not include the full SMB 2.0.2-3.1.1 dialect and cipher set; encryption dialect support is inconclusive."
    else
      detail = "Server negotiated SMB " .. dialect .. " without advertising encryption capability; because an SMB 3.x dialect is present, the pre-SMB3-only predicate is not established."
    end
    return build_envelope(
      target,
      mode,
      observed_identity,
      {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "medium",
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

  if observations.policy_id then
    observations.policy_match = false
  end
  local reason_code
  local summary
  if signing_policy_active and encryption_policy_active then
    reason_code = "signing_and_encryption_policies_satisfied"
    summary = "Complete pre-session SMB " .. dialect .. " NEGOTIATE response satisfied both configured signing and encryption-capable dialect policies."
  elseif signing_policy_active then
    reason_code = "signing_required_observed"
    summary = "Complete pre-session SMB " .. dialect .. " NEGOTIATE response set SMB2_NEGOTIATE_SIGNING_REQUIRED under policy " .. signing_policy_id .. "."
  else
    reason_code = "encryption_capable_dialect_observed"
    summary = "Complete pre-session SMB " .. dialect .. " NEGOTIATE response advertised encryption capability under policy " .. encryption_policy_id .. "."
  end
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
      code = reason_code,
      detail = summary,
    },
    io_state,
    nil
  )
end

-- Performs the opt-in SMBv1 COM_NEGOTIATE exchange. Returns the SMBv1
-- observation, its condition, an optional finding, and whether the scanner
-- denied the capability (which makes the runtime discard the whole result).
local function observe_smb1()
  local result = {
    attempted = 1,
    succeeded = 0,
    failed = 0,
    condition = "unknown",
    denied = false,
    observation = {
      probed = true,
      offered_dialect = SMB1_DIALECT,
      negotiation_scope = "pre_session_smb1",
      observation_complete = false,
    },
  }
  local obs = result.observation

  local call_ok, res = pcall(sirius.call, SMB1_CAPABILITY)
  if not call_ok then
    local message = sanitize_text(res, 160)
    result.failed = 1
    if message:find('capability "' .. SMB1_CAPABILITY .. '" denied', 1, true) then
      result.denied = true
      result.attempted = 0
      result.failed = 0
      result.code = "smb1_capability_denied"
      result.detail = "Scanner does not grant " .. SMB1_CAPABILITY .. "; the SMBv1 check was not performed."
    elseif message:find('unregistered Sirius capability "' .. SMB1_CAPABILITY .. '"', 1, true) then
      result.attempted = 0
      result.failed = 0
      result.code = "smb1_capability_unavailable"
      result.detail = "Scanner does not register " .. SMB1_CAPABILITY .. "; the SMBv1 check was not performed."
    else
      result.code = "smb1_transport_error"
      result.detail = "Failed to complete pre-session SMBv1 COM_NEGOTIATE: " .. message
    end
    obs.code = result.code
    return result
  end

  if type(res) ~= "table"
      or type(res.complete) ~= "boolean"
      or type(res.smb1_accepted) ~= "boolean"
      or type(res.smb2_only) ~= "boolean"
      or not is_integer(res.dialect_index) then
    result.failed = 1
    result.code = "smb1_invalid_capability_response"
    result.detail = SMB1_CAPABILITY .. " returned an incomplete capability structure."
    obs.code = result.code
    return result
  end

  result.succeeded = 1
  if not res.complete then
    result.code = "smb1_negotiate_incomplete"
    result.detail = "Endpoint did not return a complete SMB COM_NEGOTIATE reply to the SMBv1 offer."
    obs.code = result.code
    return result
  end

  obs.observation_complete = true
  obs.smb1_accepted = res.smb1_accepted
  obs.smb2_only = res.smb2_only
  obs.dialect_index = res.dialect_index

  if res.smb1_accepted then
    if res.dialect_index ~= 0 or res.smb2_only then
      obs.observation_complete = false
      result.code = "smb1_inconsistent_response"
      result.detail = "SMBv1 COM_NEGOTIATE reply reported acceptance without selecting the only offered dialect."
      obs.code = result.code
      return result
    end
    result.condition = "matched"
    result.code = "smb1_matched"
    result.detail = "Pre-session SMBv1 COM_NEGOTIATE offering only " .. SMB1_DIALECT .. " was accepted (dialect_index=0)."
    obs.code = result.code
    result.finding = {
      id = "smb1",
      title = "SMBv1 enabled",
      severity = "high",
      evidence = result.detail,
      references = { SMB1_REF, MS_SMB_REF },
      metadata = {
        schema_version = 1,
        evidence_class = "observed",
        dialect = SMB1_DIALECT,
        dialect_index = 0,
        smb1_accepted = true,
        smb2_only = false,
        observation_complete = true,
        negotiation_scope = "pre_session_smb1",
      },
    }
    return result
  end

  result.condition = "not_matched"
  if res.smb2_only then
    result.code = "smb1_not_accepted_smb2_reply"
    result.detail = "Server answered the SMBv1 COM_NEGOTIATE offer with an SMB2/3 reply and did not accept SMBv1."
  else
    result.code = "smb1_dialect_rejected"
    result.detail = "Server rejected the only offered SMBv1 dialect " .. SMB1_DIALECT .. "."
  end
  obs.code = result.code
  return result
end

local function mark_smb1_probed(limits)
  if type(limits) ~= "table" then
    return
  end
  for i = 1, #limits do
    if limits[i] == "smb1_not_probed" then
      limits[i] = "smb1_probed_separately"
    end
  end
end

-- Adds the SMBv1 result to the SMB2/3 envelope. Called only when check_smb1=true.
local function apply_smb1(out, smb1)
  local data = out.data
  local assessment = data.assessment
  local io_state = data.io
  io_state.requests_attempted = io_state.requests_attempted + smb1.attempted
  io_state.requests_succeeded = io_state.requests_succeeded + smb1.succeeded
  io_state.requests_failed = io_state.requests_failed + smb1.failed
  io_state.max_requests = 2

  local observations = assessment.observations
  if type(observations) ~= "table" then
    observations = {}
    assessment.observations = observations
  end
  if type(observations.conditions) ~= "table" then
    observations.conditions = {}
  end
  observations.conditions.smb1 = smb1.condition
  observations.smb1 = smb1.observation
  if smb1.attempted > 0 then
    mark_smb1_probed(observations.dialect_limits)
    if out.findings then
      for i = 1, #out.findings do
        local meta = out.findings[i].metadata
        if type(meta) == "table" then
          mark_smb1_probed(meta.dialect_limits)
        end
      end
    end
  end

  if smb1.finding then
    out.findings = out.findings or {}
    out.findings[#out.findings + 1] = smb1.finding
    if out.verdict ~= "vulnerable" then
      observations.smb2_reason = { status = data.reason.status, code = data.reason.code }
      out.verdict = "vulnerable"
      assessment.verdict = "vulnerable"
      assessment.outcome = "matched"
      assessment.confidence = "high"
      assessment.summary = smb1.detail
      data.reason = { status = "none", code = smb1.code, detail = smb1.detail }
    end
    return
  end

  -- With no SMB2/3 policy configured, the SMBv1 check is the only evaluated
  -- condition, so its outcome becomes the reason.
  if data.reason.code == "missing_policy" then
    observations.smb2_reason = { status = data.reason.status, code = data.reason.code }
    local outcome = smb1.condition == "not_matched" and "not_matched" or "inconclusive"
    assessment.outcome = outcome
    assessment.confidence = smb1.condition == "not_matched" and "high" or "none"
    assessment.summary = smb1.detail
    data.reason = { status = "unknown", code = smb1.code, detail = smb1.detail }
  end
end

-- Returned when the scanner denies smb.negotiate_v1. The runtime discards this
-- output and fails the task; returning early keeps the SMB2/3 exchange from
-- opening a connection whose result would be discarded.
local function smb1_denied(target, mode, smb1)
  return inconclusive(
    target,
    mode,
    { requests_attempted = 0, requests_succeeded = 0, requests_failed = 0, bytes_received = 0, max_requests = 2 },
    smb1.code,
    smb1.detail,
    "unavailable",
    { conditions = { signing_optional = "unknown", smb_encryption_unsupported = "unknown", smb1 = "unknown" }, smb1 = smb1.observation }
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
          { requests_attempted = 0, requests_succeeded = 0, requests_failed = 0, bytes_received = 0, max_requests = args.check_smb1 == true and 2 or 1 },
          nil
        )
      end
      mode = decision.mode
    end

    -- The SMBv1 exchange runs first so a scanner lacking smb.negotiate_v1
    -- denies the check before any connection is opened.
    local smb1 = nil
    if args.check_smb1 == true then
      smb1 = observe_smb1()
      if smb1.denied then
        return smb1_denied(target, mode, smb1)
      end
    end
    local out = evaluate_smb2(target, args, mode)
    if smb1 then
      apply_smb1(out, smb1)
    end
    return out
  end,
}
