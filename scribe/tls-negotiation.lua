-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Native Sirius Scribe module for TLS/SSL protocol negotiation observation.
--
-- Runs ONLY on an explicitly selected TCP endpoint matching endpoint_ip and
-- endpoint_port. The negotiation check additionally requires target.tls == true; the
-- wire posture probes do not, so an SSLv2/SSLv3-only listener that inventory reports
-- as a bare "ssl" service (target.tls == false) is still probed when it is the
-- explicitly selected endpoint. The `check` policy argument selects what runs:
--
-- check = "negotiation" (default; the behaviour of every profile saved before
-- `check` existed):
--   SCRIBE-TLS-NEGOTIATION-TLS10  (observed: server selected TLS 1.0 in a completed negotiation)
--   SCRIBE-TLS-NEGOTIATION-TLS11  (observed: server selected TLS 1.1 in a completed negotiation)
--   Requires an operator minimum-version policy (policy_id, vantage_class,
--   min_tls_version). Performs at most ONE ordinary standard-library TLS handshake
--   via tls.negotiation advertising TLS 1.0 through TLS 1.3 with standard-library
--   default cipher suites (no fallback enumeration, no exploit probes, no SSLv2/SSLv3,
--   no renegotiation testing, no forced weak suites, no endpoint sweep, no
--   credentials). A modern negotiation (TLS 1.2 or TLS 1.3) records the observed
--   protocol and yields verdict "unknown" with zero findings because a single modern
--   handshake does not prove older TLS versions are disabled.
--
-- check = "wire_posture" (opt-in): at most 13 bounded, read-only ClientHello wire
-- probes via tls.wire_probe (one connection each, no application data, no
-- renegotiation, no downgrade attack, no credentials):
--   SCRIBE-TLS-NEGOTIATION-SSL3, SCRIBE-TLS-NEGOTIATION-SSL2,
--   CVE-2014-3566 (POODLE prerequisite), CVE-2016-2183 (SWEET32 prerequisite),
--   SCRIBE-TLS-NEGOTIATION-RC4, SCRIBE-TLS-NEGOTIATION-MEDIUM,
--   SCRIBE-TLS-NEGOTIATION-NULL-ENCRYPTION, SCRIBE-TLS-NEGOTIATION-ANONYMOUS,
--   SCRIBE-TLS-NEGOTIATION-SHORT-DH, SCRIBE-TLS-NEGOTIATION-COMPRESSION,
--   SCRIBE-TLS-NEGOTIATION-EXPORT-SUITE, and (with require_tls12_min plus
--   policy_id and vantage_class) SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS.
--   CVE-2009-3555 is evidence-limited: renegotiation_info presence is recorded as
--   telemetry only and never emitted as a finding.
--
-- check = "all" (opt-in): the wire posture check followed by the negotiation check,
-- under the negotiation policy requirements, at most 14 requests. The negotiation
-- phase runs only when target.tls == true (exactly as check = "negotiation").
--
-- A runtime without tls.wire_probe still runs check = "negotiation" unchanged;
-- "wire_posture" and "all" fail closed there before any dial (verdict unknown). Target facts,
-- inventory, and caller-supplied evidence never establish a positive or clean result.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MODULE_ID = "tls-negotiation"
local MODULE_NAME = "TLS Protocol Negotiation Observer"
local RFC8996_URL = "https://www.rfc-editor.org/rfc/rfc8996.html"

local DEFAULT_CHECK = "negotiation"

-- Request budget per selected check (one TCP connection per request).
local MAX_REQUESTS_BY_CHECK = {
  negotiation = 1,
  wire_posture = 13,
  all = 14,
}

local VALID_DISPATCH_MODES = {
  disabled = true,
  permissive = true,
  ["identity-filtered"] = true,
}

local VALID_VANTAGE_CLASSES = {
  external = true,
  internal = true,
  scanner = true,
  loopback = true,
}

-- Vantage classes accepted for the minimum TLS 1.2 support policy
-- (SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS), as in the former tls-wire-posture module.
local TLS12_MIN_VANTAGE_CLASSES = {
  external = true,
  internal = true,
  loopback = true,
}

local POLICY_MIN_VERSION_CODES = {
  ["tls1.1"] = 0x0302,
  ["tls1.2"] = 0x0303,
  ["tls1.3"] = 0x0304,
}

local PROTOCOL_BY_CODE = {
  [0x0301] = "TLS 1.0",
  [0x0302] = "TLS 1.1",
  [0x0303] = "TLS 1.2",
  [0x0304] = "TLS 1.3",
}

local ALLOWED_ARG_KEYS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  policy_id = true,
  vantage_class = true,
  min_tls_version = true,
  endpoint_ip = true,
  endpoint_port = true,
  sni = true,
  check = true,
  require_tls12_min = true,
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

local IDENTITY_SERVICES = {
  https = true,
  ["ssl/http"] = true,
  ["ssl/https"] = true,
  ["https-alt"] = true,
  tls = true,
  ssl = true,
  imaps = true,
  pop3s = true,
  smtps = true,
  submissions = true,
  ldaps = true,
  ftps = true,
}

local function is_integer(value)
  return type(value) == "number" and math.type(value) == "integer"
end

local function is_finite_number(value)
  return type(value) == "number" and value == value and value ~= math.huge and value ~= -math.huge
end

local function trim(text)
  if type(text) ~= "string" then
    return ""
  end
  return text:match("^%s*(.-)%s*$") or ""
end

local function sanitize_text(raw, max_bytes)
  local cap = max_bytes or 256
  local s = type(raw) == "string" and raw or tostring(raw or "")
  if #s > cap * 2 then
    s = s:sub(1, cap * 2)
  end
  local cleaned = s:gsub("[\r\n\t]+", " "):gsub("[%z\1-\31\127]", " "):gsub("  +", " ")
  cleaned = trim(cleaned)
  if #cleaned > cap then
    if cap <= 3 then
      return cleaned:sub(1, cap)
    end
    cleaned = cleaned:sub(1, cap - 3) .. "..."
  end
  return cleaned
end

local function is_valid_identifier(value)
  return type(value) == "string" and #value >= 1 and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9%._%-]*$") ~= nil
end

local function is_ipv4(value)
  local a, b, c, d = value:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return false
  end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  return a <= 255 and b <= 255 and c <= 255 and d <= 255
end

local function is_valid_host_or_ip(value)
  if type(value) ~= "string" or #value < 1 or #value > 253 then
    return false
  end
  if value:find("[%c%s/%?#@\\%[%]%%]") then
    return false
  end
  return true
end

local function is_valid_dns_name(value)
  if not is_valid_host_or_ip(value) then
    return false
  end
  if value:find(":", 1, true) or is_ipv4(value) then
    return false
  end
  if value:sub(1, 1) == "." or value:sub(-1) == "." or value:find("..", 1, true) then
    return false
  end
  return true
end

local function validate_args(args)
  if args == nil then
    return {}
  end
  if type(args) ~= "table" then
    error("script args must be a table")
  end
  for k in pairs(args) do
    if type(k) ~= "string" or not ALLOWED_ARG_KEYS[k] then
      error("unsupported argument '" .. tostring(k) .. "' (only explicit endpoint selection and minimum-version policy configuration is accepted)")
    end
  end
  local mode = "permissive"
  if args.dispatch_mode ~= nil then
    if type(args.dispatch_mode) ~= "string" or not VALID_DISPATCH_MODES[args.dispatch_mode] then
      error("unsupported dispatch_mode: " .. tostring(args.dispatch_mode))
    end
    mode = args.dispatch_mode
  end
  if args.skip_conflicting_product_at ~= nil then
    if not is_finite_number(args.skip_conflicting_product_at)
      or args.skip_conflicting_product_at <= 0
      or args.skip_conflicting_product_at > 1 then
      error("skip_conflicting_product_at must be a number in (0, 1]")
    end
  end
  if args.policy_id ~= nil and not is_valid_identifier(args.policy_id) then
    error("policy_id must be a valid identifier")
  end
  if args.vantage_class ~= nil and not VALID_VANTAGE_CLASSES[args.vantage_class] then
    error("vantage_class must be 'external', 'internal', 'scanner', or 'loopback'")
  end
  if args.min_tls_version ~= nil and not POLICY_MIN_VERSION_CODES[args.min_tls_version] then
    error("min_tls_version must be 'tls1.1', 'tls1.2', or 'tls1.3'")
  end
  if args.endpoint_ip ~= nil and not is_valid_host_or_ip(args.endpoint_ip) then
    error("endpoint_ip must be a valid host or IP address")
  end
  if args.endpoint_port ~= nil then
    if not is_integer(args.endpoint_port) or args.endpoint_port < 1 or args.endpoint_port > 65535 then
      error("endpoint_port must be an integer in 1..65535")
    end
  end
  if args.sni ~= nil and not is_valid_dns_name(args.sni) then
    error("sni must be a valid DNS hostname")
  end
  local check = DEFAULT_CHECK
  if args.check ~= nil then
    if type(args.check) ~= "string" or not MAX_REQUESTS_BY_CHECK[args.check] then
      error("check must be 'negotiation', 'wire_posture', or 'all'")
    end
    check = args.check
  end
  if args.require_tls12_min ~= nil and type(args.require_tls12_min) ~= "boolean" then
    error("require_tls12_min must be a boolean")
  end
  if args.require_tls12_min == true then
    if check == DEFAULT_CHECK then
      error("require_tls12_min requires check 'wire_posture' or 'all'")
    end
    if args.vantage_class ~= nil and not TLS12_MIN_VANTAGE_CLASSES[args.vantage_class] then
      error("require_tls12_min requires vantage_class 'external', 'internal', or 'loopback'")
    end
  end
  return {
    check = check,
    max_requests = MAX_REQUESTS_BY_CHECK[check],
    require_tls12_min = args.require_tls12_min == true,
    mode = mode,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    min_tls_version = args.min_tls_version,
    endpoint_ip = args.endpoint_ip,
    endpoint_port = args.endpoint_port,
    sni = args.sni,
  }
end

local function effective_endpoint_ip(target)
  if type(target.ip) == "string" and trim(target.ip) ~= "" then
    return trim(target.ip)
  end
  if type(target.host) == "string" and trim(target.host) ~= "" then
    return trim(target.host)
  end
  return ""
end

local function selected_check(cfg)
  return cfg.check or DEFAULT_CHECK
end

local function evaluate_eligibility(target, cfg)
  if cfg.mode == "disabled" then
    return false, "dispatch_disabled"
  end
  if type(target) ~= "table" then
    return false, "invalid_target"
  end
  local proto = type(target.protocol) == "string" and trim(target.protocol):lower() or ""
  if proto ~= "tcp" then
    return false, "protocol_mismatch"
  end
  if not is_integer(target.port) or target.port < 1 or target.port > 65535 then
    return false, "invalid_port"
  end
  local raw_state = type(target.state) == "string" and trim(target.state):lower() or ""
  local state_action = ALLOWED_STATES[raw_state]
  if not state_action then
    return false, "invalid_endpoint_state"
  end
  if state_action ~= "allow" then
    return false, state_action
  end
  if target.tls ~= true then
    -- The negotiation check only dials endpoints inventory flags as TLS. The wire
    -- posture probes (check = "wire_posture" / "all") also run on an explicitly
    -- selected endpoint that is not TLS-flagged, e.g. an SSLv2/SSLv3-only listener
    -- that nmap reports as a bare "ssl" service, but never without an explicit
    -- endpoint_ip and endpoint_port (no sweep of non-TLS ports).
    if selected_check(cfg) == DEFAULT_CHECK or cfg.endpoint_ip == nil or cfg.endpoint_port == nil then
      return false, "tls_required"
    end
  end
  if cfg.mode == "identity-filtered" then
    local service = type(target.service) == "string" and trim(target.service):lower() or ""
    if service == "" or service == "unknown" or not IDENTITY_SERVICES[service] then
      return false, "identity_mismatch"
    end
  end
  -- Prevent endpoint sweeps: when an explicit endpoint selector is configured,
  -- skip every other port/IP on the host before any network I/O.
  if cfg.endpoint_ip ~= nil and effective_endpoint_ip(target) ~= cfg.endpoint_ip then
    return false, "endpoint_not_selected"
  end
  if cfg.endpoint_port ~= nil and target.port ~= cfg.endpoint_port then
    return false, "endpoint_not_selected"
  end
  return true, "allowed"
end

local function build_supplied_identity(target)
  local supplied = {
    protocol = type(target.protocol) == "string" and sanitize_text(target.protocol, 16) or "",
    port = is_integer(target.port) and target.port or 0,
    tls = target.tls == true,
  }
  if type(target.service) == "string" and trim(target.service) ~= "" then
    supplied.service = sanitize_text(target.service, 64)
  end
  if type(target.product) == "string" and trim(target.product) ~= "" then
    supplied.product = sanitize_text(target.product, 128)
  end
  if type(target.version) == "string" and trim(target.version) ~= "" then
    supplied.version = sanitize_text(target.version, 64)
  end
  return supplied
end

local function build_envelope(target, cfg, io_state, observed_identity, assessment, reason, findings)
  local out = {
    verdict = assessment.verdict,
    data = {
      schema_version = 1,
      module = {
        id = MODULE_ID,
        name = MODULE_NAME,
      },
      dispatch = {
        mode = cfg.mode,
        tls_policy = "required",
      },
      identity = {
        supplied = build_supplied_identity(target),
        observed = observed_identity,
      },
      assessment = assessment,
      reason = reason,
      io = {
        requests_attempted = io_state.requests_attempted,
        requests_succeeded = io_state.requests_succeeded,
        requests_failed = io_state.requests_failed,
        max_requests = cfg.max_requests or MAX_REQUESTS_BY_CHECK[DEFAULT_CHECK],
      },
    },
    findings = findings or {},
  }
  -- The default check keeps the envelope of profiles saved before `check` existed.
  if selected_check(cfg) ~= DEFAULT_CHECK then
    out.data.dispatch.check = cfg.check
    -- Wire posture probes require an explicit endpoint, not a TLS-flagged target.
    out.data.dispatch.tls_policy = "explicit_endpoint"
    out.data.dispatch.target_tls = target.tls == true
  end
  return out
end

local function classify_call_error(err_msg)
  local lower = err_msg:lower()
  if lower:find("unregistered", 1, true)
    or lower:find("not registered", 1, true)
    or lower:find("not allowed", 1, true)
    or lower:find("unknown capability", 1, true)
    or lower:find("not granted", 1, true) then
    return "capability_unavailable"
  end
  return "tls_handshake_failed"
end

local function parse_negotiation_response(resp)
  if type(resp) ~= "table" or resp.observation_complete ~= true then
    return nil
  end
  local version_code = resp.tls_version_code
  if not is_integer(version_code) then
    return nil
  end
  local canonical_proto = PROTOCOL_BY_CODE[version_code]
  if not canonical_proto then
    return nil
  end
  local proto = type(resp.protocol) == "string" and resp.protocol or resp.tls_version
  if proto ~= canonical_proto then
    return nil
  end
  local suite = type(resp.suite) == "string" and resp.suite or resp.cipher_suite
  if type(suite) ~= "string" or suite == "" or #suite > 128 then
    return nil
  end
  local suite_code = resp.cipher_suite_code
  if not is_integer(suite_code) or suite_code < 0 or suite_code > 65535 then
    return nil
  end
  local bulk_cipher = resp.bulk_cipher
  if type(bulk_cipher) ~= "string" or bulk_cipher == "" or #bulk_cipher > 64 then
    return nil
  end
  local block_bits = resp.block_bits
  local effective_key_bits = resp.effective_key_bits
  local dh_bits = resp.dh_bits
  local observed_at_unix = resp.observed_at_unix
  if not is_integer(block_bits) or block_bits < 0 or block_bits > 4096 then
    return nil
  end
  if not is_integer(effective_key_bits) or effective_key_bits < 0 or effective_key_bits > 4096 then
    return nil
  end
  if not is_integer(dh_bits) or dh_bits < 0 or dh_bits > 16384 then
    return nil
  end
  if not is_integer(observed_at_unix) or observed_at_unix <= 0 then
    return nil
  end
  local offered_min = type(resp.offered_min_version) == "string" and sanitize_text(resp.offered_min_version, 32) or "TLS 1.0"
  local offered_max = type(resp.offered_max_version) == "string" and sanitize_text(resp.offered_max_version, 32) or "TLS 1.3"
  local sni = type(resp.sni) == "string" and sanitize_text(resp.sni, 253) or ""
  return {
    protocol = canonical_proto,
    tls_version = canonical_proto,
    tls_version_code = version_code,
    suite = sanitize_text(suite, 128),
    cipher_suite = sanitize_text(suite, 128),
    cipher_suite_code = suite_code,
    bulk_cipher = sanitize_text(bulk_cipher, 64),
    block_bits = block_bits,
    effective_key_bits = effective_key_bits,
    dh_bits = dh_bits,
    observed_at_unix = observed_at_unix,
    offered_min_version = offered_min,
    offered_max_version = offered_max,
    sni = sni,
    observation_complete = true,
  }
end

-- Returns the assessment pieces build_envelope needs, so each check can be
-- assembled into one envelope.
local function assessment_parts(identity, assessment, reason, findings)
  return identity, assessment, reason, findings
end

-- Negotiation check (check = "negotiation" or "all") via tls.negotiation. Returns
-- (observed_identity, assessment, reason, findings) for build_envelope.
local function assess_negotiation(cfg, io_state, none_identity)
  -- Require an applicable operator minimum-version policy.
  if cfg.policy_id == nil or cfg.vantage_class == nil or cfg.min_tls_version == nil then
    return assessment_parts(
      none_identity,
      {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Applicable operator minimum-version policy (policy_id, vantage_class, min_tls_version) is required.",
        observations = { observation_complete = false },
      },
      {
        status = "unknown",
        code = "missing_policy",
        detail = "Provide policy_id, vantage_class, and min_tls_version to evaluate TLS protocol negotiation.",
      },
      {}
    )
  end

  -- Perform at most one ordinary standard-library TLS handshake.
  io_state.requests_attempted = io_state.requests_attempted + 1
  local ok_call, raw_resp
  if cfg.sni ~= nil then
    ok_call, raw_resp = pcall(sirius.call, "tls.negotiation", { sni = cfg.sni })
  else
    ok_call, raw_resp = pcall(sirius.call, "tls.negotiation")
  end
  if not ok_call or type(raw_resp) ~= "table" then
    io_state.requests_failed = io_state.requests_failed + 1
    local msg = (not ok_call and raw_resp ~= nil) and tostring(raw_resp) or "no TLS negotiation response received"
    local err_code = classify_call_error(msg)
    return assessment_parts(
      none_identity,
      {
        verdict = "unknown",
        outcome = err_code == "capability_unavailable" and "unavailable" or "inconclusive",
        confidence = "none",
        summary = err_code == "capability_unavailable"
          and "The host runtime does not provide the tls.negotiation capability."
          or "Single ordinary TLS handshake did not complete on the selected endpoint.",
        observations = {
          observation_complete = false,
          policy_id = cfg.policy_id,
          vantage_class = cfg.vantage_class,
          min_tls_version = cfg.min_tls_version,
        },
      },
      {
        status = "unknown",
        code = err_code,
        detail = sanitize_text(msg, 160),
      },
      {}
    )
  end

  io_state.requests_succeeded = io_state.requests_succeeded + 1
  local neg = parse_negotiation_response(raw_resp)
  if not neg then
    return assessment_parts(
      none_identity,
      {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "TLS negotiation capability returned incomplete or unrecognized protocol evidence.",
        observations = {
          observation_complete = false,
          policy_id = cfg.policy_id,
          vantage_class = cfg.vantage_class,
          min_tls_version = cfg.min_tls_version,
        },
      },
      {
        status = "unknown",
        code = "incomplete_observation",
        detail = "Negotiated protocol version or suite fields were incomplete.",
      },
      {}
    )
  end

  local observed_identity = {
    service = "tls",
    confidence = "high",
    signals = { "tls_handshake_completed", "tls_protocol_" .. neg.protocol:lower():gsub("[^a-z0-9]+", "_") },
    basis = "Completed one ordinary standard-library TLS handshake on the selected endpoint.",
  }

  local policy_min_code = POLICY_MIN_VERSION_CODES[cfg.min_tls_version]
  local base_observations = {
    observation_complete = true,
    observed_at_unix = neg.observed_at_unix,
    protocol = neg.protocol,
    tls_version = neg.tls_version,
    tls_version_code = neg.tls_version_code,
    suite = neg.suite,
    cipher_suite = neg.cipher_suite,
    cipher_suite_code = neg.cipher_suite_code,
    bulk_cipher = neg.bulk_cipher,
    block_bits = neg.block_bits,
    effective_key_bits = neg.effective_key_bits,
    dh_bits = neg.dh_bits,
    offered_min_version = neg.offered_min_version,
    offered_max_version = neg.offered_max_version,
    sni = neg.sni,
    policy_id = cfg.policy_id,
    vantage_class = cfg.vantage_class,
    min_tls_version = cfg.min_tls_version,
  }

  local finding_id, finding_title = nil, nil
  if neg.tls_version_code == 0x0301 and neg.tls_version_code < policy_min_code then
    finding_id = "tls10"
    finding_title = "TLS 1.0 accepted"
  elseif neg.tls_version_code == 0x0302 and neg.tls_version_code < policy_min_code then
    finding_id = "tls11"
    finding_title = "TLS 1.1 accepted"
  end

  if finding_id ~= nil then
    base_observations.policy_match = true
    local finding_meta = {
      schema_version = 1,
      evidence_class = "observed",
      source_kind = "live-tls-negotiation",
      protocol = neg.protocol,
      suite = neg.suite,
      bulk_cipher = neg.bulk_cipher,
      block_bits = neg.block_bits,
      effective_key_bits = neg.effective_key_bits,
      dh_bits = neg.dh_bits,
      observation_complete = true,
      tls_version = neg.tls_version,
      tls_version_code = neg.tls_version_code,
      cipher_suite = neg.cipher_suite,
      cipher_suite_code = neg.cipher_suite_code,
      observed_at_unix = neg.observed_at_unix,
      offered_min_version = neg.offered_min_version,
      offered_max_version = neg.offered_max_version,
      sni = neg.sni,
      policy_id = cfg.policy_id,
      vantage_class = cfg.vantage_class,
      min_tls_version = cfg.min_tls_version,
      policy_match = true,
    }
    local findings = {
      {
        id = finding_id,
        title = finding_title,
        severity = "medium",
        evidence = "Server selected " .. neg.protocol .. " (" .. neg.suite
          .. ") during one ordinary TLS handshake offering " .. neg.offered_min_version
          .. " through " .. neg.offered_max_version .. ", below operator minimum-version policy '"
          .. cfg.policy_id .. "' (" .. cfg.min_tls_version .. ").",
        references = { RFC8996_URL },
        metadata = finding_meta,
      },
    }
    return assessment_parts(
      observed_identity,
      {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = "Selected endpoint negotiated " .. neg.protocol .. ", below operator minimum-version policy '" .. cfg.policy_id .. "'.",
        observations = base_observations,
      },
      {
        status = "none",
        code = "assessed",
        detail = "Server selected a deprecated TLS protocol version below the configured minimum-version policy.",
      },
      findings
    )
  end

  -- Server selected a modern protocol (TLS 1.2 / TLS 1.3) or a version meeting
  -- the configured minimum (e.g. TLS 1.1 when min_tls_version == "tls1.1").
  -- A single ordinary handshake does NOT prove older versions are disabled.
  base_observations.policy_match = false
  base_observations.older_versions_disabled_proven = false
  local reason_code = neg.tls_version_code >= 0x0303 and "modern_protocol_selected" or "meets_minimum_policy"
  return assessment_parts(
    observed_identity,
    {
      verdict = "unknown",
      outcome = "observed",
      confidence = "high",
      summary = "Selected endpoint negotiated " .. neg.protocol .. " during one ordinary handshake; this does not prove older TLS versions are disabled.",
      observations = base_observations,
    },
    {
      status = "unknown",
      code = reason_code,
      detail = "Server selected " .. neg.protocol .. "; a single modern negotiation does not prove older TLS versions are disabled.",
    },
    {}
  )
end

-- ---------------------------------------------------------------------------
-- Wire posture check (check = "wire_posture" or "all") via tls.wire_probe.
-- ---------------------------------------------------------------------------

local WIRE_REMAINING_PROFILES = {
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

local WIRE_PROFILE_ORDER = {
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

local function is_wire_capability_unavailable(err)
  if type(err) ~= "string" then
    return false
  end
  local lower = err:lower()
  return lower:find("unregistered", 1, true) ~= nil
    or lower:find('capability "tls.wire_probe" denied', 1, true) ~= nil
    or lower:find("not granted", 1, true) ~= nil
    or lower:find("not registered", 1, true) ~= nil
    or lower:find("not allowed", 1, true) ~= nil
    or lower:find("unknown capability", 1, true) ~= nil
    or lower:find("unknown function", 1, true) ~= nil
    or lower:find("unsupported function", 1, true) ~= nil
    or lower:find("no such function", 1, true) ~= nil
end

local function classify_wire_error(err)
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
    local err_str = type(res) == "string" and res or tostring(res or "probe_error")
    if is_wire_capability_unavailable(err_str) then
      return nil, "capability_unavailable", true
    end
    return nil, classify_wire_error(err_str), false
  end
  if type(res) ~= "table" then
    return nil, "invalid_probe_response", false
  end
  return res, nil, false
end

local function wire_str(v, fallback)
  if type(v) == "string" and v ~= "" then
    return sanitize_text(v, 128)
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
  for _, name in ipairs(WIRE_PROFILE_ORDER) do
    if name ~= primary_profile then
      local r = results[name]
      if r and r.accepted == true and predicate(r) then
        return name, r
      end
    end
  end
  return nil, nil
end

local function wire_finding(id, title, severity, evidence, references, condition_id, evidence_class, extra)
  local meta = {
    schema_version = 1,
    condition_id = condition_id,
    evidence_class = evidence_class,
    source_kind = "live-tls-wire-probe",
    observation_complete = true,
  }
  for k, v in pairs(extra) do
    meta[k] = v
  end
  return {
    id = id,
    title = title,
    severity = severity,
    evidence = evidence,
    references = references,
    metadata = meta,
  }
end

-- Mirrors a simple accepted-suite class check: find the first accepted probe whose
-- response sets `flag`, preferring `primary`.
local function suite_class_finding(results, primary, flag, id, title, severity, phrase, references, condition_id)
  local prof, r = find_matching_probe(results, primary, function(x)
    return x[flag] == true
  end)
  if not r then
    return nil
  end
  local proto = wire_str(r.protocol_version, "TLS")
  local suite = wire_str(r.cipher_suite_name, "unknown")
  return wire_finding(id, title, severity,
    string.format("Completed %s negotiation selected %s cipher suite %s (profile %s).", proto, phrase, suite, prof),
    references, condition_id, "observed",
    { protocol = proto, suite = suite, profile = prof })
end

local function wire_findings(cfg, results, modern_res, check_tls12_min)
  local findings = {}
  local function add(f)
    if f then
      findings[#findings + 1] = f
    end
  end

  -- Rank 14: SSL 3.0 accepted.
  do
    local prof, r = find_matching_probe(results, "ssl3", function(x)
      return x.protocol_code == 0x0300 or x.protocol_version == "SSL 3.0"
    end)
    if r then
      local proto = wire_str(r.protocol_version, "SSL 3.0")
      local suite = wire_str(r.cipher_suite_name, "unknown")
      add(wire_finding("ssl3", "TLS service accepts SSL 3.0", "medium",
        string.format("Completed wire negotiation accepted %s with cipher suite %s (profile %s).", proto, suite, prof),
        { "https://www.rfc-editor.org/rfc/rfc7568.html", "https://www.tenable.com/plugins/nessus/20007" },
        "SCRIBE-TLS-NEGOTIATION-SSL3", "observed",
        { protocol = proto, suite = suite, profile = prof }))
    end
  end

  -- Rank 15: SSL 2.0 accepted.
  do
    local r = results["ssl2"]
    if r and r.accepted == true and (r.protocol_code == 0x0002 or r.protocol_version == "SSL 2.0") then
      local proto = wire_str(r.protocol_version, "SSL 2.0")
      local suite = wire_str(r.cipher_suite_name, "unknown")
      add(wire_finding("ssl2", "TLS service accepts SSL 2.0", "high",
        string.format("Completed wire negotiation accepted %s with cipher suite %s (profile ssl2).", proto, suite),
        { "https://www.rfc-editor.org/rfc/rfc6176.html", "https://www.tenable.com/plugins/nessus/20007" },
        "SCRIBE-TLS-NEGOTIATION-SSL2", "observed",
        { protocol = proto, suite = suite, profile = "ssl2" }))
    end
  end

  -- Rank 16: CVE-2014-3566 POODLE prerequisite (SSL 3.0 + CBC in the same session).
  do
    local prof, r = find_matching_probe(results, "ssl3_cbc", function(x)
      return x.protocol_code == 0x0300 and x.is_cbc == true
    end)
    if r then
      local proto = wire_str(r.protocol_version, "SSL 3.0")
      local suite = wire_str(r.cipher_suite_name, "unknown")
      add(wire_finding("CVE-2014-3566", "SSLv3 CBC support meets the protocol prerequisite for POODLE", "low",
        string.format("Completed %s negotiation selected CBC cipher suite %s (profile %s); protocol prerequisite met without impact demonstration.", proto, suite, prof),
        { "https://www.rapid7.com/db/vulnerabilities/cve-2014-3566/", "https://www.tenable.com/plugins/nessus/78479" },
        "CVE-2014-3566", "prerequisite",
        { protocol = proto, suite = suite, profile = prof, prerequisite_met = true, impact_demonstrated = false }))
    end
  end

  -- Rank 17: CVE-2016-2183 SWEET32 prerequisite (64-bit block cipher).
  do
    local prof, r = find_matching_probe(results, "tls_64bit_block", function(x)
      return x.is_64bit_block == true
    end)
    if r then
      local proto = wire_str(r.protocol_version, "TLS")
      local suite = wire_str(r.cipher_suite_name, "unknown")
      add(wire_finding("CVE-2016-2183", "TLS accepts a cipher with a 64-bit block (SWEET32)", "medium",
        string.format("Completed %s negotiation selected 64-bit block cipher suite %s (profile %s); protocol prerequisite met without impact demonstration.", proto, suite, prof),
        { "https://sweet32.info/", "https://www.tenable.com/plugins/nessus/94437" },
        "CVE-2016-2183", "prerequisite",
        { protocol = proto, suite = suite, block_bits = 64, profile = prof, prerequisite_met = true, impact_demonstrated = false }))
    end
  end

  -- Ranks 18-21: accepted weak suite classes.
  add(suite_class_finding(results, "tls_rc4", "is_rc4", "rc4", "TLS accepts RC4", "medium", "RC4",
    { "https://www.rfc-editor.org/rfc/rfc7465.html", "https://www.tenable.com/plugins/nessus/65821" },
    "SCRIBE-TLS-NEGOTIATION-RC4"))
  add(suite_class_finding(results, "tls_medium", "is_medium", "medium", "TLS accepts a medium-strength suite", "medium", "medium-strength",
    { "https://www.rfc-editor.org/rfc/rfc9325.html", "https://www.tenable.com/plugins/nessus/42873" },
    "SCRIBE-TLS-NEGOTIATION-MEDIUM"))
  add(suite_class_finding(results, "tls_null", "is_null_encryption", "null-encryption", "TLS accepts a NULL-encryption suite", "high", "NULL-encryption",
    { "https://www.rfc-editor.org/rfc/rfc9325.html", "https://www.tenable.com/plugins/nessus/66848" },
    "SCRIBE-TLS-NEGOTIATION-NULL-ENCRYPTION"))
  add(suite_class_finding(results, "tls_anon", "is_anonymous", "anonymous", "TLS accepts an anonymous-authentication suite", "high", "anonymous-authentication",
    { "https://www.rfc-editor.org/rfc/rfc9325.html", "https://www.tenable.com/plugins/nessus/31705" },
    "SCRIBE-TLS-NEGOTIATION-ANONYMOUS"))

  -- Rank 22: short finite-field DHE modulus (<= 1024 bits).
  do
    local prof, r = find_matching_probe(results, "tls_dhe", function(x)
      return type(x.dhe_modulus_bits) == "number" and x.dhe_modulus_bits > 0 and x.dhe_modulus_bits <= 1024
    end)
    if r then
      local proto = wire_str(r.protocol_version, "TLS")
      local suite = wire_str(r.cipher_suite_name, "unknown")
      local dh_bits = math.floor(r.dhe_modulus_bits)
      add(wire_finding("short-dh", "Finite-field DHE modulus at most 1024 bits", "medium",
        string.format("Completed %s DHE negotiation selected cipher suite %s with %d-bit DH modulus (profile %s).", proto, suite, dh_bits, prof),
        { "https://www.rfc-editor.org/rfc/rfc7919.html", "https://www.tenable.com/plugins/nessus/83875" },
        "SCRIBE-TLS-NEGOTIATION-SHORT-DH", "observed",
        { protocol = proto, suite = suite, dh_bits = dh_bits, profile = prof }))
    end
  end

  -- Rank 54: non-null pre-TLS-1.3 record compression accepted.
  do
    local prof, r = find_matching_probe(results, "tls_compression", function(x)
      return x.protocol_version ~= "TLS 1.3"
        and x.protocol_code ~= 0x0304
        and type(x.compression_method) == "number"
        and x.compression_method > 0
    end)
    if r then
      local proto = wire_str(r.protocol_version, "TLS")
      local suite = wire_str(r.cipher_suite_name, "unknown")
      local comp = math.floor(r.compression_method)
      add(wire_finding("compression", "Non-null TLS record compression accepted", "medium",
        string.format("Completed %s negotiation accepted non-null compression method %d with cipher suite %s (profile %s).", proto, comp, suite, prof),
        { "https://www.rfc-editor.org/rfc/rfc9325.html", "https://www.tenable.com/plugins/nessus/62563" },
        "SCRIBE-TLS-NEGOTIATION-COMPRESSION", "observed",
        { protocol = proto, suite = suite, compression_method = comp, profile = prof }))
    end
  end

  -- Rank 56: export-grade cipher suite accepted.
  add(suite_class_finding(results, "tls_export", "is_export", "export-suite", "TLS export-grade cipher accepted", "high", "export-grade",
    { "https://www.rfc-editor.org/rfc/rfc9325.html", "https://www.tenable.com/plugins/nessus/26928" },
    "SCRIBE-TLS-NEGOTIATION-EXPORT-SUITE"))

  -- Rank 92: endpoint fails a minimum TLS 1.2 support policy. Requires explicit
  -- policy scope, legacy acceptance, and an explicit modern TLS alert (never a timeout).
  if check_tls12_min then
    local legacy_res = results["tls_legacy"]
    local modern_explicit_reject = modern_res ~= nil
      and modern_res.accepted == false
      and modern_res.alert_received == true
    local legacy_accepted = legacy_res ~= nil
      and legacy_res.accepted == true
      and (type(legacy_res.protocol_code) ~= "number" or legacy_res.protocol_code < 0x0303)
    if modern_explicit_reject and legacy_accepted then
      local proto = wire_str(legacy_res.protocol_version, "TLS")
      local suite = wire_str(legacy_res.cipher_suite_name, "unknown")
      local alert_level = type(modern_res.alert_level) == "number" and math.floor(modern_res.alert_level) or 0
      local alert_desc = type(modern_res.alert_description) == "number" and math.floor(modern_res.alert_description) or 0
      add(wire_finding("no-tls12plus", "Endpoint fails a minimum TLS 1.2 support policy", "medium",
        string.format("Policy %s (%s): legacy negotiation accepted %s (%s) while modern TLS 1.2/1.3 offer was explicitly rejected with TLS alert level=%d description=%d.",
          cfg.policy_id, cfg.vantage_class, proto, suite, alert_level, alert_desc),
        { RFC8996_URL },
        "SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS", "policy",
        {
          protocol = proto,
          suite = suite,
          policy_id = cfg.policy_id,
          vantage_class = cfg.vantage_class,
          policy_match = true,
          modern_alert_level = alert_level,
          modern_alert_description = alert_desc,
          profile = "tls_legacy",
        }))
    end
  end

  return findings
end

-- Runs the wire posture probes and returns
-- (observed_identity, assessment, reason, findings) for build_envelope.
local function assess_wire_posture(cfg, io_state, none_identity)
  local results = {}
  local probe_status = {}
  local attempted, completed, failed = 0, 0, 0

  local function counts()
    return {
      observation_complete = false,
      probes_attempted = attempted,
      probes_completed = completed,
      probes_failed = failed,
      probe_status = probe_status,
    }
  end

  local function sync_io()
    io_state.requests_attempted = io_state.requests_attempted + attempted
    io_state.requests_succeeded = io_state.requests_succeeded + completed
    io_state.requests_failed = io_state.requests_failed + failed
  end

  local function unavailable()
    -- The capability error happens before any dial; report it as one failed request.
    attempted = attempted + 1
    failed = failed + 1
    sync_io()
    return assessment_parts(
      none_identity,
      {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "The host runtime does not provide the tls.wire_probe capability.",
        observations = counts(),
      },
      {
        status = "unknown",
        code = "capability_unavailable",
        detail = "tls.wire_probe is not registered on this runtime; no wire posture probe was sent.",
      },
      {}
    )
  end

  local function run_profile(name)
    if probe_status[name] ~= nil then
      return results[name], nil, false
    end
    local res, err_tag, cap_unavail = wire_probe(name, cfg.sni)
    if cap_unavail then
      return nil, err_tag, true
    end
    attempted = attempted + 1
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
    return unavailable()
  end

  local tls_responsive = modern_res ~= nil and (modern_res.accepted == true or modern_res.alert_received == true)
  if not tls_responsive then
    -- Probe ssl2 once in case an SSLv2-only legacy listener rejects TLS ClientHellos.
    local ssl2_res, ssl2_err, ssl2_unavail = run_profile("ssl2")
    if ssl2_unavail then
      return unavailable()
    end
    local ssl2_responsive = ssl2_res ~= nil and (ssl2_res.accepted == true or ssl2_res.alert_received == true)
    if not ssl2_responsive then
      local code = "not_tls_service"
      if modern_err == "timeout" or ssl2_err == "timeout" then
        code = "probe_timeout"
      elseif modern_err == "non_tls_response" or ssl2_err == "non_tls_response" then
        code = "non_tls_response"
      elseif modern_err == "connection_error" and ssl2_err == "connection_error" then
        code = "connection_error"
      end
      sync_io()
      return assessment_parts(
        none_identity,
        {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Selected endpoint did not answer TLS or SSL 2.0 wire probes.",
          observations = counts(),
        },
        {
          status = "unknown",
          code = code,
          detail = "Neither the modern TLS nor the SSL 2.0 probe received a TLS/SSL response.",
        },
        {}
      )
    end
  end

  for _, profile in ipairs(WIRE_REMAINING_PROFILES) do
    local _, _, unavail = run_profile(profile)
    if unavail then
      return unavailable()
    end
  end

  local check_tls12_min = cfg.require_tls12_min and cfg.policy_id ~= nil
    and TLS12_MIN_VANTAGE_CLASSES[cfg.vantage_class] == true
  local policy_scope_missing = cfg.require_tls12_min and not check_tls12_min
  if check_tls12_min then
    local _, _, unavail = run_profile("tls_legacy")
    if unavail then
      return unavailable()
    end
  end
  sync_io()

  local findings = wire_findings(cfg, results, modern_res, check_tls12_min)

  -- Rank 55 (CVE-2009-3555) is evidence-limited: record renegotiation_info_present
  -- strictly as diagnostic telemetry and never emit a CVE-2009-3555 finding.
  local reneg_info = nil
  for _, name in ipairs(WIRE_PROFILE_ORDER) do
    if name ~= "ssl2" then
      local r = results[name]
      if r and r.accepted == true and type(r.renegotiation_info_present) == "boolean" then
        reneg_info = r.renegotiation_info_present
        break
      end
    end
  end

  local observations = counts()
  observations.observation_complete = failed == 0 and not policy_scope_missing
  observations.finding_count = #findings
  if modern_res and modern_res.accepted == true then
    observations.modern_protocol = wire_str(modern_res.protocol_version, "")
    observations.modern_suite = wire_str(modern_res.cipher_suite_name, "")
  end
  if reneg_info ~= nil then
    observations.renegotiation_info_present = reneg_info
  end
  local dhe = results["tls_dhe"]
  if dhe and dhe.accepted == true and type(dhe.dhe_modulus_bits) == "number" and dhe.dhe_modulus_bits > 0 then
    observations.dhe_modulus_bits = math.floor(dhe.dhe_modulus_bits)
  end
  if check_tls12_min then
    observations.policy_tls12_checked = true
    observations.policy_id = cfg.policy_id
    observations.vantage_class = cfg.vantage_class
  elseif policy_scope_missing then
    observations.policy_tls12_checked = false
    observations.policy_scope_missing = true
  end

  local observed_identity = {
    service = "tls",
    confidence = "high",
    signals = { "tls_wire_probe_response" },
    basis = "Received TLS/SSL wire responses on the selected endpoint.",
  }

  if #findings > 0 then
    return assessment_parts(
      observed_identity,
      {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = "Selected endpoint accepted " .. #findings .. " legacy or weak TLS/SSL configuration(s) in completed wire negotiations.",
        observations = observations,
      },
      {
        status = "none",
        code = "assessed",
        detail = "Completed wire negotiations accepted legacy protocol versions or weak cipher classes.",
      },
      findings
    )
  end

  if failed > 0 then
    return assessment_parts(
      observed_identity,
      {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "One or more wire posture probes did not complete.",
        observations = observations,
      },
      {
        status = "unknown",
        code = "incomplete_observation",
        detail = "Some wire posture probes failed, so a clean result cannot be claimed.",
      },
      {}
    )
  end

  if policy_scope_missing then
    return assessment_parts(
      observed_identity,
      {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "require_tls12_min needs policy_id and vantage_class before the minimum TLS 1.2 policy can be evaluated.",
        observations = observations,
      },
      {
        status = "unknown",
        code = "missing_policy_scope",
        detail = "Provide policy_id and vantage_class with require_tls12_min.",
      },
      {}
    )
  end

  return assessment_parts(
    observed_identity,
    {
      verdict = "not_vulnerable",
      outcome = "not_matched",
      confidence = "high",
      summary = "All wire posture probes completed and none accepted a legacy protocol or weak cipher class.",
      observations = observations,
    },
    {
      status = "none",
      code = "not_matched",
      detail = "No probed legacy protocol or weak cipher class was accepted.",
    },
    {}
  )
end

-- Negotiation phase of check = "all" on a target inventory does not flag as TLS:
-- skipped before any dial, exactly as check = "negotiation" is ineligible there.
local function skipped_negotiation(cfg, none_identity)
  return assessment_parts(
    none_identity,
    {
      verdict = "unknown",
      outcome = "unavailable",
      confidence = "none",
      summary = "Negotiation check skipped: the selected endpoint is not flagged as TLS by inventory.",
      observations = {
        observation_complete = false,
        negotiation_skipped = true,
        policy_id = cfg.policy_id,
        vantage_class = cfg.vantage_class,
        min_tls_version = cfg.min_tls_version,
      },
    },
    {
      status = "unknown",
      code = "tls_required",
      detail = "The negotiation check runs only on endpoints flagged as TLS; wire posture results are under observations.wire_posture.",
    },
    {}
  )
end

-- Runs the wire posture check then the negotiation check (check = "all"). Both
-- share the negotiation policy precondition, checked before any dial. Wire probes
-- run first so a runtime without tls.wire_probe stops the check before any dial.
-- The negotiation phase keeps the negotiation check's target.tls requirement.
local function assess_all(cfg, io_state, none_identity, target)
  if cfg.policy_id == nil or cfg.vantage_class == nil or cfg.min_tls_version == nil then
    return assess_negotiation(cfg, io_state, none_identity)
  end
  local wire_identity, wire_assessment, wire_reason, wire_findings_list = assess_wire_posture(cfg, io_state, none_identity)
  if wire_reason.code == "capability_unavailable" then
    -- check = "all" needs both capabilities; stop before the negotiation dial.
    return wire_identity, wire_assessment, wire_reason, wire_findings_list
  end
  local neg_identity, neg_assessment, neg_reason, neg_findings
  if target.tls == true then
    neg_identity, neg_assessment, neg_reason, neg_findings = assess_negotiation(cfg, io_state, none_identity)
  else
    neg_identity, neg_assessment, neg_reason, neg_findings = skipped_negotiation(cfg, none_identity)
  end

  local findings = {}
  for _, f in ipairs(neg_findings) do
    findings[#findings + 1] = f
  end
  for _, f in ipairs(wire_findings_list) do
    findings[#findings + 1] = f
  end

  local observations = neg_assessment.observations
  local wire_obs = wire_assessment.observations
  wire_obs.verdict = wire_assessment.verdict
  wire_obs.outcome = wire_assessment.outcome
  wire_obs.reason_code = wire_reason.code
  observations.wire_posture = wire_obs

  local identity = neg_identity
  if identity.service == "" then
    identity = wire_identity
  end

  if #findings > 0 then
    return assessment_parts(
      identity,
      {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = "Selected endpoint negotiated " .. #findings .. " legacy or weak TLS/SSL configuration(s).",
        observations = observations,
      },
      {
        status = "none",
        code = "assessed",
        detail = "Completed negotiations observed deprecated protocol versions or weak cipher classes.",
      },
      findings
    )
  end

  -- Without findings the negotiation check never proves a clean result, so the
  -- combined verdict stays unknown with the negotiation reason.
  return assessment_parts(
    identity,
    {
      verdict = "unknown",
      outcome = neg_assessment.outcome,
      confidence = neg_assessment.confidence,
      summary = neg_assessment.summary,
      observations = observations,
    },
    neg_reason,
    {}
  )
end

local ASSESSORS = {
  negotiation = assess_negotiation,
  wire_posture = assess_wire_posture,
  all = assess_all,
}

return {
  api_version = 1,

  rule = function(target, args)
    local cfg = validate_args(args)
    local ok = evaluate_eligibility(target, cfg)
    return ok
  end,

  action = function(target, args)
    local cfg = validate_args(args)
    local io_state = {
      requests_attempted = 0,
      requests_succeeded = 0,
      requests_failed = 0,
    }
    local none_identity = {
      service = "",
      confidence = "none",
      signals = {},
      basis = "No TLS negotiation completed.",
    }

    local ok_elig, elig_code = evaluate_eligibility(target, cfg)
    if not ok_elig then
      return build_envelope(
        target,
        cfg,
        io_state,
        none_identity,
        {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = "Target did not satisfy explicit TLS endpoint eligibility (" .. elig_code .. ").",
          observations = { observation_complete = false },
        },
        {
          status = "unknown",
          code = elig_code,
          detail = "Target did not satisfy explicit TLS endpoint eligibility.",
        },
        {}
      )
    end

    -- Require an explicit endpoint selection (no endpoint sweep).
    if cfg.endpoint_ip == nil or cfg.endpoint_port == nil then
      return build_envelope(
        target,
        cfg,
        io_state,
        none_identity,
        {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Explicit TLS endpoint selection (endpoint_ip and endpoint_port) is required before dialing.",
          observations = { observation_complete = false },
        },
        {
          status = "unknown",
          code = "missing_endpoint_selection",
          detail = "Provide endpoint_ip and endpoint_port to select a single TLS endpoint without sweeping.",
        },
        {}
      )
    end

    return build_envelope(target, cfg, io_state, ASSESSORS[selected_check(cfg)](cfg, io_state, none_identity, target))
  end,
}
