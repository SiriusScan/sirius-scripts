-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Native Sirius Scribe module for single-handshake TLS protocol negotiation observation.
--
-- Scope (initial catalog slice):
--   SCRIBE-TLS-NEGOTIATION-TLS10  (observed: server selected TLS 1.0 in a completed negotiation)
--   SCRIBE-TLS-NEGOTIATION-TLS11  (observed: server selected TLS 1.1 in a completed negotiation)
--
-- Runs ONLY on an explicitly selected TLS TCP endpoint (target.tls == true matching
-- endpoint_ip and endpoint_port) when an applicable operator minimum-version policy
-- (policy_id, vantage_class, min_tls_version) is configured.
--
-- Performs at most ONE ordinary standard-library TLS handshake via tls.negotiation
-- advertising TLS 1.0 through TLS 1.3 with standard-library default cipher suites
-- (no fallback enumeration, no exploit probes, no SSLv2/SSLv3, no renegotiation
-- testing, no forced weak suites, no endpoint sweep, no credentials).
--
-- Records only the protocol actually selected by the peer: a modern negotiation
-- (TLS 1.2 or TLS 1.3) records the observed protocol and yields verdict "unknown"
-- with zero findings because a single modern handshake does not prove older TLS
-- versions are disabled. Target facts, inventory, and caller-supplied evidence
-- never establish a positive or clean result.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MODULE_ID = "tls-negotiation"
local MODULE_NAME = "TLS Protocol Negotiation Observer"
local MAX_REQUESTS = 1
local RFC8996_URL = "https://www.rfc-editor.org/rfc/rfc8996.html"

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
  return {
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
    return false, "tls_required"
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
        max_requests = MAX_REQUESTS,
      },
    },
    findings = findings or {},
  }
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

    -- Require an applicable operator minimum-version policy.
    if cfg.policy_id == nil or cfg.vantage_class == nil or cfg.min_tls_version == nil then
      return build_envelope(
        target,
        cfg,
        io_state,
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
    io_state.requests_attempted = 1
    local ok_call, raw_resp
    if cfg.sni ~= nil then
      ok_call, raw_resp = pcall(sirius.call, "tls.negotiation", { sni = cfg.sni })
    else
      ok_call, raw_resp = pcall(sirius.call, "tls.negotiation")
    end
    if not ok_call or type(raw_resp) ~= "table" then
      io_state.requests_failed = 1
      local msg = (not ok_call and raw_resp ~= nil) and tostring(raw_resp) or "no TLS negotiation response received"
      local err_code = classify_call_error(msg)
      return build_envelope(
        target,
        cfg,
        io_state,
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

    io_state.requests_succeeded = 1
    local neg = parse_negotiation_response(raw_resp)
    if not neg then
      return build_envelope(
        target,
        cfg,
        io_state,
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
      return build_envelope(
        target,
        cfg,
        io_state,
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
    return build_envelope(
      target,
      cfg,
      io_state,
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
  end,
}
