-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Native Sirius module for xmpp-stream-policy:
--   - SCRIBE-XMPP-STREAM-POLICY-NO-TLS (policy)
--   - SCRIBE-XMPP-STREAM-POLICY-PLAIN  (prerequisite)
--
-- Acquires live pre-authentication RFC 6120 <stream:features> from the single
-- selected TCP endpoint via the bounded Go "xmpp.features" capability.
-- Never sends credentials, authenticates, follows external identifiers,
-- consults inventory, or evaluates caller-supplied feature data.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MODULE_ID = "xmpp-stream-policy"
local MODULE_NAME = "XMPP Stream Policy"
local RFC6120_URL = "https://www.rfc-editor.org/rfc/rfc6120.html"

local ALLOWED_ARGS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  require_starttls = true,
  policy_id = true,
  vantage_class = true,
  stream_role = true,
  xmpp_domain = true,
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

local VALID_STREAM_ROLES = {
  c2s = true,
  s2s = true,
}

local XMPP_SERVICES = {
  xmpp = true,
  ["xmpp-client"] = true,
  ["xmpps-client"] = true,
  ["xmpp-server"] = true,
  ["xmpps-server"] = true,
  jabber = true,
  ["jabber-client"] = true,
  ["jabber-server"] = true,
}

local SERVICE_ROLE_MAP = {
  ["xmpp-client"] = "c2s",
  ["xmpps-client"] = "c2s",
  ["jabber-client"] = "c2s",
  ["xmpp-server"] = "s2s",
  ["xmpps-server"] = "s2s",
  ["jabber-server"] = "s2s",
}

local PORT_ROLE_MAP = {
  [5222] = "c2s",
  [5223] = "c2s",
  [5269] = "s2s",
  [5270] = "s2s",
}

local XMPP_PRODUCTS = {
  ejabberd = true,
  prosody = true,
  openfire = true,
  tigase = true,
  mongooseim = true,
  metronome = true,
  jabberd = true,
  jabberd2 = true,
  ["isode m-link"] = true,
  ["m-link"] = true,
}

local MAX_MECHANISMS = 24
local MAX_STRING_BYTES = 256

local function is_integer(v)
  return type(v) == "number" and math.type(v) == "integer"
end

local function is_finite_number(v)
  return type(v) == "number" and v == v and v ~= math.huge and v ~= -math.huge
end

local function trim(s)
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
  if host:find("[/%?#@\\%[%]%%<>'\"&]") then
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

local function is_valid_mechanism(m)
  if type(m) ~= "string" or #m < 1 or #m > 64 then
    return false
  end
  return m:match("^[A-Za-z0-9_%-]+$") ~= nil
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
  if args.require_starttls ~= nil and type(args.require_starttls) ~= "boolean" then
    error("invalid args: require_starttls must be a boolean")
  end
  if args.policy_id ~= nil and not is_valid_identifier(args.policy_id, 253) then
    error("invalid args: policy_id must be a valid identifier")
  end
  if args.vantage_class ~= nil and (type(args.vantage_class) ~= "string" or not VALID_VANTAGES[args.vantage_class]) then
    error("invalid args: vantage_class must be 'internal', 'external', or 'loopback'")
  end
  if args.stream_role ~= nil and (type(args.stream_role) ~= "string" or not VALID_STREAM_ROLES[args.stream_role]) then
    error("invalid args: stream_role must be 'c2s' or 's2s'")
  end
  if args.xmpp_domain ~= nil and not is_valid_host(args.xmpp_domain) then
    error("invalid args: xmpp_domain must be a valid hostname or IP without XML metacharacters")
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
    return { allow = false, mode = mode, code = "invalid_port", detail = "XMPP observation requires an explicit TCP port in 1..65535." }
  end
  local proto = type(target.protocol) == "string" and trim(target.protocol):lower() or ""
  if proto ~= "tcp" then
    return { allow = false, mode = mode, code = "protocol_mismatch", detail = "Endpoint protocol '" .. proto .. "' does not match module transport 'tcp'." }
  end

  local cutoff = args and args.skip_conflicting_product_at
  if cutoff ~= nil then
    local product = type(target.product) == "string" and trim(target.product):lower() or ""
    if (target.confidence or 0) >= cutoff and product ~= "" and product ~= "unknown" and not XMPP_PRODUCTS[product] then
      return { allow = false, mode = mode, code = "conflicting_product", detail = "Supplied product conflicts with XMPP at the configured identity confidence." }
    end
  end

  if mode == "identity-filtered" then
    local service = type(target.service) == "string" and trim(target.service):lower() or ""
    local product = type(target.product) == "string" and trim(target.product):lower() or ""
    local known_service = service ~= "" and service ~= "unknown"
    local known_product = product ~= "" and product ~= "unknown"
    local service_matched = known_service and XMPP_SERVICES[service] == true
    local product_matched = known_product and XMPP_PRODUCTS[product] == true
    if known_service and not service_matched then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Supplied service does not match XMPP." }
    end
    if known_product and not product_matched then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Supplied product does not match XMPP." }
    end
    if not service_matched and not product_matched then
      return { allow = false, mode = mode, code = "identity_missing", detail = "Identity-filtered dispatch requires matching XMPP service or product facts." }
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

local function resolve_stream_role(target, args)
  if args.stream_role ~= nil then
    return args.stream_role, "policy_arg", nil
  end
  local service = type(target.service) == "string" and trim(target.service):lower() or ""
  local service_role = SERVICE_ROLE_MAP[service]
  local port_role = PORT_ROLE_MAP[target.port]
  if service_role and port_role and service_role ~= port_role then
    return nil, "contradictory", "Supplied service '" .. service .. "' and port " .. tostring(target.port) .. " imply conflicting XMPP stream roles."
  end
  if service_role then
    return service_role, "target_service", nil
  end
  if port_role then
    return port_role, "target_port", nil
  end
  return "c2s", "default_c2s", nil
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
    conditions = { no_tls = "unknown", plain = "unknown" },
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
      requests_attempted = 0,
      requests_succeeded = 0,
      requests_failed = 0,
      bytes_received = 0,
      max_requests = 1,
    }

    local requested_role, role_source, role_err = resolve_stream_role(target, args)
    if not requested_role then
      return inconclusive(target, mode, io_state, "contradictory_stream_role_hints", role_err, "inconclusive", {
        role_source = role_source,
      })
    end

    local domain = args.xmpp_domain or target.host
    io_state.requests_attempted = 1
    local call_ok, obs = pcall(sirius.call, "xmpp.features", {
      stream_role = requested_role,
      domain = domain,
    })
    if not call_ok then
      io_state.requests_failed = 1
      return inconclusive(
        target,
        mode,
        io_state,
        "transport_error",
        "Failed to acquire XMPP stream features: " .. sanitize_text(obs, 160),
        "unavailable",
        { requested_stream_role = requested_role, role_source = role_source }
      )
    end

    if type(obs) ~= "table"
        or type(obs.encrypted) ~= "boolean"
        or type(obs.protocol_valid) ~= "boolean"
        or type(obs.features_complete) ~= "boolean"
        or type(obs.truncated) ~= "boolean"
        or type(obs.contradictory) ~= "boolean"
        or type(obs.starttls_offered) ~= "boolean" then
      io_state.requests_failed = 1
      return inconclusive(target, mode, io_state, "invalid_capability_response", "xmpp.features returned an incomplete capability structure.", "inconclusive")
    end

    io_state.requests_succeeded = 1
    if is_integer(obs.bytes_read) and obs.bytes_read >= 0 then
      io_state.bytes_received = obs.bytes_read
    end

    local expected_encrypted = target.tls == true
    if obs.encrypted ~= expected_encrypted then
      return inconclusive(target, mode, io_state, "transport_state_mismatch", "Observed transport encryption state contradicted the selected target transport.", "inconclusive", {
        encrypted = obs.encrypted,
      })
    end

    if obs.truncated then
      local code = (type(obs.error_code) == "string" and obs.error_code ~= "") and obs.error_code or "response_truncated"
      return inconclusive(target, mode, io_state, code, "XMPP stream response exceeded bounded parsing limits before completion.", "inconclusive", {
        encrypted = obs.encrypted,
        truncated = true,
      })
    end

    if type(obs.stream_error) == "string" and obs.stream_error ~= "" then
      return inconclusive(target, mode, io_state, "xmpp_stream_error", "XMPP server returned a stream error before advertising features.", "inconclusive", {
        encrypted = obs.encrypted,
        stream_error = sanitize_text(obs.stream_error, 64),
      })
    end

    if not obs.protocol_valid then
      local code = (type(obs.error_code) == "string" and obs.error_code ~= "") and obs.error_code or "not_xmpp_stream"
      return inconclusive(target, mode, io_state, code, "Endpoint did not return a valid RFC 6120 XMPP stream header.", "inconclusive", {
        encrypted = obs.encrypted,
      })
    end

    if not obs.features_complete then
      local code = (type(obs.error_code) == "string" and obs.error_code ~= "") and obs.error_code or "incomplete_features"
      return inconclusive(target, mode, io_state, code, "XMPP stream did not complete its pre-authentication features element.", "inconclusive", {
        encrypted = obs.encrypted,
      })
    end

    if obs.contradictory then
      return inconclusive(target, mode, io_state, "contradictory_features", "XMPP stream advertised contradictory or malformed STARTTLS or SASL feature elements.", "inconclusive", {
        encrypted = obs.encrypted,
      })
    end

    local live_role = type(obs.stream_role) == "string" and obs.stream_role or ""
    if not VALID_STREAM_ROLES[live_role] then
      return inconclusive(target, mode, io_state, "stream_role_unconfirmed", "XMPP server stream header omitted an attributable jabber:client or jabber:server content namespace.", "inconclusive", {
        encrypted = obs.encrypted,
        requested_stream_role = requested_role,
      })
    end

    if live_role ~= requested_role then
      return inconclusive(target, mode, io_state, "stream_role_mismatch", "XMPP server stream role '" .. live_role .. "' contradicted requested role '" .. requested_role .. "'.", "inconclusive", {
        encrypted = obs.encrypted,
        requested_stream_role = requested_role,
        stream_role = live_role,
      })
    end

    local stream_version = type(obs.stream_version) == "string" and obs.stream_version or ""
    if stream_version:match("^0%.") then
      return inconclusive(target, mode, io_state, "unsupported_stream_version", "Pre-1.0 XMPP stream version does not define RFC 6120 stream features.", "inconclusive", {
        encrypted = obs.encrypted,
        stream_role = live_role,
        stream_version = sanitize_text(stream_version, 32),
      })
    end

    local mechanisms = {}
    local seen_mech = {}
    local plain_offered = false
    if type(obs.sasl_mechanisms) == "table" then
      for i = 1, #obs.sasl_mechanisms do
        local m = obs.sasl_mechanisms[i]
        if not is_valid_mechanism(m) then
          return inconclusive(target, mode, io_state, "contradictory_features", "XMPP stream advertised a malformed SASL mechanism identifier.", "inconclusive", {
            encrypted = obs.encrypted,
            stream_role = live_role,
          })
        end
        if not seen_mech[m] then
          if #mechanisms >= MAX_MECHANISMS then
            return inconclusive(target, mode, io_state, "mechanisms_limit_exceeded", "XMPP stream advertised more SASL mechanisms than the module output budget allows.", "inconclusive", {
              encrypted = obs.encrypted,
              stream_role = live_role,
              truncated = true,
            })
          end
          seen_mech[m] = true
          mechanisms[#mechanisms + 1] = m
          if m == "PLAIN" then
            plain_offered = true
          end
        end
      end
    end

    local policy_active = args.require_starttls == true and args.policy_id ~= nil and args.vantage_class ~= nil
    local conditions = { no_tls = "unknown", plain = "not_matched" }
    local findings = {}

    if obs.encrypted then
      conditions.no_tls = "not_applicable_direct_tls"
      conditions.plain = "not_matched"
    else
      if policy_active then
        if obs.starttls_offered then
          conditions.no_tls = "not_matched"
        else
          conditions.no_tls = "matched"
          local no_tls_meta = {
            schema_version = 1,
            evidence_class = "policy",
            stream_role = live_role,
            encrypted = false,
            starttls_offered = false,
            sasl_mechanism_count = #mechanisms,
            policy_id = args.policy_id,
            vantage_class = args.vantage_class,
            policy_match = true,
            observation_complete = true,
          }
          if #mechanisms > 0 then
            no_tls_meta.sasl_mechanisms = mechanisms
          end
          findings[#findings + 1] = {
            id = "no-tls",
            title = "XMPP stream omits required STARTTLS",
            severity = "medium",
            evidence = "Complete unauthenticated XMPP " .. live_role .. " stream features omitted STARTTLS on an unencrypted TCP listener under policy " .. args.policy_id .. ".",
            references = { RFC6120_URL },
            metadata = no_tls_meta,
          }
        end
      else
        conditions.no_tls = "unknown"
      end

      if plain_offered then
        conditions.plain = "matched"
        findings[#findings + 1] = {
          id = "plain",
          title = "XMPP offers SASL PLAIN over an unencrypted stream",
          severity = "medium",
          evidence = "Complete unauthenticated XMPP " .. live_role .. " stream features advertised SASL PLAIN over an unencrypted TCP connection.",
          references = { RFC6120_URL },
          metadata = {
            schema_version = 1,
            evidence_class = "prerequisite",
            stream_role = live_role,
            encrypted = false,
            starttls_offered = obs.starttls_offered,
            sasl_mechanisms = mechanisms,
            sasl_mechanism_count = #mechanisms,
            prerequisite_met = true,
            impact_demonstrated = false,
            observation_complete = true,
          },
        }
      end
    end

    local observed_service
    if live_role == "c2s" then
      observed_service = obs.encrypted and "xmpps-client" or "xmpp-client"
    else
      observed_service = obs.encrypted and "xmpps-server" or "xmpp-server"
    end

    local signals = { "xmpp_stream_header", "xmpp_stream_features" }
    if obs.encrypted then
      signals[#signals + 1] = "direct_tls"
    elseif obs.starttls_offered then
      signals[#signals + 1] = obs.starttls_required and "starttls_required" or "starttls_offered"
    end
    if plain_offered then
      signals[#signals + 1] = "sasl_plain_advertised"
    end

    local observations = {
      stream_role = live_role,
      role_source = role_source,
      encrypted = obs.encrypted,
      starttls_offered = obs.starttls_offered,
      starttls_required = obs.starttls_required == true,
      sasl_mechanisms_present = obs.sasl_mechanisms_present == true,
      sasl_mechanism_count = #mechanisms,
      observation_complete = true,
      policy_evaluated = policy_active,
      conditions = conditions,
    }
    if #mechanisms > 0 then
      observations.sasl_mechanisms = mechanisms
    end
    if stream_version ~= "" then
      observations.stream_version = sanitize_text(stream_version, 32)
    end
    if policy_active then
      observations.policy_id = args.policy_id
      observations.vantage_class = args.vantage_class
    end

    local outcome = #findings > 0 and "matched" or "not_matched"
    -- TCP-only match metadata cannot establish the engine's product identity
    -- required for a clean verdict. Preserve live evidence on a non-match.
    local verdict = "unknown"
    if conditions.no_tls == "matched" then
      verdict = "vulnerable"
    end
    local reason_code = #findings > 0 and "policy_or_prerequisite_matched" or (obs.encrypted and "direct_tls_excluded" or "stream_policy_not_matched")
    if #findings == 0 and not obs.encrypted and not policy_active then
      reason_code = args.require_starttls == true and "missing_policy_scope" or "policy_not_configured"
      if args.require_starttls == true then
        outcome = "inconclusive"
      end
    end
    local summary
    if #findings > 0 then
      summary = "Matched " .. tostring(#findings) .. " XMPP stream policy condition(s) on live " .. live_role .. " stream."
    elseif obs.encrypted then
      summary = "Observed complete direct-TLS XMPP " .. live_role .. " stream features; plaintext stream policy conditions do not apply."
    else
      summary = "Observed complete XMPP " .. live_role .. " stream features with no matched stream policy findings."
    end

    return build_envelope(
      target,
      mode,
      {
        service = observed_service,
        confidence = "high",
        signals = signals,
        basis = "Observed RFC 6120 stream header (" .. live_role .. ") and complete pre-authentication stream features.",
      },
      {
        verdict = verdict,
        outcome = outcome,
        confidence = "high",
        summary = summary,
        observations = observations,
      },
      {
        status = verdict == "unknown" and "unknown" or "none",
        code = reason_code,
        detail = summary,
      },
      io_state,
      findings
    )
  end,
}
