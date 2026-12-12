-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Native Sirius Scribe module for mail transport capability assessment.
--
-- Evaluates six catalog conditions on the selected TCP listener from its own
-- current greeting and affirmative, complete capability reply via ordinary
-- SMTP EHLO, IMAP CAPABILITY, or POP3 CAPA without authentication or sending mail:
--   SCRIBE-MAIL-CAPABILITIES-SMTP-CLEAR-AUTH
--   SCRIBE-MAIL-CAPABILITIES-POP-CLEAR-AUTH
--   SCRIBE-MAIL-CAPABILITIES-IMAP-CLEAR-AUTH
--   SCRIBE-MAIL-CAPABILITIES-SMTP-NO-STARTTLS
--   SCRIBE-MAIL-CAPABILITIES-IMAP-NO-STARTTLS
--   SCRIBE-MAIL-CAPABILITIES-POP-NO-STLS
--
-- Target facts, inventory, versions, products, and arguments never establish a
-- positive or clean verdict. Missing or partial capability replies, transport
-- failures, or unknown service role/policy scope yield unknown where applicable.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MODULE_ID = "mail-capabilities"
local MODULE_NAME = "Mail Transport Capabilities Observer"
local MAX_REQUESTS = 1

local VALID_DISPATCH_MODES = {
  disabled = true,
  permissive = true,
  ["identity-filtered"] = true,
}

local VALID_VANTAGE_CLASSES = {
  external = true,
  internal = true,
  dmz = true,
  partner = true,
  loopback = true,
}

local VALID_SERVICE_ROLES = {
  submission = true,
  relay = true,
  mx = true,
  imap = true,
  pop3 = true,
  unknown = true,
}

local ALLOWED_ARG_KEYS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  require_starttls = true,
  policy_id = true,
  vantage_class = true,
  service_role = true,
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
  smtp = true,
  smtps = true,
  submission = true,
  submissions = true,
  esmtp = true,
  ["ssl/smtp"] = true,
  imap = true,
  imaps = true,
  imap2 = true,
  imap4 = true,
  ["ssl/imap"] = true,
  pop3 = true,
  pop3s = true,
  ["pop-3"] = true,
  ["ssl/pop3"] = true,
}

local IDENTITY_PRODUCTS = {
  postfix = true,
  sendmail = true,
  exim = true,
  ["microsoft exchange"] = true,
  dovecot = true,
  cyrus = true,
  courier = true,
  opensmtpd = true,
  haraka = true,
  stalwart = true,
  zimbra = true,
  qmail = true,
}

local ALLOWED_PASSWORD_MECHS = {
  LOGIN = true,
  PLAIN = true,
  USER = true,
}

local IMPLICIT_TLS_SERVICE = {
  smtp = "smtps",
  imap = "imaps",
  pop3 = "pop3s",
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

local function is_valid_host(host)
  if type(host) ~= "string" then
    return false
  end
  local trimmed = trim(host)
  if trimmed == "" or trimmed ~= host then
    return false
  end
  if host:find("[/%?#@\\%[%]%%]") then
    return false
  end
  for i = 1, #host do
    local b = host:byte(i)
    if b <= 32 or b == 127 then
      return false
    end
  end
  return true
end

local function is_valid_optional_ip(ip)
  if ip == nil or ip == "" then
    return true
  end
  if type(ip) ~= "string" then
    return false
  end
  for i = 1, #ip do
    local b = ip:byte(i)
    if b <= 32 or b == 127 then
      return false
    end
  end
  return true
end

local function is_valid_identifier(value)
  if type(value) ~= "string" or #value < 1 or #value > 64 then
    return false
  end
  return value:match("^[A-Za-z0-9][A-Za-z0-9%._%-]*$") ~= nil
end

local function validate_args(args)
  if args == nil then
    return {}
  end
  if type(args) ~= "table" then
    error("script args must be a table")
  end
  for k, _ in pairs(args) do
    if type(k) ~= "string" or not ALLOWED_ARG_KEYS[k] then
      error("unsupported argument '" .. tostring(k) .. "': observed facts and unknown keys are not accepted")
    end
  end

  local mode = "permissive"
  if args.dispatch_mode ~= nil then
    if type(args.dispatch_mode) ~= "string" or not VALID_DISPATCH_MODES[args.dispatch_mode] then
      error("unsupported dispatch_mode: " .. tostring(args.dispatch_mode))
    end
    mode = args.dispatch_mode
  end

  local cutoff = args.skip_conflicting_product_at
  if cutoff ~= nil then
    if not is_finite_number(cutoff) or cutoff <= 0 or cutoff > 1 then
      error("skip_conflicting_product_at must be a number in (0, 1]")
    end
  end

  local require_starttls = false
  if args.require_starttls ~= nil then
    if type(args.require_starttls) ~= "boolean" then
      error("require_starttls must be a boolean")
    end
    require_starttls = args.require_starttls
  end

  local policy_id = nil
  if args.policy_id ~= nil then
    if not is_valid_identifier(args.policy_id) then
      error("policy_id must be an identifier of 1..64 characters")
    end
    policy_id = args.policy_id
  end

  local vantage_class = nil
  if args.vantage_class ~= nil then
    if type(args.vantage_class) ~= "string" or not VALID_VANTAGE_CLASSES[args.vantage_class] then
      error("unsupported vantage_class: " .. tostring(args.vantage_class))
    end
    vantage_class = args.vantage_class
  end

  local service_role = nil
  if args.service_role ~= nil then
    if type(args.service_role) ~= "string" or not VALID_SERVICE_ROLES[args.service_role] then
      error("unsupported service_role: " .. tostring(args.service_role))
    end
    service_role = args.service_role
  end

  return {
    dispatch_mode = mode,
    skip_conflicting_product_at = cutoff,
    require_starttls = require_starttls,
    policy_id = policy_id,
    vantage_class = vantage_class,
    service_role = service_role,
  }
end

local function evaluate_dispatch(target, parsed_args)
  local mode = parsed_args.dispatch_mode
  if mode == "disabled" then
    return { allow = false, mode = mode, code = "dispatch_disabled", detail = "Module dispatch mode is disabled." }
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
    return { allow = false, mode = mode, code = "invalid_port", detail = "Mail observation requires an explicit TCP port in 1..65535." }
  end

  local proto = type(target.protocol) == "string" and trim(target.protocol):lower() or ""
  if proto == "" then
    return { allow = false, mode = mode, code = "protocol_missing", detail = "Endpoint transport protocol is missing." }
  end
  if proto ~= "tcp" then
    return { allow = false, mode = mode, code = "protocol_mismatch", detail = "Mail capabilities requires TCP transport." }
  end

  local cutoff = parsed_args.skip_conflicting_product_at
  if cutoff ~= nil then
    local product = type(target.product) == "string" and trim(target.product):lower() or ""
    if (target.confidence or 0) >= cutoff and product ~= "" and product ~= "unknown" and not IDENTITY_PRODUCTS[product] then
      return {
        allow = false,
        mode = mode,
        code = "conflicting_product",
        detail = "Supplied product conflicts with mail services at configured confidence.",
      }
    end
  end

  if mode == "identity-filtered" then
    local service = type(target.service) == "string" and trim(target.service):lower() or ""
    local product = type(target.product) == "string" and trim(target.product):lower() or ""
    local known_service = service ~= "" and service ~= "unknown"
    local known_product = product ~= "" and product ~= "unknown"
    local service_matched = known_service and IDENTITY_SERVICES[service] == true
    local product_matched = known_product and IDENTITY_PRODUCTS[product] == true

    if known_service and not service_matched then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Supplied service does not match mail identity hints." }
    end
    if known_product and not product_matched then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Supplied product does not match mail identity hints." }
    end
    if not service_matched and not product_matched then
      return { allow = false, mode = mode, code = "identity_missing", detail = "Identity-filtered dispatch requires matching mail service or product hints." }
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
  if is_finite_number(target.confidence) and target.confidence > 0 then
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

local function normalize_password_mechanisms(raw, protocol)
  local seen = {}
  local list = {}
  if type(raw) ~= "table" then
    return list
  end
  for i = 1, math.min(#raw, 16) do
    local item = raw[i]
    if type(item) == "string" then
      local upper = trim(item):upper()
      local permitted = false
      if protocol == "smtp" then
        permitted = (upper == "LOGIN" or upper == "PLAIN")
      elseif protocol == "pop3" then
        permitted = (upper == "USER" or upper == "PLAIN" or upper == "LOGIN")
      elseif protocol == "imap" then
        permitted = (upper == "PLAIN")
      end
      if permitted and ALLOWED_PASSWORD_MECHS[upper] and not seen[upper] then
        seen[upper] = true
        list[#list + 1] = upper
      end
    end
  end
  table.sort(list)
  return list
end

local function has_string(list, target)
  for i = 1, #list do
    if list[i] == target then
      return true
    end
  end
  return false
end

local function classify_call_error(err_msg, target_tls)
  local lower = tostring(err_msg or ""):lower()
  if lower:find("not registered", 1, true)
    or lower:find("unregistered", 1, true)
    or lower:find("not granted", 1, true)
    or lower:find("capability denied", 1, true) then
    return "capability_unavailable"
  end
  if target_tls and (
    lower:find("tls", 1, true)
    or lower:find("certificate", 1, true)
    or lower:find("handshake", 1, true)
    or lower:find("x509", 1, true)
    or lower:find("record", 1, true)
  ) then
    return "tls_handshake_failed"
  end
  if lower:find("timeout", 1, true) or lower:find("deadline", 1, true) then
    return "timeout"
  end
  return "transport_error"
end

local function build_envelope(target, mode, observed_identity, assessment, reason, io_stats, findings)
  local output = {
    verdict = assessment.verdict,
    data = {
      schema_version = 1,
      module = {
        id = MODULE_ID,
        name = MODULE_NAME,
        transport = "tcp",
        dispatch_mode = mode,
      },
      identity = {
        supplied = build_supplied_identity(target),
        observed = observed_identity,
      },
      assessment = assessment,
      reason = reason,
      io = io_stats,
    },
  }
  if findings and #findings > 0 then
    output.findings = findings
  end
  return output
end

local function copy_finding_base(protocol, encrypted, upgrade_offered, pw_mechs, observed_at_unix, evidence_class)
  local meta = {
    schema_version = 1,
    evidence_class = evidence_class,
    protocol = protocol,
    encrypted = encrypted,
    capabilities_complete = true,
    upgrade_offered = upgrade_offered,
    password_mechanism_count = #pw_mechs,
  }
  if #pw_mechs > 0 then
    local mechs = {}
    for i = 1, #pw_mechs do
      mechs[i] = pw_mechs[i]
    end
    meta.password_mechanisms = mechs
  end
  if is_integer(observed_at_unix) and observed_at_unix > 0 then
    meta.observed_at_unix = observed_at_unix
  end
  return meta
end

local admitted_mode
local admitted_args

return {
  api_version = 1,
  rule = function(target, args)
    local parsed = validate_args(args)
    local decision = evaluate_dispatch(target, parsed)
    if not decision.allow then
      log("dispatch_skip module=" .. MODULE_ID .. " mode=" .. decision.mode .. " code=" .. decision.code .. " detail=" .. sanitize_text(decision.detail, 160))
      return false
    end
    admitted_mode = decision.mode
    admitted_args = parsed
    return true
  end,
  action = function(target, args)
    local mode = admitted_mode
    local parsed = admitted_args
    admitted_mode = nil
    admitted_args = nil
    if not mode then
      parsed = validate_args(args)
      local decision = evaluate_dispatch(target, parsed)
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
            detail = sanitize_text(decision.detail, 256),
          },
          {
            requests_attempted = 0,
            requests_succeeded = 0,
            requests_failed = 0,
            bytes_received = 0,
            max_requests = MAX_REQUESTS,
          },
          nil
        )
      end
      mode = decision.mode
    end

    local io_stats = {
      requests_attempted = 1,
      requests_succeeded = 0,
      requests_failed = 0,
      bytes_received = 0,
      max_requests = MAX_REQUESTS,
    }

    local ok, res = pcall(sirius.call, "mail.capabilities")
    if not ok or type(res) ~= "table" then
      io_stats.requests_failed = 1
      local err_code = classify_call_error(res, target.tls == true)
      return build_envelope(
        target,
        mode,
        {
          confidence = "none",
          basis = "No live mail capability exchange completed.",
        },
        {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = "Live mail capability acquisition failed (" .. err_code .. ").",
          observations = {
            capabilities_complete = false,
            error_code = err_code,
          },
        },
        {
          status = "unknown",
          code = err_code,
          detail = sanitize_text(ok and "mail.capabilities returned invalid response" or res, 200),
        },
        io_stats,
        nil
      )
    end

    io_stats.requests_succeeded = 1
    if is_integer(res.bytes_received) and res.bytes_received >= 0 then
      io_stats.bytes_received = res.bytes_received
    end

    local protocol = (res.protocol == "smtp" or res.protocol == "imap" or res.protocol == "pop3") and res.protocol or ""
    local encrypted = res.encrypted == true
    local greeting_ok = res.greeting_ok == true
    local capabilities_complete = res.capabilities_complete == true
    local upgrade_offered = res.upgrade_offered == true
    local login_disabled = res.login_disabled == true
    local observed_at_unix = is_integer(res.observed_at_unix) and res.observed_at_unix or 0
    local capability_count = (is_integer(res.capability_count) and res.capability_count >= 0) and res.capability_count or 0
    local failure_reason = type(res.failure_reason) == "string" and sanitize_text(res.failure_reason, 64) or ""

    if not capabilities_complete or protocol == "" then
      local obs_identity = {
        confidence = "none",
        basis = "No affirmative complete mail capability reply was observed.",
      }
      if protocol ~= "" and greeting_ok then
        obs_identity = {
          service = encrypted and IMPLICIT_TLS_SERVICE[protocol] or protocol,
          confidence = "low",
          signals = { "greeting_" .. protocol },
          basis = "Observed a mail-shaped greeting, but the capability reply was absent, rejected, or incomplete.",
        }
      end
      local reason_code = failure_reason ~= "" and failure_reason or "capabilities_incomplete"
      local obs_data = {
        encrypted = encrypted,
        greeting_ok = greeting_ok,
        capabilities_complete = false,
        failure_reason = reason_code,
      }
      if protocol ~= "" then
        obs_data.protocol = protocol
      end
      if is_integer(res.reply_code) and res.reply_code > 0 then
        obs_data.reply_code = res.reply_code
      end
      if observed_at_unix > 0 then
        obs_data.observed_at_unix = observed_at_unix
      end
      return build_envelope(
        target,
        mode,
        obs_identity,
        {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Could not establish mail capabilities (" .. reason_code .. ").",
          observations = obs_data,
        },
        {
          status = "unknown",
          code = reason_code,
          detail = "Complete affirmative SMTP EHLO, IMAP CAPABILITY, or POP3 CAPA reply is required.",
        },
        io_stats,
        nil
      )
    end

    local pw_mechs = normalize_password_mechanisms(res.password_mechanisms, protocol)
    local observed_service = encrypted and IMPLICIT_TLS_SERVICE[protocol] or protocol
    local signals = {
      "protocol_" .. protocol,
      encrypted and "transport_implicit_tls" or "transport_plaintext",
      upgrade_offered and "upgrade_offered" or "upgrade_absent",
    }
    if #pw_mechs > 0 then
      signals[#signals + 1] = "password_mechanisms_advertised"
    end
    local observed_identity = {
      service = observed_service,
      confidence = "high",
      signals = signals,
      basis = "Observed live greeting and complete capability reply on the selected TCP listener.",
    }

    local obs_data = {
      protocol = protocol,
      encrypted = encrypted,
      greeting_ok = true,
      capabilities_complete = true,
      upgrade_offered = upgrade_offered,
      capability_count = capability_count,
      password_mechanism_count = #pw_mechs,
    }
    if #pw_mechs > 0 then
      local mechs_copy = {}
      for i = 1, #pw_mechs do
        mechs_copy[i] = pw_mechs[i]
      end
      obs_data.password_mechanisms = mechs_copy
    end
    if protocol == "imap" then
      obs_data.login_disabled = login_disabled
    end
    if observed_at_unix > 0 then
      obs_data.observed_at_unix = observed_at_unix
    end
    if res.tls_verified ~= nil then
      obs_data.tls_verified = res.tls_verified == true
    end
    if is_integer(res.tls_version) and res.tls_version > 0 then
      obs_data.tls_version = res.tls_version
    end

    -- Implicit TLS listeners already encrypt transport before capabilities are exchanged.
    -- Neither pre-TLS cleartext authentication nor STARTTLS/STLS upgrade requirements apply.
    if encrypted then
      obs_data.clear_auth_detected = false
      obs_data.policy_state = parsed.require_starttls and "out_of_scope_implicit_tls" or "not_configured"
      return build_envelope(
        target,
        mode,
        observed_identity,
        {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "Live " .. protocol:upper() .. " capability exchange completed over implicit TLS; cleartext authentication and STARTTLS/STLS upgrade omissions do not apply.",
          observations = obs_data,
        },
        {
          status = "unknown",
          code = "implicit_tls_encrypted",
          detail = "Implicit TLS listener encrypts transport before capability negotiation.",
        },
        io_stats,
        nil
      )
    end

    -- Plaintext listener with complete capabilities.
    local findings = {}
    local clear_auth_detected = false

    if protocol == "smtp" and #pw_mechs > 0 then
      clear_auth_detected = true
      local meta = copy_finding_base(protocol, false, upgrade_offered, pw_mechs, observed_at_unix, "observed")
      meta.observation_complete = true
      findings[#findings + 1] = {
        id = "smtp-clear-auth",
        title = "SMTP advertises cleartext password authentication before TLS",
        severity = "medium",
        evidence = "Complete plaintext SMTP EHLO reply advertised cleartext password authentication (" .. table.concat(pw_mechs, ", ") .. ") before TLS.",
        references = {
          "https://www.rfc-editor.org/rfc/rfc4954.html",
          "https://www.tenable.com/plugins/nessus/54582",
        },
        metadata = meta,
      }
    elseif protocol == "pop3" and #pw_mechs > 0 then
      clear_auth_detected = true
      local meta = copy_finding_base(protocol, false, upgrade_offered, pw_mechs, observed_at_unix, "prerequisite")
      meta.prerequisite_met = true
      meta.impact_demonstrated = false
      findings[#findings + 1] = {
        id = "pop-clear-auth",
        title = "POP3 advertises password authentication before TLS",
        severity = "medium",
        evidence = "Complete plaintext POP3 CAPA reply advertised password authentication (" .. table.concat(pw_mechs, ", ") .. ") before TLS.",
        references = {
          "https://www.rfc-editor.org/rfc/rfc2449.html",
          "https://www.tenable.com/plugins/nessus/15855",
        },
        metadata = meta,
      }
    elseif protocol == "imap" and has_string(pw_mechs, "PLAIN") then
      clear_auth_detected = true
      local meta = copy_finding_base(protocol, false, upgrade_offered, pw_mechs, observed_at_unix, "prerequisite")
      meta.prerequisite_met = true
      meta.impact_demonstrated = false
      meta.login_disabled = login_disabled
      findings[#findings + 1] = {
        id = "imap-clear-auth",
        title = "IMAP advertises PLAIN authentication before TLS",
        severity = "medium",
        evidence = "Complete plaintext IMAP CAPABILITY reply advertised AUTH=PLAIN before TLS.",
        references = {
          "https://www.rfc-editor.org/rfc/rfc9051.html",
        },
        metadata = meta,
      }
    end
    obs_data.clear_auth_detected = clear_auth_detected

    local policy_state = "not_configured"
    if parsed.require_starttls then
      if not parsed.policy_id or not parsed.vantage_class then
        policy_state = "missing_policy_scope"
      else
        obs_data.policy_id = parsed.policy_id
        obs_data.vantage_class = parsed.vantage_class
        if protocol == "smtp" then
          if parsed.service_role == "submission" then
            policy_state = "evaluated"
            obs_data.service_role = "submission"
            if not upgrade_offered then
              local meta = copy_finding_base(protocol, false, false, pw_mechs, observed_at_unix, "policy")
              meta.policy_id = parsed.policy_id
              meta.vantage_class = parsed.vantage_class
              meta.policy_match = true
              meta.service_role = "submission"
              findings[#findings + 1] = {
                id = "smtp-no-starttls",
                title = "Mail submission service omits STARTTLS under mandatory upgrade policy",
                severity = "medium",
                evidence = "Complete plaintext SMTP EHLO reply on designated submission service omitted STARTTLS under policy " .. parsed.policy_id .. ".",
                references = {
                  "https://www.rfc-editor.org/rfc/rfc8314.html",
                },
                metadata = meta,
              }
            end
          elseif parsed.service_role == "relay" or parsed.service_role == "mx" then
            policy_state = "not_applicable"
            obs_data.service_role = parsed.service_role
          else
            policy_state = "unknown_service_role"
            if parsed.service_role then
              obs_data.service_role = parsed.service_role
            end
          end
        elseif protocol == "imap" then
          if parsed.service_role == nil or parsed.service_role == "imap" then
            policy_state = "evaluated"
            obs_data.service_role = "imap"
            if not upgrade_offered then
              local meta = copy_finding_base(protocol, false, false, pw_mechs, observed_at_unix, "policy")
              meta.policy_id = parsed.policy_id
              meta.vantage_class = parsed.vantage_class
              meta.policy_match = true
              meta.service_role = "imap"
              findings[#findings + 1] = {
                id = "imap-no-starttls",
                title = "IMAP cleartext listener omits required STARTTLS",
                severity = "medium",
                evidence = "Complete plaintext IMAP CAPABILITY reply omitted STARTTLS under policy " .. parsed.policy_id .. ".",
                references = {
                  "https://www.rfc-editor.org/rfc/rfc8314.html",
                },
                metadata = meta,
              }
            end
          else
            policy_state = "unknown_service_role"
            obs_data.service_role = parsed.service_role
          end
        elseif protocol == "pop3" then
          if parsed.service_role == nil or parsed.service_role == "pop3" then
            policy_state = "evaluated"
            obs_data.service_role = "pop3"
            if not upgrade_offered then
              local meta = copy_finding_base(protocol, false, false, pw_mechs, observed_at_unix, "policy")
              meta.policy_id = parsed.policy_id
              meta.vantage_class = parsed.vantage_class
              meta.policy_match = true
              meta.service_role = "pop3"
              findings[#findings + 1] = {
                id = "pop-no-stls",
                title = "POP3 cleartext listener omits required STLS",
                severity = "medium",
                evidence = "Complete plaintext POP3 CAPA reply omitted STLS under policy " .. parsed.policy_id .. ".",
                references = {
                  "https://www.rfc-editor.org/rfc/rfc8314.html",
                },
                metadata = meta,
              }
            end
          else
            policy_state = "unknown_service_role"
            obs_data.service_role = parsed.service_role
          end
        end
      end
    end
    obs_data.policy_state = policy_state

    if #findings > 0 then
      return build_envelope(
        target,
        mode,
        observed_identity,
        {
          verdict = "vulnerable",
          outcome = "matched",
          confidence = "high",
          summary = "Live plaintext " .. protocol:upper() .. " capability exchange matched " .. tostring(#findings) .. " condition(s).",
          observations = obs_data,
        },
        {
          status = "none",
          code = "assessed",
          detail = "Explicit mail capability condition(s) established from live wire response.",
        },
        io_stats,
        findings
      )
    end

    if policy_state == "missing_policy_scope" or policy_state == "unknown_service_role" then
      local detail = policy_state == "missing_policy_scope"
        and "Mandatory upgrade policy requires both policy_id and vantage_class."
        or "Mandatory upgrade policy requires a known, protocol-compatible service_role (submission for SMTP)."
      return build_envelope(
        target,
        mode,
        observed_identity,
        {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Plaintext " .. protocol:upper() .. " had no cleartext password auth, but mandatory upgrade policy could not be evaluated (" .. policy_state .. ").",
          observations = obs_data,
        },
        {
          status = "unknown",
          code = policy_state,
          detail = detail,
        },
        io_stats,
        nil
      )
    end

    return build_envelope(
      target,
      mode,
      observed_identity,
      {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "Live plaintext " .. protocol:upper() .. " capability exchange did not advertise pre-TLS password authentication or violate configured upgrade policy.",
        observations = obs_data,
      },
      {
        status = "unknown",
        code = "no_condition_matched",
        detail = "Complete live capability exchange satisfied all evaluated conditions.",
      },
      io_stats,
      nil
    )
  end,
}
