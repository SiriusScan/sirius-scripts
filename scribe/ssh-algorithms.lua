-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Native Sirius Scribe module: SSH transport algorithm and host-key audit.
--
-- Initiates one bounded, zero-authentication SSHv2 transport handshake on the
-- selected TCP endpoint via the narrow Go `ssh.handshake` capability and
-- evaluates only live wire facts (server SSH_MSG_KEXINIT offer, strict KEX
-- negotiation state, negotiated transport algorithms, and verified exchanged
-- host public key). Never authenticates, never downgrades to SSHv1, never
-- reproduces attacks, and never derives findings from target inventory/product/
-- version hints or caller-supplied evidence.
--
-- Supported catalog condition IDs:
--   - SCRIBE-SSH-ALGORITHMS-CBC          (observed)
--   - SCRIBE-SSH-ALGORITHMS-WEAK-MAC     (observed)
--   - SCRIBE-SSH-ALGORITHMS-WEAK-KEX     (observed)
--   - SCRIBE-SSH-ALGORITHMS-ARCFOUR-NULL (observed)
--   - SCRIBE-SSH-ALGORITHMS-SSH-DSS      (policy)
--   - SCRIBE-SSH-ALGORITHMS-SSH-RSA-SHA1 (policy)
--   - SCRIBE-SSH-ALGORITHMS-SHORT-RSA    (policy)
--   - CVE-2023-48795                     (prerequisite -> SIRIUS-REVIEW-CVE-2023-48795; review=true, zero risk, never canonical confirmed CVE)
--
-- Gap:
--   - SCRIBE-SSH-ALGORITHMS-SSH1 requires confirmed SSHv1 negotiation. Dual-
--     version SSH-1.99 banners are recorded as observations.dual_version_hint
--     only; SSH-1.5 banners without SSHv1 negotiation yield inconclusive.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local MODULE_ID = "ssh-algorithms"
local MODULE_NAME = "SSH Transport Algorithm and Host-Key Observation"
local DEFAULT_POLICY_ID = "sirius-ssh-algorithms-v1"
local DEFAULT_VANTAGE_CLASS = "scanner_network"
local DEFAULT_MIN_RSA_BITS = 2048
local RFC9142_POLICY_ID = "rfc9142-discouraged-kex-v1"
local MAX_LIST_ITEMS = 24

local ALLOWED_DISPATCH_MODES = {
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

local ALLOWED_ARG_KEYS = {
  dispatch_mode = true,
  enabled = true,
  disabled = true,
  skip = true,
  skip_conflicting_product_at = true,
  policy_id = true,
  vantage_class = true,
  min_rsa_bits = true,
  reject_ssh_dss = true,
  reject_ssh_rsa_sha1 = true,
}

local SSH_SERVICES = {
  ssh = true,
  sftp = true,
  ["ssh-alt"] = true,
}

local SSH_PRODUCTS = {
  openssh = true,
  dropbear = true,
  libssh = true,
  ["cisco ssh"] = true,
  ["bitvise ssh"] = true,
  ["tectia ssh"] = true,
  ["golang ssh"] = true,
}

local KEX_PSEUDO_ALGOS = {
  ["kex-strict-c-v00@openssh.com"] = true,
  ["kex-strict-s-v00@openssh.com"] = true,
  ["ext-info-c"] = true,
  ["ext-info-s"] = true,
}

-- RFC 9142 Section 4 SHOULD NOT / MUST NOT KEX algorithms.
local RFC9142_DISCOURAGED_KEX = {
  ["diffie-hellman-group1-sha1"] = true,
  ["diffie-hellman-group14-sha1"] = true,
  ["diffie-hellman-group-exchange-sha1"] = true,
  ["rsa1024-sha1"] = true,
}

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

local function sanitize_text(s, max_len)
  if type(s) ~= "string" then
    return ""
  end
  local cleaned = s:gsub("[%z\1-\31\127]+", " ")
  cleaned = trim(cleaned)
  if #cleaned > max_len then
    cleaned = cleaned:sub(1, max_len)
  end
  return cleaned
end

local function is_printable_token(s, max_len)
  if type(s) ~= "string" or #s == 0 or #s > max_len then
    return false
  end
  for i = 1, #s do
    local b = s:byte(i)
    if b < 33 or b > 126 then
      return false
    end
  end
  return true
end

local function is_valid_host(host)
  if type(host) ~= "string" then
    return false
  end
  local cleaned = trim(host)
  if cleaned == "" or #cleaned > 255 or cleaned:find("%s") or cleaned:find("://", 1, true) then
    return false
  end
  return true
end

local function validate_and_resolve_args(raw_args)
  if raw_args == nil then
    raw_args = {}
  end
  if type(raw_args) ~= "table" then
    error("args must be a table")
  end
  for k, _ in pairs(raw_args) do
    if type(k) ~= "string" or not ALLOWED_ARG_KEYS[k] then
      error("unsupported argument '" .. tostring(k) .. "': caller-supplied evidence or unknown options are not permitted")
    end
  end

  local mode = "permissive"
  if raw_args.dispatch_mode ~= nil then
    if type(raw_args.dispatch_mode) ~= "string" or not ALLOWED_DISPATCH_MODES[raw_args.dispatch_mode] then
      error("invalid dispatch_mode")
    end
    mode = raw_args.dispatch_mode
  end

  for _, flag in ipairs({ "enabled", "disabled", "skip", "reject_ssh_dss", "reject_ssh_rsa_sha1" }) do
    if raw_args[flag] ~= nil and type(raw_args[flag]) ~= "boolean" then
      error("args." .. flag .. " must be a boolean")
    end
  end

  local cutoff = raw_args.skip_conflicting_product_at
  if cutoff ~= nil then
    if not is_finite_number(cutoff) or cutoff <= 0 or cutoff > 1 then
      error("args.skip_conflicting_product_at must be a finite number in (0, 1]")
    end
  end

  local policy_id = DEFAULT_POLICY_ID
  if raw_args.policy_id ~= nil then
    if not is_printable_token(raw_args.policy_id, 96) then
      error("args.policy_id must be a 1..96 byte printable ASCII token")
    end
    policy_id = raw_args.policy_id
  end

  local vantage_class = DEFAULT_VANTAGE_CLASS
  if raw_args.vantage_class ~= nil then
    if not is_printable_token(raw_args.vantage_class, 64) then
      error("args.vantage_class must be a 1..64 byte printable ASCII token")
    end
    vantage_class = raw_args.vantage_class
  end

  local min_rsa_bits = DEFAULT_MIN_RSA_BITS
  if raw_args.min_rsa_bits ~= nil then
    if not is_integer(raw_args.min_rsa_bits) or raw_args.min_rsa_bits < 512 or raw_args.min_rsa_bits > 16384 then
      error("args.min_rsa_bits must be an integer between 512 and 16384")
    end
    min_rsa_bits = raw_args.min_rsa_bits
  end

  return {
    mode = mode,
    enabled = raw_args.enabled,
    disabled = raw_args.disabled,
    skip = raw_args.skip,
    skip_conflicting_product_at = cutoff,
    policy_id = policy_id,
    vantage_class = vantage_class,
    min_rsa_bits = min_rsa_bits,
    reject_ssh_dss = raw_args.reject_ssh_dss ~= false,
    reject_ssh_rsa_sha1 = raw_args.reject_ssh_rsa_sha1 ~= false,
  }
end

local function evaluate_dispatch(target, cfg)
  if cfg.mode == "disabled" then
    return false, "dispatch_disabled", "Module dispatch mode is explicitly disabled."
  end
  if cfg.enabled == false then
    return false, "disabled_by_arg", "Module disabled by args.enabled=false."
  end
  if cfg.disabled == true then
    return false, "disabled_by_arg", "Module disabled by args.disabled=true."
  end
  if cfg.skip == true then
    return false, "skipped_by_arg", "Module skipped by args.skip=true."
  end
  if type(target) ~= "table" or not is_valid_host(target.host) then
    return false, "invalid_target", "Target host is missing or malformed."
  end
  if not is_integer(target.port) or target.port < 1 or target.port > 65535 then
    return false, "invalid_port", "SSH observation requires an explicit TCP port in 1..65535."
  end
  local proto = trim(target.protocol):lower()
  if proto ~= "tcp" then
    return false, "protocol_mismatch", "SSH observation requires TCP transport."
  end
  if target.tls == true then
    return false, "tls_forbidden", "SSH observation requires a plaintext TCP transport."
  end
  local state = trim(target.state):lower()
  local state_action = ALLOWED_STATES[state]
  if not state_action then
    return false, "invalid_endpoint_state", "Unrecognized endpoint state."
  end
  if state_action ~= "allow" then
    return false, state_action, "Endpoint state '" .. state .. "' is not runnable."
  end

  local service = trim(target.service):lower()
  local product = trim(target.product):lower()
  if cfg.skip_conflicting_product_at ~= nil then
    local conf = type(target.confidence) == "number" and target.confidence or 0
    if conf >= cfg.skip_conflicting_product_at and product ~= "" and product ~= "unknown" and not SSH_PRODUCTS[product] then
      return false, "conflicting_product", "Supplied product conflicts with SSH at configured confidence."
    end
  end

  if cfg.mode == "identity-filtered" then
    local known_service = service ~= "" and service ~= "unknown"
    local known_product = product ~= "" and product ~= "unknown"
    local svc_ok = known_service and SSH_SERVICES[service] == true
    local prod_ok = known_product and SSH_PRODUCTS[product] == true
    if known_service and not svc_ok then
      return false, "identity_mismatch", "Supplied service does not match SSH identity filter."
    end
    if known_product and not prod_ok then
      return false, "identity_mismatch", "Supplied product does not match SSH identity filter."
    end
    if not svc_ok and not prod_ok then
      return false, "identity_missing", "Identity-filtered dispatch requires SSH service or product hints."
    end
  end

  return true, "allowed", "Target satisfied endpoint and dispatch guards."
end

local function build_supplied_identity(target)
  local supplied = {
    protocol = trim(target.protocol):lower(),
    port = is_integer(target.port) and target.port or 0,
    tls = target.tls == true,
  }
  if type(target.confidence) == "number" and target.confidence > 0 then
    supplied.confidence = target.confidence
  end
  local s = sanitize_text(target.service, 64)
  if s ~= "" then
    supplied.service = s
  end
  local p = sanitize_text(target.product, 96)
  if p ~= "" then
    supplied.product = p
  end
  local v = sanitize_text(target.version, 64)
  if v ~= "" then
    supplied.version = v
  end
  local st = sanitize_text(target.state, 32)
  if st ~= "" then
    supplied.state = st
  end
  return supplied
end

local function bounded_list(raw, limit)
  if type(raw) ~= "table" then
    return {}
  end
  local out = {}
  local seen = {}
  local cap = limit or MAX_LIST_ITEMS
  for i = 1, #raw do
    local item = raw[i]
    if type(item) == "string" and item ~= "" and not seen[item] then
      seen[item] = true
      out[#out + 1] = sanitize_text(item, 128)
      if #out >= cap then
        break
      end
    end
  end
  return out
end

local function dedupe_sorted(list)
  local seen = {}
  local out = {}
  for i = 1, #list do
    local v = list[i]
    if type(v) == "string" and v ~= "" and not seen[v] then
      seen[v] = true
      out[#out + 1] = sanitize_text(v, 128)
    end
  end
  table.sort(out)
  if #out > MAX_LIST_ITEMS then
    for i = #out, MAX_LIST_ITEMS + 1, -1 do
      out[i] = nil
    end
  end
  return out
end

local function merge_lists(a, b)
  local merged = {}
  for i = 1, #a do
    merged[#merged + 1] = a[i]
  end
  for i = 1, #b do
    merged[#merged + 1] = b[i]
  end
  return dedupe_sorted(merged)
end

local function direction_label(has_c2s, has_s2c)
  if has_c2s and has_s2c then
    return "both"
  elseif has_c2s then
    return "client_to_server"
  elseif has_s2c then
    return "server_to_client"
  end
  return "none"
end

local function is_cbc_cipher(name)
  if type(name) ~= "string" then
    return false
  end
  local lower = name:lower()
  return lower:sub(-4) == "-cbc" or lower:find("-cbc@", 1, true) ~= nil
end

local function is_arcfour_or_null(name)
  if type(name) ~= "string" then
    return false
  end
  local lower = name:lower()
  return lower == "none" or lower == "arcfour" or lower:sub(1, 7) == "arcfour"
end

local function is_weak_mac(name)
  if type(name) ~= "string" then
    return false
  end
  local lower = name:lower()
  if lower:sub(1, 8) == "hmac-md5" or lower:find("-md5", 1, true) ~= nil then
    return true
  end
  if lower:sub(-3) == "-96" or lower:find("-96-etm@", 1, true) ~= nil or lower:find("-96@", 1, true) ~= nil then
    return true
  end
  return false
end

local function is_etm_mac(name)
  if type(name) ~= "string" then
    return false
  end
  local lower = name:lower()
  return lower:find("-etm@", 1, true) ~= nil or lower:sub(-4) == "-etm"
end

local function is_discouraged_kex(name)
  if type(name) ~= "string" then
    return false
  end
  local lower = name:lower()
  if KEX_PSEUDO_ALGOS[lower] then
    return false
  end
  if RFC9142_DISCOURAGED_KEX[lower] then
    return true
  end
  if lower:sub(1, 13) == "gss-gex-sha1-"
    or lower:sub(1, 16) == "gss-group1-sha1-"
    or lower:sub(1, 17) == "gss-group14-sha1-" then
    return true
  end
  return false
end

local function is_ssh_dss_algo(name)
  if type(name) ~= "string" then
    return false
  end
  local lower = name:lower()
  return lower == "ssh-dss" or lower == "ssh-dss-cert-v01@openssh.com"
end

local function is_ssh_rsa_sha1_algo(name)
  if type(name) ~= "string" then
    return false
  end
  local lower = name:lower()
  return lower == "ssh-rsa" or lower == "ssh-rsa-cert-v01@openssh.com"
end

local function filter_list(items, pred)
  local matched = {}
  if type(items) ~= "table" then
    return matched
  end
  for i = 1, #items do
    local item = items[i]
    if type(item) == "string" and pred(item) then
      matched[#matched + 1] = item
    end
  end
  return dedupe_sorted(matched)
end

local function has_any_pred(items, pred)
  if type(items) ~= "table" then
    return false
  end
  for i = 1, #items do
    if type(items[i]) == "string" and pred(items[i]) then
      return true
    end
  end
  return false
end

local function is_chacha20(name)
  if type(name) ~= "string" then
    return false
  end
  return name:lower() == "chacha20-poly1305@openssh.com"
end

local function build_envelope(target, cfg, io_state, observed_identity, assessment, reason, findings)
  local data = {
    schema_version = 1,
    module = {
      id = MODULE_ID,
      name = MODULE_NAME,
      transport = "tcp",
      dispatch_mode = cfg.mode,
    },
    identity = {
      supplied = build_supplied_identity(target),
      observed = observed_identity,
    },
    assessment = assessment,
    reason = reason,
    io = io_state,
  }
  local output = {
    verdict = assessment.verdict,
    data = data,
  }
  if findings and #findings > 0 then
    output.findings = findings
  end
  return output
end

local function attach_common_ssh_fields(meta, strict_kex_negotiated, host_key_bits)
  meta.schema_version = 1
  meta.strict_kex = strict_kex_negotiated
  if is_integer(host_key_bits) and host_key_bits > 0 then
    meta.host_key_bits = host_key_bits
  end
  return meta
end

local function selected_cipher_for_direction(neg, dir)
  if type(neg) ~= "table" then
    return nil
  end
  if dir == "client_to_server" then
    return type(neg.cipher_c2s) == "string" and neg.cipher_c2s ~= "" and neg.cipher_c2s or nil
  elseif dir == "server_to_client" then
    return type(neg.cipher_s2c) == "string" and neg.cipher_s2c ~= "" and neg.cipher_s2c or nil
  end
  if type(neg.cipher_c2s) == "string" and neg.cipher_c2s ~= "" then
    if type(neg.cipher_s2c) == "string" and neg.cipher_s2c ~= "" and neg.cipher_s2c ~= neg.cipher_c2s then
      return neg.cipher_c2s .. " / " .. neg.cipher_s2c
    end
    return neg.cipher_c2s
  end
  return type(neg.cipher_s2c) == "string" and neg.cipher_s2c ~= "" and neg.cipher_s2c or nil
end

local function selected_mac_for_direction(neg, dir)
  if type(neg) ~= "table" then
    return nil
  end
  if dir == "client_to_server" then
    return type(neg.mac_c2s) == "string" and neg.mac_c2s ~= "" and neg.mac_c2s or nil
  elseif dir == "server_to_client" then
    return type(neg.mac_s2c) == "string" and neg.mac_s2c ~= "" and neg.mac_s2c or nil
  end
  if type(neg.mac_c2s) == "string" and neg.mac_c2s ~= "" then
    if type(neg.mac_s2c) == "string" and neg.mac_s2c ~= "" and neg.mac_s2c ~= neg.mac_c2s then
      return neg.mac_c2s .. " / " .. neg.mac_s2c
    end
    return neg.mac_c2s
  end
  return type(neg.mac_s2c) == "string" and neg.mac_s2c ~= "" and neg.mac_s2c or nil
end

return {
  api_version = 1,

  rule = function(target, args)
    local cfg = validate_and_resolve_args(args)
    local allow, code, detail = evaluate_dispatch(target, cfg)
    if not allow then
      log(MODULE_ID .. " skipped: " .. code .. " (" .. detail .. ")")
    end
    return allow
  end,

  action = function(target, args)
    local cfg = validate_and_resolve_args(args)
    local allow, skip_code, skip_detail = evaluate_dispatch(target, cfg)
    if not allow then
      return build_envelope(
        target or {},
        cfg,
        {
          requests_attempted = 0,
          requests_succeeded = 0,
          requests_failed = 0,
          bytes_received = 0,
          max_requests = 1,
        },
        {
          confidence = "none",
          basis = "No live SSH handshake was attempted because dispatch declined the endpoint.",
        },
        {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = skip_detail,
        },
        {
          status = "skipped",
          code = skip_code,
          detail = skip_detail,
        },
        nil
      )
    end

    local ok, hs = pcall(sirius.call, "ssh.handshake")
    if not ok or type(hs) ~= "table" then
      local err_msg = (not ok and hs ~= nil) and sanitize_text(tostring(hs), 160) or "SSH transport handshake failed"
      return build_envelope(
        target,
        cfg,
        {
          requests_attempted = 1,
          requests_succeeded = 0,
          requests_failed = 1,
          bytes_received = 0,
          max_requests = 1,
        },
        {
          confidence = "none",
          basis = "No SSH transport response was received from the endpoint.",
        },
        {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = "Bounded SSH transport handshake failed before receiving peer data.",
          observations = {
            observation_complete = false,
            error_code = "transport_error",
          },
        },
        {
          status = "unknown",
          code = "transport_error",
          detail = err_msg,
        },
        nil
      )
    end

    local bytes_received = is_integer(hs.bytes_received) and hs.bytes_received or 0
    local io_state = {
      requests_attempted = 1,
      requests_succeeded = 1,
      requests_failed = 0,
      bytes_received = bytes_received,
      max_requests = 1,
    }

    if hs.banner_observed ~= true then
      local code = type(hs.error_code) == "string" and hs.error_code ~= "" and hs.error_code or "not_ssh"
      local detail = type(hs.error) == "string" and hs.error ~= "" and sanitize_text(hs.error, 200) or "Endpoint did not present a valid SSH identification string."
      return build_envelope(
        target,
        cfg,
        io_state,
        {
          confidence = "none",
          basis = "Peer did not present a valid SSH identification string.",
        },
        {
          verdict = "unknown",
          outcome = (code == "timeout" or code == "eof") and "unavailable" or "inconclusive",
          confidence = "none",
          summary = "No valid SSH identification string was observed on the endpoint.",
          observations = {
            banner_observed = false,
            observation_complete = false,
            error_code = code,
          },
        },
        {
          status = "unknown",
          code = code,
          detail = detail,
        },
        nil
      )
    end

    local proto_version = type(hs.protocol_version) == "string" and sanitize_text(hs.protocol_version, 16) or ""
    local dual_version_hint = hs.dual_version_hint == true

    if proto_version ~= "2.0" and proto_version ~= "1.99" then
      local code = type(hs.error_code) == "string" and hs.error_code ~= "" and hs.error_code or "unsupported_protocol_version"
      return build_envelope(
        target,
        cfg,
        io_state,
        {
          service = "ssh",
          confidence = "low",
          signals = { "ssh_banner_" .. proto_version },
          basis = "Observed an SSH identification string without SSHv2 key exchange negotiation.",
        },
        {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Server advertised SSH protocol version " .. proto_version .. "; SSHv1 negotiation is not performed, so algorithm and SSHv1 predicates remain unknown.",
          observations = {
            banner_observed = true,
            protocol_version = proto_version,
            dual_version_hint = dual_version_hint,
            ssh1_negotiated = false,
            kexinit_complete = false,
            kex_completed = false,
            observation_complete = false,
            error_code = code,
          },
        },
        {
          status = "unknown",
          code = code,
          detail = "Only bounded SSHv2 transport handshakes are performed; legacy SSHv1 negotiation is unsupported.",
        },
        nil
      )
    end

    if hs.kexinit_complete ~= true or type(hs.server_offer) ~= "table" then
      local code = type(hs.error_code) == "string" and hs.error_code ~= "" and hs.error_code or "incomplete_kexinit"
      local detail = type(hs.error) == "string" and hs.error ~= "" and sanitize_text(hs.error, 200) or "Server did not send a complete valid SSH_MSG_KEXINIT packet."
      return build_envelope(
        target,
        cfg,
        io_state,
        {
          service = "ssh",
          confidence = "low",
          signals = { "ssh_banner_" .. proto_version },
          basis = "Observed an SSHv2 identification string without a complete SSH_MSG_KEXINIT offer.",
        },
        {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "SSHv2 identification observed, but server SSH_MSG_KEXINIT was missing, truncated, or malformed.",
          observations = {
            banner_observed = true,
            protocol_version = proto_version,
            dual_version_hint = dual_version_hint,
            ssh1_negotiated = false,
            kexinit_complete = false,
            kex_completed = false,
            observation_complete = false,
            error_code = code,
          },
        },
        {
          status = "unknown",
          code = code,
          detail = detail,
        },
        nil
      )
    end

    local offer = hs.server_offer
    local kex_list = bounded_list(offer.kex_algorithms, 64)
    local host_key_list = bounded_list(offer.server_host_key_algorithms, 64)
    local enc_c2s = bounded_list(offer.encryption_c2s, 64)
    local enc_s2c = bounded_list(offer.encryption_s2c, 64)
    local mac_c2s = bounded_list(offer.mac_c2s, 64)
    local mac_s2c = bounded_list(offer.mac_s2c, 64)

    local strict_info = type(hs.strict_kex) == "table" and hs.strict_kex or {}
    local strict_kex_negotiated = strict_info.negotiated == true
    local strict_kex_server_offered = strict_info.server_offered == true
    local first_packet_kexinit = hs.first_packet_kexinit == true

    local neg = type(hs.negotiated) == "table" and hs.negotiated or nil
    local kex_completed = hs.kex_completed == true
    local hk = (kex_completed and type(hs.host_key) == "table" and hs.host_key.exchanged == true) and hs.host_key or nil
    local host_key_bits = (hk and is_integer(hk.key_bits) and hk.key_bits > 0) and hk.key_bits or nil
    local host_key_type = (hk and type(hk.key_type) == "string" and hk.key_type ~= "") and hk.key_type or nil
    local host_key_sig_algo = (hk and type(hk.signature_algorithm) == "string" and hk.signature_algorithm ~= "") and hk.signature_algorithm or nil

    local findings = {}
    local has_confirmed_finding = false
    local has_prerequisite_finding = false

    -- 1. SCRIBE-SSH-ALGORITHMS-CBC (observed)
    local cbc_c2s = filter_list(enc_c2s, is_cbc_cipher)
    local cbc_s2c = filter_list(enc_s2c, is_cbc_cipher)
    if #cbc_c2s > 0 or #cbc_s2c > 0 then
      local dir = direction_label(#cbc_c2s > 0, #cbc_s2c > 0)
      local matched = merge_lists(cbc_c2s, cbc_s2c)
      local meta = attach_common_ssh_fields({
        evidence_class = "observed",
        server_offer = matched,
        direction = dir,
        observation_complete = true,
      }, strict_kex_negotiated, host_key_bits)
      local sel = selected_cipher_for_direction(neg, dir)
      if sel then
        meta.selected_algorithm = sel
      end
      if #cbc_c2s > 0 then
        meta.client_to_server_offer = cbc_c2s
      end
      if #cbc_s2c > 0 then
        meta.server_to_client_offer = cbc_s2c
      end
      findings[#findings + 1] = {
        id = "cbc",
        title = "SSH CBC cipher offered",
        severity = "low",
        evidence = "Server SSH_MSG_KEXINIT advertised CBC-mode cipher(s) (" .. table.concat(matched, ", ") .. ") in direction " .. dir .. ".",
        references = { "https://www.rfc-editor.org/rfc/rfc4344.html" },
        metadata = meta,
      }
      has_confirmed_finding = true
    end

    -- 2. SCRIBE-SSH-ALGORITHMS-WEAK-MAC (observed)
    local wmac_c2s = filter_list(mac_c2s, is_weak_mac)
    local wmac_s2c = filter_list(mac_s2c, is_weak_mac)
    if #wmac_c2s > 0 or #wmac_s2c > 0 then
      local dir = direction_label(#wmac_c2s > 0, #wmac_s2c > 0)
      local matched = merge_lists(wmac_c2s, wmac_s2c)
      local meta = attach_common_ssh_fields({
        evidence_class = "observed",
        server_offer = matched,
        direction = dir,
        observation_complete = true,
      }, strict_kex_negotiated, host_key_bits)
      local sel = selected_mac_for_direction(neg, dir)
      if sel then
        meta.selected_algorithm = sel
      end
      if #wmac_c2s > 0 then
        meta.client_to_server_offer = wmac_c2s
      end
      if #wmac_s2c > 0 then
        meta.server_to_client_offer = wmac_s2c
      end
      findings[#findings + 1] = {
        id = "weak-mac",
        title = "SSH MD5 or truncated 96-bit MAC offered",
        severity = "low",
        evidence = "Server SSH_MSG_KEXINIT advertised MD5 or 96-bit MAC algorithm(s) (" .. table.concat(matched, ", ") .. ") in direction " .. dir .. ".",
        references = { "https://www.rfc-editor.org/rfc/rfc6668.html" },
        metadata = meta,
      }
      has_confirmed_finding = true
    end

    -- 3. SCRIBE-SSH-ALGORITHMS-WEAK-KEX (observed)
    local weak_kex = filter_list(kex_list, is_discouraged_kex)
    if #weak_kex > 0 then
      local meta = attach_common_ssh_fields({
        evidence_class = "observed",
        server_offer = weak_kex,
        direction = "bidirectional",
        policy_id = RFC9142_POLICY_ID,
        observation_complete = true,
      }, strict_kex_negotiated, host_key_bits)
      if neg and type(neg.kex_algorithm) == "string" and neg.kex_algorithm ~= "" then
        meta.selected_algorithm = neg.kex_algorithm
      end
      findings[#findings + 1] = {
        id = "weak-kex",
        title = "Deprecated SSH key exchange offered",
        severity = "low",
        evidence = "Server SSH_MSG_KEXINIT advertised RFC 9142 discouraged key exchange algorithm(s): " .. table.concat(weak_kex, ", ") .. ".",
        references = { "https://www.rfc-editor.org/rfc/rfc9142.html" },
        metadata = meta,
      }
      has_confirmed_finding = true
    end

    -- 4. SCRIBE-SSH-ALGORITHMS-ARCFOUR-NULL (observed)
    local arc_c2s = filter_list(enc_c2s, is_arcfour_or_null)
    local arc_s2c = filter_list(enc_s2c, is_arcfour_or_null)
    if #arc_c2s > 0 or #arc_s2c > 0 then
      local dir = direction_label(#arc_c2s > 0, #arc_s2c > 0)
      local matched = merge_lists(arc_c2s, arc_s2c)
      local meta = attach_common_ssh_fields({
        evidence_class = "observed",
        server_offer = matched,
        direction = dir,
        observation_complete = true,
      }, strict_kex_negotiated, host_key_bits)
      local sel = selected_cipher_for_direction(neg, dir)
      if sel then
        meta.selected_algorithm = sel
      end
      if #arc_c2s > 0 then
        meta.client_to_server_offer = arc_c2s
      end
      if #arc_s2c > 0 then
        meta.server_to_client_offer = arc_s2c
      end
      findings[#findings + 1] = {
        id = "arcfour-null",
        title = "SSH offers Arcfour or no encryption",
        severity = "medium",
        evidence = "Server SSH_MSG_KEXINIT advertised Arcfour or null encryption (" .. table.concat(matched, ", ") .. ") in direction " .. dir .. ".",
        references = { "https://www.rfc-editor.org/rfc/rfc8758.html" },
        metadata = meta,
      }
      has_confirmed_finding = true
    end

    -- 5. SCRIBE-SSH-ALGORITHMS-SSH-DSS (policy)
    if cfg.reject_ssh_dss then
      local dss_algos = filter_list(host_key_list, is_ssh_dss_algo)
      if #dss_algos > 0 then
        local meta = attach_common_ssh_fields({
          evidence_class = "policy",
          server_offer = dss_algos,
          direction = "server_to_client",
          policy_id = cfg.policy_id,
          vantage_class = cfg.vantage_class,
          policy_match = true,
          observation_complete = true,
        }, strict_kex_negotiated, host_key_bits)
        if neg and type(neg.host_key_algorithm) == "string" and neg.host_key_algorithm ~= "" then
          meta.selected_algorithm = neg.host_key_algorithm
        end
        findings[#findings + 1] = {
          id = "ssh-dss",
          title = "Server offers legacy ssh-dss host-key signatures",
          severity = "low",
          evidence = "Server SSH_MSG_KEXINIT advertised DSA/SHA-1 host-key algorithm(s): " .. table.concat(dss_algos, ", ") .. ".",
          references = { "https://www.rfc-editor.org/rfc/rfc8332.html" },
          metadata = meta,
        }
        has_confirmed_finding = true
      end
    end

    -- 6. SCRIBE-SSH-ALGORITHMS-SSH-RSA-SHA1 (policy)
    -- Only matches advertised `ssh-rsa` SHA-1 signature algorithm; an RSA key
    -- advertising only rsa-sha2-256 / rsa-sha2-512 does NOT match.
    if cfg.reject_ssh_rsa_sha1 then
      local rsa_sha1_algos = filter_list(host_key_list, is_ssh_rsa_sha1_algo)
      if #rsa_sha1_algos > 0 then
        local meta = attach_common_ssh_fields({
          evidence_class = "policy",
          server_offer = rsa_sha1_algos,
          direction = "server_to_client",
          policy_id = cfg.policy_id,
          vantage_class = cfg.vantage_class,
          policy_match = true,
          observation_complete = true,
        }, strict_kex_negotiated, host_key_bits)
        if neg and type(neg.host_key_algorithm) == "string" and neg.host_key_algorithm ~= "" then
          meta.selected_algorithm = neg.host_key_algorithm
        end
        findings[#findings + 1] = {
          id = "ssh-rsa-sha1",
          title = "Server offers RSA/SHA-1 host signatures",
          severity = "low",
          evidence = "Server SSH_MSG_KEXINIT advertised legacy RSA/SHA-1 signature algorithm(s): " .. table.concat(rsa_sha1_algos, ", ") .. ".",
          references = { "https://www.rfc-editor.org/rfc/rfc8332.html" },
          metadata = meta,
        }
        has_confirmed_finding = true
      end
    end

    -- 7. SCRIBE-SSH-ALGORITHMS-SHORT-RSA (policy)
    -- Requires a verified exchanged RSA host public key with measured modulus
    -- length strictly below policy min_rsa_bits. Key algorithm and signature
    -- algorithm are recorded separately.
    if hk and host_key_type == "ssh-rsa" and host_key_bits and host_key_bits < cfg.min_rsa_bits then
      local meta = attach_common_ssh_fields({
        evidence_class = "policy",
        server_offer = bounded_list(host_key_list, MAX_LIST_ITEMS),
        direction = "server_to_client",
        host_key_type = host_key_type,
        min_rsa_bits = cfg.min_rsa_bits,
        policy_id = cfg.policy_id,
        vantage_class = cfg.vantage_class,
        policy_match = true,
        observation_complete = true,
      }, strict_kex_negotiated, host_key_bits)
      if host_key_sig_algo then
        meta.selected_algorithm = host_key_sig_algo
        meta.host_key_signature_algorithm = host_key_sig_algo
      end
      if hk.is_certificate == true then
        meta.host_key_is_certificate = true
      end
      findings[#findings + 1] = {
        id = "short-rsa",
        title = "SSH host key RSA modulus under policy minimum",
        severity = "medium",
        evidence = "Verified exchanged RSA host public key has a " .. tostring(host_key_bits) .. "-bit modulus, below the " .. tostring(cfg.min_rsa_bits) .. "-bit policy minimum (signature algorithm: " .. tostring(host_key_sig_algo or "unknown") .. ").",
        references = { "https://www.ssh-audit.com/hardening_guides.html" },
        metadata = meta,
      }
      has_confirmed_finding = true
    end

    -- 8. CVE-2023-48795 (prerequisite: Terrapin transport prerequisites)
    -- Distinguish advertised offer combination from negotiated context, and
    -- distinguish strict KEX mitigation from attack confirmation.
    local offer_has_chacha_c2s = has_any_pred(enc_c2s, is_chacha20)
    local offer_has_chacha_s2c = has_any_pred(enc_s2c, is_chacha20)
    local offer_has_cbc_etm_c2s = (#cbc_c2s > 0) and has_any_pred(mac_c2s, is_etm_mac)
    local offer_has_cbc_etm_s2c = (#cbc_s2c > 0) and has_any_pred(mac_s2c, is_etm_mac)
    local terrapin_offer_combination = offer_has_chacha_c2s or offer_has_chacha_s2c or offer_has_cbc_etm_c2s or offer_has_cbc_etm_s2c

    local neg_c2s_affected = false
    local neg_s2c_affected = false
    local neg_c2s_desc = nil
    local neg_s2c_desc = nil
    if kex_completed and neg then
      if is_chacha20(neg.cipher_c2s) then
        neg_c2s_affected = true
        neg_c2s_desc = neg.cipher_c2s
      elseif is_cbc_cipher(neg.cipher_c2s) and is_etm_mac(neg.mac_c2s) then
        neg_c2s_affected = true
        neg_c2s_desc = neg.cipher_c2s .. "+" .. neg.mac_c2s
      end

      if is_chacha20(neg.cipher_s2c) then
        neg_s2c_affected = true
        neg_s2c_desc = neg.cipher_s2c
      elseif is_cbc_cipher(neg.cipher_s2c) and is_etm_mac(neg.mac_s2c) then
        neg_s2c_affected = true
        neg_s2c_desc = neg.cipher_s2c .. "+" .. neg.mac_s2c
      end
    end

    local terrapin_negotiated_affected = neg_c2s_affected or neg_s2c_affected
    if terrapin_negotiated_affected and not strict_kex_negotiated then
      local dir = direction_label(neg_c2s_affected, neg_s2c_affected)
      local affected_offer = {}
      if offer_has_chacha_c2s or offer_has_chacha_s2c then
        affected_offer[#affected_offer + 1] = "chacha20-poly1305@openssh.com"
      end
      if offer_has_cbc_etm_c2s or offer_has_cbc_etm_s2c then
        for i = 1, #cbc_c2s do
          affected_offer[#affected_offer + 1] = cbc_c2s[i]
        end
        for i = 1, #cbc_s2c do
          affected_offer[#affected_offer + 1] = cbc_s2c[i]
        end
        local etm_all = merge_lists(filter_list(mac_c2s, is_etm_mac), filter_list(mac_s2c, is_etm_mac))
        for i = 1, #etm_all do
          affected_offer[#affected_offer + 1] = etm_all[i]
        end
      end
      affected_offer = dedupe_sorted(affected_offer)

      local selected_desc = neg_c2s_desc or neg_s2c_desc
      if neg_c2s_desc and neg_s2c_desc and neg_c2s_desc ~= neg_s2c_desc then
        selected_desc = neg_c2s_desc .. " / " .. neg_s2c_desc
      end

      local meta = attach_common_ssh_fields({
        review = true,
        evidence_class = "prerequisite",
        related_cve = "CVE-2023-48795",
        catalog_condition_id = "CVE-2023-48795",
        server_offer = affected_offer,
        direction = dir,
        selected_algorithm = selected_desc,
        server_strict_kex_offered = strict_kex_server_offered,
        first_packet_kexinit = first_packet_kexinit,
        prerequisite_met = true,
        impact_demonstrated = false,
      }, false, host_key_bits)
      findings[#findings + 1] = {
        id = "review-cve-2023-48795",
        title = "SSH Terrapin transport prerequisites present (CVE-2023-48795): needs review",
        severity = "info",
        evidence = "Negotiated SSH transport used " .. tostring(selected_desc) .. " (direction " .. dir .. ") without strict KEX mitigation. This observes the CVE-2023-48795 prerequisite only and does not confirm prefix-truncation exploitability.",
        references = {
          "https://terrapin-attack.com/",
          "https://nvd.nist.gov/vuln/detail/CVE-2023-48795",
        },
        metadata = meta,
      }
      has_prerequisite_finding = true
    end

    local obs = {
      banner_observed = true,
      protocol_version = proto_version,
      dual_version_hint = dual_version_hint,
      ssh1_negotiated = false,
      kexinit_complete = true,
      first_packet_kexinit = first_packet_kexinit,
      kex_completed = kex_completed,
      strict_kex = strict_kex_negotiated,
      server_strict_kex_offered = strict_kex_server_offered,
      terrapin_offer_combination = terrapin_offer_combination,
      terrapin_negotiated_affected = terrapin_negotiated_affected,
      observation_complete = true,
      finding_count = #findings,
    }
    if neg then
      obs.negotiated_kex = neg.kex_algorithm
      obs.negotiated_host_key_algo = neg.host_key_algorithm
      obs.negotiated_cipher_c2s = neg.cipher_c2s
      obs.negotiated_cipher_s2c = neg.cipher_s2c
      if type(neg.mac_c2s) == "string" and neg.mac_c2s ~= "" then
        obs.negotiated_mac_c2s = neg.mac_c2s
      end
      if type(neg.mac_s2c) == "string" and neg.mac_s2c ~= "" then
        obs.negotiated_mac_s2c = neg.mac_s2c
      end
    end
    if host_key_type then
      obs.host_key_type = host_key_type
    end
    if host_key_sig_algo then
      obs.host_key_signature_algorithm = host_key_sig_algo
    end
    if host_key_bits then
      obs.host_key_bits = host_key_bits
    end
    if not kex_completed and type(hs.error_code) == "string" and hs.error_code ~= "" then
      obs.kex_error_code = hs.error_code
    end

    local signals = { "ssh_banner_" .. proto_version, "ssh_kexinit_complete" }
    if kex_completed then
      signals[#signals + 1] = "ssh_kex_completed"
    end
    if strict_kex_negotiated then
      signals[#signals + 1] = "ssh_strict_kex"
    end

    local observed_identity = {
      service = "ssh",
      confidence = "high",
      signals = signals,
      basis = kex_completed
        and "Observed SSHv2 identification, complete SSH_MSG_KEXINIT offer, and verified host-key exchange."
        or "Observed SSHv2 identification and complete SSH_MSG_KEXINIT offer.",
    }

    local verdict = "unknown"
    local outcome = "not_matched"
    local confidence = "high"
    local summary = "SSHv2 transport handshake completed with no matching weak-algorithm, policy, or Terrapin prerequisite conditions."
    local reason = {
      status = "unknown",
      code = "no_conditions_matched",
      detail = "Observed SSHv2 transport algorithms and exchanged host key did not trigger any enabled condition.",
    }

    if has_confirmed_finding then
      verdict = "vulnerable"
      outcome = "matched"
      summary = "Observed " .. tostring(#findings) .. " SSH transport algorithm or host-key condition(s) on the live handshake."
      reason = {
        status = "none",
        code = "assessed",
        detail = "One or more observed or policy SSH transport conditions matched live handshake evidence.",
      }
    elseif has_prerequisite_finding then
      -- Never claim verdict="vulnerable" from an observed prerequisite alone.
      verdict = "unknown"
      outcome = "matched"
      confidence = "medium"
      summary = "Observed SSH Terrapin (CVE-2023-48795) unmitigated transport prerequisites without exploit confirmation."
      reason = {
        status = "unknown",
        code = "prerequisite_observed",
        detail = "Transport prerequisite observed without strict KEX; exploitability is not confirmed by a handshake.",
      }
    end

    return build_envelope(
      target,
      cfg,
      io_state,
      observed_identity,
      {
        verdict = verdict,
        outcome = outcome,
        confidence = confidence,
        summary = summary,
        observations = obs,
      },
      reason,
      findings
    )
  end,
}
