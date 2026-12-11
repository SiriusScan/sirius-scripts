-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Evaluates all 22 certificate-chain catalog conditions locally from ONE ordinary
-- live TLS handshake to the selected TCP endpoint via tls.certificate_chain.
-- Zero inventory input or fallback: args accept only dispatch and explicit
-- policy/trust configuration; missing wire, clock, name, trust, revocation, or
-- policy evidence yields unknown rather than a finding.

local ALLOWED_VANTAGES = {
  external = true,
  internal = true,
  scanner = true,
}

local ALLOWED_TRUST_MODES = {
  system = true,
  custom = true,
  none = true,
}

local WEAK_HASHES = {
  md2 = true,
  md4 = true,
  md5 = true,
  sha1 = true,
}

local ALLOWED_ARGS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  policy_id = true,
  vantage_class = true,
  sni = true,
  expected_name = true,
  trust_store_id = true,
  trust_store_mode = true,
  trust_anchors_pem = true,
  renewal_window_days = true,
  forbid_ca_leaf = true,
  max_validity_days = true,
  validity_rule_revision = true,
  require_ordered_chain = true,
  forbid_extra_certificates = true,
  require_dns_san = true,
  -- Community scalar profile args (single bounded typed fingerprint + revision/provenance)
  blocked_leaf_spki_sha256 = true,
  blocked_leaf_spki_revision = true,
  distrusted_anchor_sha256 = true,
  distrusted_anchor_revision = true,
  distrusted_anchor_effective_after_unix = true,
  known_shared_key_sha256 = true,
  known_shared_key_revision = true,
  known_shared_key_source = true,
  -- CLI/SDK-only multi-entry list args
  distrusted_anchors = true,
  distrusted_anchors_revision = true,
  known_shared_keys = true,
  known_shared_keys_revision = true,
  known_shared_keys_source = true,
  distrusted_spki_sha256 = true,
  distrusted_spki_revision = true,
}

local function is_valid_identifier(v)
  return type(v) == "string" and #v >= 1 and #v <= 253 and v:match("^[A-Za-z0-9][A-Za-z0-9%._%-]*$") ~= nil
end

local function is_valid_host_arg(v)
  if type(v) ~= "string" or #v < 1 or #v > 253 then return false end
  if v:find("[%c%s/%?#@\\%[%]%%]") then return false end
  return true
end

local function is_hex64_digest(v)
  return type(v) == "string" and #v == 64 and v:match("^[0-9a-f]+$") ~= nil
end

local function is_contiguous_array(t, max_len)
  if type(t) ~= "table" then return false, 0 end
  local count = 0
  for k in pairs(t) do
    if math.type(k) ~= "integer" or k < 1 then return false, 0 end
    count = count + 1
  end
  if count == 0 or count > max_len then return false, 0 end
  for i = 1, count do
    if t[i] == nil then return false, 0 end
  end
  return true, count
end

local function validate_digest_list(list, field_name)
  local ok, count = is_contiguous_array(list, 64)
  if not ok then return false, field_name .. " must be a nonempty array of up to 64 lowercase SHA-256 digests" end
  for i = 1, count do
    if not is_hex64_digest(list[i]) then
      return false, field_name .. " entries must be 64-character lowercase hex SHA-256 digests"
    end
  end
  return true
end

local function validate_distrusted_anchors(list)
  local ok, count = is_contiguous_array(list, 32)
  if not ok then return false, "distrusted_anchors must be a nonempty array of up to 32 rules" end
  for i = 1, count do
    local entry = list[i]
    if type(entry) ~= "table" then return false, "distrusted_anchors entry must be an object" end
    local has_digest = false
    for k, v in pairs(entry) do
      if k == "sha256" or k == "spki_sha256" then
        if not is_hex64_digest(v) then
          return false, "distrusted_anchors." .. k .. " must be a 64-character lowercase hex SHA-256 digest"
        end
        has_digest = true
      elseif k == "effective_after_unix" then
        if math.type(v) ~= "integer" or v < 0 or v > 253402300799 then
          return false, "distrusted_anchors.effective_after_unix must be a valid Unix timestamp integer"
        end
      elseif k == "rule_id" then
        if not is_valid_identifier(v) then
          return false, "distrusted_anchors.rule_id must be a valid identifier"
        end
      else
        return false, "unsupported field in distrusted_anchors rule"
      end
    end
    if not has_digest then
      return false, "distrusted_anchors entry requires sha256 or spki_sha256"
    end
  end
  return true
end

local function validate_args(args)
  for k in pairs(args) do
    if not ALLOWED_ARGS[k] then
      return false, "unsupported argument '" .. tostring(k) .. "' (only policy and trust configuration is accepted)"
    end
  end
  if args.policy_id ~= nil and not is_valid_identifier(args.policy_id) then
    return false, "policy_id must be a valid identifier"
  end
  if args.vantage_class ~= nil and not ALLOWED_VANTAGES[args.vantage_class] then
    return false, "vantage_class must be 'external', 'internal', or 'scanner'"
  end
  if args.sni ~= nil and not is_valid_host_arg(args.sni) then
    return false, "sni must be a valid DNS hostname"
  end
  if args.expected_name ~= nil and not is_valid_host_arg(args.expected_name) then
    return false, "expected_name must be a valid DNS hostname or IP"
  end
  if args.trust_store_id ~= nil and not is_valid_identifier(args.trust_store_id) then
    return false, "trust_store_id must be a valid identifier"
  end
  if args.trust_store_mode ~= nil and not ALLOWED_TRUST_MODES[args.trust_store_mode] then
    return false, "trust_store_mode must be 'system', 'custom', or 'none'"
  end
  if args.trust_anchors_pem ~= nil then
    if type(args.trust_anchors_pem) ~= "string" or #args.trust_anchors_pem < 1 or #args.trust_anchors_pem > 65536 then
      return false, "trust_anchors_pem must be a nonempty PEM string up to 65536 bytes"
    end
    if args.trust_store_mode ~= nil and args.trust_store_mode ~= "custom" then
      return false, "trust_anchors_pem requires trust_store_mode 'custom'"
    end
  elseif args.trust_store_mode == "custom" then
    return false, "trust_store_mode 'custom' requires trust_anchors_pem"
  end
  if args.renewal_window_days ~= nil then
    if math.type(args.renewal_window_days) ~= "integer" or args.renewal_window_days < 1 or args.renewal_window_days > 3650 then
      return false, "renewal_window_days must be an integer in 1..3650"
    end
  end
  if args.forbid_ca_leaf ~= nil and type(args.forbid_ca_leaf) ~= "boolean" then
    return false, "forbid_ca_leaf must be a boolean"
  end
  if args.max_validity_days ~= nil then
    if math.type(args.max_validity_days) ~= "integer" or args.max_validity_days < 1 or args.max_validity_days > 36500 then
      return false, "max_validity_days must be an integer in 1..36500"
    end
  end
  if args.validity_rule_revision ~= nil and not is_valid_identifier(args.validity_rule_revision) then
    return false, "validity_rule_revision must be a valid identifier"
  end
  if args.require_ordered_chain ~= nil and type(args.require_ordered_chain) ~= "boolean" then
    return false, "require_ordered_chain must be a boolean"
  end
  if args.forbid_extra_certificates ~= nil and type(args.forbid_extra_certificates) ~= "boolean" then
    return false, "forbid_extra_certificates must be a boolean"
  end
  if args.require_dns_san ~= nil and type(args.require_dns_san) ~= "boolean" then
    return false, "require_dns_san must be a boolean"
  end
  if args.blocked_leaf_spki_sha256 ~= nil and not is_hex64_digest(args.blocked_leaf_spki_sha256) then
    return false, "blocked_leaf_spki_sha256 must be a 64-character lowercase hex SHA-256 digest"
  end
  if args.blocked_leaf_spki_revision ~= nil and not is_valid_identifier(args.blocked_leaf_spki_revision) then
    return false, "blocked_leaf_spki_revision must be a valid identifier"
  end
  if args.distrusted_anchor_sha256 ~= nil and not is_hex64_digest(args.distrusted_anchor_sha256) then
    return false, "distrusted_anchor_sha256 must be a 64-character lowercase hex SHA-256 digest"
  end
  if args.distrusted_anchor_revision ~= nil and not is_valid_identifier(args.distrusted_anchor_revision) then
    return false, "distrusted_anchor_revision must be a valid identifier"
  end
  if args.distrusted_anchor_effective_after_unix ~= nil then
    if math.type(args.distrusted_anchor_effective_after_unix) ~= "integer"
      or args.distrusted_anchor_effective_after_unix < 0
      or args.distrusted_anchor_effective_after_unix > 253402300799 then
      return false, "distrusted_anchor_effective_after_unix must be a valid Unix timestamp integer"
    end
  end
  if args.known_shared_key_sha256 ~= nil and not is_hex64_digest(args.known_shared_key_sha256) then
    return false, "known_shared_key_sha256 must be a 64-character lowercase hex SHA-256 digest"
  end
  if args.known_shared_key_revision ~= nil and not is_valid_identifier(args.known_shared_key_revision) then
    return false, "known_shared_key_revision must be a valid identifier"
  end
  if args.known_shared_key_source ~= nil and not is_valid_identifier(args.known_shared_key_source) then
    return false, "known_shared_key_source must be a valid identifier"
  end
  if args.distrusted_anchors ~= nil then
    local ok, err = validate_distrusted_anchors(args.distrusted_anchors)
    if not ok then return false, err end
  end
  if args.distrusted_anchors_revision ~= nil and not is_valid_identifier(args.distrusted_anchors_revision) then
    return false, "distrusted_anchors_revision must be a valid identifier"
  end
  if args.known_shared_keys ~= nil then
    local ok, err = validate_digest_list(args.known_shared_keys, "known_shared_keys")
    if not ok then return false, err end
  end
  if args.known_shared_keys_revision ~= nil and not is_valid_identifier(args.known_shared_keys_revision) then
    return false, "known_shared_keys_revision must be a valid identifier"
  end
  if args.known_shared_keys_source ~= nil and not is_valid_identifier(args.known_shared_keys_source) then
    return false, "known_shared_keys_source must be a valid identifier"
  end
  if args.distrusted_spki_sha256 ~= nil then
    local ok, err = validate_digest_list(args.distrusted_spki_sha256, "distrusted_spki_sha256")
    if not ok then return false, err end
  end
  if args.distrusted_spki_revision ~= nil and not is_valid_identifier(args.distrusted_spki_revision) then
    return false, "distrusted_spki_revision must be a valid identifier"
  end
  return true
end

local function build_base_meta(view, leaf, chain_pos, evidence_class, policy_id, vantage_class)
  local meta = {
    schema_version = 1,
    evidence_class = evidence_class,
    chain_position = chain_pos,
    observed_at_unix = view.observed_at_unix,
    sni = view.sni,
    trust_store_id = view.trust.store_id,
    leaf = {
      issuer_dn = leaf.issuer_dn,
      sha256 = leaf.sha256,
      not_before_unix = leaf.not_before_unix,
      not_after_unix = leaf.not_after_unix,
    },
  }
  if evidence_class == "observed" then
    meta.observation_complete = view.complete
  elseif evidence_class == "prerequisite" then
    meta.prerequisite_met = true
    meta.impact_demonstrated = false
  elseif evidence_class == "policy" then
    meta.policy_id = policy_id
    meta.vantage_class = vantage_class
    meta.policy_match = true
  end
  return meta
end

local function observe(ctx)
  local args = ctx.args
  local cap_opts = {}
  local has_opts = false
  for _, key in ipairs({ "sni", "expected_name", "trust_store_id", "trust_store_mode", "trust_anchors_pem" }) do
    if args[key] ~= nil then
      cap_opts[key] = args[key]
      has_opts = true
    end
  end

  local view = ctx.tls_certificate_chain(has_opts and cap_opts or nil)
  if not view.ok then
    local code = view.error_code or "tls_handshake_failed"
    local detail = code == "capability_unavailable"
      and "Host runtime does not expose the tls.certificate_chain capability."
      or "Live TLS handshake failed before a peer certificate chain could be observed."
    return {
      identity = { confidence = "none", basis = "No live TLS certificate chain observed." },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = detail,
        observations = {
          observation_complete = false,
          error_code = code,
        },
      },
      reason = { code = code, detail = view.error or detail },
    }
  end

  local leaf = view.leaf()
  if not view.complete or not leaf or not view.observed_at_unix then
    return {
      identity = { service = "tls", confidence = "low", basis = "Incomplete TLS certificate-chain observation." },
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Peer certificate chain or observation clock was incomplete or truncated.",
        observations = {
          observation_complete = false,
          chain_length = view.chain_length,
          chain_truncated = view.chain_truncated,
        },
      },
      reason = { code = "incomplete_chain", detail = "Incomplete or truncated presented certificate chain yields unknown." },
    }
  end

  local now = view.observed_at_unix
  local policy_id = args.policy_id
  local vantage_class = args.vantage_class
  local has_policy_scope = policy_id ~= nil and vantage_class ~= nil
  local cert_count = view.certificate_count()

  local findings = {}
  local unknown_conditions = {}

  local function add_finding(id, title, severity, evidence, refs, meta)
    findings[#findings + 1] = {
      id = id,
      title = title,
      severity = severity,
      evidence = evidence,
      references = refs,
      metadata = meta,
    }
  end

  local function mark_unknown(name)
    unknown_conditions[#unknown_conditions + 1] = name
  end

  -- 1. SCRIBE-CERTIFICATE-CHAIN-EXPIRED
  if now > leaf.not_after_unix then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.expired = true
    add_finding(
      "expired",
      "Expired TLS leaf certificate",
      "medium",
      "The live observation clock exceeds the presented leaf certificate notAfter timestamp.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 2. SCRIBE-CERTIFICATE-CHAIN-NOT-YET-VALID
  if now < leaf.not_before_unix then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.not_yet_valid = true
    add_finding(
      "not-yet-valid",
      "TLS leaf certificate validity has not started",
      "medium",
      "The live observation clock precedes the presented leaf certificate notBefore timestamp.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 3. SCRIBE-CERTIFICATE-CHAIN-UNTRUSTED & 4. SCRIBE-CERTIFICATE-CHAIN-SELF-SIGNED
  if not view.trust.store_available or not view.trust.evaluated then
    mark_unknown("untrusted")
    mark_unknown("self-signed")
  else
    if not view.trust.path_trusted then
      local meta = build_base_meta(view, leaf, 0, "observed")
      meta.untrusted = true
      if view.trust.untrusted_reason ~= "" then
        meta.untrusted_reason = view.trust.untrusted_reason
      end
      add_finding(
        "untrusted",
        "Server certificate path fails the scanner trust policy",
        "medium",
        "Local path validation failed against trust store '" .. view.trust.store_id .. "'.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    end
    if leaf.self_signed and not leaf.is_trust_anchor and not view.trust.path_trusted then
      local meta = build_base_meta(view, leaf, 0, "observed")
      meta.self_signed = true
      add_finding(
        "self-signed",
        "Untrusted self-signed TLS leaf",
        "medium",
        "The presented leaf is self-issued, verifies its own signature, and is outside the applicable trust anchors.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    end
  end

  -- 5. SCRIBE-CERTIFICATE-CHAIN-NAME-MISMATCH
  if not view.name_check.evaluated then
    mark_unknown("name-mismatch")
  elseif not view.name_check.matched then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.name_mismatch = true
    meta.expected_name = view.expected_name
    meta.expected_name_type = view.expected_name_type
    if view.name_check.error ~= "" then
      meta.mismatch_reason = view.name_check.error
    end
    add_finding(
      "name-mismatch",
      "Certificate identity does not match the intended service name",
      "medium",
      "RFC 9525 SAN validation failed for the intended service name.",
      { "https://www.rfc-editor.org/rfc/rfc9525.html" },
      meta
    )
  end

  -- 6. SCRIBE-CERTIFICATE-CHAIN-SMALL-RSA
  for i = 1, cert_count do
    local cert = view.certificate(i)
    if cert and cert.key_algorithm == "RSA" and cert.key_bits > 0 and cert.key_bits < 2048 then
      local meta = build_base_meta(view, leaf, cert.chain_position, "observed")
      meta.rsa_bits = cert.key_bits
      add_finding(
        "small-rsa",
        "Presented certificate has an RSA key shorter than 2048 bits",
        "medium",
        "Presented certificate at chain position " .. tostring(cert.chain_position) .. " has a " .. tostring(cert.key_bits) .. "-bit RSA key.",
        { "https://www.rfc-editor.org/rfc/rfc9325.html" },
        meta
      )
      break
    end
  end

  -- 7. SCRIBE-CERTIFICATE-CHAIN-WEAK-SIGNATURE (non-anchor members only)
  for i = 1, cert_count do
    local cert = view.certificate(i)
    if cert then
      local is_anchor = cert.is_trust_anchor or (cert.chain_position > 0 and cert.self_signed)
      if not is_anchor and WEAK_HASHES[cert.weak_signature_hash] then
        local meta = build_base_meta(view, leaf, cert.chain_position, "observed")
        meta.weak_signature_hash = cert.weak_signature_hash
        meta.signature_algorithm = cert.signature_algorithm
        add_finding(
          "weak-signature",
          "Presented certificate uses a weak signature hash",
          "medium",
          "Non-anchor certificate at chain position " .. tostring(cert.chain_position) .. " uses " .. cert.signature_algorithm .. ".",
          { "https://www.rfc-editor.org/rfc/rfc5280.html" },
          meta
        )
        break
      end
    end
  end

  -- 8. SCRIBE-CERTIFICATE-CHAIN-SOON (policy)
  if not has_policy_scope or args.renewal_window_days == nil then
    mark_unknown("soon")
  else
    local remaining = leaf.not_after_unix - now
    if now >= leaf.not_before_unix and now <= leaf.not_after_unix and remaining <= args.renewal_window_days * 86400 then
      local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
      meta.renewal_window_days = args.renewal_window_days
      meta.seconds_remaining = remaining
      add_finding(
        "soon",
        "Certificate expires inside the renewal window",
        "low",
        "Leaf certificate expires within the configured " .. tostring(args.renewal_window_days) .. "-day renewal window.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    end
  end

  -- 9. SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR
  -- Accepts either Community scalar profile args (distrusted_anchor_sha256 +
  -- distrusted_anchor_revision) or CLI/SDK list (distrusted_anchors + revision).
  local anchor_rules = {}
  local anchor_revision = nil
  if args.distrusted_anchor_sha256 ~= nil and args.distrusted_anchor_revision ~= nil then
    anchor_rules[#anchor_rules + 1] = {
      sha256 = args.distrusted_anchor_sha256,
      spki_sha256 = args.distrusted_anchor_sha256,
      effective_after_unix = args.distrusted_anchor_effective_after_unix,
    }
    anchor_revision = args.distrusted_anchor_revision
  end
  if args.distrusted_anchors ~= nil and args.distrusted_anchors_revision ~= nil then
    for _, rule in ipairs(args.distrusted_anchors) do
      anchor_rules[#anchor_rules + 1] = rule
    end
    anchor_revision = anchor_revision or args.distrusted_anchors_revision
  end
  if #anchor_rules == 0 or anchor_revision == nil then
    mark_unknown("distrusted-anchor")
  else
    local matched_pos, matched_digest, matched_rule_id
    for _, rule in ipairs(anchor_rules) do
      local applicable = rule.effective_after_unix == nil or now >= rule.effective_after_unix
      if applicable then
        if view.trust.verified_anchor_sha256 ~= "" and rule.sha256 == view.trust.verified_anchor_sha256 then
          matched_pos, matched_digest, matched_rule_id = view.chain_length, rule.sha256, rule.rule_id
          break
        end
        if view.trust.verified_anchor_spki_sha256 ~= "" and rule.spki_sha256 == view.trust.verified_anchor_spki_sha256 then
          matched_pos, matched_digest, matched_rule_id = view.chain_length, rule.spki_sha256, rule.rule_id
          break
        end
        for i = 1, cert_count do
          local cert = view.certificate(i)
          if cert and (cert.chain_position > 0 or cert.self_signed) then
            if rule.sha256 ~= nil and cert.sha256 == rule.sha256 then
              matched_pos, matched_digest, matched_rule_id = cert.chain_position, rule.sha256, rule.rule_id
              break
            end
            if rule.spki_sha256 ~= nil and cert.spki_sha256 == rule.spki_sha256 then
              matched_pos, matched_digest, matched_rule_id = cert.chain_position, rule.spki_sha256, rule.rule_id
              break
            end
          end
        end
        if matched_digest ~= nil then break end
      end
    end
    if matched_digest ~= nil then
      local meta = build_base_meta(view, leaf, matched_pos, "observed")
      meta.list_revision = anchor_revision
      meta.matched_digest = matched_digest
      if matched_rule_id then meta.rule_id = matched_rule_id end
      add_finding(
        "distrusted-anchor",
        "Certificate path terminates at an explicitly distrusted CA",
        "high",
        "Issuer or anchor fingerprint matched an applicable dated distrust rule.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    end
  end

  -- 10. SCRIBE-CERTIFICATE-CHAIN-CONSTRAINTS
  if view.constraints.violated then
    local pos = view.constraints.first_position >= 0 and view.constraints.first_position or 0
    local meta = build_base_meta(view, leaf, pos, "observed")
    if #view.constraints.reasons > 0 then
      meta.constraint_reasons = view.constraints.reasons
    end
    add_finding(
      "constraints",
      "Certificate chain violates basic constraints or key usage",
      "medium",
      "An applicable RFC 5280 basicConstraints, keyUsage, or path constraint failed on the presented chain.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 11. CVE-2017-15361 (ROCA RSA modulus fingerprint prerequisite)
  for i = 1, cert_count do
    local cert = view.certificate(i)
    if cert and cert.roca_vulnerable then
      local meta = build_base_meta(view, leaf, cert.chain_position, "prerequisite")
      meta.rsa_bits = cert.key_bits
      add_finding(
        "CVE-2017-15361",
        "Certificate RSA public key exhibits the ROCA fingerprint",
        "medium",
        "Offline modulus check matched the published CVE-2017-15361 (ROCA) residue fingerprint.",
        { "https://crocs.fi.muni.cz/public/papers/rsa_ccs17" },
        meta
      )
      break
    end
  end

  -- 12. SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY
  -- A configured key match alone does not prove vendor default provenance; an
  -- explicit trusted provenance source identifier is required alongside the
  -- fingerprint(s) and list revision (scalar profile or CLI/SDK list).
  local shared_key_set = {}
  local shared_key_revision = nil
  local shared_key_source = nil
  if args.known_shared_key_sha256 ~= nil
    and args.known_shared_key_revision ~= nil
    and args.known_shared_key_source ~= nil then
    shared_key_set[args.known_shared_key_sha256] = true
    shared_key_revision = args.known_shared_key_revision
    shared_key_source = args.known_shared_key_source
  end
  if args.known_shared_keys ~= nil
    and args.known_shared_keys_revision ~= nil
    and args.known_shared_keys_source ~= nil then
    for i = 1, #args.known_shared_keys do
      shared_key_set[args.known_shared_keys[i]] = true
    end
    shared_key_revision = shared_key_revision or args.known_shared_keys_revision
    shared_key_source = shared_key_source or args.known_shared_keys_source
  end
  if next(shared_key_set) == nil or shared_key_revision == nil or shared_key_source == nil then
    mark_unknown("known-shared-key")
  else
    for i = 1, cert_count do
      local cert = view.certificate(i)
      if cert then
        local hit = shared_key_set[cert.sha256] and cert.sha256 or (shared_key_set[cert.spki_sha256] and cert.spki_sha256 or nil)
        if hit then
          local meta = build_base_meta(view, leaf, cert.chain_position, "observed")
          meta.list_revision = shared_key_revision
          meta.provenance_source = shared_key_source
          meta.matched_digest = hit
          add_finding(
            "known-shared-key",
            "Vendor default TLS certificate has a publicly documented shared key",
            "high",
            "Presented certificate or SPKI digest matched vendor-confirmed compromised-key record from '" .. shared_key_source .. "'.",
            { "https://www.rfc-editor.org/rfc/rfc5280.html" },
            meta
          )
          break
        end
      end
    end
  end

  -- 13. SCRIBE-CERTIFICATE-CHAIN-EMBEDDED-NUL
  for i = 1, cert_count do
    local cert = view.certificate(i)
    if cert and cert.embedded_nul_in_cn then
      local meta = build_base_meta(view, leaf, cert.chain_position, "observed")
      meta.embedded_nul = true
      add_finding(
        "embedded-nul",
        "Certificate common name contains an embedded NUL",
        "high",
        "Length-aware ASN.1 parser detected U+0000 in a certificate common name.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
      break
    end
  end

  -- 14. SCRIBE-CERTIFICATE-CHAIN-REVOKED (local verified fresh OCSP staple only)
  if not view.ocsp.staple_present or not view.ocsp.staple_verified or not view.ocsp.staple_fresh then
    mark_unknown("revoked")
  elseif view.ocsp.staple_status == "revoked" then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.revocation_source = "ocsp_staple"
    if view.ocsp.revocation_time_unix > 0 then
      meta.revocation_time_unix = view.ocsp.revocation_time_unix
    end
    add_finding(
      "revoked",
      "Fresh signed revocation evidence identifies a presented certificate as revoked",
      "high",
      "Verified fresh stapled OCSP response reports the presented leaf certificate as revoked.",
      { "https://www.rfc-editor.org/rfc/rfc6960.html" },
      meta
    )
  elseif view.ocsp.staple_status ~= "good" then
    mark_unknown("revoked")
  end

  -- 15. SCRIBE-CERTIFICATE-CHAIN-WRONG-EKU
  if leaf.has_eku and not leaf.eku_allows_server_auth then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.eku_allows_server_auth = false
    add_finding(
      "wrong-eku",
      "Presented server certificate excludes server authentication",
      "medium",
      "Leaf Extended Key Usage extension omits id-kp-serverAuth and anyExtendedKeyUsage.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 16. SCRIBE-CERTIFICATE-CHAIN-CA-LEAF (policy)
  if not has_policy_scope or args.forbid_ca_leaf ~= true then
    mark_unknown("ca-leaf")
  elseif leaf.is_ca then
    local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
    meta.leaf_is_ca = true
    add_finding(
      "ca-leaf",
      "CA certificate deployed as a TLS server leaf against issuance policy",
      "medium",
      "The presented leaf certificate has basicConstraints CA=TRUE against deployment policy.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 17. SCRIBE-CERTIFICATE-CHAIN-VALIDITY-DURATION (policy)
  if not has_policy_scope or args.max_validity_days == nil or args.validity_rule_revision == nil then
    mark_unknown("validity-duration")
  else
    local span = leaf.not_after_unix - leaf.not_before_unix
    if span > args.max_validity_days * 86400 then
      local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
      meta.max_validity_days = args.max_validity_days
      meta.validity_seconds = span
      meta.rule_revision = args.validity_rule_revision
      add_finding(
        "validity-duration",
        "Public TLS certificate exceeds the applicable issuance lifetime limit",
        "low",
        "Leaf validity interval exceeds the configured " .. tostring(args.max_validity_days) .. "-day policy limit.",
        { "https://cabforum.org/working-groups/server/baseline-requirements/requirements/" },
        meta
      )
    end
  end

  -- 18. SCRIBE-CERTIFICATE-CHAIN-MUST-STAPLE
  if view.ocsp.must_staple_required then
    local status = view.ocsp.staple_status
    if not view.ocsp.staple_present then
      local meta = build_base_meta(view, leaf, 0, "observed")
      meta.staple_present = false
      meta.staple_status = status
      add_finding(
        "must-staple",
        "TLS leaf requires stapling but the expected fresh staple is missing",
        "medium",
        "Leaf TLS Feature extension requires status_request but the server sent no OCSP staple.",
        { "https://www.rfc-editor.org/rfc/rfc7633.html" },
        meta
      )
    elseif status == "issuer_unavailable" then
      mark_unknown("must-staple")
    elseif not (view.ocsp.staple_verified and view.ocsp.staple_fresh and (status == "good" or status == "revoked")) then
      local meta = build_base_meta(view, leaf, 0, "observed")
      meta.staple_present = true
      meta.staple_status = status
      add_finding(
        "must-staple",
        "TLS leaf requires stapling but the expected fresh staple is missing",
        "medium",
        "Leaf TLS Feature extension requires status_request but the received OCSP staple was " .. status .. ".",
        { "https://www.rfc-editor.org/rfc/rfc7633.html" },
        meta
      )
    end
  end

  -- 19. SCRIBE-CERTIFICATE-CHAIN-CHAIN-ORDER (policy)
  if not has_policy_scope or args.require_ordered_chain ~= true then
    mark_unknown("chain-order")
  elseif view.chain_length >= 2 and not view.chain_order.ordered then
    local pos = view.chain_order.first_bad_position >= 0 and view.chain_order.first_bad_position or 1
    local meta = build_base_meta(view, leaf, pos, "policy", policy_id, vantage_class)
    meta.tls_version = view.tls_version
    add_finding(
      "chain-order",
      "Presented TLS certificate chain is out of issuer order",
      "low",
      "Presented certificate at chain position " .. tostring(pos) .. " does not immediately certify its predecessor.",
      { "https://www.rfc-editor.org/rfc/rfc5246.html" },
      meta
    )
  end

  -- 20. SCRIBE-CERTIFICATE-CHAIN-EXTRA-CHAIN (policy)
  if not has_policy_scope or args.forbid_extra_certificates ~= true or not view.extra_certs.evaluated then
    mark_unknown("extra-chain")
  elseif view.extra_certs.has_extra then
    local pos = view.extra_certs.first_extra_position >= 0 and view.extra_certs.first_extra_position or 1
    local meta = build_base_meta(view, leaf, pos, "policy", policy_id, vantage_class)
    meta.extra_certificate_count = view.extra_certs.extra_count
    add_finding(
      "extra-chain",
      "Extraneous certificates are sent in the TLS chain",
      "low",
      "Presented certificate at chain position " .. tostring(pos) .. " belongs to no verified path under the assessed trust store.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 21. SCRIBE-CERTIFICATE-CHAIN-LEAF-DISTRUSTED-SPKI (policy)
  -- Supports both Community scalar profile args (blocked_leaf_spki_sha256 +
  -- blocked_leaf_spki_revision) and CLI/SDK multi-entry list.
  local spki_set = {}
  local spki_revision = nil
  if args.blocked_leaf_spki_sha256 ~= nil and args.blocked_leaf_spki_revision ~= nil then
    spki_set[args.blocked_leaf_spki_sha256] = true
    spki_revision = args.blocked_leaf_spki_revision
  end
  if args.distrusted_spki_sha256 ~= nil and args.distrusted_spki_revision ~= nil then
    for i = 1, #args.distrusted_spki_sha256 do
      spki_set[args.distrusted_spki_sha256[i]] = true
    end
    spki_revision = spki_revision or args.distrusted_spki_revision
  end
  if not has_policy_scope or next(spki_set) == nil or spki_revision == nil then
    mark_unknown("leaf-distrusted-spki")
  elseif spki_set[leaf.spki_sha256] then
    local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
    meta.list_revision = spki_revision
    meta.spki_sha256 = leaf.spki_sha256
    add_finding(
      "leaf-distrusted-spki",
      "TLS leaf public key is explicitly blocked by organizational policy",
      "high",
      "Presented leaf SPKI SHA-256 digest matched organizational blocklist revision '" .. spki_revision .. "'.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 22. SCRIBE-CERTIFICATE-CHAIN-SAN-REQUIRED (policy)
  if not has_policy_scope or args.require_dns_san ~= true or view.expected_name_type ~= "dns" then
    mark_unknown("san-required")
  elseif leaf.dns_san_count == 0 then
    local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
    meta.expected_name = view.expected_name
    meta.dns_san_count = 0
    add_finding(
      "san-required",
      "DNS service certificate omits a DNS-ID required by SAN policy",
      "low",
      "Presented leaf certificate for DNS service omits any dNSName Subject Alternative Name.",
      { "https://www.rfc-editor.org/rfc/rfc9525.html" },
      meta
    )
  end

  local observations = {
    observation_complete = true,
    observed_at_unix = now,
    tls_version = view.tls_version,
    chain_length = view.chain_length,
    trust_store_id = view.trust.store_id,
    trust_evaluated = view.trust.evaluated,
    name_evaluated = view.name_check.evaluated,
    ocsp_staple_status = view.ocsp.staple_status,
    unknown_condition_count = #unknown_conditions,
  }
  if #unknown_conditions > 0 then
    observations.unknown_conditions = unknown_conditions
  end

  local observed_identity = {
    service = "tls",
    confidence = "high",
    signals = { "tls_handshake_completed", "x509_chain_observed" },
    basis = "Completed one live TLS handshake and inspected the presented X.509 chain.",
  }

  if #findings > 0 then
    return {
      identity = observed_identity,
      assessment = {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = "One or more certificate-chain conditions matched on the live presented chain.",
        observations = observations,
      },
      findings = findings,
    }
  end

  return {
    identity = observed_identity,
    assessment = {
      verdict = "unknown",
      outcome = "not_matched",
      confidence = "high",
      summary = "No evaluated certificate-chain conditions matched; unconfigured policy or absent revocation evidence remains unknown.",
      observations = observations,
    },
    reason = {
      code = "no_conditions_matched",
      detail = "Zero evaluated certificate-chain conditions matched on the live presented chain.",
    },
  }
end

local MODULE_SPEC = {
  id = "certificate-chain",
  name = "TLS Certificate Chain Observer",
  transport = "tcp",
  tls_policy = "any",
  capabilities = { "tls.certificate_chain" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "https", "ssl/http", "ssl/https", "https-alt",
      "tls", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps",
    },
    advisory_ports = { 443, 465, 636, 993, 995, 8443 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_findings = 22,
    max_output_nodes = 512,
    max_output_bytes = 16384,
  },
  validate_args = validate_args,
  observe = observe,
}
