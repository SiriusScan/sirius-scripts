-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

-- Arguments shared by every check.
local common_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  check = true,
}

-- Arguments each check accepts in addition to common_args. A profile that omits
-- `check` selects ldap_plain_sasl, so saved profiles created before check
-- selection existed keep exactly their previous behaviour and request count.
local check_args = {
  ldap_plain_sasl = {
    disallow_plain_sasl = true,
  },
  ldap_anon_search = {
    vantage_class = true,
    disallow_anonymous_read = true,
    base_domain = true,
    entry_rdn_value = true,
    entry_rdn_attr = true,
    container_ou = true,
    protected_attribute = true,
  },
}

local DEFAULT_CHECK = "ldap_plain_sasl"

local valid_vantages = {
  internal = true,
  external = true,
  loopback = true,
}

-- Root DSE attributes cannot demonstrate a protected-entry read.
local ROOTDSE_ONLY_ATTRS = {
  supportedsaslmechanisms = true,
  namingcontexts = true,
}

local MAX_BASE_DN_LEN = 256
local MAX_ATTR_LEN = 64

local function check_ldap_plain_sasl(target, args)
  if target.protocol ~= "tcp" or target.tls ~= false
    or target.ip == "" or target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port
    or args.disallow_plain_sasl ~= true or type(args.policy_id) ~= "string"
    or #args.policy_id > 253 or not args.policy_id:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") then
    return {}
  end

  local ok, response = pcall(sirius.call, "ldap.rootdse")
  if not ok or type(response) ~= "table" or response.complete ~= true
    or type(response.advertised_sasl) ~= "table" or #response.advertised_sasl == 0 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local plain = false
  for _, mechanism in ipairs(response.advertised_sasl) do
    if mechanism == "PLAIN" then plain = true end
  end
  local metadata = {
    bind_state = "anonymous",
    attribute_class = "supportedSASLMechanisms",
    advertised_sasl = response.advertised_sasl,
    transport_encrypted = false,
    prerequisite_met = plain,
    impact_demonstrated = false,
    policy_id = args.policy_id,
  }
  if not plain then return { verdict = "not_vulnerable", data = { outcome = "not_matched", observation = metadata } } end

  return {
    verdict = "vulnerable",
    findings = {{
      id = "ldap-plain-sasl",
      title = "LDAP advertises SASL PLAIN on a cleartext connection",
      severity = "low",
      evidence = "The anonymous cleartext Root DSE search returned PLAIN in supportedSASLMechanisms, which the selected policy disallows.",
      metadata = metadata,
      references = { "https://www.rfc-editor.org/rfc/rfc4513.html" },
    }},
  }
end

local function valid_identifier(v)
  return type(v) == "string"
    and #v >= 1
    and #v <= 253
    and v:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function valid_ldap_attr(v)
  return type(v) == "string"
    and #v >= 1
    and #v <= MAX_ATTR_LEN
    and v:match("^[A-Za-z0-9-]+$") ~= nil
end

local function is_int_in_range(v, min_v, max_v)
  return type(v) == "number"
    and v >= min_v
    and v <= max_v
    and math.floor(v) == v
end

local function build_domain_dn(domain)
  if type(domain) ~= "string" or #domain < 1 or #domain > 253 then
    return nil, "invalid_base_domain"
  end
  if domain:find(":", 1, true) ~= nil then
    return nil, "ip_literal_base_domain_rejected"
  end
  if domain:match("^%d+%.%d+%.%d+%.%d+$") ~= nil then
    return nil, "ip_literal_base_domain_rejected"
  end
  if domain:sub(1, 1) == "." or domain:sub(-1) == "." or domain:find("..", 1, true) ~= nil then
    return nil, "invalid_base_domain"
  end

  local dc_parts = {}
  local all_numeric = true
  for label in domain:gmatch("[^.]+") do
    if #label < 1 or #label > 63 then
      return nil, "invalid_base_domain"
    end
    if label:match("^[A-Za-z0-9][A-Za-z0-9-]*$") == nil or label:sub(-1) == "-" then
      return nil, "invalid_base_domain"
    end
    if label:match("^%d+$") == nil then
      all_numeric = false
    end
    dc_parts[#dc_parts + 1] = "dc=" .. label
  end

  if #dc_parts == 0 or all_numeric then
    return nil, "ip_literal_base_domain_rejected"
  end

  return table.concat(dc_parts, ","), nil
end

local function anon_unknown(reason, args, extra)
  local data = {
    outcome = "inconclusive",
    reason = reason,
    observation_complete = false,
    bind_state = "anonymous",
    transport_encrypted = false,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
  }
  if type(extra) == "table" then
    for k, v in pairs(extra) do
      data[k] = v
    end
  end
  return { verdict = "unknown", data = data }
end

-- SCRIBE-DIRECTORY-POLICY-LDAP-ANON-SEARCH: one anonymous, typesOnly LDAPv3
-- baseObject search for a policy-designated attribute of a controlled entry
-- through ldap.anon_search. Attribute values, DNs and diagnostics are never
-- retained, and Root DSE attributes are rejected before any dial.
local function check_ldap_anon_search(target, args)
  if target.protocol ~= "tcp" or target.tls ~= false
    or type(target.ip) ~= "string" or target.ip == ""
    or target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port
    or args.disallow_anonymous_read ~= true
    or not valid_identifier(args.policy_id)
    or not valid_vantages[args.vantage_class]
    or type(args.base_domain) ~= "string"
    or not valid_identifier(args.entry_rdn_value)
    or (args.entry_rdn_attr ~= nil and not valid_identifier(args.entry_rdn_attr))
    or (args.container_ou ~= nil and not valid_identifier(args.container_ou))
    or not valid_identifier(args.protected_attribute) then
    return {}
  end

  local attr = args.protected_attribute
  if ROOTDSE_ONLY_ATTRS[attr:lower()] then
    return anon_unknown("rootdse_attribute_rejected", args, { attribute_class = attr })
  end
  if not valid_ldap_attr(attr) then
    return anon_unknown("invalid_protected_attribute", args)
  end
  local rdn_attr = args.entry_rdn_attr or "cn"
  if not valid_ldap_attr(rdn_attr) then
    return anon_unknown("invalid_entry_rdn_attr", args, { attribute_class = attr })
  end
  local domain_dn, domain_err = build_domain_dn(args.base_domain)
  if not domain_dn then
    return anon_unknown(domain_err, args, { attribute_class = attr })
  end

  local base_dn
  if args.container_ou ~= nil then
    base_dn = string.format("%s=%s,ou=%s,%s", rdn_attr, args.entry_rdn_value, args.container_ou, domain_dn)
  else
    base_dn = string.format("%s=%s,%s", rdn_attr, args.entry_rdn_value, domain_dn)
  end
  if #base_dn > MAX_BASE_DN_LEN then
    return anon_unknown("base_dn_exceeds_limit", args, { attribute_class = attr })
  end

  local ok, res = pcall(sirius.call, "ldap.anon_search", {
    base_dn = base_dn,
    attribute = attr,
  })
  if not ok or type(res) ~= "table" or res.complete ~= true then
    return anon_unknown("ldap_anon_search_failed_or_incomplete", args, { attribute_class = attr })
  end

  local result_code = res.result_code
  local matched_entry = res.matched_entry
  local attr_present = res.attribute_present
  if not is_int_in_range(result_code, 0, 65535)
    or type(matched_entry) ~= "boolean"
    or type(attr_present) ~= "boolean" then
    return anon_unknown("invalid_ldap_search_result", args, { attribute_class = attr })
  end

  if result_code == 0 and matched_entry == true and attr_present == true then
    local metadata = {
      condition_id = "SCRIBE-DIRECTORY-POLICY-LDAP-ANON-SEARCH",
      evidence_class = "policy",
      bind_state = "anonymous",
      attribute_class = attr,
      transport_encrypted = false,
      result_code = result_code,
      matched_entry = true,
      attribute_present = true,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
      policy_match = true,
      observation_complete = true,
    }
    return {
      verdict = "vulnerable",
      data = {
        outcome = "matched",
        bind_state = "anonymous",
        attribute_class = attr,
        transport_encrypted = false,
        result_code = result_code,
        matched_entry = true,
        attribute_present = true,
        policy_id = args.policy_id,
        vantage_class = args.vantage_class,
        policy_match = true,
        observation_complete = true,
      },
      findings = {{
        id = "ldap-anon-search",
        title = "LDAP permits anonymous reads of protected directory attributes",
        severity = "medium",
        evidence = string.format(
          "Anonymous cleartext LDAPv3 typesOnly baseObject search confirmed presence of protected attribute %s from vantage %s under policy %s; attribute values were not retained.",
          attr, args.vantage_class, args.policy_id
        ),
        metadata = metadata,
        references = { "https://www.rfc-editor.org/rfc/rfc4513.html" },
      }},
    }
  end

  return {
    verdict = "not_vulnerable",
    data = {
      outcome = "not_matched",
      bind_state = "anonymous",
      attribute_class = attr,
      transport_encrypted = false,
      result_code = result_code,
      matched_entry = matched_entry,
      attribute_present = attr_present,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
      policy_match = false,
      observation_complete = true,
    },
  }
end

local function action(target, args)
  local check = args.check
  if check == nil then check = DEFAULT_CHECK end
  local scoped = check_args[check]
  if scoped == nil then return {} end
  for key in pairs(args) do
    if not common_args[key] and not scoped[key] then return {} end
  end
  if check == "ldap_anon_search" then
    return check_ldap_anon_search(target, args)
  end
  return check_ldap_plain_sasl(target, args)
end

return { api_version = 1, action = action }
