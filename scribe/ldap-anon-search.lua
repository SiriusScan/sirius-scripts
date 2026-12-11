-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  vantage_class = true,
  disallow_anonymous_read = true,
  base_domain = true,
  entry_rdn_value = true,
  entry_rdn_attr = true,
  container_ou = true,
  protected_attribute = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local ALLOWED_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local ROOTDSE_ONLY_ATTRS = {
  supportedsaslmechanisms = true,
  namingcontexts = true,
}

local MAX_BASE_DN_LEN = 256
local MAX_ATTR_LEN = 64

local function is_tls(target)
  return target.tls == true or target.TLS == true
end

local function is_int_in_range(v, min_v, max_v)
  return type(v) == "number"
    and v >= min_v
    and v <= max_v
    and math.floor(v) == v
end

local function is_valid_identifier(v)
  return type(v) == "string"
    and #v >= 1
    and #v <= 253
    and v:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function is_valid_ldap_attr(v)
  return type(v) == "string"
    and #v >= 1
    and #v <= MAX_ATTR_LEN
    and v:match("^[A-Za-z0-9-]+$") ~= nil
end

local function build_domain_dn(domain)
  if type(domain) ~= "string" or #domain < 1 or #domain > 253 then
    return nil, "invalid_base_domain"
  end
  -- Reject bare IPv6 literals or colons.
  if domain:find(":", 1, true) ~= nil then
    return nil, "ip_literal_base_domain_rejected"
  end
  -- Reject bare IPv4 literals.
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
  if not is_int_in_range(args.endpoint_port, 1, 65535) or target.port ~= args.endpoint_port then
    return false
  end
  if not is_valid_identifier(args.policy_id) then
    return false
  end
  if type(args.vantage_class) ~= "string" or not ALLOWED_VANTAGES[args.vantage_class] then
    return false
  end
  if type(args.disallow_anonymous_read) ~= "boolean" then
    return false
  end
  if type(args.base_domain) ~= "string" or #args.base_domain < 1 or #args.base_domain > 253 then
    return false
  end
  if not is_valid_identifier(args.entry_rdn_value) then
    return false
  end
  if args.entry_rdn_attr ~= nil and not is_valid_identifier(args.entry_rdn_attr) then
    return false
  end
  if args.container_ou ~= nil and not is_valid_identifier(args.container_ou) then
    return false
  end
  if not is_valid_identifier(args.protected_attribute) then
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

  local attr = args.protected_attribute
  if ROOTDSE_ONLY_ATTRS[attr:lower()] then
    return unknown_result("rootdse_attribute_rejected", {
      bind_state = "anonymous",
      attribute_class = attr,
      transport_encrypted = false,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end
  if not is_valid_ldap_attr(attr) then
    return unknown_result("invalid_protected_attribute", {
      bind_state = "anonymous",
      transport_encrypted = false,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  local rdn_attr = args.entry_rdn_attr or "cn"
  if not is_valid_ldap_attr(rdn_attr) then
    return unknown_result("invalid_entry_rdn_attr", {
      bind_state = "anonymous",
      attribute_class = attr,
      transport_encrypted = false,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  local domain_dn, domain_err = build_domain_dn(args.base_domain)
  if not domain_dn then
    return unknown_result(domain_err, {
      bind_state = "anonymous",
      attribute_class = attr,
      transport_encrypted = false,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  local base_dn
  if args.container_ou ~= nil then
    base_dn = string.format("%s=%s,ou=%s,%s", rdn_attr, args.entry_rdn_value, args.container_ou, domain_dn)
  else
    base_dn = string.format("%s=%s,%s", rdn_attr, args.entry_rdn_value, domain_dn)
  end
  if #base_dn > MAX_BASE_DN_LEN then
    return unknown_result("base_dn_exceeds_limit", {
      bind_state = "anonymous",
      attribute_class = attr,
      transport_encrypted = false,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  local ok, res = pcall(sirius.call, "ldap.anon_search", {
    base_dn = base_dn,
    attribute = attr,
  })
  if not ok or type(res) ~= "table" or res.complete ~= true then
    return unknown_result("ldap_anon_search_failed_or_incomplete", {
      bind_state = "anonymous",
      attribute_class = attr,
      transport_encrypted = false,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  local result_code = res.result_code
  local matched_entry = res.matched_entry
  local attr_present = res.attribute_present
  if not is_int_in_range(result_code, 0, 65535)
    or type(matched_entry) ~= "boolean"
    or type(attr_present) ~= "boolean" then
    return unknown_result("invalid_ldap_search_result", {
      bind_state = "anonymous",
      attribute_class = attr,
      transport_encrypted = false,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  if args.disallow_anonymous_read == true
    and result_code == 0
    and matched_entry == true
    and attr_present == true then
    local data = {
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
    }
    return {
      verdict = "vulnerable",
      data = data,
      findings = {{
        id = "ldap-anon-search",
        title = "LDAP permits anonymous reads of protected directory attributes",
        severity = "medium",
        evidence = string.format(
          "Anonymous cleartext LDAPv3 typesOnly baseObject search confirmed presence of protected attribute %s from vantage %s under policy %s; attribute values were not retained.",
          attr, args.vantage_class, args.policy_id
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc4513.html",
        },
        metadata = {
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
        },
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

return {
  api_version = 1,
  rule = rule,
  action = action,
}
