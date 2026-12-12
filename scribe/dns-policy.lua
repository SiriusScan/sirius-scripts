-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp","tcp"]}}

local MODULE_ID = "dns-policy"
local MODULE_NAME = "DNS Policy"
local MAX_REQUESTS = 2

local REFERENCES = {
  dnssec = "https://www.rfc-editor.org/rfc/rfc4035.html",
  recursion = "https://www.rfc-editor.org/rfc/rfc5358.html",
  recursion_plugin = "https://www.tenable.com/plugins/nessus/10539",
  version = "https://www.rfc-editor.org/rfc/rfc4892.html",
  version_plugin = "https://www.tenable.com/plugins/nessus/10028",
  transfer = "https://www.rfc-editor.org/rfc/rfc5936.html",
  transfer_plugin = "https://www.tenable.com/plugins/nessus/10595",
  zonemd = "https://www.rfc-editor.org/rfc/rfc8976.html",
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

local DNS_SERVICES = {
  dns = true,
  domain = true,
}

local VALID_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local VALID_RRTYPES = {
  SOA = true,
  NS = true,
  A = true,
  AAAA = true,
  MX = true,
  TXT = true,
  DNSKEY = true,
  CAA = true,
}

local OUT_OF_WINDOW_STATES = {
  expired = true,
  not_yet_valid = true,
  out_of_window = true,
}

local DEFAULT_CLOCK_UNCERTAINTY_SECONDS = 300
local MAX_CLOCK_UNCERTAINTY_SECONDS = 86400

-- Check selection. Without a `check` policy argument the module runs only the
-- original dnssec_expired check, with its original arguments and 2-query
-- budget. Every other check is opt-in, pinned to an operator-named endpoint,
-- and uses one capability exchange per evaluated condition.
local CHECK_DNSSEC_EXPIRED = "dnssec_expired"

local CHECKS = {
  dnssec_expired = { max_requests = MAX_REQUESTS },
  open_recursion = { max_requests = 1, pinned = true, exposure = true },
  dns_version = { max_requests = 1, pinned = true, exposure = true },
  open_recursion_and_dns_version = { max_requests = 2, pinned = true, exposure = true },
  transfer = { max_requests = 1, pinned = true, tcp_only = true },
  dnssec_ds_mismatch = { max_requests = 1, pinned = true },
  zonemd_failure = { max_requests = 1, pinned = true, tcp_only = true },
}

local VALID_PROBE_QTYPES = {
  A = true,
  AAAA = true,
  TXT = true,
  NS = true,
}

local DEFAULT_PROBE_DOMAIN = "example.com"
local DEFAULT_PROBE_QTYPE = "A"

local MASKED_VERSION_TOKENS = {
  "not disclosed",
  "undisclosed",
  "hidden",
  "secured",
  "none",
  "unknown",
  "private",
  "redacted",
  "n/a",
  "classified",
  "refused",
  "disabled",
  "masked",
  "go away",
  "no version",
  "not available",
  "secret",
  "generic",
}

local KNOWN_DNS_IMPLEMENTATIONS = {
  { name = "bind", token = "bind" },
  { name = "unbound", token = "unbound" },
  { name = "powerdns", token = "powerdns" },
  { name = "powerdns", token = "pdns" },
  { name = "knot", token = "knot" },
  { name = "nsd", token = "nsd" },
  { name = "dnsmasq", token = "dnsmasq" },
  { name = "coredns", token = "coredns" },
  { name = "maradns", token = "maradns" },
  { name = "yadifa", token = "yadifa" },
}

local function is_integer(value)
  return type(value) == "number" and math.type(value) == "integer"
end

local function trim(text)
  return text:match("^%s*(.-)%s*$") or ""
end

local function non_empty_string(value)
  if type(value) ~= "string" then return nil end
  local cleaned = trim(value)
  if cleaned == "" then return nil end
  return cleaned
end

local function is_valid_target_host(host)
  if type(host) ~= "string" or host == "" or trim(host) ~= host then return false end
  if host:find("[/%?#@\\%[%]%%]") then return false end
  for i = 1, #host do
    local b = host:byte(i)
    if b <= 32 or b == 127 then return false end
  end
  return true
end

local function is_valid_optional_ip(ip)
  if ip == nil or ip == "" then return true end
  if type(ip) ~= "string" then return false end
  for i = 1, #ip do
    local b = ip:byte(i)
    if b <= 32 or b == 127 then return false end
  end
  return true
end

local function normalize_dns_name(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 253 then return nil end
  if raw:sub(1, 1) == "." or raw:sub(#raw, #raw) == "." or raw:find(":", 1, true) then return nil end
  local labels = {}
  for label in (raw .. "."):gmatch("([^.]*)%.") do
    if #label == 0 or #label > 63 then return nil end
    if label:sub(1, 1) == "-" or label:sub(#label, #label) == "-" then return nil end
    if not label:match("^[A-Za-z0-9_%-]+$") then return nil end
    labels[#labels + 1] = label:lower()
  end
  if #labels == 0 then return nil end
  if labels[#labels]:match("^[0-9]+$") then return nil end
  return table.concat(labels, ".")
end

local function is_zone_or_subdomain(rrset_name, zone_name)
  if rrset_name == zone_name then return true end
  local suffix = "." .. zone_name
  if #rrset_name <= #suffix then return false end
  return rrset_name:sub(#rrset_name - #suffix + 1, #rrset_name) == suffix
end

local function parse_canonical_uint(s, min_val, max_val)
  if type(s) ~= "string" or #s == 0 or #s > 5 then return nil end
  if #s > 1 and s:sub(1, 1) == "0" then return nil end
  if not s:match("^[0-9]+$") then return nil end
  local n = tonumber(s)
  if not is_integer(n) or n < min_val or n > max_val then return nil end
  return n
end

local function validate_ds_anchor(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 256 or trim(raw) ~= raw then
    return nil
  end
  local tag_s, alg_s, dtype_s, digest_s = raw:match("^([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+)$")
  if not tag_s then return nil end
  if raw:find("  ", 1, true) then return nil end
  local key_tag = parse_canonical_uint(tag_s, 0, 65535)
  local alg = parse_canonical_uint(alg_s, 1, 254)
  local dtype = parse_canonical_uint(dtype_s, 1, 254)
  if not key_tag or not alg or not dtype then return nil end
  local want_len = nil
  if dtype == 2 then
    want_len = 64
  elseif dtype == 4 then
    want_len = 96
  else
    return nil
  end
  if #digest_s ~= want_len or not digest_s:match("^[0-9A-Fa-f]+$") then
    return nil
  end
  return string.format("%d %d %d %s", key_tag, alg, dtype, digest_s:lower())
end

local function selected_policy(args)
  if type(args) ~= "table" then return nil, "policy_missing" end

  local zone_name = normalize_dns_name(args.zone_name)
  if not zone_name then return nil, "zone_name_missing_or_invalid" end

  local rrset_name = zone_name
  if args.rrset_name ~= nil then
    rrset_name = normalize_dns_name(args.rrset_name)
    if not rrset_name or not is_zone_or_subdomain(rrset_name, zone_name) then
      return nil, "rrset_name_invalid_or_outside_zone"
    end
  end

  if type(args.rrtype) ~= "string" or not VALID_RRTYPES[args.rrtype] then
    return nil, "rrtype_missing_or_unsupported"
  end

  local anchor1 = validate_ds_anchor(args.trust_anchor_ds)
  if not anchor1 then return nil, "trust_anchor_ds_missing_or_invalid" end
  local anchors = { anchor1 }
  if args.trust_anchor_ds_alt ~= nil then
    local anchor2 = validate_ds_anchor(args.trust_anchor_ds_alt)
    if not anchor2 then return nil, "trust_anchor_ds_alt_invalid" end
    if anchor2 ~= anchor1 then
      anchors[#anchors + 1] = anchor2
    end
  end

  if not VALID_VANTAGES[args.vantage_class] then
    return nil, "vantage_class_missing_or_invalid"
  end

  local uncertainty = DEFAULT_CLOCK_UNCERTAINTY_SECONDS
  if args.clock_uncertainty_seconds ~= nil then
    if not is_integer(args.clock_uncertainty_seconds)
        or args.clock_uncertainty_seconds < 0
        or args.clock_uncertainty_seconds > MAX_CLOCK_UNCERTAINTY_SECONDS then
      return nil, "clock_uncertainty_invalid"
    end
    uncertainty = args.clock_uncertainty_seconds
  end

  if args.clock_reliable ~= true then
    return nil, "clock_not_reliable"
  end

  return {
    zone_name = zone_name,
    rrset_name = rrset_name,
    rrtype = args.rrtype,
    trust_anchors = anchors,
    vantage_class = args.vantage_class,
    clock_uncertainty_seconds = uncertainty,
    clock_reliable = true,
  }, nil
end

local function selected_check(args)
  if type(args) ~= "table" or args.check == nil then
    return CHECK_DNSSEC_EXPIRED
  end
  if type(args.check) ~= "string" or not CHECKS[args.check] then
    return nil
  end
  return args.check
end

-- Optional endpoint pins apply to every check when supplied. The opt-in
-- checks require endpoint_ip and endpoint_port so a host-wide run probes only
-- the operator-named DNS endpoint; dnssec_expired keeps its original dispatch.
local function evaluate_endpoint_pins(target, args, check, proto)
  local spec = CHECKS[check]
  local has_ip = type(args) == "table" and args.endpoint_ip ~= nil
  local has_port = type(args) == "table" and args.endpoint_port ~= nil
  local has_proto = type(args) == "table" and args.endpoint_protocol ~= nil
  if spec.pinned and (not has_ip or not has_port) then
    return "endpoint_pin_required", "This check requires endpoint_ip and endpoint_port naming the assessed DNS endpoint."
  end
  if has_ip then
    if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
        or type(target.ip) ~= "string" or target.ip ~= args.endpoint_ip then
      return "endpoint_ip_mismatch", "Target IP does not match the policy endpoint_ip."
    end
  end
  if has_port then
    if not is_integer(args.endpoint_port) or args.endpoint_port ~= target.port then
      return "endpoint_port_mismatch", "Target port does not match the policy endpoint_port."
    end
  end
  if has_proto then
    if type(args.endpoint_protocol) ~= "string" or trim(args.endpoint_protocol):lower() ~= proto then
      return "endpoint_protocol_mismatch", "Target transport does not match the policy endpoint_protocol."
    end
  end
  if spec.tcp_only and proto ~= "tcp" then
    return "protocol_mismatch", "Zone transfer based checks require a plaintext TCP endpoint."
  end
  return nil, nil
end

local function evaluate_dispatch(target, args)
  if args ~= nil and type(args) ~= "table" then
    error("script args must be a table")
  end
  local mode = "permissive"
  if args and args.dispatch_mode ~= nil then
    if type(args.dispatch_mode) ~= "string" or not VALID_DISPATCH_MODES[args.dispatch_mode] then
      error("unsupported dispatch_mode: " .. tostring(args.dispatch_mode))
    end
    mode = args.dispatch_mode
  end
  if mode == "disabled" then
    return { allow = false, mode = mode, code = "dispatch_disabled", detail = "Module dispatch mode is explicitly disabled." }
  end
  if type(target) ~= "table" then
    return { allow = false, mode = mode, code = "invalid_target", detail = "Target descriptor must be a table." }
  end
  if not is_valid_target_host(target.host) then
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
    return { allow = false, mode = mode, code = state_action, detail = "Endpoint state is not runnable." }
  end
  if not is_integer(target.port) or target.port < 1 or target.port > 65535 then
    return { allow = false, mode = mode, code = "invalid_port", detail = "DNSSEC observation requires an explicit port in 1..65535." }
  end
  local proto = type(target.protocol) == "string" and trim(target.protocol):lower() or ""
  if proto ~= "udp" and proto ~= "tcp" then
    return { allow = false, mode = mode, code = "protocol_mismatch", detail = "DNSSEC observation requires udp or tcp transport." }
  end
  if target.tls == true then
    return { allow = false, mode = mode, code = "tls_forbidden", detail = "Plaintext authoritative DNSSEC observation declines TLS targets." }
  end
  if mode == "identity-filtered" then
    local service = type(target.service) == "string" and trim(target.service):lower() or ""
    if not DNS_SERVICES[service] then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Identity-filtered dispatch requires a dns or domain service label." }
    end
  end
  local check = selected_check(args)
  if not check then
    return { allow = false, mode = mode, code = "invalid_check", detail = "Unsupported dns-policy check selection." }
  end
  local pin_code, pin_detail = evaluate_endpoint_pins(target, args, check, proto)
  if pin_code then
    return { allow = false, mode = mode, check = check, code = pin_code, detail = pin_detail }
  end
  return { allow = true, mode = mode, check = check, code = "allowed", detail = "Target satisfied endpoint and dispatch guards." }
end

local function build_supplied_identity(target)
  local supplied = {
    protocol = type(target.protocol) == "string" and trim(target.protocol):lower() or "",
    port = is_integer(target.port) and target.port or 0,
    tls = target.tls == true,
  }
  local service = non_empty_string(target.service)
  if service then supplied.service = service:sub(1, 64) end
  local product = non_empty_string(target.product)
  if product then supplied.product = product:sub(1, 96) end
  local version = non_empty_string(target.version)
  if version then supplied.version = version:sub(1, 64) end
  local st = non_empty_string(target.state)
  if st then supplied.state = st:sub(1, 32) end
  return supplied
end

local function copy_int_array(value)
  if type(value) ~= "table" then return nil end
  local out = {}
  for i = 1, #value do
    if is_integer(value[i]) then
      out[#out + 1] = value[i]
    end
  end
  if #out == 0 then return nil end
  return out
end

local function build_skipped_output(target, decision)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      module = {
        id = MODULE_ID,
        name = MODULE_NAME,
        transport = "any",
        dispatch_mode = decision.mode,
      },
      identity = {
        supplied = build_supplied_identity(type(target) == "table" and target or {}),
        observed = { confidence = "none" },
      },
      assessment = {
        verdict = "unknown",
        outcome = "skipped",
        confidence = "none",
        summary = "Observation skipped before any DNS lookup.",
      },
      reason = {
        status = "skipped",
        code = decision.code,
        detail = decision.detail,
      },
      io = {
        requests_attempted = 0,
        requests_succeeded = 0,
        requests_failed = 0,
        bytes_received = 0,
        max_requests = CHECKS[decision.check or CHECK_DNSSEC_EXPIRED].max_requests,
      },
    },
  }
end

-- ---------------------------------------------------------------------------
-- Opt-in checks: open_recursion, dns_version, transfer, dnssec_ds_mismatch and
-- zonemd_failure. Each sends nothing until its explicit policy scope and
-- operator attestation are present, and each capability call is one bounded
-- exchange with the selected endpoint.
-- ---------------------------------------------------------------------------

local function find_plain(s, needle)
  return s:find(needle, 1, true)
end

local function valid_policy_id(value)
  return type(value) == "string"
    and #value >= 1
    and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function contains_any_token(lower_text, tokens)
  if type(lower_text) ~= "string" or lower_text == "" then
    return false
  end
  for _, tok in ipairs(tokens) do
    if find_plain(lower_text, tok) then
      return true
    end
  end
  return false
end

local function is_printable_ascii(s)
  for i = 1, #s do
    local b = s:byte(i)
    if b < 32 or b >= 127 then
      return false
    end
  end
  return true
end

local UINT64_MAX_DECIMAL = "18446744073709551615"

-- Pure-Lua equivalent of the numeric release parse used by the original
-- dns-policy-exposure module: 2 or 3 dot-separated canonical decimal
-- components (no empty part, no leading zero, uint64 range), not all zero.
local function numeric_tuple_valid(core)
  if type(core) ~= "string" or #core == 0 or #core > 32 then
    return false
  end
  if core:find("[^0-9.]") then
    return false
  end
  local count = 0
  local any_nonzero = false
  for part in (core .. "."):gmatch("([^.]*)%.") do
    if part == "" then return false end
    if #part > 1 and part:sub(1, 1) == "0" then return false end
    if #part > #UINT64_MAX_DECIMAL or (#part == #UINT64_MAX_DECIMAL and part > UINT64_MAX_DECIMAL) then
      return false
    end
    count = count + 1
    if part ~= "0" then any_nonzero = true end
  end
  if count < 2 or count > 3 then
    return false
  end
  return any_nonzero
end

local function release_token(trimmed, core)
  local pos = find_plain(trimmed, core)
  local token = core
  if pos then
    local candidate = trimmed:sub(pos):match("^([%w%.%-%+_~]+)")
    if candidate and #candidate >= #core then
      token = candidate
    end
  end
  if #token > 64 then
    token = token:sub(1, 64)
  end
  return token
end

-- Extract a recognizable DNS software release from CHAOS version.bind TXT
-- answers. Returns implementation, release (<= 64 bytes) or nil, nil.
local function extract_disclosed_version(answers)
  if type(answers) ~= "table" or #answers == 0 then
    return nil, nil
  end
  for _, raw in ipairs(answers) do
    if type(raw) == "string" then
      local trimmed = trim(raw)
      if #trimmed > 0 and #trimmed <= 256 and is_printable_ascii(trimmed) then
        local lower = trimmed:lower()
        if not contains_any_token(lower, MASKED_VERSION_TOKENS) then
          local detected_impl = nil
          for _, entry in ipairs(KNOWN_DNS_IMPLEMENTATIONS) do
            if find_plain(lower, entry.token) then
              detected_impl = entry.name
              break
            end
          end

          -- X.Y.Z release token, rejecting bare IPv4 literals such as 192.0.2.1.
          local is_bare_ipv4 = trimmed:match("^%d+%.%d+%.%d+%.%d+$") ~= nil
          local v3 = trimmed:match("(%d+%.%d+%.%d+)")
          if v3 and not is_bare_ipv4 then
            local a_num = tonumber(v3:match("^(%d+)%."))
            if a_num and a_num >= 1 and a_num <= 99 and numeric_tuple_valid(v3) then
              local impl = detected_impl
              if not impl then
                impl = a_num == 9 and "bind" or "dns"
              end
              return impl, release_token(trimmed, v3)
            end
          end

          -- Named implementations that use 2-part versions (e.g. dnsmasq-2.89).
          if detected_impl ~= nil then
            local v2 = trimmed:match("(%d+%.%d+)")
            if v2 and numeric_tuple_valid(v2) then
              return detected_impl, release_token(trimmed, v2)
            end
          end
        end
      end
    end
  end
  return nil, nil
end

local function selected_check_policy(check, args)
  if type(args) ~= "table" then
    return nil, "policy_missing"
  end
  if not VALID_VANTAGES[args.vantage_class] then
    return nil, "vantage_class_missing_or_invalid"
  end
  local policy = { vantage_class = args.vantage_class }
  if CHECKS[check].exposure then
    if not valid_policy_id(args.policy_id) then
      return nil, "policy_id_missing_or_invalid"
    end
    policy.policy_id = args.policy_id
    policy.probe_domain = DEFAULT_PROBE_DOMAIN
    if args.probe_domain ~= nil then
      if not normalize_dns_name(args.probe_domain) then
        return nil, "probe_domain_invalid"
      end
      policy.probe_domain = args.probe_domain
    end
    policy.probe_qtype = DEFAULT_PROBE_QTYPE
    if args.probe_qtype ~= nil then
      if type(args.probe_qtype) ~= "string" or not VALID_PROBE_QTYPES[args.probe_qtype] then
        return nil, "probe_qtype_invalid"
      end
      policy.probe_qtype = args.probe_qtype
    end
    return policy, nil
  end

  local zone = normalize_dns_name(args.zone_name)
  if not zone then
    return nil, "zone_name_missing_or_invalid"
  end
  policy.zone = zone
  if check == "transfer" then
    if args.disallow_axfr ~= true then
      return nil, "axfr_policy_not_enforced"
    end
  elseif check == "dnssec_ds_mismatch" then
    if args.ds_validated ~= true then
      return nil, "ds_not_validated"
    end
    local primary = validate_ds_anchor(args.trust_anchor_ds)
    if not primary then
      return nil, "trust_anchor_ds_missing_or_invalid"
    end
    local parent_ds = { primary }
    if args.trust_anchor_ds_alt ~= nil then
      local alternate = validate_ds_anchor(args.trust_anchor_ds_alt)
      if not alternate then
        return nil, "trust_anchor_ds_alt_invalid"
      end
      if alternate ~= primary then
        parent_ds[#parent_ds + 1] = alternate
      end
    end
    policy.parent_ds = parent_ds
  elseif check == "zonemd_failure" then
    if args.zonemd_authenticated ~= true then
      return nil, "zonemd_not_authenticated"
    end
  end
  return policy, nil
end

-- One bounded capability exchange with I/O accounting. A capability the
-- scanner does not register or grant fails before any I/O; report it as
-- "unavailable" so the caller sends nothing further in this run.
local function call_capability(io_state, name, ...)
  local ok, res = pcall(sirius.call, name, ...)
  if ok and type(res) == "table" then
    io_state.requests_attempted = io_state.requests_attempted + 1
    io_state.requests_succeeded = io_state.requests_succeeded + 1
    return res, nil
  end
  local message = tostring(res)
  if not ok and (message:find('capability "' .. name .. '" denied', 1, true)
      or message:find("unregistered Sirius capability", 1, true)) then
    return nil, "unavailable"
  end
  io_state.requests_attempted = io_state.requests_attempted + 1
  io_state.requests_failed = io_state.requests_failed + 1
  return nil, "failed"
end

-- Each evaluator returns state ("matched" | "not_matched" | "inconclusive"),
-- an optional finding, and bounded observations without record contents.

local function eval_open_recursion(target, policy, io_state)
  local res, call_err = call_capability(io_state, "dns.recursion_probe", policy.probe_domain, policy.probe_qtype)
  if not res then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = call_err == "unavailable" and "capability_unavailable" or "dns_recursion_probe_failed",
      observation_complete = false,
    }
  end
  if res.truncated == true then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = "truncated_response",
      rrset_complete = false,
      observation_complete = false,
    }
  end

  local rcode = type(res.rcode) == "string" and res.rcode or ""
  local ra = res.recursion_available == true
  local aa = res.authoritative == true
  local answer_count = tonumber(res.answer_count or 0) or 0
  if answer_count < 0 then
    answer_count = 0
  end

  if rcode ~= "NOERROR" and rcode ~= "REFUSED" and rcode ~= "NOTIMP" and rcode ~= "NXDOMAIN" then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = "ambiguous_rcode",
      rcode = rcode ~= "" and rcode or "UNKNOWN",
      observation_complete = false,
    }
  end

  local obs = {
    state = "not_matched",
    rrtype = policy.probe_qtype,
    rcode = rcode,
    authoritative = aa,
    recursion_available = ra,
    record_count = answer_count,
    rrset_complete = true,
    observation_complete = true,
  }

  local matched = policy.vantage_class == "external"
    and rcode == "NOERROR"
    and ra == true
    and aa == false
    and answer_count > 0
  if not matched then
    return "not_matched", nil, obs
  end

  obs.state = "matched"
  return "matched", {
    id = "open-recursion",
    title = "DNS recursion available across a restricted trust boundary",
    severity = "medium",
    evidence = string.format(
      "External %s recursion probe for %s %s received a non-authoritative recursive NOERROR reply (RA=1, AA=0) with %d answer record(s).",
      target.protocol, policy.probe_domain, policy.probe_qtype, answer_count
    ),
    references = { REFERENCES.recursion, REFERENCES.recursion_plugin },
    metadata = {
      condition_id = "SCRIBE-DNS-POLICY-OPEN-RECURSION",
      evidence_class = "observed",
      policy_id = policy.policy_id,
      vantage_class = policy.vantage_class,
      policy_match = true,
      probe_domain = policy.probe_domain,
      rrtype = policy.probe_qtype,
      rcode = rcode,
      authoritative = false,
      recursion_available = true,
      validation_state = "not_requested",
      rrset_complete = true,
      record_count = answer_count,
      observation_complete = true,
      transport = target.protocol,
    },
  }, obs
end

local function eval_dns_version(target, policy, io_state)
  local res, call_err = call_capability(io_state, "dns.chaos_txt", "version.bind")
  if not res then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = call_err == "unavailable" and "capability_unavailable" or "dns_chaos_txt_failed",
      observation_complete = false,
    }
  end
  if res.truncated == true then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = "truncated_response",
      rrset_complete = false,
      observation_complete = false,
    }
  end

  local rcode = type(res.rcode) == "string" and res.rcode or ""
  local aa = res.authoritative == true
  local answers = type(res.answers) == "table" and res.answers or {}
  local record_count = #answers

  if rcode == "REFUSED" or rcode == "NXDOMAIN" or rcode == "NOTIMP" then
    return "not_matched", nil, {
      state = "not_matched",
      rrtype = "TXT",
      rcode = rcode,
      authoritative = aa,
      record_count = 0,
      rrset_complete = true,
      observation_complete = true,
    }
  end
  if rcode ~= "NOERROR" then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = "ambiguous_rcode",
      rcode = rcode ~= "" and rcode or "UNKNOWN",
      observation_complete = false,
    }
  end

  local impl, observed_release = extract_disclosed_version(answers)
  local obs = {
    state = "not_matched",
    rrtype = "TXT",
    rcode = rcode,
    authoritative = aa,
    record_count = record_count,
    rrset_complete = true,
    observation_complete = true,
    disclosed = impl ~= nil and observed_release ~= nil,
  }
  local matched = policy.vantage_class == "external" and impl ~= nil and observed_release ~= nil
  if not matched then
    return "not_matched", nil, obs
  end

  obs.state = "matched"
  obs.detected_implementation = impl
  obs.observed_release = observed_release
  return "matched", {
    id = "dns-version",
    title = "DNS server publishes its exact build outside inventory policy",
    severity = "low",
    evidence = string.format(
      "External %s CHAOS TXT query for version.bind disclosed a self-reported %s release (%s) outside inventory disclosure policy.",
      target.protocol, impl, observed_release
    ),
    references = { REFERENCES.version, REFERENCES.version_plugin },
    metadata = {
      condition_id = "SCRIBE-DNS-POLICY-DNS-VERSION",
      evidence_class = "policy",
      policy_id = policy.policy_id,
      vantage_class = policy.vantage_class,
      policy_match = true,
      qname = "version.bind",
      rrclass = "CH",
      rrtype = "TXT",
      rcode = rcode,
      authoritative = aa,
      validation_state = "not_applicable",
      rrset_complete = true,
      record_count = record_count,
      observation_complete = true,
      detected_implementation = impl,
      observed_release = observed_release,
      self_reported = true,
      transport = target.protocol,
    },
  }, obs
end

local function eval_transfer(policy, io_state)
  local res, call_err = call_capability(io_state, "dns.axfr_summary", { zone = policy.zone })
  if not res then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = call_err == "unavailable" and "capability_unavailable" or "capability_failed",
      rrtype = "AXFR",
      validation_state = "capability_error",
      observation_complete = false,
    }
  end

  local complete = res.complete == true
  local transfer_completed = res.transfer_completed == true
  local truncated = res.truncated == true
  local rcode = type(res.rcode) == "string" and res.rcode or ""
  local record_count = is_integer(res.record_count) and res.record_count or 0

  if complete and transfer_completed and not truncated and record_count >= 2 then
    return "matched", {
      id = "transfer",
      title = "DNS zone transfer authorized across a restricted trust boundary",
      severity = "medium",
      evidence = string.format(
        "Unauthenticated TCP AXFR completed from %s vantage against policy (rcode=%s, record_count=%d); zone record contents were not retained.",
        policy.vantage_class, rcode, record_count
      ),
      references = { REFERENCES.transfer, REFERENCES.transfer_plugin },
      metadata = {
        condition_id = "SCRIBE-DNS-POLICY-TRANSFER",
        evidence_class = "observed",
        rrtype = "AXFR",
        authoritative = true,
        validation_state = "transfer_permitted",
        vantage_class = policy.vantage_class,
        rrset_complete = true,
        record_count = record_count,
        observation_complete = true,
      },
    }, {
      state = "matched",
      rrtype = "AXFR",
      authoritative = true,
      validation_state = "transfer_permitted",
      rrset_complete = true,
      rcode = rcode,
      transfer_completed = true,
      record_count = record_count,
      truncated = false,
      observation_complete = true,
    }
  end

  if complete and not transfer_completed and not truncated and (rcode == "REFUSED" or rcode == "NOTAUTH") then
    return "not_matched", nil, {
      state = "not_matched",
      rrtype = "AXFR",
      authoritative = false,
      validation_state = "transfer_refused",
      rrset_complete = true,
      rcode = rcode,
      transfer_completed = false,
      record_count = record_count,
      truncated = false,
      observation_complete = true,
    }
  end

  local reason = "axfr_incomplete"
  if truncated then
    reason = "axfr_truncated"
  elseif rcode ~= "" and rcode ~= "NOERROR" then
    reason = "axfr_error_rcode"
  end
  return "inconclusive", nil, {
    state = "inconclusive",
    reason = reason,
    rrtype = "AXFR",
    authoritative = false,
    validation_state = reason,
    rrset_complete = false,
    rcode = rcode,
    transfer_completed = transfer_completed,
    record_count = record_count,
    truncated = truncated,
    observation_complete = false,
  }
end

local function eval_ds_mismatch(policy, io_state)
  local res, call_err = call_capability(io_state, "dns.ds_check", {
    zone = policy.zone,
    parent_ds = policy.parent_ds,
  })
  if not res then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = call_err == "unavailable" and "capability_unavailable" or "capability_failed",
      rrtype = "DNSKEY",
      validation_state = "capability_error",
      observation_complete = false,
    }
  end

  local complete = res.complete == true
  local rcode = type(res.rcode) == "string" and res.rcode or ""
  local authoritative = res.authoritative == true
  local truncated = res.truncated == true
  local dnskey_count = is_integer(res.dnskey_count) and res.dnskey_count or 0
  local eligible_dnskey_count = is_integer(res.eligible_dnskey_count) and res.eligible_dnskey_count or 0
  local supported_ds_count = is_integer(res.supported_ds_count) and res.supported_ds_count or 0
  local matched_ds_count = is_integer(res.matched_ds_count) and res.matched_ds_count or 0
  local ds_mismatch = res.ds_mismatch == true

  if not complete or truncated or rcode ~= "NOERROR" or supported_ds_count <= 0 then
    local reason = "dnskey_incomplete"
    if truncated then
      reason = "dnskey_truncated"
    elseif rcode ~= "" and rcode ~= "NOERROR" then
      reason = "dnskey_error_rcode"
    elseif supported_ds_count <= 0 then
      reason = "unsupported_ds_algorithm"
    end
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = reason,
      rrtype = "DNSKEY",
      authoritative = authoritative,
      validation_state = reason,
      rrset_complete = false,
      record_count = dnskey_count,
      rcode = rcode,
      truncated = truncated,
      eligible_dnskey_count = eligible_dnskey_count,
      supported_ds_count = supported_ds_count,
      matched_ds_count = matched_ds_count,
      observation_complete = false,
    }
  end

  local obs = {
    state = "not_matched",
    rrtype = "DNSKEY",
    authoritative = authoritative,
    validation_state = "ds_matched",
    rrset_complete = true,
    record_count = dnskey_count,
    eligible_dnskey_count = eligible_dnskey_count,
    supported_ds_count = supported_ds_count,
    matched_ds_count = matched_ds_count,
    ds_mismatch = false,
    rcode = rcode,
    truncated = false,
    observation_complete = true,
  }

  if ds_mismatch then
    obs.state = "matched"
    obs.validation_state = "ds_mismatch"
    obs.ds_mismatch = true
    return "matched", {
      id = "dnssec-ds-mismatch",
      title = "Parent DS cannot authenticate any child DNSKEY",
      severity = "high",
      evidence = string.format(
        "Validated parent DS RRset (%d supported DS record(s)) matched 0 of %d eligible child DNSKEY record(s) (total DNSKEY=%d, rcode=%s, authoritative=%s).",
        supported_ds_count, eligible_dnskey_count, dnskey_count, rcode, tostring(authoritative)
      ),
      references = { REFERENCES.dnssec },
      metadata = {
        condition_id = "SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH",
        evidence_class = "observed",
        rrtype = "DNSKEY",
        authoritative = authoritative,
        validation_state = "ds_mismatch",
        vantage_class = policy.vantage_class,
        rrset_complete = true,
        record_count = dnskey_count,
        eligible_dnskey_count = eligible_dnskey_count,
        supported_ds_count = supported_ds_count,
        matched_ds_count = matched_ds_count,
        observation_complete = true,
      },
    }, obs
  end

  if matched_ds_count >= 1 then
    return "not_matched", nil, obs
  end

  return "inconclusive", nil, {
    state = "inconclusive",
    reason = "ds_inconsistent_state",
    rrtype = "DNSKEY",
    authoritative = authoritative,
    validation_state = "inconclusive",
    rrset_complete = false,
    record_count = dnskey_count,
    rcode = rcode,
    observation_complete = false,
  }
end

local function eval_zonemd(policy, io_state)
  local res, call_err = call_capability(io_state, "dns.zonemd_verify", { zone = policy.zone })
  if not res then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = call_err == "unavailable" and "capability_unavailable" or "capability_failed",
      rrtype = "ZONEMD",
      validation_state = "capability_error",
      observation_complete = false,
    }
  end

  local complete = res.complete == true
  local rcode = type(res.rcode) == "string" and res.rcode or ""
  local same_serial = res.same_serial == true
  local zonemd_present = res.zonemd_present == true
  local supported_scheme = res.supported_scheme == true
  local digest_matched = res.digest_matched == true
  local record_count = is_integer(res.record_count) and res.record_count or 0

  if not complete or rcode ~= "NOERROR" or not zonemd_present or not supported_scheme or not same_serial then
    local reason = "zonemd_incomplete"
    if not complete then
      if rcode ~= "" and rcode ~= "NOERROR" then
        reason = "zonemd_transfer_error"
      else
        reason = "zonemd_incomplete_transfer"
      end
    elseif rcode ~= "NOERROR" then
      reason = "zonemd_error_rcode"
    elseif not zonemd_present then
      reason = "zonemd_absent"
    elseif not supported_scheme then
      reason = "zonemd_unsupported_scheme"
    elseif not same_serial then
      reason = "zonemd_serial_mismatch"
    end
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = reason,
      rrtype = "ZONEMD",
      authoritative = false,
      validation_state = reason,
      rrset_complete = false,
      record_count = record_count,
      rcode = rcode,
      same_serial = same_serial,
      zonemd_present = zonemd_present,
      supported_scheme = supported_scheme,
      digest_matched = digest_matched,
      observation_complete = false,
    }
  end

  local obs = {
    state = "not_matched",
    rrtype = "ZONEMD",
    authoritative = true,
    validation_state = "digest_matched",
    rrset_complete = true,
    record_count = record_count,
    rcode = rcode,
    same_serial = true,
    zonemd_present = true,
    supported_scheme = true,
    digest_matched = digest_matched,
    observation_complete = true,
  }
  if digest_matched then
    return "not_matched", nil, obs
  end

  obs.state = "matched"
  obs.validation_state = "digest_mismatch"
  return "matched", {
    id = "zonemd-failure",
    title = "Signed ZONEMD does not match the operator-owned DNS zone",
    severity = "high",
    evidence = string.format(
      "Authenticated ZONEMD digest verification failed against a complete same-serial AXFR snapshot (rcode=%s, record_count=%d); zone record contents were not retained.",
      rcode, record_count
    ),
    references = { REFERENCES.zonemd },
    metadata = {
      condition_id = "SCRIBE-DNS-POLICY-ZONEMD-FAILURE",
      evidence_class = "observed",
      rrtype = "ZONEMD",
      authoritative = true,
      validation_state = "digest_mismatch",
      vantage_class = policy.vantage_class,
      rrset_complete = true,
      record_count = record_count,
      same_serial = true,
      zonemd_present = true,
      supported_scheme = true,
      digest_matched = false,
      observation_complete = true,
    },
  }, obs
end

local CHECK_EVALUATORS = {
  open_recursion = { { condition = "open_recursion", eval = eval_open_recursion, target = true } },
  dns_version = { { condition = "dns_version", eval = eval_dns_version, target = true } },
  open_recursion_and_dns_version = {
    { condition = "open_recursion", eval = eval_open_recursion, target = true },
    { condition = "dns_version", eval = eval_dns_version, target = true },
  },
  transfer = { { condition = "transfer", eval = eval_transfer } },
  dnssec_ds_mismatch = { { condition = "dnssec_ds_mismatch", eval = eval_ds_mismatch } },
  zonemd_failure = { { condition = "zonemd_failure", eval = eval_zonemd } },
}

local function run_selected_check(target, args, mode, check)
  local plan = CHECK_EVALUATORS[check]
  if not plan then
    return build_skipped_output(target, {
      mode = mode,
      code = "invalid_check",
      detail = "Unsupported dns-policy check selection.",
    })
  end

  local io_state = {
    requests_attempted = 0,
    requests_succeeded = 0,
    requests_failed = 0,
    bytes_received = 0,
    max_requests = CHECKS[check].max_requests,
  }
  local module_info = {
    id = MODULE_ID,
    name = MODULE_NAME,
    transport = target.protocol,
    dispatch_mode = mode,
    check = check,
  }
  local conditions = {}
  for _, step in ipairs(plan) do
    conditions[step.condition] = "unknown"
  end

  local policy, policy_err = selected_check_policy(check, args)
  if not policy then
    return {
      verdict = "unknown",
      data = {
        schema_version = 1,
        module = module_info,
        identity = { supplied = build_supplied_identity(target), observed = { confidence = "none" } },
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Policy scope or operator attestation for the selected dns-policy check is absent or invalid; no DNS query was sent.",
          observations = {
            observation_complete = false,
            conditions = conditions,
          },
        },
        reason = {
          status = "unknown",
          code = policy_err,
          detail = "The selected check requires its explicit policy scope and attestation before any live DNS exchange.",
        },
        io = io_state,
      },
    }
  end

  local observations = {
    vantage_class = policy.vantage_class,
    conditions = conditions,
  }
  local findings = {}
  local any_inconclusive = false
  local any_complete = false
  local first_reason = nil
  local unavailable = false
  for _, step in ipairs(plan) do
    local state, finding, obs
    if unavailable then
      state, obs = "inconclusive", {
        state = "inconclusive",
        reason = "capability_unavailable",
        observation_complete = false,
      }
    elseif step.target then
      state, finding, obs = step.eval(target, policy, io_state)
    else
      state, finding, obs = step.eval(policy, io_state)
    end
    observations[step.condition] = obs
    if type(obs) == "table" and obs.reason == "capability_unavailable" then
      unavailable = true
    end
    if state == "matched" then
      conditions[step.condition] = "matched"
      findings[#findings + 1] = finding
      any_complete = true
    elseif state == "not_matched" then
      conditions[step.condition] = "not_matched"
      any_complete = true
    else
      any_inconclusive = true
      first_reason = first_reason or (type(obs) == "table" and obs.reason) or "inconclusive"
    end
  end
  observations.observation_complete = not any_inconclusive

  local verdict, outcome, confidence, reason_status, reason_code, summary
  if #findings > 0 then
    verdict, outcome, confidence = "vulnerable", "matched", "high"
    reason_status, reason_code = "none", "policy_condition_matched"
    summary = "The selected dns-policy check observed a policy condition on the assessed DNS endpoint."
  elseif any_inconclusive then
    verdict, outcome, confidence = "unknown", "inconclusive", "none"
    reason_status, reason_code = "unknown", first_reason
    summary = "The selected dns-policy check could not establish complete attributable evidence."
  else
    verdict, outcome, confidence = "not_vulnerable", "not_matched", "high"
    reason_status, reason_code = "none", "policy_condition_not_matched"
    summary = "The selected dns-policy check observed complete evidence that the policy condition is absent."
  end

  local output = {
    verdict = verdict,
    data = {
      schema_version = 1,
      module = module_info,
      identity = {
        supplied = build_supplied_identity(target),
        observed = any_complete and { service = "dns", confidence = "high" } or { confidence = "none" },
      },
      assessment = {
        verdict = verdict,
        outcome = outcome,
        confidence = confidence,
        summary = summary,
        observations = observations,
      },
      reason = {
        status = reason_status,
        code = reason_code,
        detail = summary,
      },
      io = io_state,
    },
  }
  if #findings > 0 then
    output.findings = findings
  end
  return output
end

local admitted_mode

return {
  api_version = 1,
  rule = function(target, args)
    local decision = evaluate_dispatch(target, args)
    if not decision.allow then
      log("dispatch_skip module=" .. MODULE_ID .. " mode=" .. decision.mode .. " code=" .. decision.code)
      return false
    end
    admitted_mode = decision.mode
    return true
  end,
  action = function(target, args)
    local mode = admitted_mode
    admitted_mode = nil
    if not mode then
      local decision = evaluate_dispatch(target, args)
      if not decision.allow then
        return build_skipped_output(target, decision)
      end
      mode = decision.mode
    end

    local check = selected_check(args)
    if check ~= CHECK_DNSSEC_EXPIRED then
      return run_selected_check(target, args, mode, check)
    end

    local io_state = {
      requests_attempted = 0,
      requests_succeeded = 0,
      requests_failed = 0,
      bytes_received = 0,
      max_requests = MAX_REQUESTS,
    }

    local policy, policy_err = selected_policy(args)
    if not policy then
      return {
        verdict = "unknown",
        data = {
          schema_version = 1,
          module = { id = MODULE_ID, name = MODULE_NAME, transport = target.protocol, dispatch_mode = mode },
          identity = { supplied = build_supplied_identity(target), observed = { confidence = "none" } },
          assessment = {
            verdict = "unknown",
            outcome = "inconclusive",
            confidence = "none",
            summary = "DNSSEC policy scope, trust anchor, or clock reliability attestation is absent or invalid; no DNS query was sent.",
            observations = {
              observation_complete = false,
              conditions = {
                dnssec_expired = "unknown",
              },
            },
          },
          reason = {
            status = "unknown",
            code = policy_err,
            detail = "Explicit zone_name, rrtype, trust_anchor_ds, vantage_class, and clock_reliable=true are required before live DNSSEC assessment.",
          },
          io = io_state,
        },
      }
    end

    local ok, resp = pcall(sirius.call, "dns.dnssec_rrset", {
      zone_name = policy.zone_name,
      rrset_name = policy.rrset_name,
      rrtype = policy.rrtype,
      trust_anchors = policy.trust_anchors,
      clock_uncertainty_seconds = policy.clock_uncertainty_seconds,
    })
    if not ok or type(resp) ~= "table" then
      io_state.requests_attempted = 1
      io_state.requests_failed = 1
      return {
        verdict = "unknown",
        data = {
          schema_version = 1,
          module = { id = MODULE_ID, name = MODULE_NAME, transport = target.protocol, dispatch_mode = mode },
          identity = { supplied = build_supplied_identity(target), observed = { confidence = "none" } },
          assessment = {
            verdict = "unknown",
            outcome = "unavailable",
            confidence = "none",
            summary = "DNSSEC authoritative lookup failed or host runtime does not expose dns.dnssec_rrset.",
            observations = {
              zone_name = policy.zone_name,
              rrset_name = policy.rrset_name,
              rrtype = policy.rrtype,
              vantage_class = policy.vantage_class,
              observation_complete = false,
              conditions = {
                dnssec_expired = "unknown",
              },
            },
          },
          reason = {
            status = "unavailable",
            code = "dnssec_capability_or_transport_error",
            detail = "Bounded non-recursive DNSSEC lookup could not complete.",
          },
          io = io_state,
        },
      }
    end

    local queries_sent = is_integer(resp.queries_sent) and resp.queries_sent or 1
    io_state.requests_attempted = queries_sent
    io_state.requests_succeeded = queries_sent
    if is_integer(resp.wire_bytes) and resp.wire_bytes > 0 then
      io_state.bytes_received = resp.wire_bytes
    end

    local validation_state = type(resp.validation_state) == "string" and resp.validation_state or "unknown"
    local authoritative = resp.authoritative == true
    local rrset_complete = resp.rrset_complete == true
    local observation_complete = resp.observation_complete == true
    local trust_anchor_matched = resp.trust_anchor_matched == true
    local clock_sane = resp.clock_sane == true
    local record_count = is_integer(resp.record_count) and resp.record_count or 0
    local signature_count = is_integer(resp.signature_count) and resp.signature_count or 0
    local verified_sig_count = is_integer(resp.verified_signature_count) and resp.verified_signature_count or 0
    local valid_sig_count = is_integer(resp.valid_signature_count) and resp.valid_signature_count or 0
    local expired_sig_count = is_integer(resp.expired_signature_count) and resp.expired_signature_count or 0
    local not_yet_valid_sig_count = is_integer(resp.not_yet_valid_signature_count) and resp.not_yet_valid_signature_count or 0
    local invalid_window_sig_count = is_integer(resp.invalid_window_signature_count) and resp.invalid_window_signature_count or 0
    local clock_uncertain_sig_count = is_integer(resp.clock_uncertain_signature_count) and resp.clock_uncertain_signature_count or 0
    local unsupported_alg_sig_count = is_integer(resp.unsupported_algorithm_signature_count) and resp.unsupported_algorithm_signature_count or 0
    local untrusted_or_invalid_sig_count = is_integer(resp.untrusted_or_invalid_signature_count) and resp.untrusted_or_invalid_signature_count or 0
    local valid_alternate_present = resp.valid_alternate_present == true

    local observed_identity = {
      service = authoritative and "dns" or nil,
      confidence = authoritative and "high" or "none",
    }

    local observations = {
      zone_name = policy.zone_name,
      rrset_name = policy.rrset_name,
      rrtype = policy.rrtype,
      vantage_class = policy.vantage_class,
      authoritative = authoritative,
      rrset_complete = rrset_complete,
      observation_complete = observation_complete,
      record_count = record_count,
      trust_anchor_matched = trust_anchor_matched,
      dnskey_validated = resp.dnskey_validated == true,
      validation_state = validation_state,
      signature_count = signature_count,
      verified_signature_count = verified_sig_count,
      valid_signature_count = valid_sig_count,
      expired_signature_count = expired_sig_count,
      not_yet_valid_signature_count = not_yet_valid_sig_count,
      invalid_window_signature_count = invalid_window_sig_count,
      clock_uncertain_signature_count = clock_uncertain_sig_count,
      unsupported_algorithm_signature_count = unsupported_alg_sig_count,
      untrusted_or_invalid_signature_count = untrusted_or_invalid_sig_count,
      valid_alternate_present = valid_alternate_present,
      clock_sane = clock_sane,
      clock_reliable = policy.clock_reliable,
      clock_uncertainty_seconds = policy.clock_uncertainty_seconds,
      conditions = {
        dnssec_expired = "unknown",
      },
    }
    if is_integer(resp.observed_at_unix) then
      observations.observed_at_unix = resp.observed_at_unix
    end
    if type(resp.dnskey_validation_state) == "string" then
      observations.dnskey_validation_state = resp.dnskey_validation_state
    end

    local findings = {}
    local verdict = "unknown"
    local outcome = "inconclusive"
    local confidence = "none"
    local reason_code = validation_state
    local summary = "DNSSEC signature validity could not be definitively established from complete trust-anchored authoritative evidence."

    if not clock_sane then
      observations.validation_state = "clock_insane"
      reason_code = "clock_insane"
      summary = "Host observation clock failed sanity verification; DNSSEC validity window remains unknown."
    elseif observation_complete and rrset_complete and authoritative and trust_anchor_matched then
      if (validation_state == "valid" or validation_state == "valid_with_alternate") and valid_sig_count >= 1 then
        observations.conditions.dnssec_expired = "not_matched"
        outcome = "not_matched"
        confidence = "high"
        reason_code = validation_state
        if valid_alternate_present then
          summary = "Designated trust-anchored RRset retains at least one currently valid DNSSEC signature alongside an expired alternate signature."
        else
          summary = "Designated trust-anchored RRset is covered by a currently valid DNSSEC signature."
        end
      elseif OUT_OF_WINDOW_STATES[validation_state]
          and verified_sig_count >= 1
          and valid_sig_count == 0
          and clock_uncertain_sig_count == 0
          and unsupported_alg_sig_count == 0 then
        observations.conditions.dnssec_expired = "matched"
        verdict = "vulnerable"
        outcome = "matched"
        confidence = "high"
        reason_code = "dnssec_signatures_out_of_window"
        summary = "Every applicable trust-anchored DNSSEC signature for the designated RRset is strictly outside its validity window."

        local meta = {
          schema_version = 1,
          evidence_class = "observed",
          zone_name = policy.zone_name,
          rrset_name = policy.rrset_name,
          rrtype = policy.rrtype,
          authoritative = true,
          validation_state = validation_state,
          vantage_class = policy.vantage_class,
          rrset_complete = true,
          observation_complete = true,
          record_count = record_count,
          signature_count = signature_count,
          verified_signature_count = verified_sig_count,
          valid_signature_count = 0,
          expired_signature_count = expired_sig_count,
          not_yet_valid_signature_count = not_yet_valid_sig_count,
          invalid_window_signature_count = invalid_window_sig_count,
          clock_uncertain_signature_count = 0,
          unsupported_algorithm_signature_count = 0,
          untrusted_or_invalid_signature_count = untrusted_or_invalid_sig_count,
          trust_anchor_matched = true,
          clock_uncertainty_seconds = policy.clock_uncertainty_seconds,
          clock_reliable = true,
          transport = target.protocol,
        }
        if is_integer(resp.observed_at_unix) then
          meta.observed_at_unix = resp.observed_at_unix
        end
        local anchor_tags = copy_int_array(resp.trust_anchor_key_tags)
        if anchor_tags then meta.trust_anchor_key_tags = anchor_tags end
        local verified_tags = copy_int_array(resp.verified_key_tags)
        if verified_tags then meta.verified_key_tags = verified_tags end
        local verified_algs = copy_int_array(resp.verified_algorithms)
        if verified_algs then meta.verified_algorithms = verified_algs end
        if is_integer(resp.latest_expiration_unix) then
          meta.latest_expiration_unix = resp.latest_expiration_unix
        end
        if is_integer(resp.earliest_inception_unix) then
          meta.earliest_inception_unix = resp.earliest_inception_unix
        end

        findings[1] = {
          id = "dnssec-expired",
          title = "Published DNSSEC signatures cannot establish a currently valid signed RRset",
          severity = "medium",
          evidence = "Every cryptographically verified trust-anchored DNSSEC signature covering the designated RRset is outside its validity window beyond configured clock uncertainty.",
          references = { REFERENCES.dnssec },
          metadata = meta,
        }
      end
    end

    local output = {
      verdict = verdict,
      data = {
        schema_version = 1,
        module = {
          id = MODULE_ID,
          name = MODULE_NAME,
          transport = target.protocol,
          dispatch_mode = mode,
        },
        identity = {
          supplied = build_supplied_identity(target),
          observed = observed_identity,
        },
        assessment = {
          verdict = verdict,
          outcome = outcome,
          confidence = confidence,
          summary = summary,
          observations = observations,
        },
        reason = {
          status = verdict == "vulnerable" and "none" or "unknown",
          code = reason_code,
          detail = summary,
        },
        io = io_state,
      },
    }
    if #findings > 0 then
      output.findings = findings
    end
    return output
  end,
}
