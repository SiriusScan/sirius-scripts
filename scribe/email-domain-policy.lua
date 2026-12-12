-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["udp","tcp"]}

local MODULE_ID = "email-domain-policy"
local MODULE_NAME = "Email Domain Policy"
local MAX_REQUESTS = 4
-- Opt-in SMTP DANE check (check_dane=true): one dns.dane_smtp_check
-- STARTTLS observation, only on the operator-pinned SMTP endpoint.
local DANE_MAX_REQUESTS = 1
local DANE_CAPABILITY = "dns.dane_smtp_check"

local REFERENCES = {
  spf = "https://www.rfc-editor.org/rfc/rfc7208.html",
  mx = "https://www.rfc-editor.org/rfc/rfc7505.html",
  dmarc = "https://www.rfc-editor.org/rfc/rfc9989.html",
  dkim = "https://www.rfc-editor.org/rfc/rfc8301.html",
  dkim_rfc6376 = "https://www.rfc-editor.org/rfc/rfc6376.html",
  dane = "https://www.rfc-editor.org/rfc/rfc7672.html",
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

local SMTP_SERVICES = {
  smtp = true,
  submission = true,
}

local VALID_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local ZERO128 = { 0, 0, 0, 0 }
local MAX128 = { 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF }

local function is_integer(value)
  return type(value) == "number" and math.type(value) == "integer"
end

local function trim(text)
  return text:match("^%s*(.-)%s*$") or ""
end

local function trim_wsp(text)
  return text:match("^[ \t]*(.-)[ \t]*$") or ""
end

-- Plain substring search returning a 1-based absolute index in s.
-- Avoids relying on string.find(..., init, true) offset behavior across Lua VMs.
local function find_plain(s, needle, init)
  local start = init or 1
  local nlen = #needle
  if nlen == 0 then return start end
  if nlen == 1 then
    local target = needle:byte(1)
    for i = start, #s do
      if s:byte(i) == target then return i end
    end
    return nil
  end
  local limit = #s - nlen + 1
  for i = start, limit do
    if s:sub(i, i + nlen - 1) == needle then
      return i
    end
  end
  return nil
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

-- Strict ASCII LDH mail domain validator. Rejects IPv4/IPv6 literals,
-- leading/trailing dots, underscores, whitespace, control characters,
-- and all-numeric final labels.
local function normalize_mail_domain(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 253 then return nil end
  if raw:sub(1, 1) == "." or raw:sub(-1) == "." or find_plain(raw, ":", 1) then return nil end
  local labels = {}
  local pos = 1
  while pos <= #raw do
    local dot = find_plain(raw, ".", pos)
    local label = dot and raw:sub(pos, dot - 1) or raw:sub(pos)
    if #label == 0 or #label > 63 then return nil end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then return nil end
    if not label:match("^[A-Za-z0-9%-]+$") then return nil end
    labels[#labels + 1] = label:lower()
    if not dot then break end
    pos = dot + 1
  end
  if #labels == 0 then return nil end
  if labels[#labels]:match("^[0-9]+$") then return nil end
  return table.concat(labels, ".")
end

local function optional_bool(args, key, default_val)
  local v = args[key]
  if v == nil then return default_val, true end
  if type(v) ~= "boolean" then return nil, false end
  return v, true
end

-- Strict DNS sub-domain selector validator (RFC 6376 §3.1).
local function normalize_dkim_selector(raw, domain)
  if type(raw) ~= "string" or #raw == 0 or #raw > 240 then return nil end
  if raw:sub(1, 1) == "." or raw:sub(-1) == "." or find_plain(raw, ":", 1) then return nil end
  local labels = {}
  local pos = 1
  while pos <= #raw do
    local dot = find_plain(raw, ".", pos)
    local label = dot and raw:sub(pos, dot - 1) or raw:sub(pos)
    if #label == 0 or #label > 63 then return nil end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then return nil end
    if not label:match("^[A-Za-z0-9_%-]+$") then return nil end
    labels[#labels + 1] = label:lower()
    if not dot then break end
    pos = dot + 1
  end
  if #labels == 0 then return nil end
  local selector = table.concat(labels, ".")
  if #(selector .. "._domainkey." .. domain) > 253 then return nil end
  return selector
end

local function selected_policy(args)
  if type(args) ~= "table" then return nil, "policy_missing" end
  local domain = normalize_mail_domain(args.mail_domain)
  if not domain then return nil, "mail_domain_missing_or_invalid" end

  local dkim_selector = nil
  if args.dkim_selector ~= nil then
    dkim_selector = normalize_dkim_selector(args.dkim_selector, domain)
    if not dkim_selector then return nil, "dkim_selector_invalid" end
  end

  local check_spf, ok1 = optional_bool(args, "check_spf", true)
  local check_mx, ok2 = optional_bool(args, "check_mx", true)
  local require_spf, ok3 = optional_bool(args, "require_spf", false)
  local require_dmarc_enforcement, ok4 = optional_bool(args, "require_dmarc_enforcement", false)
  local require_dmarc, ok5 = optional_bool(args, "require_dmarc", false)
  local check_dane, ok6 = optional_bool(args, "check_dane", false)
  if not (ok1 and ok2 and ok3 and ok4 and ok5 and ok6) then
    return nil, "invalid_policy_flag"
  end

  local has_policy_ctx = false
  if args.policy_id ~= nil or args.vantage_class ~= nil then
    if type(args.policy_id) ~= "string" or #args.policy_id == 0 or #args.policy_id > 64
        or not args.policy_id:match("^[A-Za-z0-9][A-Za-z0-9._%-]*$") then
      return nil, "policy_id_missing_or_invalid"
    end
    if not VALID_VANTAGES[args.vantage_class] then
      return nil, "vantage_class_missing_or_invalid"
    end
    has_policy_ctx = true
  elseif not dkim_selector and not check_dane then
    return nil, "policy_id_missing_or_invalid"
  end

  local run_spf = has_policy_ctx and check_spf
  local run_mx = has_policy_ctx and check_mx
  local run_dmarc = has_policy_ctx and require_dmarc_enforcement
  if not run_spf and not run_mx and not run_dmarc and not (has_policy_ctx and require_dmarc) and not dkim_selector
      and not check_dane then
    return nil, "no_checks_enabled"
  end

  return {
    mail_domain = domain,
    policy_id = has_policy_ctx and args.policy_id or nil,
    vantage_class = has_policy_ctx and args.vantage_class or nil,
    check_spf = run_spf,
    check_mx = run_mx,
    require_spf = has_policy_ctx and require_spf,
    require_dmarc_enforcement = run_dmarc,
    require_dmarc = has_policy_ctx and require_dmarc,
    dkim_selector = dkim_selector,
    check_dane = check_dane,
    dns_checks = run_spf or run_mx or run_dmarc or (has_policy_ctx and require_dmarc) or dkim_selector ~= nil,
  }, nil
end

-- === RFC 7672 SMTP DANE (opt-in, check_dane=true) ===

local function parse_tlsa_uint(raw, max_val)
  if type(raw) ~= "string" or #raw == 0 or #raw > 3 or not raw:match("^[0-9]+$") then
    return nil
  end
  local n = tonumber(raw, 10)
  if not is_integer(n) or n < 0 or n > max_val then return nil end
  return n
end

-- Parses "<usage>-<selector>-<matching_type>-<hex>" into
-- "<usage> <selector> <matching_type> <hex>". Rejects malformed syntax,
-- out-of-range fields, and invalid SHA-256/SHA-512 association lengths.
local function parse_tlsa_identifier(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 253 then return nil end
  local u_s, sel_s, mt_s, hex_s = raw:match("^([0-9]+)%-([0-9]+)%-([0-9]+)%-([0-9A-Fa-f]+)$")
  if not u_s then return nil end
  local usage = parse_tlsa_uint(u_s, 255)
  local selector = parse_tlsa_uint(sel_s, 255)
  local matching_type = parse_tlsa_uint(mt_s, 255)
  if not usage or not selector or not matching_type then return nil end
  if #hex_s == 0 or (#hex_s % 2) ~= 0 then return nil end
  if usage <= 3 and selector <= 1 and matching_type <= 2 then
    if matching_type == 1 and #hex_s ~= 64 then return nil end
    if matching_type == 2 and #hex_s ~= 128 then return nil end
  end
  return string.format("%d %d %d %s", usage, selector, matching_type, hex_s:lower())
end

-- True only when the operator enabled check_dane and pinned this exact
-- endpoint (IP and port). Every other endpoint never reaches the DANE path.
local function dane_endpoint_selected(target, args)
  if type(args) ~= "table" or args.check_dane ~= true or type(target) ~= "table" then
    return false
  end
  local ip, port = args.dane_endpoint_ip, args.dane_endpoint_port
  if type(ip) ~= "string" or ip == "" or type(port) ~= "number" or port ~= math.floor(port)
      or port < 1 or port > 65535 then
    return false
  end
  return type(target.ip) == "string" and target.ip:lower() == ip:lower() and target.port == port
end

-- Returns "dane" for the pinned SMTP endpoint, "dane_unselected" for any
-- other endpoint of a DANE-only selection (no DNS checks), and "dns" for
-- every other invocation, including all invocations without check_dane.
local function invocation_role(target, args)
  if dane_endpoint_selected(target, args) then return "dane" end
  if type(args) == "table" and args.check_dane == true then
    local policy = selected_policy(args)
    if policy and not policy.dns_checks then return "dane_unselected" end
  end
  return "dns"
end

local function selected_dane(args)
  local mail_host = normalize_mail_domain(args.dane_mail_host)
  if not mail_host then return nil, "invalid_mail_host" end
  if args.dane_tlsa_dnssec_validated ~= true then return nil, "tlsa_not_dnssec_validated" end
  local primary = parse_tlsa_identifier(args.dane_tlsa_record)
  if not primary then return nil, "invalid_tlsa_record" end
  local records = { primary }
  if args.dane_tlsa_record_rollover ~= nil then
    local rollover = parse_tlsa_identifier(args.dane_tlsa_record_rollover)
    if not rollover then return nil, "invalid_tlsa_record_rollover" end
    records[#records + 1] = rollover
  end
  return { mail_host = mail_host, tlsa_records = records }, nil
end

local function evaluate_dispatch(target, args, role)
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
    return { allow = false, mode = mode, code = "invalid_port", detail = "DNS observation requires an explicit port in 1..65535." }
  end
  local proto = type(target.protocol) == "string" and trim(target.protocol):lower() or ""
  if role == "dane" then
    if proto ~= "tcp" then
      return { allow = false, mode = mode, code = "protocol_mismatch", detail = "SMTP DANE observation requires tcp transport." }
    end
    if target.tls == true then
      return { allow = false, mode = mode, code = "tls_forbidden", detail = "SMTP DANE observation requires a cleartext STARTTLS endpoint." }
    end
    if mode == "identity-filtered" then
      local service = type(target.service) == "string" and trim(target.service):lower() or ""
      if not SMTP_SERVICES[service] then
        return { allow = false, mode = mode, code = "identity_mismatch", detail = "Identity-filtered dispatch requires an smtp or submission service label." }
      end
    end
    return { allow = true, mode = mode, code = "allowed", detail = "Target is the pinned SMTP DANE endpoint." }
  end
  if role == "dane_unselected" then
    return { allow = false, mode = mode, code = "dane_endpoint_not_selected", detail = "DANE-only selection skips endpoints other than the pinned SMTP endpoint." }
  end
  if proto ~= "udp" and proto ~= "tcp" then
    return { allow = false, mode = mode, code = "protocol_mismatch", detail = "DNS observation requires udp or tcp transport." }
  end
  if target.tls == true then
    return { allow = false, mode = mode, code = "tls_forbidden", detail = "Plaintext DNS observation declines TLS targets." }
  end
  if mode == "identity-filtered" then
    local service = type(target.service) == "string" and trim(target.service):lower() or ""
    if not DNS_SERVICES[service] then
      return { allow = false, mode = mode, code = "identity_mismatch", detail = "Identity-filtered dispatch requires a dns or domain service label." }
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

-- === DNS RESPONSE CLASSIFICATION (RFC 1034 / RFC 2308) ===

local function classify_dns_response(resp, expected_qname, expected_qtype)
  if not resp or not resp.ok then return "error", "dns_query_failed" end
  if resp.qname ~= expected_qname or resp.qtype ~= expected_qtype then
    return "error", "dns_attribution_mismatch"
  end
  if resp.recursion_desired == true then return "error", "unexpected_recursion_desired" end
  if resp.truncated == true or resp.rrset_truncated == true then return "incomplete", "truncated_response" end
  if resp.has_cname == true then return "ambiguous", "cname_ambiguous" end
  if resp.has_dname == true then return "ambiguous", "dname_ambiguous" end
  if type(resp.other_answer_count) ~= "number" or resp.other_answer_count ~= 0 then
    return "ambiguous", "unexpected_answer_rr"
  end
  if type(resp.records) ~= "table" then return "error", "malformed_records" end

  local soa_count = type(resp.authority_soa_count) == "number" and resp.authority_soa_count or 0
  local ns_count = type(resp.authority_ns_count) == "number" and resp.authority_ns_count or 0
  local rec_count = #resp.records

  if (resp.rcode == "NOERROR" or resp.rcode == "NXDOMAIN") and rec_count == 0 and ns_count > 0 and soa_count == 0 then
    return "referral", "dns_referral"
  end
  if resp.rcode ~= "NOERROR" and resp.rcode ~= "NXDOMAIN" then
    return "error", "dns_rcode_" .. tostring(resp.rcode):lower()
  end
  if resp.authoritative ~= true then
    return "unauthoritative", "unauthoritative_response"
  end
  if resp.rcode == "NOERROR" and rec_count > 0 then
    return "answer", "complete"
  end
  if resp.rcode == "NXDOMAIN" and rec_count > 0 then
    return "ambiguous", "nxdomain_with_answers"
  end
  -- Empty answer (NOERROR NODATA or NXDOMAIN): require complete RFC 2308 denial.
  if ns_count > 0 then
    return "referral", "dns_referral"
  end
  if soa_count ~= 1 then
    return "incomplete", "missing_authority_soa"
  end
  if resp.authority_soa_covers_qname ~= true then
    return "ambiguous", "soa_scope_mismatch"
  end
  if resp.rcode == "NXDOMAIN" then
    return "nxdomain", "authoritative_nxdomain"
  end
  return "nodata", "authoritative_nodata"
end

-- === RFC 7208 SPF v1 PARSER AND REACHABILITY CHECKER ===

local function parse_canonical_uint(s, max_val)
  if type(s) ~= "string" or #s == 0 or #s > 3 then return nil end
  if #s > 1 and s:sub(1, 1) == "0" then return nil end
  if not s:match("^[0-9]+$") then return nil end
  local n = tonumber(s)
  if not n or n < 0 or n > max_val then return nil end
  return n
end

local function parse_ipv4_address(addr)
  local a, b, c, d = addr:match("^([0-9]+)%.([0-9]+)%.([0-9]+)%.([0-9]+)$")
  if not a then return nil end
  local n1 = parse_canonical_uint(a, 255)
  local n2 = parse_canonical_uint(b, 255)
  local n3 = parse_canonical_uint(c, 255)
  local n4 = parse_canonical_uint(d, 255)
  if not (n1 and n2 and n3 and n4) then return nil end
  return (n1 << 24) | (n2 << 16) | (n3 << 8) | n4
end

local function parse_ipv4_cidr(spec)
  if type(spec) ~= "string" or spec == "" then return nil end
  local slash = find_plain(spec, "/", 1)
  local addr_str, cidr = spec, 32
  if slash then
    if find_plain(spec, "/", slash + 1) then return nil end
    addr_str = spec:sub(1, slash - 1)
    cidr = parse_canonical_uint(spec:sub(slash + 1), 32)
    if not cidr then return nil end
  end
  local ip = parse_ipv4_address(addr_str)
  if not ip then return nil end
  if cidr == 0 then
    return { 0, 0xFFFFFFFF }
  end
  local host_bits = 32 - cidr
  local mask = (0xFFFFFFFF << host_bits) & 0xFFFFFFFF
  local lo = ip & mask
  local hi = lo | ((1 << host_bits) - 1)
  return { lo, hi }
end

local function parse_ipv6_groups(part, allow_ipv4_tail)
  if part == "" then return {} end
  local groups = {}
  local pos = 1
  while pos <= #part do
    local colon = find_plain(part, ":", pos)
    local token = colon and part:sub(pos, colon - 1) or part:sub(pos)
    if token == "" then return nil end
    if not colon and allow_ipv4_tail and find_plain(token, ".", 1) then
      local ip4 = parse_ipv4_address(token)
      if not ip4 then return nil end
      groups[#groups + 1] = (ip4 >> 16) & 0xFFFF
      groups[#groups + 1] = ip4 & 0xFFFF
      break
    end
    if #token > 4 or not token:match("^[0-9A-Fa-f]+$") then return nil end
    groups[#groups + 1] = tonumber(token, 16)
    if not colon then break end
    pos = colon + 1
  end
  return groups
end

local function parse_ipv6_address(addr)
  if type(addr) ~= "string" or addr == "" then return nil end
  local dcolon = find_plain(addr, "::", 1)
  local groups = {}
  if dcolon then
    if find_plain(addr, "::", dcolon + 2) then return nil end
    local left_str = addr:sub(1, dcolon - 1)
    local right_str = addr:sub(dcolon + 2)
    if left_str:sub(1, 1) == ":" or right_str:sub(-1) == ":" then return nil end
    local left = parse_ipv6_groups(left_str, false)
    local right = parse_ipv6_groups(right_str, true)
    if not left or not right then return nil end
    local fill = 8 - (#left + #right)
    if fill < 1 then return nil end
    for i = 1, #left do groups[#groups + 1] = left[i] end
    for _ = 1, fill do groups[#groups + 1] = 0 end
    for i = 1, #right do groups[#groups + 1] = right[i] end
  else
    if addr:sub(1, 1) == ":" or addr:sub(-1) == ":" then return nil end
    local parsed = parse_ipv6_groups(addr, true)
    if not parsed or #parsed ~= 8 then return nil end
    groups = parsed
  end
  if #groups ~= 8 then return nil end
  return {
    (groups[1] << 16) | groups[2],
    (groups[3] << 16) | groups[4],
    (groups[5] << 16) | groups[6],
    (groups[7] << 16) | groups[8],
  }
end

local function parse_ipv6_cidr(spec)
  if type(spec) ~= "string" or spec == "" then return nil end
  local slash = find_plain(spec, "/", 1)
  local addr_str, cidr = spec, 128
  if slash then
    if find_plain(spec, "/", slash + 1) then return nil end
    addr_str = spec:sub(1, slash - 1)
    cidr = parse_canonical_uint(spec:sub(slash + 1), 128)
    if not cidr then return nil end
  end
  local words = parse_ipv6_address(addr_str)
  if not words then return nil end
  local lo, hi = {}, {}
  for i = 1, 4 do
    local start_bit = (i - 1) * 32
    if cidr <= start_bit then
      lo[i] = 0
      hi[i] = 0xFFFFFFFF
    elseif cidr >= start_bit + 32 then
      lo[i] = words[i]
      hi[i] = words[i]
    else
      local keep = cidr - start_bit
      local host_bits = 32 - keep
      local mask = (0xFFFFFFFF << host_bits) & 0xFFFFFFFF
      lo[i] = words[i] & mask
      hi[i] = lo[i] | ((1 << host_bits) - 1)
    end
  end
  return { lo, hi }
end

local function cmp128(a, b)
  for i = 1, 4 do
    if a[i] < b[i] then return -1 end
    if a[i] > b[i] then return 1 end
  end
  return 0
end

local function inc128(a)
  local out = { a[1], a[2], a[3], a[4] }
  for i = 4, 1, -1 do
    if out[i] < 0xFFFFFFFF then
      out[i] = out[i] + 1
      return out
    end
    out[i] = 0
  end
  return nil
end

local function covers_all_ipv4(intervals)
  if #intervals == 0 then return false end
  table.sort(intervals, function(x, y)
    if x[1] ~= y[1] then return x[1] < y[1] end
    return x[2] < y[2]
  end)
  if intervals[1][1] > 0 then return false end
  local reach = intervals[1][2]
  for i = 2, #intervals do
    if reach >= 0xFFFFFFFF then return true end
    if intervals[i][1] > reach + 1 then return false end
    if intervals[i][2] > reach then reach = intervals[i][2] end
  end
  return reach >= 0xFFFFFFFF
end

local function covers_all_ipv6(intervals)
  if #intervals == 0 then return false end
  table.sort(intervals, function(x, y)
    local c = cmp128(x[1], y[1])
    if c ~= 0 then return c < 0 end
    return cmp128(x[2], y[2]) < 0
  end)
  if cmp128(intervals[1][1], ZERO128) > 0 then return false end
  local reach = intervals[1][2]
  for i = 2, #intervals do
    if cmp128(reach, MAX128) == 0 then return true end
    local next_needed = inc128(reach)
    if cmp128(intervals[i][1], next_needed) > 0 then return false end
    if cmp128(intervals[i][2], reach) > 0 then reach = intervals[i][2] end
  end
  return cmp128(reach, MAX128) == 0
end

local function valid_macro_string(s, allow_empty)
  if type(s) ~= "string" then return false end
  if #s == 0 then return allow_empty == true end
  local pos = 1
  while pos <= #s do
    local ch = s:sub(pos, pos)
    if ch == "%" then
      local nxt = s:sub(pos + 1, pos + 1)
      if nxt == "%" or nxt == "-" or nxt == "_" then
        pos = pos + 2
      elseif nxt == "{" then
        local close = find_plain(s, "}", pos + 2)
        if not close then return false end
        local body = s:sub(pos + 2, close - 1)
        local letter, digits, rest = body:match("^([slodiphcrtvSLODIPHCRTV])([0-9]*)(.*)$")
        if not letter then return false end
        if digits ~= "" then
          local num = tonumber(digits)
          if not num or num < 1 then return false end
        end
        if rest:sub(1, 1) == "r" or rest:sub(1, 1) == "R" then
          rest = rest:sub(2)
        end
        if rest ~= "" and not rest:match("^[%.%-+,/_=]+$") then return false end
        pos = close + 1
      else
        return false
      end
    else
      local b = ch:byte()
      if b < 0x21 or b > 0x7E then return false end
      pos = pos + 1
    end
  end
  return true
end

local function valid_domain_spec(spec)
  if not valid_macro_string(spec, false) then return false end
  if spec:sub(-1) == "}" then return true end
  local trimmed = spec:gsub("%.$", "")
  if trimmed == "" or trimmed:sub(-1) == "." then return false end
  local last_label = trimmed:match("([^%.]+)$")
  if not last_label or #last_label == 0 or #last_label > 63 then return false end
  if last_label:match("^[0-9]+$") then return false end
  if last_label:sub(1, 1) == "-" or last_label:sub(-1) == "-" then return false end
  if not last_label:match("^[A-Za-z0-9%-]+$") then return false end
  return true
end

local function valid_dual_cidr(s)
  if s == "" then return true end
  if s:sub(1, 2) == "//" then
    return parse_canonical_uint(s:sub(3), 128) ~= nil
  end
  if s:sub(1, 1) ~= "/" then return false end
  local dslash = find_plain(s, "//", 2)
  if dslash then
    local v4 = parse_canonical_uint(s:sub(2, dslash - 1), 32)
    local v6 = parse_canonical_uint(s:sub(dslash + 2), 128)
    return v4 ~= nil and v6 ~= nil
  end
  return parse_canonical_uint(s:sub(2), 32) ~= nil
end

local function split_mechanism_and_cidr(tail)
  local slash = find_plain(tail, "/", 1)
  if not slash then return tail, "" end
  return tail:sub(1, slash - 1), tail:sub(slash)
end

local function parse_spf_record(record)
  if type(record) ~= "string" or record:find("[^ -~]") then
    return nil, "invalid_syntax"
  end
  local rest = record:sub(7)
  local directives = {}
  local seen_redirect = false
  local seen_exp = false
  local dns_lookups_total = 0

  for token in rest:gmatch("[^ ]+") do
    -- A modifier has '=' before any ':' or '/'.
    local before_sep = token:match("^([^:/]*)")
    if before_sep and find_plain(before_sep, "=", 1) then
      local name, val = token:match("^([A-Za-z][A-Za-z0-9_%-%.]*)=(.*)$")
      if not name then return nil, "invalid_modifier" end
      local lname = name:lower()
      if lname == "redirect" then
        if seen_redirect or not valid_domain_spec(val) then return nil, "invalid_redirect" end
        seen_redirect = true
      elseif lname == "exp" then
        if seen_exp or not valid_domain_spec(val) then return nil, "invalid_exp" end
        seen_exp = true
      else
        if not valid_macro_string(val, true) then return nil, "invalid_unknown_modifier" end
      end
    else
      local qualifier = "+"
      local explicit_q = false
      local first = token:sub(1, 1)
      local mech_token = token
      if first == "+" or first == "-" or first == "~" or first == "?" then
        qualifier = first
        explicit_q = true
        mech_token = token:sub(2)
      end
      if mech_token == "" then return nil, "empty_mechanism" end
      local mech_name, sep, tail = mech_token:match("^([A-Za-z][A-Za-z0-9]*)([:/]?)(.*)$")
      if not mech_name then return nil, "invalid_mechanism_name" end
      mech_name = mech_name:lower()

      if mech_name == "all" then
        if sep ~= "" or tail ~= "" then return nil, "invalid_all_syntax" end
        directives[#directives + 1] = {
          kind = "all",
          qualifier = qualifier,
          explicit_q = explicit_q,
        }
      elseif mech_name == "ip4" then
        if sep ~= ":" then return nil, "invalid_ip4_syntax" end
        local interval = parse_ipv4_cidr(tail)
        if not interval then return nil, "invalid_ip4_cidr" end
        directives[#directives + 1] = {
          kind = "ip4",
          qualifier = qualifier,
          interval = interval,
        }
      elseif mech_name == "ip6" then
        if sep ~= ":" then return nil, "invalid_ip6_syntax" end
        local interval = parse_ipv6_cidr(tail)
        if not interval then return nil, "invalid_ip6_cidr" end
        directives[#directives + 1] = {
          kind = "ip6",
          qualifier = qualifier,
          interval = interval,
        }
      elseif mech_name == "include" or mech_name == "exists" then
        if sep ~= ":" or find_plain(tail, "/", 1) or not valid_domain_spec(tail) then
          return nil, "invalid_" .. mech_name .. "_syntax"
        end
        dns_lookups_total = dns_lookups_total + 1
        directives[#directives + 1] = { kind = mech_name, qualifier = qualifier, dns = true }
      elseif mech_name == "ptr" then
        if sep == "/" or (sep == "" and tail ~= "") then return nil, "invalid_ptr_syntax" end
        if sep == ":" and (find_plain(tail, "/", 1) or not valid_domain_spec(tail)) then
          return nil, "invalid_ptr_domain"
        end
        dns_lookups_total = dns_lookups_total + 1
        directives[#directives + 1] = { kind = "ptr", qualifier = qualifier, dns = true }
      elseif mech_name == "a" or mech_name == "mx" then
        if sep == "" then
          if tail ~= "" then return nil, "invalid_" .. mech_name .. "_tail" end
        elseif sep == "/" then
          if not valid_dual_cidr("/" .. tail) then return nil, "invalid_" .. mech_name .. "_cidr" end
        elseif sep == ":" then
          local dspec, cidr = split_mechanism_and_cidr(tail)
          if not valid_domain_spec(dspec) or not valid_dual_cidr(cidr) then
            return nil, "invalid_" .. mech_name .. "_spec"
          end
        end
        dns_lookups_total = dns_lookups_total + 1
        directives[#directives + 1] = { kind = mech_name, qualifier = qualifier, dns = true }
      else
        return nil, "unknown_mechanism"
      end
    end
  end

  return {
    directives = directives,
    seen_redirect = seen_redirect,
    dns_lookups_total = dns_lookups_total,
  }, nil
end

local function is_spf1_record(text)
  if type(text) ~= "string" or #text < 6 then return false end
  if text:sub(1, 6):lower() ~= "v=spf1" then return false end
  return #text == 6 or text:byte(7) == 32
end

local function evaluate_spf_rrset(resp, policy)
  local kind, detail_code = classify_dns_response(resp, policy.mail_domain, "TXT")
  if kind == "nodata" or kind == "nxdomain" then
    if policy.require_spf then
      return {
        state = "matched",
        condition = "spf-absent",
        effective_mode = "none",
        denial_kind = kind,
        rrset_complete = true,
        spf_record_count = 0,
        txt_record_count = 0,
      }
    end
    return {
      state = "not_matched",
      effective_mode = "none",
      denial_kind = kind,
      rrset_complete = true,
      spf_record_count = 0,
      txt_record_count = 0,
    }
  end
  if kind ~= "answer" then
    return { state = "unknown", detail_code = detail_code, rrset_complete = false }
  end

  local distinct_map = {}
  local distinct_list = {}
  local raw_spf_count = 0
  local ambiguous_spf = false
  local txt_count = #resp.records

  for i = 1, txt_count do
    local rec = resp.records[i]
    if type(rec) ~= "table" then
      return { state = "unknown", detail_code = "malformed_txt_record", rrset_complete = false }
    end
    if rec.valid_utf8 == false then
      if rec.spf_prefix == true then ambiguous_spf = true end
    elseif type(rec.text) == "string" and is_spf1_record(rec.text) then
      raw_spf_count = raw_spf_count + 1
      if not distinct_map[rec.text] then
        distinct_map[rec.text] = true
        distinct_list[#distinct_list + 1] = rec.text
      end
    end
  end

  if #distinct_list > 1 then
    return {
      state = "matched",
      condition = "spf-duplicate",
      effective_mode = "permerror",
      rrset_complete = true,
      spf_record_count = #distinct_list,
      txt_record_count = txt_count,
    }
  end
  if ambiguous_spf then
    return { state = "unknown", detail_code = "non_utf8_spf_record", rrset_complete = true }
  end
  if raw_spf_count > 1 then
    return { state = "unknown", detail_code = "duplicate_identical_wire_rr", rrset_complete = true, spf_present = true }
  end
  if #distinct_list == 0 then
    if policy.require_spf then
      return {
        state = "matched",
        condition = "spf-absent",
        effective_mode = "none",
        denial_kind = "non_spf_txt",
        rrset_complete = true,
        spf_record_count = 0,
        txt_record_count = txt_count,
      }
    end
    return {
      state = "not_matched",
      effective_mode = "none",
      denial_kind = "non_spf_txt",
      rrset_complete = true,
      spf_record_count = 0,
      txt_record_count = txt_count,
    }
  end

  local parsed, parse_err = parse_spf_record(distinct_list[1])
  if not parsed then
    return {
      state = "unknown",
      detail_code = "spf_permerror_" .. tostring(parse_err),
      effective_mode = "permerror",
      rrset_complete = true,
      spf_present = true,
      spf_record_count = 1,
      txt_record_count = txt_count,
    }
  end

  local ipv4_intervals = {}
  local ipv6_intervals = {}
  local dns_before_all = 0

  for i = 1, #parsed.directives do
    local d = parsed.directives[i]
    if d.kind == "ip4" then
      ipv4_intervals[#ipv4_intervals + 1] = d.interval
    elseif d.kind == "ip6" then
      ipv6_intervals[#ipv6_intervals + 1] = d.interval
    elseif d.dns then
      dns_before_all = dns_before_all + 1
    elseif d.kind == "all" then
      if dns_before_all > 10 then
        return {
          state = "unknown",
          detail_code = "spf_lookup_limit_exceeded",
          effective_mode = "permerror",
          rrset_complete = true,
          spf_present = true,
          spf_record_count = 1,
          txt_record_count = txt_count,
        }
      end
      if covers_all_ipv4(ipv4_intervals) and covers_all_ipv6(ipv6_intervals) then
        return {
          state = "not_matched",
          detail_code = "unreachable_all_covered_by_ip",
          effective_mode = "covered_before_all",
          rrset_complete = true,
          spf_present = true,
          spf_record_count = 1,
          txt_record_count = txt_count,
        }
      end
      if d.qualifier == "-" then
        return { state = "not_matched", effective_mode = "-all", rrset_complete = true, spf_present = true, spf_record_count = 1, txt_record_count = txt_count }
      elseif d.qualifier == "~" then
        return { state = "not_matched", effective_mode = "~all", rrset_complete = true, spf_present = true, spf_record_count = 1, txt_record_count = txt_count }
      elseif d.qualifier == "?" then
        return { state = "not_matched", effective_mode = "?all", rrset_complete = true, spf_present = true, spf_record_count = 1, txt_record_count = txt_count }
      end
      -- First reachable 'all' has '+' qualifier (+all or bare all).
      if dns_before_all > 0 then
        return {
          state = "unknown",
          detail_code = "earlier_dns_mechanism_unfetched",
          effective_mode = "ambiguous",
          rrset_complete = true,
          spf_present = true,
          spf_record_count = 1,
          txt_record_count = txt_count,
        }
      end
      return {
        state = "matched",
        condition = "spf-all",
        effective_mode = "+all",
        explicit_qualifier = d.explicit_q,
        rrset_complete = true,
        spf_present = true,
        spf_record_count = 1,
        txt_record_count = txt_count,
      }
    end
  end

  if parsed.seen_redirect then
    return {
      state = "unknown",
      detail_code = "redirect_unfollowed",
      effective_mode = "ambiguous",
      rrset_complete = true,
      spf_present = true,
      spf_record_count = 1,
      txt_record_count = txt_count,
    }
  end
  return {
    state = "not_matched",
    effective_mode = "neutral",
    rrset_complete = true,
    spf_present = true,
    spf_record_count = 1,
    txt_record_count = txt_count,
  }
end

-- === RFC 7489 / RFC 9989 DMARC PARSER (EXACT DOMAIN POLICY) ===

local DMARC_POLICIES = {
  none = true,
  quarantine = true,
  reject = true,
}

local DMARC_ALIGN = { r = true, s = true }
local DMARC_PSD = { y = true, n = true, u = true }
local DMARC_BOOL = { y = true, n = true }
local DMARC_FO = { ["0"] = true, ["1"] = true, d = true, s = true }

local function is_dmarc1_candidate(text)
  if type(text) ~= "string" or #text < 8 then return false end
  return text:match("^[vV][ \t]*=[ \t]*DMARC1[ \t]*$") ~= nil
      or text:match("^[vV][ \t]*=[ \t]*DMARC1[ \t]*;") ~= nil
end

local function valid_dmarc_uri_list(val)
  if val == "" then return false end
  local count = 0
  local pos = 1
  while pos <= #val do
    local comma = find_plain(val, ",", pos)
    local item = trim_wsp(comma and val:sub(pos, comma - 1) or val:sub(pos))
    if item == "" or item:find("[ \t]") then return false end
    local scheme, rest = item:match("^([A-Za-z]+):(.+)$")
    if not scheme or scheme:lower() ~= "mailto" or rest == "" then return false end
    count = count + 1
    if not comma then break end
    pos = comma + 1
    if pos > #val then return false end
  end
  return count > 0
end

local function valid_dmarc_colon_set(val, allowed_set, pattern)
  if val == "" then return false end
  local pos = 1
  while pos <= #val do
    local colon = find_plain(val, ":", pos)
    local item = trim_wsp(colon and val:sub(pos, colon - 1) or val:sub(pos))
    if item == "" then return false end
    if allowed_set then
      if not allowed_set[item:lower()] then return false end
    elseif not item:match(pattern) then
      return false
    end
    if not colon then break end
    pos = colon + 1
    if pos > #val then return false end
  end
  return true
end

local function parse_dmarc_record(record)
  if type(record) ~= "string" or record == "" or record:find("[^\t -~]") then
    return nil, "invalid_chars"
  end
  local seen = {}
  local tags = {}
  local order = 0
  local pos = 1

  while pos <= #record do
    local semi = find_plain(record, ";", pos)
    local raw_seg = semi and record:sub(pos, semi - 1) or record:sub(pos)
    local seg = trim_wsp(raw_seg)
    if seg == "" then
      -- Only one trailing semicolon followed by optional WSP is permitted.
      if semi then return nil, "empty_tag" end
      break
    end
    local name, val = seg:match("^([A-Za-z][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*)$")
    if not name then return nil, "invalid_tag_syntax" end
    local lname = name:lower()
    if seen[lname] then return nil, "duplicate_tag_" .. lname end
    seen[lname] = true
    order = order + 1

    if order == 1 then
      if lname ~= "v" or val ~= "DMARC1" then return nil, "invalid_version" end
    elseif order == 2 then
      if lname ~= "p" then return nil, "p_must_follow_v" end
    end

    if lname == "p" or lname == "sp" or lname == "np" then
      local lv = val:lower()
      if not DMARC_POLICIES[lv] then return nil, "invalid_" .. lname end
      tags[lname] = lv
    elseif lname == "adkim" or lname == "aspf" then
      local lv = val:lower()
      if not DMARC_ALIGN[lv] then return nil, "invalid_" .. lname end
      tags[lname] = lv
    elseif lname == "psd" then
      local lv = val:lower()
      if not DMARC_PSD[lv] then return nil, "invalid_psd" end
      tags.psd = lv
    elseif lname == "t" then
      local lv = val:lower()
      if not DMARC_BOOL[lv] then return nil, "invalid_t" end
      tags.t = lv
    elseif lname == "pct" then
      if not val:match("^[0-9]+$") or #val > 3 then return nil, "invalid_pct" end
      local n = tonumber(val)
      if not n or n < 0 or n > 100 then return nil, "invalid_pct" end
      tags.pct = n
    elseif lname == "ri" then
      if not val:match("^[0-9]+$") or #val > 10 then return nil, "invalid_ri" end
      local n = tonumber(val)
      if not n or n < 1 then return nil, "invalid_ri" end
      tags.ri = n
    elseif lname == "fo" then
      if not valid_dmarc_colon_set(val, DMARC_FO) then return nil, "invalid_fo" end
    elseif lname == "rf" then
      if not valid_dmarc_colon_set(val, nil, "^[A-Za-z0-9][A-Za-z0-9%-]*$") then return nil, "invalid_rf" end
    elseif lname == "rua" or lname == "ruf" then
      if not valid_dmarc_uri_list(val) then return nil, "invalid_" .. lname end
    end

    if not semi then break end
    pos = semi + 1
  end

  if not tags.p then return nil, "missing_p" end
  return tags, nil
end

local function evaluate_dmarc_rrset(resp, dmarc_qname)
  local kind, detail_code = classify_dns_response(resp, dmarc_qname, "TXT")
  if kind == "nodata" or kind == "nxdomain" then
    return {
      state = "unknown",
      detail_code = "dmarc_ancestry_required",
      effective_mode = "ambiguous",
      rrset_complete = true,
      txt_record_count = 0,
      dmarc_record_count = 0,
    }
  end
  if kind ~= "answer" then
    return { state = "unknown", detail_code = detail_code, rrset_complete = false }
  end

  local txt_count = #resp.records
  local dmarc_count = 0
  local candidate = nil
  local ambiguous_dmarc = false

  for i = 1, txt_count do
    local rec = resp.records[i]
    if type(rec) ~= "table" then
      return { state = "unknown", detail_code = "malformed_txt_record", rrset_complete = false }
    end
    if rec.valid_utf8 == false then
      if rec.dmarc_prefix == true then ambiguous_dmarc = true end
    elseif type(rec.text) == "string" and is_dmarc1_candidate(rec.text) then
      dmarc_count = dmarc_count + 1
      if not candidate then candidate = rec.text end
    end
  end

  if dmarc_count > 1 then
    return {
      state = "unknown",
      detail_code = "dmarc_multiple_records",
      effective_mode = "invalid",
      rrset_complete = true,
      dmarc_record_count = dmarc_count,
      txt_record_count = txt_count,
    }
  end
  if ambiguous_dmarc then
    return { state = "unknown", detail_code = "dmarc_non_utf8_record", rrset_complete = true }
  end
  if dmarc_count == 0 then
    return {
      state = "unknown",
      detail_code = "dmarc_ancestry_required",
      effective_mode = "ambiguous",
      rrset_complete = true,
      dmarc_record_count = 0,
      txt_record_count = txt_count,
    }
  end

  local parsed, parse_err = parse_dmarc_record(candidate)
  if not parsed then
    return {
      state = "unknown",
      detail_code = "dmarc_malformed_" .. tostring(parse_err),
      effective_mode = "invalid",
      rrset_complete = true,
      dmarc_record_count = 1,
      txt_record_count = txt_count,
    }
  end
  if parsed.psd == "y" then
    return {
      state = "unknown",
      detail_code = "dmarc_psd_ambiguous",
      effective_mode = "ambiguous",
      rrset_complete = true,
      dmarc_record_count = 1,
      txt_record_count = txt_count,
    }
  end
  if parsed.p == "none" then
    return {
      state = "matched",
      condition = "dmarc-monitor",
      effective_mode = "none",
      dmarc_policy = "none",
      rrset_complete = true,
      dmarc_record_count = 1,
      txt_record_count = txt_count,
    }
  end
  if parsed.t == "y" then
    return {
      state = "unknown",
      detail_code = "dmarc_testing_mode_ambiguous",
      effective_mode = "ambiguous",
      rrset_complete = true,
      dmarc_record_count = 1,
      txt_record_count = txt_count,
    }
  end
  if parsed.pct ~= nil and parsed.pct < 100 then
    return {
      state = "unknown",
      detail_code = "dmarc_partial_pct_ambiguous",
      effective_mode = "ambiguous",
      rrset_complete = true,
      dmarc_record_count = 1,
      txt_record_count = txt_count,
    }
  end
  return {
    state = "not_matched",
    effective_mode = parsed.p,
    dmarc_policy = parsed.p,
    rrset_complete = true,
    dmarc_record_count = 1,
    txt_record_count = txt_count,
  }
end

-- A positive absence result requires complete evidence through the top-level
-- label. Stop on ambiguous answers or when this endpoint lacks authority.
local function discover_dmarc_absence(domain, result, query)
  local labels = {}
  for label in domain:gmatch("[^.]+") do labels[#labels + 1] = label end
  local index, checked = 1, 1
  while result.detail_code == "dmarc_ancestry_required" do
    index = math.max(index + 1, #labels - 6) -- RFC 9989 section 4.10
    if index > #labels then return "matched", checked end
    local qname = "_dmarc." .. table.concat(labels, ".", index)
    result = evaluate_dmarc_rrset(query(qname, "TXT"), qname)
    checked = checked + 1
  end
  if checked == 1 and (result.state == "matched" or result.state == "not_matched") then
    return "not_matched", checked
  end
  return "unknown", checked
end

-- === RFC 6376 / RFC 8301 DKIM KEY EVALUATOR ===

local function evaluate_dkim_rrset(resp, dkim_qname)
  local kind, detail_code = classify_dns_response(resp, dkim_qname, "TXT")
  if kind == "nodata" or kind == "nxdomain" then
    return {
      state = "unknown",
      detail_code = "dkim_key_absent",
      effective_mode = "absent",
      rrset_complete = true,
      dkim_record_count = 0,
      txt_record_count = 0,
    }
  end
  if kind ~= "answer" then
    return { state = "unknown", detail_code = detail_code, rrset_complete = false }
  end

  local txt_count = #resp.records
  -- RFC 6376 §3.6.2.2: TXT RRs MUST be unique for a particular selector name.
  if txt_count ~= 1 then
    return {
      state = "unknown",
      detail_code = "dkim_multiple_txt_records",
      effective_mode = "ambiguous",
      rrset_complete = true,
      txt_record_count = txt_count,
    }
  end

  local rec = resp.records[1]
  if type(rec) ~= "table" or type(rec.dkim) ~= "table" then
    return { state = "unknown", detail_code = "dkim_parser_unavailable", rrset_complete = false }
  end
  local dkim = rec.dkim
  if dkim.state == "valid_rsa" and is_integer(dkim.key_bits) and dkim.key_bits > 0 then
    if dkim.key_bits < 1024 then
      return {
        state = "matched",
        condition = "dkim-short",
        effective_mode = "short_rsa",
        key_bits = dkim.key_bits,
        key_algorithm = "rsa",
        rrset_complete = true,
        dkim_record_count = 1,
        txt_record_count = 1,
      }
    end
    return {
      state = "not_matched",
      effective_mode = "rsa_ok",
      key_bits = dkim.key_bits,
      key_algorithm = "rsa",
      rrset_complete = true,
      dkim_record_count = 1,
      txt_record_count = 1,
    }
  end
  if dkim.state == "revoked" then
    return {
      state = "not_matched",
      effective_mode = "revoked",
      key_algorithm = type(dkim.key_algorithm) == "string" and dkim.key_algorithm or nil,
      rrset_complete = true,
      dkim_record_count = 1,
      txt_record_count = 1,
    }
  end
  if dkim.state == "non_rsa" then
    return {
      state = "not_matched",
      effective_mode = "non_rsa",
      key_algorithm = type(dkim.key_algorithm) == "string" and dkim.key_algorithm or nil,
      rrset_complete = true,
      dkim_record_count = 1,
      txt_record_count = 1,
    }
  end
  if dkim.state == "non_email_service" then
    return {
      state = "unknown",
      detail_code = "dkim_non_email_service",
      effective_mode = "ambiguous",
      key_algorithm = type(dkim.key_algorithm) == "string" and dkim.key_algorithm or nil,
      rrset_complete = true,
      dkim_record_count = 1,
      txt_record_count = 1,
    }
  end
  return {
    state = "unknown",
    detail_code = "dkim_malformed_" .. tostring(dkim.detail_code or "invalid"),
    effective_mode = "invalid",
    rrset_complete = true,
    dkim_record_count = 1,
    txt_record_count = 1,
  }
end

-- === RFC 7505 MX NULL CONFLICT EVALUATOR ===

local function evaluate_mx_rrset(resp, policy)
  local kind, detail_code = classify_dns_response(resp, policy.mail_domain, "MX")
  if kind == "nodata" or kind == "nxdomain" then
    return {
      state = "not_matched",
      effective_mode = "absent",
      rrset_complete = true,
      null_mx_count = 0,
      ordinary_mx_count = 0,
      mx_record_count = 0,
    }
  end
  if kind ~= "answer" then
    return { state = "unknown", detail_code = detail_code, rrset_complete = false }
  end

  local null_mx = 0
  local malformed_root_mx = 0
  local ordinary_mx = 0
  local mx_count = #resp.records

  for i = 1, mx_count do
    local rec = resp.records[i]
    if type(rec) ~= "table" or not is_integer(rec.preference) or type(rec.exchange) ~= "string" then
      return { state = "unknown", detail_code = "malformed_mx_record", rrset_complete = false }
    end
    if rec.is_root == true or rec.exchange == "." then
      if rec.preference == 0 then
        null_mx = null_mx + 1
      else
        malformed_root_mx = malformed_root_mx + 1
      end
    elseif rec.exchange ~= "" then
      ordinary_mx = ordinary_mx + 1
    else
      return { state = "unknown", detail_code = "empty_mx_exchange", rrset_complete = false }
    end
  end

  if malformed_root_mx > 0 then
    return {
      state = "unknown",
      detail_code = "nonzero_pref_root_mx",
      effective_mode = "ambiguous",
      rrset_complete = true,
      null_mx_count = null_mx,
      ordinary_mx_count = ordinary_mx,
      mx_record_count = mx_count,
    }
  end
  if null_mx > 0 and ordinary_mx > 0 then
    return {
      state = "matched",
      condition = "mx-null-conflict",
      effective_mode = "null_mx_conflict",
      rrset_complete = true,
      null_mx_count = null_mx,
      ordinary_mx_count = ordinary_mx,
      mx_record_count = mx_count,
    }
  end
  local mode = "absent"
  if null_mx > 0 then
    mode = "null_mx"
  elseif ordinary_mx > 0 then
    mode = "ordinary_mx"
  end
  return {
    state = "not_matched",
    effective_mode = mode,
    rrset_complete = true,
    null_mx_count = null_mx,
    ordinary_mx_count = ordinary_mx,
    mx_record_count = mx_count,
  }
end

local function build_skipped_output(target, decision, max_requests)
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
        summary = "Observation skipped before any DNS query.",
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
        max_requests = max_requests or MAX_REQUESTS,
      },
    },
  }
end

-- Opt-in SMTP DANE evaluation for the pinned endpoint. Sends no DNS query;
-- the single dns.dane_smtp_check call negotiates STARTTLS with SNI set to
-- dane_mail_host and compares the presented chain with the operator-supplied,
-- DNSSEC-validated TLSA associations. Certificate payloads, SNI, and TLSA
-- data are never echoed into output.
local function run_dane(target, args, mode)
  local io_state = {
    requests_attempted = 0,
    requests_succeeded = 0,
    requests_failed = 0,
    bytes_received = 0,
    max_requests = DANE_MAX_REQUESTS,
  }

  local function build(verdict, outcome, confidence, code, summary, policy, dane_obs, findings)
    local observations = {
      conditions = { dane_bogus = dane_obs.state },
      dane = dane_obs,
    }
    if policy then
      observations.mail_domain = policy.mail_domain
      if policy.policy_id then observations.policy_id = policy.policy_id end
      if policy.vantage_class then observations.vantage_class = policy.vantage_class end
    end
    local output = {
      verdict = verdict,
      data = {
        schema_version = 1,
        module = { id = MODULE_ID, name = MODULE_NAME, transport = target.protocol, dispatch_mode = mode },
        identity = {
          supplied = build_supplied_identity(target),
          observed = {
            service = dane_obs.starttls_supported == true and "smtp" or nil,
            confidence = dane_obs.observation_complete == true and "high" or "none",
          },
        },
        assessment = {
          verdict = verdict,
          outcome = outcome,
          confidence = confidence,
          summary = summary,
          observations = observations,
        },
        reason = { status = verdict, code = code, detail = summary },
        io = io_state,
      },
    }
    if findings and #findings > 0 then output.findings = findings end
    return output
  end

  local function unknown(code, summary, policy, extra)
    local dane_obs = { state = "unknown", detail_code = code, observation_complete = false }
    if type(extra) == "table" then
      for k, v in pairs(extra) do dane_obs[k] = v end
    end
    return build("unknown", "inconclusive", "none", code, summary, policy, dane_obs, nil)
  end

  local policy, policy_err = selected_policy(args)
  if not policy then
    return unknown(policy_err, "Mail domain policy arguments are absent or incomplete; no SMTP connection was attempted.", nil)
  end
  local dane, dane_err = selected_dane(args)
  if not dane then
    return unknown(dane_err, "SMTP DANE arguments are absent or invalid; no SMTP connection was attempted.", policy)
  end

  io_state.requests_attempted = 1
  local ok, res = pcall(sirius.call, DANE_CAPABILITY, {
    mail_host = dane.mail_host,
    tlsa_records = dane.tlsa_records,
  })
  if not ok or type(res) ~= "table" then
    io_state.requests_failed = 1
    return unknown("capability_unavailable_or_failed", "SMTP STARTTLS DANE observation failed; no DANE verdict was established.", policy,
      { tlsa_record_count = #dane.tlsa_records })
  end
  io_state.requests_succeeded = 1

  local complete = res.complete == true
  local starttls_supported = res.starttls_supported == true
  local peer_cert_count = is_integer(res.peer_cert_count) and res.peer_cert_count or 0
  local supported_tlsa_count = is_integer(res.supported_tlsa_count) and res.supported_tlsa_count or 0
  local matched_tlsa_count = is_integer(res.matched_tlsa_count) and res.matched_tlsa_count or 0
  local counts = {
    starttls_supported = starttls_supported,
    peer_cert_count = peer_cert_count,
    supported_tlsa_count = supported_tlsa_count,
    matched_tlsa_count = matched_tlsa_count,
    tlsa_record_count = #dane.tlsa_records,
    dane_mismatch = false,
  }

  if not starttls_supported then
    return unknown("starttls_not_supported", "The pinned SMTP endpoint did not complete STARTTLS; no DANE verdict was established.", policy, counts)
  end
  if supported_tlsa_count <= 0 then
    return unknown("unsupported_tlsa_parameters", "No supplied TLSA association uses supported usage, selector, and matching parameters.", policy, counts)
  end
  if not complete or peer_cert_count <= 0 then
    return unknown("incomplete_dane_observation", "The STARTTLS certificate chain observation was incomplete.", policy, counts)
  end

  if res.dane_mismatch == true then
    counts.dane_mismatch = true
    local dane_obs = {
      state = "matched",
      effective_mode = "mismatch",
      observation_complete = true,
    }
    for k, v in pairs(counts) do dane_obs[k] = v end
    local metadata = {
      schema_version = 1,
      condition_id = "SCRIBE-EMAIL-DOMAIN-POLICY-DANE-BOGUS",
      evidence_class = "observed",
      policy_kind = "dane",
      effective_mode = "mismatch",
      scope = "smtp_starttls",
      mail_domain = policy.mail_domain,
      rrset_complete = true,
      selector_supplied = true,
      key_bits = 0,
      tlsa_dnssec_validated = true,
      starttls_supported = true,
      peer_cert_count = peer_cert_count,
      supported_tlsa_count = supported_tlsa_count,
      matched_tlsa_count = matched_tlsa_count,
      tlsa_record_count = #dane.tlsa_records,
      observation_complete = true,
    }
    if policy.policy_id then metadata.policy_id = policy.policy_id end
    if policy.vantage_class then metadata.vantage_class = policy.vantage_class end
    return build("vulnerable", "matched", "high", "policy_violation_matched",
      "DNSSEC-validated TLSA associations do not match the certificate chain presented during SMTP STARTTLS.",
      policy, dane_obs, {
        {
          id = "dane-bogus",
          title = "Authenticated TLSA association mismatches the mail service certificate",
          severity = "high",
          evidence = string.format(
            "SMTP STARTTLS presented %d peer certificate(s), but 0 of %d DNSSEC-validated supported TLSA association(s) matched; certificate payloads were not retained.",
            peer_cert_count, supported_tlsa_count
          ),
          references = { REFERENCES.dane },
          metadata = metadata,
        },
      })
  end

  if matched_tlsa_count >= 1 then
    local dane_obs = {
      state = "not_matched",
      effective_mode = "matched",
      observation_complete = true,
    }
    for k, v in pairs(counts) do dane_obs[k] = v end
    return build("not_vulnerable", "not_matched", "high", "policy_checked",
      "At least one DNSSEC-validated TLSA association matched the SMTP STARTTLS certificate chain.",
      policy, dane_obs, nil)
  end

  return unknown("dane_inconsistent_state", "The DANE observation was internally inconsistent; no verdict was established.", policy, counts)
end

local admitted_mode

return {
  api_version = 1,
  rule = function(target, args)
    local decision = evaluate_dispatch(target, args, invocation_role(target, args))
    if not decision.allow then
      log("dispatch_skip module=" .. MODULE_ID .. " mode=" .. decision.mode .. " code=" .. decision.code)
      return false
    end
    admitted_mode = decision.mode
    return true
  end,
  action = function(target, args)
    local role = invocation_role(target, args)
    local mode = admitted_mode
    admitted_mode = nil
    if not mode then
      local decision = evaluate_dispatch(target, args, role)
      if not decision.allow then
        return build_skipped_output(target, decision, role == "dane" and DANE_MAX_REQUESTS or nil)
      end
      mode = decision.mode
    end

    if role == "dane" then
      return run_dane(target, args, mode)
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
            summary = "Mail domain policy arguments are absent or incomplete; no DNS query was sent.",
            observations = {
              conditions = {
                spf_duplicate = "unknown",
                spf_all = "unknown",
                spf_absent = "unknown",
                dmarc_monitor = "unknown",
                dkim_short = "unknown",
                mta_sts_invalid = "unknown",
                mta_sts_testing = "unknown",
                mx_null_conflict = "unknown",
              },
            },
          },
          reason = {
            status = "unknown",
            code = policy_err,
            detail = "Explicit mail_domain, policy_id, and vantage_class are required for authoritative mail-domain evaluation.",
          },
          io = io_state,
        },
      }
    end

    if policy.require_dmarc then
      io_state.max_requests = MAX_REQUESTS + 7 -- Up to seven ancestor queries.
    end

    local function do_dns_query(qname, qtype)
      if io_state.requests_attempted >= io_state.max_requests then
        return { ok = false, error_code = "request_budget_exceeded" }
      end
      io_state.requests_attempted = io_state.requests_attempted + 1
      local ok, resp = pcall(sirius.call, "dns.query", qname, qtype)
      if not ok or type(resp) ~= "table" then
        io_state.requests_failed = io_state.requests_failed + 1
        return { ok = false, error_code = "transport_or_protocol_error" }
      end
      io_state.requests_succeeded = io_state.requests_succeeded + 1
      if is_integer(resp.wire_bytes) and resp.wire_bytes > 0 then
        io_state.bytes_received = io_state.bytes_received + resp.wire_bytes
      end
      resp.ok = true
      return resp
    end

    local findings = {}
    local conditions = {
      spf_duplicate = "unknown",
      spf_all = "unknown",
      spf_absent = "unknown",
      dmarc_monitor = "unknown",
      dkim_short = "unknown",
      mta_sts_invalid = "unknown",
      mta_sts_testing = "unknown",
      mx_null_conflict = "unknown",
    }
    local spf_obs, mx_obs, dmarc_obs, dkim_obs = nil, nil, nil, nil
    local any_authoritative_dns = false
    local any_inconclusive = false

    if policy.check_spf then
      local txt_resp = do_dns_query(policy.mail_domain, "TXT")
      local res = evaluate_spf_rrset(txt_resp, policy)
      spf_obs = {
        state = res.state,
        effective_mode = res.effective_mode,
        rrset_complete = res.rrset_complete == true,
        detail_code = res.detail_code,
        denial_kind = res.denial_kind,
      }
      if res.rrset_complete then any_authoritative_dns = true end
      if res.state == "matched" and res.condition == "spf-duplicate" then
        conditions.spf_duplicate = "matched"
        conditions.spf_all = "unknown"
        if policy.require_spf then conditions.spf_absent = "not_matched" end
        findings[#findings + 1] = {
          id = "spf-duplicate",
          title = "Multiple SPF records cause a permanent policy error",
          severity = "low",
          evidence = "Authoritative complete TXT RRset for the designated mail domain publishes multiple distinct SPF version-1 records.",
          references = { REFERENCES.spf },
          metadata = {
            schema_version = 1,
            policy_kind = "spf",
            effective_mode = "permerror",
            scope = "mail_domain",
            mail_domain = policy.mail_domain,
            rrset_complete = true,
            selector_supplied = false,
            policy_id = policy.policy_id,
            vantage_class = policy.vantage_class,
            policy_match = true,
            rrtype = "TXT",
            authoritative = true,
            spf_record_count = res.spf_record_count,
            txt_record_count = res.txt_record_count,
          },
        }
      elseif res.state == "matched" and res.condition == "spf-all" then
        conditions.spf_duplicate = "not_matched"
        conditions.spf_all = "matched"
        if policy.require_spf then conditions.spf_absent = "not_matched" end
        findings[#findings + 1] = {
          id = "spf-all",
          title = "SPF unconditionally authorizes every sending address",
          severity = "medium",
          evidence = "Authoritative complete TXT RRset for the designated mail domain reaches +all without blocking or DNS-dependent earlier mechanisms.",
          references = { REFERENCES.spf },
          metadata = {
            schema_version = 1,
            policy_kind = "spf",
            effective_mode = "+all",
            scope = "mail_domain",
            mail_domain = policy.mail_domain,
            rrset_complete = true,
            selector_supplied = false,
            policy_id = policy.policy_id,
            vantage_class = policy.vantage_class,
            policy_match = true,
            rrtype = "TXT",
            authoritative = true,
            spf_record_count = res.spf_record_count,
            txt_record_count = res.txt_record_count,
            explicit_qualifier = res.explicit_qualifier == true,
          },
        }
      elseif res.state == "matched" and res.condition == "spf-absent" then
        conditions.spf_duplicate = "not_matched"
        conditions.spf_all = "not_matched"
        conditions.spf_absent = "matched"
        findings[#findings + 1] = {
          id = "spf-absent",
          title = "Designated sending domain publishes no SPF policy",
          severity = "low",
          evidence = "Authoritative complete DNS result for the configured sending domain contains no SPF version-1 record.",
          references = { REFERENCES.spf },
          metadata = {
            schema_version = 1,
            policy_kind = "spf",
            effective_mode = "none",
            scope = "mail_domain",
            mail_domain = policy.mail_domain,
            rrset_complete = true,
            selector_supplied = false,
            policy_id = policy.policy_id,
            vantage_class = policy.vantage_class,
            policy_match = true,
            rrtype = "TXT",
            authoritative = true,
            spf_record_count = 0,
            txt_record_count = res.txt_record_count,
            denial_kind = res.denial_kind,
          },
        }
      elseif res.state == "not_matched" then
        conditions.spf_duplicate = "not_matched"
        conditions.spf_all = "not_matched"
        if policy.require_spf and res.spf_present then
          conditions.spf_absent = "not_matched"
        end
      else
        if policy.require_spf and res.spf_present then
          conditions.spf_absent = "not_matched"
        end
        any_inconclusive = true
      end
    end

    if policy.require_dmarc_enforcement or policy.require_dmarc then
      local dmarc_qname = "_dmarc." .. policy.mail_domain
      local res
      if #dmarc_qname > 253 then
        res = { state = "unknown", detail_code = "dmarc_qname_too_long", rrset_complete = false }
      else
        local dmarc_resp = do_dns_query(dmarc_qname, "TXT")
        res = evaluate_dmarc_rrset(dmarc_resp, dmarc_qname)
      end
      dmarc_obs = {
        state = res.state,
        effective_mode = res.effective_mode,
        rrset_complete = res.rrset_complete == true,
        detail_code = res.detail_code,
      }
      if res.rrset_complete then any_authoritative_dns = true end
      if policy.require_dmarc_enforcement then
        if res.state == "matched" and res.condition == "dmarc-monitor" then
          conditions.dmarc_monitor = "matched"
          findings[#findings + 1] = {
            id = "dmarc-monitor",
            title = "DMARC policy requests monitoring only",
            severity = "low",
            evidence = "Authoritative complete _dmarc TXT RRset for the designated mail domain publishes an unambiguous p=none monitoring-only policy where enforcement is required.",
            references = { REFERENCES.dmarc },
            metadata = {
              schema_version = 1,
              policy_kind = "dmarc",
              effective_mode = "none",
              scope = "mail_domain",
              mail_domain = policy.mail_domain,
              rrset_complete = true,
              selector_supplied = false,
              policy_id = policy.policy_id,
              vantage_class = policy.vantage_class,
              policy_match = true,
              rrtype = "TXT",
              authoritative = true,
              dmarc_policy = "none",
              dmarc_record_count = res.dmarc_record_count,
              txt_record_count = res.txt_record_count,
            },
          }
        elseif res.state == "not_matched" then
          conditions.dmarc_monitor = "not_matched"
        else
          any_inconclusive = true
        end
      end
      if policy.require_dmarc then
        local state, checked = discover_dmarc_absence(policy.mail_domain, res, do_dns_query)
        conditions.dmarc_absent = state
        if state == "matched" then
          findings[#findings + 1] = {
            id = "dmarc-absent",
            title = "No discoverable DMARC policy",
            severity = "low",
            evidence = "The selected DNS endpoint returned authoritative negative answers throughout RFC 9989 policy discovery.",
            references = { REFERENCES.dmarc },
            metadata = {
              schema_version = 1, policy_kind = "dmarc", effective_mode = "absent",
              scope = "mail_domain", mail_domain = policy.mail_domain,
              rrset_complete = true, policy_match = true, rrtype = "TXT",
              authoritative = true, discovery_queries = checked, selector_supplied = false,
              policy_id = policy.policy_id, vantage_class = policy.vantage_class,
            },
          }
        elseif state == "unknown" then
          any_inconclusive = true
        end
      end
    end

    if policy.dkim_selector then
      local dkim_qname = policy.dkim_selector .. "._domainkey." .. policy.mail_domain
      local dkim_resp = do_dns_query(dkim_qname, "TXT")
      local res = evaluate_dkim_rrset(dkim_resp, dkim_qname)
      dkim_obs = {
        state = res.state,
        effective_mode = res.effective_mode,
        rrset_complete = res.rrset_complete == true,
        detail_code = res.detail_code,
        selector = policy.dkim_selector,
      }
      if res.key_bits then dkim_obs.key_bits = res.key_bits end
      if res.key_algorithm then dkim_obs.key_algorithm = res.key_algorithm end
      if res.rrset_complete then any_authoritative_dns = true end
      if res.state == "matched" and res.condition == "dkim-short" then
        conditions.dkim_short = "matched"
        findings[#findings + 1] = {
          id = "dkim-short",
          title = "Published DKIM RSA key below 1024 bits",
          severity = "medium",
          evidence = "Authoritative complete DKIM TXT record for the supplied active selector publishes a valid RSA public key with modulus shorter than 1024 bits.",
          references = { REFERENCES.dkim, REFERENCES.dkim_rfc6376 },
          metadata = {
            schema_version = 1,
            policy_kind = "dkim",
            effective_mode = "short_rsa",
            scope = "selector",
            mail_domain = policy.mail_domain,
            selector = policy.dkim_selector,
            rrset_complete = true,
            selector_supplied = true,
            key_bits = res.key_bits,
            key_algorithm = "rsa",
            observation_complete = true,
            rrtype = "TXT",
            authoritative = true,
            dkim_record_count = 1,
            txt_record_count = res.txt_record_count,
          },
        }
      elseif res.state == "not_matched" then
        conditions.dkim_short = "not_matched"
      else
        any_inconclusive = true
      end
    end

    if policy.check_mx then
      local mx_resp = do_dns_query(policy.mail_domain, "MX")
      local res = evaluate_mx_rrset(mx_resp, policy)
      mx_obs = {
        state = res.state,
        effective_mode = res.effective_mode,
        rrset_complete = res.rrset_complete == true,
        detail_code = res.detail_code,
      }
      if res.rrset_complete then any_authoritative_dns = true end
      if res.state == "matched" and res.condition == "mx-null-conflict" then
        conditions.mx_null_conflict = "matched"
        findings[#findings + 1] = {
          id = "mx-null-conflict",
          title = "Null MX coexists with ordinary mail exchangers",
          severity = "low",
          evidence = "Authoritative complete MX RRset for the designated mail domain contains both a preference-0 null MX (.) and ordinary mail exchanger records.",
          references = { REFERENCES.mx },
          metadata = {
            schema_version = 1,
            policy_kind = "mx",
            effective_mode = "null_mx_conflict",
            scope = "mail_domain",
            mail_domain = policy.mail_domain,
            rrset_complete = true,
            selector_supplied = false,
            policy_id = policy.policy_id,
            vantage_class = policy.vantage_class,
            policy_match = true,
            rrtype = "MX",
            authoritative = true,
            null_mx_count = res.null_mx_count,
            ordinary_mx_count = res.ordinary_mx_count,
            mx_record_count = res.mx_record_count,
          },
        }
      elseif res.state == "not_matched" then
        conditions.mx_null_conflict = "not_matched"
      else
        any_inconclusive = true
      end
    end

    local outcome = "not_matched"
    local verdict = "not_vulnerable"
    local confidence = "high"
    local reason_code = "policy_checked"
    local summary = "Authoritative mail-domain DNS RRsets satisfied checked SPF, DMARC, and MX policy rules."
    if #findings > 0 then
      outcome = "matched"
      verdict = "vulnerable"
      reason_code = "policy_violation_matched"
      summary = "Matched published mail-domain DNS policy conditions on the authoritative endpoint."
    elseif any_inconclusive then
      outcome = "inconclusive"
      verdict = "unknown"
      confidence = "none"
      reason_code = "incomplete_or_ambiguous_dns_evidence"
      summary = "No mail-domain policy violation established from complete authoritative DNS evidence."
    end

    local observations = {
      mail_domain = policy.mail_domain,
      conditions = conditions,
    }
    if policy.policy_id then observations.policy_id = policy.policy_id end
    if policy.vantage_class then observations.vantage_class = policy.vantage_class end
    if spf_obs then observations.spf = spf_obs end
    if dmarc_obs then observations.dmarc = dmarc_obs end
    if dkim_obs then observations.dkim = dkim_obs end
    if mx_obs then observations.mx = mx_obs end
    if policy.check_dane then
      -- DANE runs only on the pinned SMTP endpoint; this DNS invocation sends nothing for it.
      observations.dane = { state = "not_evaluated", detail_code = "dane_endpoint_not_selected" }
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
          observed = {
            service = any_authoritative_dns and "dns" or nil,
            confidence = any_authoritative_dns and "high" or "none",
          },
        },
        assessment = {
          verdict = verdict,
          outcome = outcome,
          confidence = confidence,
          summary = summary,
          observations = observations,
        },
        reason = {
          status = verdict,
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
