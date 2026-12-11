-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp","tcp"]}}

local release_ok, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  endpoint_protocol = true,
  policy_id = true,
  vantage_class = true,
  check = true,
  probe_domain = true,
  probe_qtype = true,
}

local ALLOWED_PROTOCOLS = {
  udp = true,
  tcp = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local VALID_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local VALID_CHECKS = {
  open_recursion = true,
  dns_version = true,
  both = true,
}

local VALID_QTYPES = {
  A = true,
  AAAA = true,
  TXT = true,
  NS = true,
}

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

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then
    return s:find(needle, 1, true)
  end
  if init > #s then
    return nil
  end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then
    return nil
  end
  return init + a - 1, init + b - 1
end

local function trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^[ \t\r\n]*(.-)[ \t\r\n]*$") or ""
end

local function is_valid_port(v)
  return type(v) == "number" and v >= 1 and v <= 65535 and math.floor(v) == v
end

local function valid_policy_id(value)
  return type(value) == "string"
    and #value >= 1
    and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function valid_probe_domain(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 253 then
    return false
  end
  if raw:sub(1, 1) == "." or raw:sub(-1) == "." or find_plain(raw, ":", 1) then
    return false
  end
  local pos = 1
  local last_label = nil
  local label_count = 0
  while pos <= #raw do
    local dot = find_plain(raw, ".", pos)
    local label = dot and raw:sub(pos, dot - 1) or raw:sub(pos)
    if #label == 0 or #label > 63 then
      return false
    end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return false
    end
    if not label:match("^[A-Za-z0-9_%-]+$") then
      return false
    end
    last_label = label
    label_count = label_count + 1
    if not dot then
      break
    end
    pos = dot + 1
  end
  if label_count == 0 or not last_label then
    return false
  end
  if last_label:match("^%d+$") then
    return false
  end
  return true
end

local function contains_any_token(lower_text, tokens)
  if type(lower_text) ~= "string" or lower_text == "" then
    return false
  end
  for _, tok in ipairs(tokens) do
    if find_plain(lower_text, tok, 1) then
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

local function parse_numeric_tuple_valid(core)
  if type(core) ~= "string" or #core == 0 or #core > 32 then
    return false
  end
  local ok, parsed = pcall(release.parse, core, "numeric")
  if not ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return false
  end
  if #parsed.components < 2 or #parsed.components > 3 then
    return false
  end
  local all_zero = true
  for _, c in ipairs(parsed.components) do
    if type(c) ~= "number" or c < 0 then
      return false
    end
    if c > 0 then
      all_zero = false
    end
  end
  if all_zero then
    return false
  end
  return true
end

-- Extract a recognizable DNS software release string from CHAOS version.bind TXT answers.
-- Returns: implementation_name, observed_release_string (capped <= 64 bytes), or nil, nil.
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
            if find_plain(lower, entry.token, 1) then
              detected_impl = entry.name
              break
            end
          end

          -- Look for a 3-part X.Y.Z release token (rejecting bare 4-octet IPv4 literals like 192.0.2.1).
          local is_bare_ipv4 = trimmed:match("^%d+%.%d+%.%d+%.%d+$") ~= nil
          local v3 = trimmed:match("(%d+%.%d+%.%d+)")
          if v3 and not is_bare_ipv4 then
            local a_str = v3:match("^(%d+)%.")
            local a_num = tonumber(a_str)
            if a_num and a_num >= 1 and a_num <= 99 and parse_numeric_tuple_valid(v3) then
              local impl = detected_impl
              if not impl then
                if a_num == 9 then
                  impl = "bind"
                else
                  impl = "dns"
                end
              end
              -- Capture compact release token including any upstream/distro suffix (e.g. 9.18.24-P1, 9.18.24-0ubuntu0.22.04.1-Ubuntu).
              local pos = find_plain(trimmed, v3, 1)
              local release_tok = v3
              if pos then
                local candidate = trimmed:sub(pos):match("^([%w%.%-%+_~]+)")
                if candidate and #candidate >= #v3 then
                  release_tok = candidate
                end
              end
              if #release_tok > 64 then
                release_tok = release_tok:sub(1, 64)
              end
              return impl, release_tok
            end
          end

          -- Named implementations that use 2-part versions (e.g. dnsmasq-2.89).
          if detected_impl ~= nil then
            local v2 = trimmed:match("(%d+%.%d+)")
            if v2 and parse_numeric_tuple_valid(v2) then
              local pos = find_plain(trimmed, v2, 1)
              local release_tok = v2
              if pos then
                local candidate = trimmed:sub(pos):match("^([%w%.%-%+_~]+)")
                if candidate and #candidate >= #v2 then
                  release_tok = candidate
                end
              end
              if #release_tok > 64 then
                release_tok = release_tok:sub(1, 64)
              end
              return detected_impl, release_tok
            end
          end
        end
      end
    end
  end
  return nil, nil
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
  if not ALLOWED_PROTOCOLS[args.endpoint_protocol] then
    return false
  end
  if target.protocol ~= args.endpoint_protocol then
    return false
  end
  if target.tls == true then
    return false
  end
  if type(target.ip) ~= "string" or target.ip == ""
    or type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or target.ip ~= args.endpoint_ip then
    return false
  end
  if not is_valid_port(args.endpoint_port) or target.port ~= args.endpoint_port then
    return false
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return false
  end
  if not valid_policy_id(args.policy_id) then
    return false
  end
  if not VALID_VANTAGES[args.vantage_class] then
    return false
  end
  if not VALID_CHECKS[args.check] then
    return false
  end
  if args.probe_domain ~= nil and not valid_probe_domain(args.probe_domain) then
    return false
  end
  if args.probe_qtype ~= nil and not VALID_QTYPES[args.probe_qtype] then
    return false
  end
  return true
end

local function eval_open_recursion(target, args, probe_domain, probe_qtype)
  local ok, res = pcall(sirius.call, "dns.recursion_probe", probe_domain, probe_qtype)
  if not ok or type(res) ~= "table" then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = "dns_recursion_probe_failed",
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
    rrtype = probe_qtype,
    rcode = rcode,
    authoritative = aa,
    recursion_available = ra,
    record_count = answer_count,
    rrset_complete = true,
    observation_complete = true,
  }

  local matched = (args.vantage_class == "external")
    and (rcode == "NOERROR")
    and (ra == true)
    and (aa == false)
    and (answer_count > 0)

  if not matched then
    return "not_matched", nil, obs
  end

  obs.state = "matched"
  local finding = {
    id = "open-recursion",
    title = "DNS recursion available across a restricted trust boundary",
    severity = "medium",
    evidence = string.format(
      "External %s recursion probe for %s %s received a non-authoritative recursive NOERROR reply (RA=1, AA=0) with %d answer record(s).",
      target.protocol, probe_domain, probe_qtype, answer_count
    ),
    references = {
      "https://www.rfc-editor.org/rfc/rfc5358.html",
      "https://www.tenable.com/plugins/nessus/10539",
    },
    metadata = {
      condition_id = "SCRIBE-DNS-POLICY-OPEN-RECURSION",
      evidence_class = "observed",
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
      policy_match = true,
      probe_domain = probe_domain,
      rrtype = probe_qtype,
      rcode = rcode,
      authoritative = false,
      recursion_available = true,
      validation_state = "not_requested",
      rrset_complete = true,
      record_count = answer_count,
      observation_complete = true,
      transport = target.protocol,
    },
  }
  return "matched", finding, obs
end

local function eval_dns_version(target, args)
  local ok, res = pcall(sirius.call, "dns.chaos_txt", "version.bind")
  if not ok or type(res) ~= "table" then
    return "inconclusive", nil, {
      state = "inconclusive",
      reason = "dns_chaos_txt_failed",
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

  local impl, observed_ver = extract_disclosed_version(answers)
  local obs = {
    state = "not_matched",
    rrtype = "TXT",
    rcode = rcode,
    authoritative = aa,
    record_count = record_count,
    rrset_complete = true,
    observation_complete = true,
    disclosed = impl ~= nil and observed_ver ~= nil,
  }

  local matched = (args.vantage_class == "external") and (impl ~= nil) and (observed_ver ~= nil)
  if not matched then
    return "not_matched", nil, obs
  end

  obs.state = "matched"
  obs.detected_implementation = impl
  obs.observed_release = observed_ver

  local finding = {
    id = "dns-version",
    title = "DNS server publishes its exact build outside inventory policy",
    severity = "low",
    evidence = string.format(
      "External %s CHAOS TXT query for version.bind disclosed a self-reported %s release (%s) outside inventory disclosure policy.",
      target.protocol, impl, observed_ver
    ),
    references = {
      "https://www.rfc-editor.org/rfc/rfc4892.html",
      "https://www.tenable.com/plugins/nessus/10028",
    },
    metadata = {
      condition_id = "SCRIBE-DNS-POLICY-DNS-VERSION",
      evidence_class = "policy",
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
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
      observed_release = observed_ver,
      self_reported = true,
      transport = target.protocol,
    },
  }
  return "matched", finding, obs
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return { verdict = "unknown" }
  end

  -- Pre-dial runtime floor guard: checkouts without the release stdlib also
  -- lack dns.chaos_txt and dns.recursion_probe and would fail with a
  -- CapabilityDeniedError; fail closed cleanly with 0 dials and 0 Lua errors.
  if not release_ok
    or type(release) ~= "table"
    or type(release.parse) ~= "function" then
    return {
      verdict = "unknown",
      data = {
        outcome = "unavailable",
        reason = "dns_policy_capabilities_unavailable",
      },
    }
  end

  local probe_domain = args.probe_domain or "example.com"
  local probe_qtype = args.probe_qtype or "A"

  local findings = {}
  local any_inconclusive = false
  local data = {
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    check = args.check,
    transport = target.protocol,
  }

  if args.check == "open_recursion" or args.check == "both" then
    local st, f, obs = eval_open_recursion(target, args, probe_domain, probe_qtype)
    data.open_recursion = obs
    if st == "matched" and f then
      findings[#findings + 1] = f
    elseif st == "inconclusive" then
      any_inconclusive = true
    end
  end

  if args.check == "dns_version" or args.check == "both" then
    local st, f, obs = eval_dns_version(target, args)
    data.dns_version = obs
    if st == "matched" and f then
      findings[#findings + 1] = f
    elseif st == "inconclusive" then
      any_inconclusive = true
    end
  end

  if #findings > 0 then
    data.outcome = "matched"
    data.matched_count = #findings
    return {
      verdict = "vulnerable",
      data = data,
      findings = findings,
    }
  end

  if any_inconclusive then
    data.outcome = "inconclusive"
    data.matched_count = 0
    return {
      verdict = "unknown",
      data = data,
    }
  end

  data.outcome = "not_matched"
  data.matched_count = 0
  return {
    verdict = "not_vulnerable",
    data = data,
  }
end

return { api_version = 1, rule = rule, action = action }
