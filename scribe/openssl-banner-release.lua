-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

local release_ok, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  path = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local ALLOWED_HTTP_STATUS = {
  [200] = true,
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
  [401] = true,
  [403] = true,
}

-- Distributor, OS-packaged, and vendor-backport indicators that make an
-- upstream OpenSSL version range check inconclusive due to silent security
-- backports (e.g. Debian/Ubuntu/RHEL/CentOS/SUSE/FreeBSD/Amazon Linux/FIPS).
local DOWNSTREAM_TOKENS = {
  "ubuntu",
  "debian",
  "+deb",
  "~deb",
  "-deb",
  "+dfsg",
  "~dfsg",
  "-dfsg",
  "centos",
  "red hat",
  "redhat",
  "rhel",
  "el6",
  "el7",
  "el8",
  "el9",
  "el10",
  "fedora",
  "alpine",
  "freebsd",
  "netbsd",
  "openbsd",
  "amzn",
  "amazon",
  "suse",
  "sles",
  "almalinux",
  "rocky",
  "raspbian",
  "gentoo",
  "backport",
  "-fips",
  "fips",
}

local PRERELEASE_TOKENS = {
  "-beta",
  "beta",
  "-alpha",
  "alpha",
  "-rc",
  ".rc",
  "-pre",
  "-dev",
  "snapshot",
  "preview",
  "milestone",
}

-- Rank 172 (CVE-2014-0160, OpenSSL Heartbleed).
-- Upstream releases 1.0.1 through 1.0.1f map cleanly to 1.0.1.0..1.0.1.6
-- under the numeric scheme (no letter = 0, a = 1, ..., f = 6, g = 7).
-- Prereleases (including 1.0.2-beta1) are rejected conservatively as unknown.
-- has_unverified_prerequisites = true because TLS heartbeat build flags
-- (-DOPENSSL_NO_HEARTBEATS) and runtime TLS exposure cannot be verified from
-- an HTTP Server banner alone.
local ADVISORY = {
  rank = 172,
  cve = "CVE-2014-0160",
  title = "OpenSSL banner release review: Heartbleed (CVE-2014-0160)",
  threshold = "OpenSSL 1.0.1 through 1.0.1f (mapped 1.0.1.0..1.0.1.6)",
  references = {
    "https://www.openssl.org/news/secadv/20140407.txt",
    "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
  },
}

local OPENSSL_RULES = {
  {
    id = ADVISORY.cve,
    ranges = {
      {
        min = "1.0.1.0",
        min_exclusive = false,
        max = "1.0.1.6",
        max_exclusive = false,
      },
    },
    has_unverified_prerequisites = true,
  },
}

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function is_valid_port(value)
  return type(value) == "number"
    and value >= 1
    and value <= 65535
    and math.floor(value) == value
end

local function valid_path(value)
  if type(value) ~= "string" or #value == 0 or #value > 256 then
    return false
  end
  if value:sub(1, 1) ~= "/" or value:sub(1, 2) == "//" then
    return false
  end
  if value:find("[?#\\]") then
    return false
  end
  for i = 1, #value do
    local b = value:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function validate_invocation(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false, nil
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false, nil
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string" or target.ip == ""
    or type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or target.ip ~= args.endpoint_ip
    or not is_valid_port(args.endpoint_port)
    or not is_valid_port(target.port)
    or target.port ~= args.endpoint_port then
    return false, nil
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return false, nil
  end

  local req_path = "/"
  if args.path ~= nil then
    if not valid_path(args.path) then
      return false, nil
    end
    req_path = args.path
  end

  return true, req_path
end

local function header_values(headers, name)
  if type(headers) ~= "table" then return nil end
  local vals = headers[name]
  if type(vals) == "table" then
    return vals
  end
  for k, v in pairs(headers) do
    if type(k) == "string" and k:lower() == name and type(v) == "table" then
      return v
    end
  end
  return nil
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

local function is_space_byte(b)
  return b == 32 or b == 9
end

local function extract_openssl_tokens(server_val)
  local tokens = {}
  local lower_val = server_val:lower()
  local pos = 1
  local len = #server_val
  for _ = 1, 16 do
    local s, e = find_plain(lower_val, "openssl/", pos)
    if not s then break end
    local boundary_ok = (s == 1) or is_space_byte(server_val:byte(s - 1))
    if boundary_ok then
      local vstart = e + 1
      local vend = vstart - 1
      while vend < len and not is_space_byte(server_val:byte(vend + 1)) do
        vend = vend + 1
      end
      tokens[#tokens + 1] = server_val:sub(vstart, vend)
      pos = vend + 1
    else
      pos = e + 1
    end
  end
  return tokens
end

local function parse_upstream_openssl_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil
  end
  local a, b, c, suffix = raw:match("^(%d+)%.(%d+)%.(%d+)([a-z]*)$")
  if not a or not b or not c then
    return nil
  end
  local parts = { a, b, c }
  for _, p in ipairs(parts) do
    if #p > 1 and p:sub(1, 1) == "0" then
      return nil
    end
    if #p > 6 then
      return nil
    end
  end
  local major = tonumber(a)
  local minor = tonumber(b)
  local fix = tonumber(c)
  if not major or not minor or not fix then
    return nil
  end

  local patch_num = 0
  if suffix ~= "" then
    if major >= 3 then
      return nil
    end
    if #suffix == 1 then
      patch_num = suffix:byte(1) - 96
    elseif #suffix == 2 and suffix:sub(1, 1) == "z" then
      patch_num = 26 + (suffix:byte(2) - 96)
    else
      return nil
    end
  end

  return string.format("%d.%d.%d.%d", major, minor, fix, patch_num)
end

local function unknown_result(outcome, reason, extra)
  local data = {
    outcome = outcome,
    reason = reason,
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
  local valid = validate_invocation(target, args)
  return valid
end

local function action(target, args)
  local valid, req_path = validate_invocation(target, args)
  if not valid then
    return { verdict = "unknown" }
  end

  if not release_ok
    or type(release) ~= "table"
    or type(release.parse) ~= "function"
    or type(release.match_rules) ~= "function" then
    return unknown_result("unavailable", "release_module_unavailable")
  end

  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok or type(resp) ~= "table" then
    return unknown_result("inconclusive", "http_request_failed")
  end
  if resp.truncated == true then
    return unknown_result("inconclusive", "truncated_response")
  end
  if type(resp.status) ~= "number" or type(resp.headers) ~= "table" then
    return unknown_result("inconclusive", "invalid_http_response")
  end
  if not ALLOWED_HTTP_STATUS[resp.status] then
    return unknown_result("inconclusive", "unexpected_http_status", { http_status = resp.status })
  end

  local server_vals = header_values(resp.headers, "server")
  if type(server_vals) ~= "table" or #server_vals == 0 then
    return unknown_result("inconclusive", "missing_server_header")
  end

  local tokens = {}
  local has_downstream = false
  for _, val in ipairs(server_vals) do
    if type(val) == "string" and val ~= "" then
      if contains_any_token(val:lower(), DOWNSTREAM_TOKENS) then
        has_downstream = true
      end
      local found = extract_openssl_tokens(val)
      for _, tok in ipairs(found) do
        tokens[#tokens + 1] = tok
      end
    end
  end

  if #tokens == 0 then
    return unknown_result("inconclusive", "missing_openssl_server_token")
  end

  if has_downstream then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end

  local raw_version = tokens[1]
  for i = 2, #tokens do
    if tokens[i] ~= raw_version then
      return unknown_result("inconclusive", "conflicting_openssl_tokens")
    end
  end

  if raw_version == "" or #raw_version > 32 then
    return unknown_result("inconclusive", "invalid_openssl_version")
  end

  local lower_ver = raw_version:lower()
  if contains_any_token(lower_ver, PRERELEASE_TOKENS) then
    return unknown_result("inconclusive", "prerelease_version")
  end
  if find_plain(raw_version, "-", 1)
    or find_plain(raw_version, "+", 1)
    or find_plain(raw_version, "~", 1) then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end

  local mapped = parse_upstream_openssl_version(raw_version)
  if not mapped then
    return unknown_result("inconclusive", "non_upstream_or_malformed_version")
  end

  local parse_ok, parsed = pcall(release.parse, mapped, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed")
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end
  if #parsed.components ~= 4 then
    return unknown_result("inconclusive", "release_component_mismatch")
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version")
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or mapped

  local match_ok, batch, match_err = pcall(release.match_rules, canonical, OPENSSL_RULES, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not match_ok or type(batch) ~= "table" or type(batch.results) ~= "table" then
    return unknown_result("inconclusive", "release_match_failed")
  end
  if type(match_err) == "string" and match_err ~= "" then
    return unknown_result("inconclusive", "release_match_error")
  end
  if type(batch.release) == "table" then
    if batch.release.backport_risk == true then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    if type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "" then
      return unknown_result("inconclusive", "prerelease_version")
    end
    if type(batch.release.components) == "table" and #batch.release.components ~= 4 then
      return unknown_result("inconclusive", "release_component_mismatch")
    end
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
  end

  local rule_result = nil
  for _, r in ipairs(batch.results) do
    if type(r) == "table" and r.id == ADVISORY.cve then
      rule_result = r
      break
    end
  end
  if type(rule_result) ~= "table" then
    return unknown_result("inconclusive", "release_match_missing_rule")
  end

  if rule_result.in_range == true
    and (rule_result.outcome == "matched" or rule_result.reason == "prerequisites_unverified") then
    local match_outcome = (type(rule_result.outcome) == "string" and rule_result.outcome ~= "")
      and rule_result.outcome or "unknown"
    local match_reason = (type(rule_result.reason) == "string" and rule_result.reason ~= "")
      and rule_result.reason or "prerequisites_unverified"
    return {
      verdict = "unknown",
      data = {
        outcome = "review",
        product = "OpenSSL",
        observed_release = raw_version,
        mapped_release = canonical,
        source_kind = "http_server_header",
        matched_count = 1,
        backport_risk = false,
      },
      findings = {
        {
          id = "review-" .. string.lower(ADVISORY.cve),
          title = ADVISORY.title,
          severity = "info",
          evidence = string.format(
            "Observed explicit upstream HTTP Server OpenSSL/%s banner (mapped %s) matching affected-release review range (%s) for %s; heartbeat build flags, runtime TLS exposure, and vendor backports were not verified.",
            raw_version, canonical, ADVISORY.threshold, ADVISORY.cve
          ),
          references = ADVISORY.references,
          metadata = {
            evidence_class = "affected_release",
            review = true,
            related_cve = ADVISORY.cve,
            advisory_id = ADVISORY.cve,
            product = "OpenSSL",
            observed_release = raw_version,
            mapped_release = canonical,
            source_kind = "http_server_header",
            match_outcome = match_outcome,
            match_reason = match_reason,
            prerequisites_verified = false,
            exploitation_verified = false,
            backport_risk = false,
          },
        },
      },
    }
  end

  if rule_result.outcome == "not_matched" then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        product = "OpenSSL",
        observed_release = raw_version,
        mapped_release = canonical,
        source_kind = "http_server_header",
        matched_count = 0,
        backport_risk = false,
      },
    }
  end

  return unknown_result("inconclusive", "release_match_inconclusive")
end

return { api_version = 1, rule = rule, action = action }
