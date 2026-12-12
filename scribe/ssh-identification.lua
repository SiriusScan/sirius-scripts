-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
}

local RULE_META = {
  {
    id = "CVE-2024-6387",
    cve = "CVE-2024-6387",
    source_url = "https://www.openssh.com/txt/release-9.8",
  },
  {
    id = "CVE-2023-25136",
    cve = "CVE-2023-25136",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-25136",
  },
  {
    id = "CVE-2026-60000",
    cve = "CVE-2026-60000",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-60000",
  },
  {
    id = "CVE-2026-60001",
    cve = "CVE-2026-60001",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-60001",
  },
  {
    id = "CVE-2025-26466",
    cve = "CVE-2025-26466",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-26466",
  },
  {
    id = "CVE-2026-123158",
    cve = "CVE-2026-123158",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-123158",
  },
  {
    id = "CVE-2016-10708",
    cve = "CVE-2016-10708",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2016-10708",
  },
  {
    id = "CVE-2018-15473",
    cve = "CVE-2018-15473",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2018-15473",
  },
  {
    id = "CVE-2016-6210",
    cve = "CVE-2016-6210",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2016-6210",
  },
  {
    id = "CVE-2016-1907",
    cve = "CVE-2016-1907",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2016-1907",
  },
  {
    id = "CVE-2016-6515",
    cve = "CVE-2016-6515",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2016-6515",
  },
  {
    id = "CVE-2015-5600",
    cve = "CVE-2015-5600",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2015-5600",
  },
  {
    id = "CVE-2014-1692",
    cve = "CVE-2014-1692",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2014-1692",
  },
  {
    id = "CVE-2010-5107",
    cve = "CVE-2010-5107",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2010-5107",
  },
  {
    id = "CVE-2010-4478",
    cve = "CVE-2010-4478",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2010-4478",
  },
  {
    id = "CVE-2002-0639",
    cve = "CVE-2002-0639",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2002-0639",
  },
  {
    id = "CVE-2006-5051",
    cve = "CVE-2006-5051",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2006-5051",
  },
  {
    id = "CVE-2008-5161",
    cve = "CVE-2008-5161",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2008-5161",
  },
}

-- Normalized numeric versions represent OpenSSH <major>.<minor>[.<micro>][p<patch>]
-- as <major>.<minor>[.<micro>].<patch or 0>. Wildcard CPE update bounds (e.g.
-- "<= 7.7" before 7.8) map to max_exclusive of the next minor release so
-- portable X.YpZ builds match accurately.
local RULES = {
  {
    id = "CVE-2024-6387",
    ranges = {
      { max = "4.4" },
      { exact = "8.5.1" },
      { min = "8.6", max = "9.8" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2023-25136",
    ranges = {
      { exact = "9.1" },
      { exact = "9.1.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-60000",
    ranges = {
      { max = "10.4", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-60001",
    ranges = {
      { max = "10.4", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-26466",
    ranges = {
      { exact = "9.5.1" },
      { exact = "9.6" },
      { exact = "9.6.1" },
      { exact = "9.7" },
      { exact = "9.7.1" },
      { exact = "9.8" },
      { exact = "9.8.1" },
      { exact = "9.9" },
      { exact = "9.9.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-123158",
    ranges = {
      { max = "10.6", max_exclusive = true },
      { exact = "10.6" },
      { exact = "10.6.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2016-10708",
    ranges = {
      { max = "7.4", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2018-15473",
    ranges = {
      { max = "7.8", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2016-6210",
    ranges = {
      { max = "7.2.2" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2016-1907",
    ranges = {
      { exact = "6.8" },
      { exact = "6.8.1" },
      { exact = "6.9" },
      { exact = "6.9.1" },
      { exact = "7.0" },
      { exact = "7.0.1" },
      { exact = "7.1" },
      { exact = "7.1.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2016-6515",
    ranges = {
      { max = "7.2.2" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2015-5600",
    ranges = {
      { max = "7.0", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2014-1692",
    ranges = {
      { max = "6.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2010-5107",
    ranges = {
      { max = "6.2", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2010-4478",
    ranges = {
      { max = "5.7", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2002-0639",
    ranges = {
      { min = "2.9.9", max = "3.4", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2006-5051",
    ranges = {
      { max = "4.4" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2008-5161",
    ranges = {
      { exact = "4.7.1" },
    },
    has_unverified_prerequisites = true,
  },
}

local BACKPORT_SUBSTRINGS = {
  "+deb",
  "~bpo",
  "~ubuntu",
  "+ubuntu",
  "-deb",
  "-ubuntu",
  ".deb",
  ".el6",
  ".el7",
  ".el8",
  ".el9",
  ".el10",
}

local BACKPORT_BOUNDED_TOKENS = {
  "ubuntu",
  "debian",
  "freebsd",
  "netbsd",
  "openbsd",
  "rhel",
  "redhat",
  "centos",
  "fedora",
  "amzn",
  "amazon",
  "alpine",
  "suse",
  "opensuse",
  "sles",
  "rocky",
  "alma",
  "oracle",
  "raspbian",
  "kali",
  "gentoo",
  "hpn",
  "el6",
  "el7",
  "el8",
  "el9",
  "el10",
  "fips",
  "pkix",
}

local BACKPORT_PREFIX_TOKENS = {
  "ubuntu",
  "deb",
  "fc",
  "hpn",
  "amzn",
  "el",
}

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function is_alnum_byte(b)
  if not b then return false end
  return (b >= 48 and b <= 57) or (b >= 65 and b <= 90) or (b >= 97 and b <= 122)
end

local function is_digit_byte(b)
  return b ~= nil and b >= 48 and b <= 57
end

local function has_bounded_token(lower, token)
  local pos = 1
  local len = #lower
  while pos <= len do
    local a, b = find_plain(lower, token, pos)
    if not a then return false end
    local prev_ok = (a == 1) or not is_alnum_byte(lower:byte(a - 1))
    local next_ok = (b == len) or not is_alnum_byte(lower:byte(b + 1))
    if prev_ok and next_ok then
      return true
    end
    pos = b + 1
  end
  return false
end

local function has_numbered_prefix_token(lower, prefix)
  local pos = 1
  local len = #lower
  while pos <= len do
    local a, b = find_plain(lower, prefix, pos)
    if not a then return false end
    local prev_ok = (a == 1) or not is_alnum_byte(lower:byte(a - 1))
    local next_ok = (b < len) and is_digit_byte(lower:byte(b + 1))
    if prev_ok and next_ok then
      return true
    end
    pos = b + 1
  end
  return false
end

local function has_backport_indicator(text)
  if type(text) ~= "string" or text == "" then
    return false
  end
  local lower = text:lower()
  for _, sub in ipairs(BACKPORT_SUBSTRINGS) do
    if find_plain(lower, sub, 1) then
      return true
    end
  end
  for _, tok in ipairs(BACKPORT_BOUNDED_TOKENS) do
    if has_bounded_token(lower, tok) then
      return true
    end
  end
  for _, pfx in ipairs(BACKPORT_PREFIX_TOKENS) do
    if has_numbered_prefix_token(lower, pfx) then
      return true
    end
  end
  return false
end

local function has_prerelease_token(text)
  local lower = text:lower()
  for _, tok in ipairs({ "alpha", "beta", "rc", "pre", "dev", "snapshot", "nightly", "git" }) do
    if find_plain(lower, tok, 1) then
      return true
    end
  end
  return false
end

local function valid_uint(s)
  if type(s) ~= "string" or not s:match("^%d+$") then
    return false
  end
  if #s > 1 and s:sub(1, 1) == "0" then
    return false
  end
  local n = tonumber(s)
  return n ~= nil and n >= 0 and n <= 9999
end

local function parse_openssh_version(ver_part)
  local major, minor, micro, patch = ver_part:match("^(%d+)%.(%d+)%.(%d+)p(%d+)$")
  if major then
    if not (valid_uint(major) and valid_uint(minor) and valid_uint(micro) and valid_uint(patch)) then
      return nil, nil, "malformed_version"
    end
    if tonumber(patch) < 1 then
      return nil, nil, "malformed_version"
    end
    return major .. "." .. minor .. "." .. micro .. "p" .. patch,
      major .. "." .. minor .. "." .. micro .. "." .. patch,
      nil
  end

  major, minor, micro = ver_part:match("^(%d+)%.(%d+)%.(%d+)$")
  if major then
    if not (valid_uint(major) and valid_uint(minor) and valid_uint(micro)) then
      return nil, nil, "malformed_version"
    end
    return major .. "." .. minor .. "." .. micro,
      major .. "." .. minor .. "." .. micro .. ".0",
      nil
  end

  major, minor, patch = ver_part:match("^(%d+)%.(%d+)p(%d+)$")
  if major then
    if not (valid_uint(major) and valid_uint(minor) and valid_uint(patch)) then
      return nil, nil, "malformed_version"
    end
    if tonumber(patch) < 1 then
      return nil, nil, "malformed_version"
    end
    return major .. "." .. minor .. "p" .. patch,
      major .. "." .. minor .. "." .. patch,
      nil
  end

  major, minor = ver_part:match("^(%d+)%.(%d+)$")
  if major then
    if not (valid_uint(major) and valid_uint(minor)) then
      return nil, nil, "malformed_version"
    end
    return major .. "." .. minor,
      major .. "." .. minor .. ".0",
      nil
  end

  if has_prerelease_token(ver_part) then
    return nil, nil, "prerelease_version"
  end
  return nil, nil, "malformed_version"
end

local function inconclusive(reason, summary, product, backport_risk)
  local data = {
    outcome = "inconclusive",
    reason = reason,
    summary = summary,
  }
  if product ~= nil then
    data.product = product
  end
  if backport_risk ~= nil then
    data.backport_risk = backport_risk
  end
  return {
    verdict = "unknown",
    data = data,
  }
end

local function action(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return {}
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return {}
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string"
    or target.ip == ""
    or type(args.endpoint_ip) ~= "string"
    or target.ip ~= args.endpoint_ip
    or type(args.endpoint_port) ~= "number"
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or math.floor(args.endpoint_port) ~= args.endpoint_port
    or target.port ~= args.endpoint_port then
    return {}
  end

  local ok_rel, release = pcall(require, "release")
  if not ok_rel or type(release) ~= "table" or type(release.match_rules) ~= "function" then
    return inconclusive(
      "release_helper_unavailable",
      "Scribe release helper unavailable; failing closed without evaluating version rules."
    )
  end

  local ok_ex, resp = pcall(sirius.call, "tcp.exchange", "", "\n")
  if not ok_ex or type(resp) ~= "table" or resp.truncated == true or type(resp.data) ~= "string" then
    return inconclusive("banner_unavailable", "SSH identification banner could not be read cleanly.")
  end

  local raw = resp.data
  if #raw == 0 or #raw > 512 or raw:sub(-1) ~= "\n" then
    return inconclusive("banner_incomplete", "SSH identification banner was empty, oversized, or truncated before newline.")
  end

  local line = raw:sub(1, -2)
  if line:sub(-1) == "\r" then
    line = line:sub(1, -2)
  end
  for i = 1, #line do
    local b = line:byte(i)
    if b < 32 or b >= 127 then
      return inconclusive("banner_invalid_bytes", "SSH identification banner contained control or non-ASCII bytes.")
    end
  end

  local proto, rest = line:match("^SSH%-(%d+%.%d+)%-(.+)$")
  if not proto or (proto ~= "2.0" and proto ~= "1.99") then
    return inconclusive("not_ssh_identification", "Endpoint banner is not an SSH-2.0 or SSH-1.99 identification string.")
  end

  local sp = find_plain(rest, " ", 1)
  local software = rest
  local comment = ""
  if sp then
    software = rest:sub(1, sp - 1)
    comment = rest:sub(sp + 1)
  end

  if software:sub(1, 8) ~= "OpenSSH_" then
    return inconclusive("not_openssh", "SSH identification banner does not declare OpenSSH.")
  end

  local ver_part = software:sub(9)
  if ver_part == "" then
    return inconclusive("version_missing", "OpenSSH banner omitted the upstream release version.", "OpenSSH", false)
  end

  if has_backport_indicator(ver_part) or (comment ~= "" and has_backport_indicator(comment)) then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "distro_backport_risk",
        summary = "OpenSSH banner indicates downstream or distributor packaging; backport risk precludes version-only review.",
        product = "OpenSSH",
        backport_risk = true,
        observation_complete = true,
      },
    }
  end

  if comment ~= "" then
    if has_prerelease_token(comment) then
      return inconclusive("prerelease_version", "OpenSSH banner includes a prerelease comment.", "OpenSSH", false)
    end
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "non_upstream_comment",
        summary = "OpenSSH banner contains an unverified vendor addendum comment; backport risk precludes version-only review.",
        product = "OpenSSH",
        backport_risk = true,
        observation_complete = true,
      },
    }
  end

  local canonical, normalized, parse_err_code = parse_openssh_version(ver_part)
  if not canonical then
    return inconclusive(parse_err_code, "OpenSSH banner did not present an unambiguous upstream release.", "OpenSSH", false)
  end

  if type(release.parse) == "function" then
    local ok_parse, parsed, rel_parse_err = pcall(release.parse, normalized, "numeric")
    if not ok_parse or type(parsed) ~= "table" or rel_parse_err ~= nil
      or parsed.backport_risk == true or parsed.prerelease == true then
      return inconclusive("release_parse_failed", "Normalized OpenSSH release failed Scribe release parser.", "OpenSSH", false)
    end
  end

  local ok_match, batch, match_err = pcall(release.match_rules, normalized, RULES, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not ok_match or type(batch) ~= "table" or match_err ~= nil or type(batch.results) ~= "table" then
    return inconclusive("release_match_failed", "Scribe release rule evaluation failed.", "OpenSSH", false)
  end

  if type(batch.release) == "table" then
    if batch.release.backport_risk == true then
      return {
        verdict = "unknown",
        data = {
          outcome = "inconclusive",
          reason = "distro_backport_risk",
          summary = "OpenSSH release marked with backport risk; version-only review skipped.",
          product = "OpenSSH",
          backport_risk = true,
          observation_complete = true,
        },
      }
    end
    if (type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "") then
      return inconclusive("prerelease_version", "OpenSSH release flagged as prerelease.", "OpenSSH", false)
    end
  end

  local matched_by_id = {}
  for _, r in ipairs(batch.results) do
    if type(r) == "table" and type(r.id) == "string"
      and r.in_range == true
      and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
      matched_by_id[r.id] = r
    end
  end

  local findings = {}
  for _, meta in ipairs(RULE_META) do
    local r = matched_by_id[meta.id]
    if r ~= nil then
      local outcome_str = type(r.outcome) == "string" and r.outcome or "unknown"
      local reason_str = type(r.reason) == "string" and r.reason or ""
      findings[#findings + 1] = {
        id = "review-" .. string.lower(meta.cve),
        title = "OpenSSH " .. canonical .. " is within affected range for " .. meta.cve .. ": needs review",
        severity = "info",
        evidence = "SSH identification banner reported upstream OpenSSH " .. canonical .. ", which falls within the affected version range for " .. meta.cve .. " pending sshd configuration, platform, and patch verification.",
        references = { meta.source_url },
        metadata = {
          evidence_class = "affected_release",
          review = true,
          related_cve = meta.cve,
          advisory_id = meta.cve,
          product = "OpenSSH",
          observed_release = canonical,
          match_outcome = outcome_str,
          match_reason = reason_str,
          exploitation_verified = false,
          backport_risk = false,
        },
      }
    end
  end

  if #findings == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        summary = "Upstream OpenSSH " .. canonical .. " is outside all evaluated affected release ranges.",
        product = "OpenSSH",
        observed_release = canonical,
        backport_risk = false,
        matched_rule_count = 0,
        observation_complete = true,
      },
    }
  end

  return {
    verdict = "unknown",
    data = {
      outcome = "review_required",
      summary = "Upstream OpenSSH " .. canonical .. " falls within " .. tostring(#findings) .. " affected release range(s) requiring configuration and patch review.",
      product = "OpenSSH",
      observed_release = canonical,
      backport_risk = false,
      matched_rule_count = #findings,
      observation_complete = true,
    },
    findings = findings,
  }
end

return { api_version = 1, action = action }
