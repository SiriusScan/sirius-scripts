-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
}

local RULE_META = {
  {
    id = "CVE-2016-3125",
    cve = "CVE-2016-3125",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2016-3125",
  },
}

-- Normalized 5-part numeric encoding preserves ProFTPD's release order:
--   <M>.<m>.<p>rc<N> -> <M>.<m>.<p>.0.<N>   (e.g. 1.3.6rc1 -> 1.3.6.0.1)
--   <M>.<m>.<p>      -> <M>.<m>.<p>.1.0     (e.g. 1.3.5    -> 1.3.5.1.0)
--   <M>.<m>.<p><ch>  -> <M>.<m>.<p>.1.<idx> (e.g. 1.3.5a   -> 1.3.5.1.1)
-- Matches <= 1.3.5a (< 1.3.5b) and 1.3.6rc1 (< 1.3.6rc2).
local RULES = {
  {
    id = "CVE-2016-3125",
    ranges = {
      { max = "1.3.5.1.1" },
      { exact = "1.3.6.0.1" },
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

local function has_bounded_token(text, token)
  local pos = 1
  local len = #text
  while pos <= len do
    local a, b = find_plain(text, token, pos)
    if not a then return false end
    local prev_ok = (a == 1) or not is_alnum_byte(text:byte(a - 1))
    local next_ok = (b == len) or not is_alnum_byte(text:byte(b + 1))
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

local function split_lines_strict(raw)
  if type(raw) ~= "string" or #raw < 4 or #raw > 16384 or raw:sub(-1) ~= "\n" then
    return nil
  end
  local lines = {}
  local pos = 1
  local len = #raw
  while pos <= len do
    local nl = find_plain(raw, "\n", pos)
    if not nl then
      return nil
    end
    local line = raw:sub(pos, nl - 1)
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    for i = 1, #line do
      local b = line:byte(i)
      if b < 32 or b >= 127 then
        return nil
      end
    end
    lines[#lines + 1] = line
    pos = nl + 1
  end
  return lines
end

local function extract_220_greeting_texts(lines)
  if #lines < 1 then
    return nil, "greeting_unavailable"
  end
  local first = lines[1]
  if first:sub(1, 3) ~= "220" then
    return nil, "not_ftp_greeting"
  end
  local sep = first:sub(4, 4)
  if sep == "" or sep == " " then
    return { #first > 4 and first:sub(5) or "" }, nil
  end
  if sep ~= "-" then
    return nil, "not_ftp_greeting"
  end

  local texts = { #first > 4 and first:sub(5) or "" }
  for i = 2, #lines do
    local line = lines[i]
    texts[#texts + 1] = #line > 4 and line:sub(5) or ""
    if line == "220" or line:sub(1, 4) == "220 " then
      return texts, nil
    end
  end
  return nil, "incomplete_multiline_greeting"
end

local function extract_proftpd_versions(texts)
  local found = {}
  local seen = {}
  for _, text in ipairs(texts) do
    local pos = 1
    local len = #text
    while pos <= len do
      local a, b = find_plain(text, "ProFTPD", pos)
      if not a then
        break
      end
      local prev_ok = (a == 1) or (text:sub(a - 1, a - 1):match("%s") ~= nil)
      if prev_ok then
        local rest = text:sub(b + 1)
        local ver_tok, after_server = rest:match("^%s+([^%s]+)%s+Server(.*)$")
        if ver_tok ~= nil and (after_server == "" or after_server:sub(1, 1):match("[%s%(%[]") ~= nil) then
          if not seen[ver_tok] then
            seen[ver_tok] = true
            found[#found + 1] = ver_tok
          end
        end
      end
      pos = b + 1
    end
  end
  return found
end

local function parse_proftpd_version(ver_tok)
  local major, minor, patch = ver_tok:match("^(%d+)%.(%d+)%.(%d+)$")
  if major then
    if not (valid_uint(major) and valid_uint(minor) and valid_uint(patch)) then
      return nil, nil, "malformed_version"
    end
    return major .. "." .. minor .. "." .. patch,
      major .. "." .. minor .. "." .. patch .. ".1.0",
      nil
  end

  local letter
  major, minor, patch, letter = ver_tok:match("^(%d+)%.(%d+)%.(%d+)([a-z])$")
  if major then
    if not (valid_uint(major) and valid_uint(minor) and valid_uint(patch)) then
      return nil, nil, "malformed_version"
    end
    local idx = string.byte(letter) - 96
    return major .. "." .. minor .. "." .. patch .. letter,
      major .. "." .. minor .. "." .. patch .. ".1." .. tostring(idx),
      nil
  end

  local rc = ver_tok:match("^1%.3%.6rc(%d+)$")
  if rc then
    if not valid_uint(rc) or tonumber(rc) < 1 then
      return nil, nil, "malformed_version"
    end
    return "1.3.6rc" .. rc, "1.3.6.0." .. rc, nil
  end

  if has_prerelease_token(ver_tok) then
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

  local ok_ex, resp = pcall(sirius.call, "tcp.exchange", {
    { "", "\n" },
    { "QUIT\r\n", -1 },
  })
  if not ok_ex or type(resp) ~= "table" or type(resp.replies) ~= "table" or #resp.replies < 1 then
    return inconclusive("greeting_unavailable", "FTP server greeting could not be read cleanly.")
  end

  local r1 = resp.replies[1]
  if type(r1) ~= "table" or r1.truncated == true or type(r1.data) ~= "string" then
    return inconclusive("greeting_unavailable", "FTP server greeting was missing or truncated.")
  end
  local raw = r1.data
  local r2 = resp.replies[2]
  if r2 ~= nil then
    if type(r2) ~= "table" or r2.truncated == true or type(r2.data) ~= "string" then
      return inconclusive("greeting_truncated", "FTP server greeting continuation was truncated.")
    end
    raw = raw .. r2.data
  end

  local lines = split_lines_strict(raw)
  if not lines then
    return inconclusive("greeting_malformed", "FTP greeting was empty, oversized, incomplete, or contained invalid bytes.")
  end

  local texts, greeting_err = extract_220_greeting_texts(lines)
  if not texts then
    return inconclusive(greeting_err, "Endpoint did not present a complete RFC 959 220 FTP greeting.")
  end

  local combined = table.concat(texts, " ")
  if not has_bounded_token(combined, "ProFTPD") then
    return inconclusive("not_proftpd", "FTP 220 greeting does not identify ProFTPD.")
  end

  if has_backport_indicator(combined) then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "distro_backport_risk",
        summary = "ProFTPD greeting indicates downstream or distributor packaging; backport risk precludes version-only review.",
        product = "ProFTPD",
        backport_risk = true,
        observation_complete = true,
      },
    }
  end

  local versions = extract_proftpd_versions(texts)
  if #versions == 0 then
    return inconclusive("version_missing", "ProFTPD greeting did not include an upstream 'ProFTPD <ver> Server' release.", "ProFTPD", false)
  end
  if #versions > 1 then
    return inconclusive("ambiguous_version", "ProFTPD greeting reported multiple conflicting release strings.", "ProFTPD", false)
  end

  local ver_tok = versions[1]
  local canonical, normalized, parse_err_code = parse_proftpd_version(ver_tok)
  if not canonical then
    return inconclusive(parse_err_code, "ProFTPD greeting did not present an unambiguous upstream release.", "ProFTPD", false)
  end

  if type(release.parse) == "function" then
    local ok_parse, parsed, rel_parse_err = pcall(release.parse, normalized, "numeric")
    if not ok_parse or type(parsed) ~= "table" or rel_parse_err ~= nil
      or parsed.backport_risk == true or parsed.prerelease == true then
      return inconclusive("release_parse_failed", "Normalized ProFTPD release failed Scribe release parser.", "ProFTPD", false)
    end
  end

  local ok_match, batch, match_err = pcall(release.match_rules, normalized, RULES, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not ok_match or type(batch) ~= "table" or match_err ~= nil or type(batch.results) ~= "table" then
    return inconclusive("release_match_failed", "Scribe release rule evaluation failed.", "ProFTPD", false)
  end

  if type(batch.release) == "table" then
    if batch.release.backport_risk == true then
      return {
        verdict = "unknown",
        data = {
          outcome = "inconclusive",
          reason = "distro_backport_risk",
          summary = "ProFTPD release marked with backport risk; version-only review skipped.",
          product = "ProFTPD",
          backport_risk = true,
          observation_complete = true,
        },
      }
    end
    if (type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "") then
      return inconclusive("prerelease_version", "ProFTPD release flagged as prerelease.", "ProFTPD", false)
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
        title = "ProFTPD " .. canonical .. " is within affected range for " .. meta.cve .. ": needs review",
        severity = "info",
        evidence = "FTP 220 server greeting reported upstream ProFTPD " .. canonical .. ", which falls within the affected version range for " .. meta.cve .. " pending mod_tls TLSDHParamFile configuration and patch verification.",
        references = { meta.source_url },
        metadata = {
          evidence_class = "affected_release",
          review = true,
          related_cve = meta.cve,
          advisory_id = meta.cve,
          product = "ProFTPD",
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
        summary = "Upstream ProFTPD " .. canonical .. " is outside all evaluated affected release ranges.",
        product = "ProFTPD",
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
      summary = "Upstream ProFTPD " .. canonical .. " falls within " .. tostring(#findings) .. " affected release range(s) requiring mod_tls configuration and patch review.",
      product = "ProFTPD",
      observed_release = canonical,
      backport_risk = false,
      matched_rule_count = #findings,
      observation_complete = true,
    },
    findings = findings,
  }
end

return { api_version = 1, action = action }
