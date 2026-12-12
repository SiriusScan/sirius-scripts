-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local ok_rel, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
}

local MAX_GREETING_BYTES = 16384
local MAX_GREETING_LINES = 64

-- Pure-Lua plain substring search avoiding golua's string.find(s, p, init, true)
-- offset bug when init > 1.
local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function trim(s)
  if type(s) ~= "string" then return "" end
  return s:match("^%s*(.-)%s*$") or ""
end

local function is_valid_utf8(s)
  if utf8 and type(utf8.len) == "function" then
    return utf8.len(s) ~= nil
  end
  for i = 1, #s do
    if s:byte(i) > 127 then
      return false
    end
  end
  return true
end

local function bounded_utf8(s, max_bytes)
  if type(s) ~= "string" then return "" end
  local cleaned = s:gsub("[\r\n\t]+", " "):gsub("[\0-\31\127]", " "):gsub("  +", " ")
  cleaned = trim(cleaned)
  if not is_valid_utf8(cleaned) then
    local buf = {}
    for i = 1, #cleaned do
      local b = cleaned:byte(i)
      if b >= 32 and b <= 126 then
        buf[#buf + 1] = string.char(b)
      end
    end
    cleaned = trim(table.concat(buf))
  end
  if #cleaned <= max_bytes then
    return cleaned
  end
  if max_bytes <= 3 then
    return cleaned:sub(1, max_bytes)
  end
  local cut = max_bytes - 3
  while cut > 0 do
    local b = cleaned:byte(cut)
    if b < 128 or b >= 192 then
      break
    end
    cut = cut - 1
  end
  local prefix = cleaned:sub(1, cut)
  if not is_valid_utf8(prefix) and cut > 0 then
    prefix = cleaned:sub(1, cut - 1)
  end
  return prefix .. "..."
end

local function valid_port(p)
  return type(p) == "number"
    and p >= 1
    and p <= 65535
    and p == math.floor(p)
end

local function valid_numeric_part(part)
  if type(part) ~= "string" or #part == 0 or #part > 4 then
    return false
  end
  if #part > 1 and part:sub(1, 1) == "0" then
    return false
  end
  return part:match("^%d+$") ~= nil
end

local function is_ascii_alpha(b)
  return b ~= nil and ((b >= 65 and b <= 90) or (b >= 97 and b <= 122))
end

local function is_ascii_digit(b)
  return b ~= nil and (b >= 48 and b <= 57)
end

local function has_bounded_token(haystack, needle, allow_trailing_digits)
  local pos = 1
  local nlen = #needle
  local hlen = #haystack
  while pos <= hlen do
    local idx = find_plain(haystack, needle, pos)
    if not idx then
      return false
    end
    local prev_b = idx > 1 and haystack:byte(idx - 1) or nil
    local next_idx = idx + nlen
    local next_b = next_idx <= hlen and haystack:byte(next_idx) or nil
    local left_ok = not is_ascii_alpha(prev_b)
    local right_ok = (not is_ascii_alpha(next_b))
      and (allow_trailing_digits or not is_ascii_digit(next_b))
    if left_ok and right_ok then
      return true
    end
    pos = idx + 1
  end
  return false
end

local DISTRO_SUBSTRINGS = {
  "+deb",
  "~deb",
  "~bpo",
  "~ubuntu",
  "+ubuntu",
  "ubuntu",
  "debian",
  "redhat",
  "centos",
  "fedora",
  "alpine",
  "freebsd",
  "opensuse",
  "almalinux",
}

local DISTRO_WORD_TOKENS = {
  { token = "rhel", allow_digits = true },
  { token = "suse", allow_digits = true },
  { token = "sles", allow_digits = true },
  { token = "amzn", allow_digits = true },
  { token = "el6", allow_digits = false },
  { token = "el7", allow_digits = false },
  { token = "el8", allow_digits = false },
  { token = "el9", allow_digits = false },
  { token = "el10", allow_digits = false },
}

local function is_prerelease_suffix(suffix)
  if type(suffix) ~= "string" or suffix == "" then
    return false
  end
  local lower = suffix:lower()
  -- Lua patterns lack alternation, check explicit prefixes sequentially
  for _, tag in ipairs({ "rc", "alpha", "beta", "pre", "dev", "git", "snapshot" }) do
    if lower:match("^[-~_.]" .. tag) or lower:match("^" .. tag .. "%d") then
      return true
    end
  end
  return false
end

local function has_distro_backport_indicator(full_lower, suffix_lower)
  for _, marker in ipairs(DISTRO_SUBSTRINGS) do
    if find_plain(full_lower, marker, 1) then
      return true
    end
  end
  for _, spec in ipairs(DISTRO_WORD_TOKENS) do
    if has_bounded_token(full_lower, spec.token, spec.allow_digits) then
      return true
    end
  end
  if type(suffix_lower) == "string" and suffix_lower ~= "" then
    if is_prerelease_suffix(suffix_lower) then
      return false
    end
    if find_plain(suffix_lower, "deb", 1)
      or find_plain(suffix_lower, "bpo", 1)
      or find_plain(suffix_lower, "fc", 1)
      or find_plain(suffix_lower, "dfsg", 1)
      or suffix_lower:match("^[-~+_]%d")
      or suffix_lower:match("^[-~+_]r%d") then
      return true
    end
  end
  return false
end

-- All 24 Exim affected-release conditions from sirius-network-catalog/implementation-plan.csv
-- (module_group = smtp-greeting, rule_family = Exim), ordered by ascending catalog rank.
-- Rule objects intentionally contain ONLY fields accepted by release.match_rules.
local RELEASE_RULES = {
  { id = "CVE-2020-28020", ranges = { { min = "4.0", max = "4.92", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2020-28023", ranges = { { min = "4.0", max = "4.94.2", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2020-28024", ranges = { { min = "4.0", max = "4.94.2", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2020-28026", ranges = { { min = "4.0", max = "4.94.2", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2023-42114", ranges = { { max = "4.96.1", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2023-42115", ranges = { { max = "4.96.1", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2023-42116", ranges = { { max = "4.96.1", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2023-42117", ranges = { { max = "4.96.2", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2026-48840", ranges = { { min = "4.88", max = "4.99.4", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2025-26794", ranges = { { min = "4.98", max = "4.98.1", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2023-51766", ranges = { { max = "4.97.1", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2022-37451", ranges = { { max = "4.96", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2020-28017", ranges = { { max = "4.94.1", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2020-28018", ranges = { { min = "4.90", max = "4.94.2", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2020-28019", ranges = { { min = "4.88", max = "4.94.2", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2020-28022", ranges = { { min = "4.0", max = "4.94.2", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2020-28025", ranges = { { min = "4.0", max = "4.94.2", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2017-16943", ranges = { { exact = "4.88" }, { exact = "4.89" } }, has_unverified_prerequisites = false },
  { id = "CVE-2019-10149", ranges = { { min = "4.87", max = "4.91" } }, has_unverified_prerequisites = false },
  { id = "CVE-2019-13917", ranges = { { min = "4.85", max = "4.92" } }, has_unverified_prerequisites = true },
  { id = "CVE-2019-15846", ranges = { { max = "4.92.2", max_exclusive = true } }, has_unverified_prerequisites = true },
  { id = "CVE-2019-16928", ranges = { { min = "4.92", max = "4.92.2" } }, has_unverified_prerequisites = false },
  { id = "CVE-2018-6789", ranges = { { max = "4.90.1", max_exclusive = true } }, has_unverified_prerequisites = false },
  { id = "CVE-2010-4344", ranges = { { max = "4.70", max_exclusive = true } }, has_unverified_prerequisites = false },
}

local ADVISORY_META = {
  ["CVE-2020-28020"] = {
    rank = 263,
    threshold = ">= 4.00 and < 4.92",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28020",
  },
  ["CVE-2020-28023"] = {
    rank = 270,
    threshold = ">= 4.00 and < 4.94.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28023",
  },
  ["CVE-2020-28024"] = {
    rank = 276,
    threshold = ">= 4.00 and < 4.94.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28024",
  },
  ["CVE-2020-28026"] = {
    rank = 282,
    threshold = ">= 4.00 and < 4.94.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28026",
    prereq = "requires non-default DSN configuration",
  },
  ["CVE-2023-42114"] = {
    rank = 290,
    threshold = "< 4.96.1",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-42114",
    prereq = "requires NTLM/SPA authentication configuration",
  },
  ["CVE-2023-42115"] = {
    rank = 298,
    threshold = "< 4.96.1",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-42115",
    prereq = "requires SMTP AUTH authenticator configuration",
  },
  ["CVE-2023-42116"] = {
    rank = 304,
    threshold = "< 4.96.1",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-42116",
    prereq = "requires SPA/NTLM SMTP challenge configuration",
  },
  ["CVE-2023-42117"] = {
    rank = 311,
    threshold = "< 4.96.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-42117",
    prereq = "requires PROXY protocol or external lookup configuration",
  },
  ["CVE-2026-48840"] = {
    rank = 332,
    threshold = ">= 4.88 and < 4.99.4",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-48840",
    prereq = "requires proxy configuration",
  },
  ["CVE-2025-26794"] = {
    rank = 344,
    threshold = ">= 4.98 and < 4.98.1",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-26794",
    prereq = "requires SQLite hints database and ETRN support",
  },
  ["CVE-2023-51766"] = {
    rank = 370,
    threshold = "< 4.97.1",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-51766",
  },
  ["CVE-2022-37451"] = {
    rank = 386,
    threshold = "< 4.96",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-37451",
    prereq = "requires PAM authentication support in call_pam.c",
  },
  ["CVE-2020-28017"] = {
    rank = 402,
    threshold = "< 4.94.1",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28017",
  },
  ["CVE-2020-28018"] = {
    rank = 412,
    threshold = ">= 4.90 and < 4.94.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28018",
    prereq = "requires OpenSSL TLS configuration",
  },
  ["CVE-2020-28019"] = {
    rank = 427,
    threshold = ">= 4.88 and < 4.94.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28019",
  },
  ["CVE-2020-28022"] = {
    rank = 440,
    threshold = ">= 4.00 and < 4.94.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28022",
  },
  ["CVE-2020-28025"] = {
    rank = 453,
    threshold = ">= 4.00 and < 4.94.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-28025",
  },
  ["CVE-2017-16943"] = {
    rank = 468,
    threshold = "4.88 or 4.89",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2017-16943",
  },
  ["CVE-2019-10149"] = {
    rank = 495,
    threshold = ">= 4.87 and <= 4.91",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2019-10149",
  },
  ["CVE-2019-13917"] = {
    rank = 507,
    threshold = ">= 4.85 and <= 4.92",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2019-13917",
    prereq = "requires ${sort} expansion over untrusted input",
  },
  ["CVE-2019-15846"] = {
    rank = 520,
    threshold = "< 4.92.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2019-15846",
    prereq = "requires TLS listener or STARTTLS SNI handling",
  },
  ["CVE-2019-16928"] = {
    rank = 534,
    threshold = ">= 4.92 and <= 4.92.2",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2019-16928",
  },
  ["CVE-2018-6789"] = {
    rank = 565,
    threshold = "< 4.90.1",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2018-6789",
  },
  ["CVE-2010-4344"] = {
    rank = 644,
    threshold = "< 4.70",
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2010-4344",
  },
}

local function inconclusive(reason, summary, complete, extra)
  local data = {
    outcome = "inconclusive",
    reason = reason,
    summary = bounded_utf8(summary, 240),
    observation_complete = complete,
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

local function parse_smtp_greeting(raw)
  if type(raw) ~= "string" or #raw < 4 or #raw > MAX_GREETING_BYTES then
    return nil, "invalid_greeting_size"
  end

  local lines = {}
  local pos = 1
  local len = #raw
  while pos <= len and #lines < MAX_GREETING_LINES do
    local nl = find_plain(raw, "\n", pos)
    if not nl then
      lines[#lines + 1] = { text = raw:sub(pos), terminated = false }
      break
    end
    local line = raw:sub(pos, nl - 1)
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    lines[#lines + 1] = { text = line, terminated = true }
    pos = nl + 1
  end

  if #lines == 0 or not lines[1].terminated then
    return nil, "truncated_greeting"
  end

  local first = lines[1].text
  local code = first:match("^(%d%d%d)")
  if not code then
    return nil, "malformed_greeting"
  end
  if code ~= "220" then
    return nil, "non_220_greeting"
  end

  local sep1 = first:sub(4, 4)
  if sep1 == " " or sep1 == "" then
    return { first }, nil
  end
  if sep1 ~= "-" then
    return nil, "malformed_greeting"
  end

  local collected = { first }
  for i = 2, #lines do
    local entry = lines[i]
    if not entry.terminated then
      return nil, "truncated_greeting"
    end
    local line = entry.text
    if line:sub(1, 3) ~= "220" then
      return nil, "malformed_greeting"
    end
    local sep = line:sub(4, 4)
    if sep == "-" then
      collected[#collected + 1] = line
    elseif sep == " " or sep == "" then
      collected[#collected + 1] = line
      return collected, nil
    else
      return nil, "malformed_greeting"
    end
  end

  return nil, "incomplete_greeting"
end

local function inspect_exim_greeting(greeting_lines)
  local bodies = {}
  for _, line in ipairs(greeting_lines) do
    local body = #line >= 4 and line:sub(5) or ""
    if not is_valid_utf8(body) then
      return { status = "inconclusive", reason = "invalid_greeting_encoding" }
    end
    for i = 1, #body do
      local b = body:byte(i)
      if (b < 32 and b ~= 9) or b == 127 then
        return { status = "inconclusive", reason = "invalid_greeting_encoding" }
      end
    end
    bodies[#bodies + 1] = body
  end

  local full_lower = table.concat(bodies, "\n"):lower()
  local matched_afters = {}
  local saw_bare_exim = false

  for _, body in ipairs(bodies) do
    local before, after = body:match("^(.-)ESMTP%s+Exim%s+(.+)$")
    if before ~= nil and (before == "" or before:sub(-1):match("%s") ~= nil) then
      matched_afters[#matched_afters + 1] = after
    else
      local b2, tail2 = body:match("^(.-)ESMTP%s+Exim(.*)$")
      if b2 ~= nil and (b2 == "" or b2:sub(-1):match("%s") ~= nil) and (tail2 == "" or tail2:sub(1, 1):match("%s") ~= nil) then
        saw_bare_exim = true
      end
    end
  end

  if #matched_afters == 0 then
    if saw_bare_exim then
      if has_distro_backport_indicator(full_lower, nil) then
        return { status = "backport_risk" }
      end
      return { status = "inconclusive", reason = "missing_exim_version" }
    end
    return { status = "inconclusive", reason = "non_exim_greeting" }
  end

  if #matched_afters > 1 then
    return { status = "inconclusive", reason = "ambiguous_exim_version" }
  end

  local ver_tok = matched_afters[1]:match("^(%S+)")
  if not ver_tok or ver_tok == "" then
    return { status = "inconclusive", reason = "missing_exim_version" }
  end

  local base_ver, suffix = ver_tok:match("^(%d+%.%d+%.%d+)(.*)$")
  if not base_ver then
    base_ver, suffix = ver_tok:match("^(%d+%.%d+)(.*)$")
  end

  local suffix_lower = suffix and suffix:lower() or ""
  if has_distro_backport_indicator(full_lower, suffix_lower) then
    return { status = "backport_risk" }
  end

  if not base_ver then
    return { status = "inconclusive", reason = "malformed_version" }
  end

  if suffix ~= "" then
    if is_prerelease_suffix(suffix) then
      return { status = "inconclusive", reason = "prerelease_version" }
    end
    return { status = "inconclusive", reason = "malformed_version" }
  end

  local p1, p2, p3 = base_ver:match("^(%d+)%.(%d+)%.(%d+)$")
  if not p1 then
    p1, p2 = base_ver:match("^(%d+)%.(%d+)$")
  end
  if not valid_numeric_part(p1) or not valid_numeric_part(p2) or (p3 ~= nil and not valid_numeric_part(p3)) then
    return { status = "inconclusive", reason = "malformed_version" }
  end

  return { status = "ok", canonical = base_ver }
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
    or target.ip ~= args.endpoint_ip
    or not valid_port(args.endpoint_port)
    or target.port ~= args.endpoint_port then
    return {}
  end

  if not ok_rel or type(release) ~= "table" or type(release.match_rules) ~= "function" then
    return inconclusive(
      "release_helper_unavailable",
      "Release matching helper is unavailable; failing closed with zero findings.",
      false
    )
  end

  local ok_tcp, resp = pcall(sirius.call, "tcp.exchange", {
    { "", "\n" },
    { "QUIT\r\n", -1 },
  })
  if not ok_tcp or type(resp) ~= "table" or type(resp.replies) ~= "table" or #resp.replies < 1 then
    return inconclusive("exchange_failed", "SMTP greeting exchange failed or timed out.", false)
  end

  local r1 = resp.replies[1]
  local r2 = resp.replies[2]
  if type(r1) ~= "table" or r1.truncated == true or type(r1.data) ~= "string" or r1.data:sub(-1) ~= "\n" then
    return inconclusive("truncated_greeting", "SMTP greeting first line was incomplete or truncated.", false)
  end

  local raw = r1.data
  if r2 ~= nil then
    if type(r2) ~= "table" or r2.truncated == true then
      return inconclusive("truncated_greeting", "SMTP greeting continuation was truncated.", false)
    end
    if type(r2.data) == "string" and r2.data ~= "" then
      if #raw + #r2.data > MAX_GREETING_BYTES then
        return inconclusive("oversized_greeting", "SMTP greeting exceeded size bound.", false)
      end
      raw = raw .. r2.data
    end
  end

  local greeting_lines, greet_err = parse_smtp_greeting(raw)
  if not greeting_lines then
    return inconclusive(greet_err, "SMTP endpoint did not return a complete 220 greeting.", false)
  end

  local parsed = inspect_exim_greeting(greeting_lines)
  if parsed.status == "backport_risk" then
    return inconclusive(
      "distro_backport_risk",
      "Exim SMTP greeting includes downstream distribution or backport packaging indicators; upstream release matching suppressed.",
      true,
      { product = "Exim", backport_risk = true }
    )
  end
  if parsed.status ~= "ok" then
    return inconclusive(
      parsed.reason or "unrecognized_greeting",
      "SMTP greeting did not publish an unambiguous upstream Exim release.",
      true
    )
  end

  if type(release.parse) == "function" then
    local ok_parse, parsed_ver = pcall(release.parse, parsed.canonical, "numeric")
    if not ok_parse or not parsed_ver then
      return inconclusive("malformed_version", "Parsed Exim version failed numeric release validation.", true)
    end
  end

  local ok_match, batch = pcall(release.match_rules, parsed.canonical, RELEASE_RULES, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not ok_match or type(batch) ~= "table" or type(batch.results) ~= "table" or #batch.results ~= #RELEASE_RULES then
    return inconclusive("release_match_failed", "Exim release rule evaluation failed closed.", true)
  end

  local canonical = parsed.canonical
  if type(batch.release) == "table" and type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
    canonical = batch.release.canonical
  end

  local findings = {}
  for _, r in ipairs(batch.results) do
    if type(r) == "table"
      and r.in_range == true
      and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
      local cve = r.id
      local meta = ADVISORY_META[cve]
      if meta then
        local prereq_verified = (r.outcome == "matched" and r.reason ~= "prerequisites_unverified")
        local suffix = prereq_verified
          and " (exploitation not verified)."
          or (" (" .. meta.prereq .. "; unverified from greeting).")
        local evidence = string.format(
          "SMTP 220 greeting identified upstream Exim %s without distro backport markers; release falls within the %s advisory range for %s%s",
          canonical,
          meta.threshold,
          cve,
          suffix
        )
        findings[#findings + 1] = {
          id = "review-" .. string.lower(cve),
          title = bounded_utf8(cve .. " affected-release review for Exim " .. canonical, 160),
          severity = "info",
          evidence = bounded_utf8(evidence, 256),
          references = { meta.source_url },
          metadata = {
            evidence_class = "affected_release",
            review = true,
            related_cve = cve,
            advisory_id = cve,
            product = "Exim",
            observed_release = canonical,
            match_outcome = r.outcome,
            match_reason = r.reason,
            prerequisites_verified = prereq_verified,
            exploitation_verified = false,
            backport_risk = false,
          },
        }
      end
    end
  end

  if #findings >= 1 then
    return {
      verdict = "unknown",
      data = {
        outcome = "review_required",
        summary = bounded_utf8(
          string.format("Observed upstream Exim %s greeting matches %d advisory release range(s) for patch review.", canonical, #findings),
          240
        ),
        product = "Exim",
        observed_release = canonical,
        backport_risk = false,
        matched_rule_count = #findings,
        observation_complete = true,
      },
      findings = findings,
    }
  end

  return {
    verdict = "not_vulnerable",
    data = {
      outcome = "not_matched",
      summary = bounded_utf8(
        string.format("Observed upstream Exim %s greeting does not match any tracked Exim advisory release range.", canonical),
        240
      ),
      product = "Exim",
      observed_release = canonical,
      backport_risk = false,
      matched_rule_count = 0,
      observation_complete = true,
    },
  }
end

return { api_version = 1, action = action }
