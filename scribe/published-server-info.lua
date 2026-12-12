-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"],"ports":[6379,27017]}}

local hello = "https://redis.io/docs/latest/commands/hello/"
local policy = "https://github.com/redis/redis/blob/7a89999232676fe7d661ddc1d2cd122d9cbade3a/SECURITY.md"
local policy_at = "2026-08-18T03:15:58Z"
local refresh_at = "2027-01-01T00:00:00Z"
-- Only GA patch ranges evidenced by the upstream release tags are covered.
local ended = { ["6.0"] = 20, ["7.0"] = 15, ["8.0"] = 6 }

-- Affected-release review is opt-in. The scanner exposes the shared helper as
-- the `release` global (the same table `require("release")` returns) only when
-- it is pinned; a runtime without it fails closed before any dial when review
-- is selected.

local function selected(target)
  return target.protocol == "tcp" and target.port == 6379 and target.state == "open"
    and (target.service or ""):lower() == "redis"
end

local function mongodb_selected(target)
  return target.protocol == "tcp" and target.port == 27017 and target.state == "open"
    and (target.service or ""):lower() == "mongodb"
end

-- Returns review_selected, valid. Only review_affected_releases is accepted.
local function review_args(args)
  if args == nil then return false, true end
  if type(args) ~= "table" then return false, false end
  for key in pairs(args) do
    if key ~= "review_affected_releases" then return false, false end
  end
  local review = args.review_affected_releases
  if review == nil then return false, true end
  if type(review) ~= "boolean" then return false, false end
  return review, true
end

local function unknown(reason)
  return { verdict = "unknown", data = { outcome = "inconclusive", reason = reason } }
end

local function lifecycle(ok, greeting)
  if not ok or type(greeting) ~= "table" then
    return unknown("greeting_unavailable")
  end
  if greeting.server ~= "redis" then
    return unknown("different_declared_product")
  end
  if greeting.standard_fields ~= true then
    return unknown("unrecognized_redis_greeting")
  end
  local version = greeting.version
  if type(version) ~= "string" then
    return unknown("release_outside_policy")
  end
  local train, patch_text = version:match("^(%d+%.%d+)%.(%d+)$")
  local patch = tonumber(patch_text)
  if not train or not ended[train] or not patch or patch > ended[train]
      or version ~= train .. "." .. tostring(patch) then
    return unknown("release_outside_policy")
  end
  local observed_at = greeting.observed_at
  if type(observed_at) ~= "string"
      or not observed_at:match("^%d%d%d%d%-%d%d%-%d%dT%d%d:%d%d:%d%dZ$")
      or observed_at < policy_at or observed_at >= refresh_at then
    return unknown("policy_snapshot_outside_scan_time")
  end

  local evidence = {
    schema_version = 1,
    catalog_condition_id = "SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL",
    evidence_class = "lifecycle",
    decision_scope = "declared_product_upstream_lifecycle",
    source_kind = "redis_hello_resp3",
    declared_product = "redis",
    upstream_product = "Redis Open Source",
    release = version,
    release_train = train,
    support_tier = "redis_open_source_upstream_security_fixes",
    upstream_unsupported_by = policy_at,
    evaluated_at = observed_at,
    end_of_support_reached = true,
    running_product_verified = false,
    deployment_support_verified = false,
  }
  return {
    verdict = "unknown",
    data = { outcome = "matched", observations = evidence },
    findings = {{
      id = "redis-eol",
      title = "Declared Redis release is outside upstream security support",
      severity = "info",
      evidence = "HELLO declared redis " .. version .. ". Redis Open Source upstream security policy listed "
        .. train .. ".x as unsupported by " .. policy_at .. ". "
        .. "The running product and any hosted, commercial or downstream support are unverified.",
      references = { policy, hello },
      metadata = evidence,
    }},
  }
end

-- Affected-release review (opt-in). Emits review-cve-* findings with
-- evidence_class = "affected_release", which Community maps to the
-- module-independent SIRIUS-REVIEW-<CVE> records.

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

local function split_lines_crlf(raw)
  local lines = {}
  local pos = 1
  local len = #raw
  while pos <= len do
    local nl = find_plain(raw, "\n", pos)
    if not nl then
      lines[#lines + 1] = raw:sub(pos)
      break
    end
    local line = raw:sub(pos, nl - 1)
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    lines[#lines + 1] = line
    pos = nl + 1
  end
  return lines
end

local BACKPORT_SUBSTRINGS = {
  "ubuntu", "debian", "red hat", "redhat", "centos", "fedora", "alpine", "opensuse", "sles",
  "amazon linux", "oracle linux", "rocky", "almalinux", "mageia", "gentoo", "cloudlinux",
  "raspbian", "backport", "dfsg",
}

local BACKPORT_PATTERNS = {
  "[%+%-~%.]deb%d",
  "[%+%-~%.]el%d",
  "[%+%-~%.]fc%d",
  "[%+%-~%.]mga%d",
  "[%+%-~%.]lp%d",
  "[%+%-~%.]amzn%d",
  "[%s%(%+%-%.,;/]rhel[%s%)%+%-%.,;/]",
  "[%s%(%+%-%.,;/]suse[%s%)%+%-%.,;/]",
  "[%s%(%+%-%.,;/]kali[%s%)%+%-%.,;/]",
}

local function has_backport_marker(lower_text)
  for _, sub in ipairs(BACKPORT_SUBSTRINGS) do
    if find_plain(lower_text, sub, 1) then
      return true
    end
  end
  local padded = " " .. lower_text .. " "
  for _, pat in ipairs(BACKPORT_PATTERNS) do
    if padded:find(pat) then
      return true
    end
  end
  return false
end

local function parse_strict_triplet(ver_str)
  local a, b, c = ver_str:match("^(%d+)%.(%d+)%.(%d+)$")
  if not a then return nil end
  if (#a > 1 and a:sub(1, 1) == "0")
    or (#b > 1 and b:sub(1, 1) == "0")
    or (#c > 1 and c:sub(1, 1) == "0") then
    return nil
  end
  return a .. "." .. b .. "." .. c
end

-- Rank 716 (CVE-2018-11218) also lists 5.0-rc1 in the catalog; prerelease tags
-- are kept non-emitting under release.parse prerelease ambiguity safety.
local REDIS_RULES = {
  {
    id = "CVE-2018-11218",
    ranges = {
      { max = "3.2.12", max_exclusive = true },
      { min = "4.0.0", max = "4.0.10", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2017-15047",
    ranges = {
      { exact = "4.0.2" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2015-8080",
    ranges = {
      { min = "2.8.0", max = "2.8.24", max_exclusive = true },
      { min = "3.0.0", max = "3.0.6", max_exclusive = true },
      { min = "5.0.0", max = "5.0.8", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2016-8339",
    ranges = {
      { exact = "3.2.0" },
      { exact = "3.2.1" },
      { exact = "3.2.2" },
      { exact = "3.2.3" },
    },
    has_unverified_prerequisites = true,
  },
}

local RULE_META = {
  ["CVE-2018-11218"] = {
    title = "Redis Lua cmsgpack stack buffer overflow (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-11218",
      "https://www.cve.org/CVERecord?id=CVE-2018-11218",
    },
  },
  ["CVE-2017-15047"] = {
    title = "Redis denial of service CVE-2017-15047 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-15047",
      "https://www.cve.org/CVERecord?id=CVE-2017-15047",
    },
  },
  ["CVE-2015-8080"] = {
    title = "Redis Lua getnum stack buffer overflow (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2015-8080",
      "https://www.cve.org/CVERecord?id=CVE-2015-8080",
    },
  },
  ["CVE-2016-8339"] = {
    title = "Redis CONFIG SET client-output-buffer-limit out-of-bounds write (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-8339",
      "https://www.cve.org/CVERecord?id=CVE-2016-8339",
    },
  },
}

local SOURCE_TEXT = {
  redis_hello_resp3 = "Unauthenticated Redis HELLO declared redis %s within affected range for %s; configuration, ACL/command availability, and vendor backports remain unverified.",
  redis_info_server = "Unauthenticated Redis INFO server reported redis_version %s within affected range for %s; configuration, ACL/command availability, and vendor backports remain unverified.",
}

local SECONDARY_KEYS = {
  redis_mode = true,
  os = true,
  tcp_port = true,
  uptime_in_seconds = true,
  process_id = true,
  redis_git_sha1 = true,
}

-- Fallback for servers that do not answer HELLO 3 (every Redis release before
-- 6.0, which is where all reviewed ranges lie). One bounded INFO server + QUIT
-- exchange; only redis_version leaves this function.
local function probe_redis_version()
  local ok, resp = pcall(sirius.call, "tcp.exchange", {
    { "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n", "\r\n" },
    { "*1\r\n$4\r\nQUIT\r\n", -1 },
  })
  if not ok or type(resp) ~= "table" or type(resp.replies) ~= "table" or #resp.replies < 1 then
    return nil, "tcp_exchange_failed"
  end

  local r1 = resp.replies[1]
  if type(r1) ~= "table" or type(r1.data) ~= "string" then
    return nil, "invalid_resp_header"
  end
  if r1.data:match("^%-NOAUTH") or r1.data:match("^%-ERR") then
    return nil, "auth_required_or_info_denied"
  end

  local len_s = r1.data:match("^%$(%d+)\r\n$")
  local bulk_len = tonumber(len_s)
  if not bulk_len or bulk_len < 1 or bulk_len > 65534 then
    return nil, "invalid_resp_bulk_length"
  end

  local r2 = resp.replies[2]
  if type(r2) ~= "table" or r2.truncated == true or type(r2.data) ~= "string" then
    return nil, "truncated_resp_body"
  end
  if #r2.data < bulk_len + 2 or r2.data:sub(bulk_len + 1, bulk_len + 2) ~= "\r\n" then
    return nil, "truncated_resp_body"
  end

  local body = r2.data:sub(1, bulk_len)
  local lines = split_lines_crlf(body)
  local has_server_hdr = false
  local raw_version = nil
  local secondary = 0
  local kv_count = 0

  for _, line in ipairs(lines) do
    if line == "# Server" then
      has_server_hdr = true
    elseif line ~= "" and line:sub(1, 1) ~= "#" then
      local k, v = line:match("^([A-Za-z0-9_.-]+):(.*)$")
      if k and v ~= nil then
        kv_count = kv_count + 1
        if k == "redis_version" and trim(v) ~= "" then
          raw_version = trim(v)
        elseif SECONDARY_KEYS[k] and v ~= "" then
          secondary = secondary + 1
        end
      end
    end
  end

  if not (has_server_hdr and raw_version and secondary >= 2 and kv_count >= 4) then
    return nil, "incomplete_redis_info"
  end

  return raw_version, nil
end

local function review_inconclusive(reason, extra)
  local data = { outcome = "inconclusive", reason = reason, product = "redis", backport_risk = false }
  for key, value in pairs(extra or {}) do
    data[key] = value
  end
  return { verdict = "unknown", data = data }
end

local function evaluate_redis(raw_version, source_kind)
  local lower_ver = raw_version:lower()
  if has_backport_marker(lower_ver) then
    local prefix = raw_version:match("^(%d+%.%d+%.%d+)")
    local clean_prefix = prefix and parse_strict_triplet(prefix) or nil
    if clean_prefix then
      pcall(release.match_rules, clean_prefix, REDIS_RULES, { scheme = "numeric", backport_risk = true })
    end
    return review_inconclusive("backport_risk", { backport_risk = true, source_kind = source_kind })
  end

  local strict = parse_strict_triplet(raw_version)
  if not strict then
    if lower_ver:match("rc%d*$")
      or lower_ver:match("alpha%d*$")
      or lower_ver:match("beta%d*$")
      or lower_ver:match("%-dev$") then
      pcall(release.match_rules, raw_version, REDIS_RULES, { scheme = "numeric" })
      return review_inconclusive("prerelease_ambiguous", { source_kind = source_kind })
    end
    if raw_version:match("[%+%-~]") then
      return review_inconclusive("backport_risk", { backport_risk = true, source_kind = source_kind })
    end
    return review_inconclusive("incomplete_or_unparseable_release", { source_kind = source_kind })
  end

  local ok_p, parsed, parse_err = pcall(release.parse, strict, "numeric")
  if not ok_p or type(parsed) ~= "table" or (parse_err ~= nil and parse_err ~= "") then
    return review_inconclusive("release_parse_failed", { source_kind = source_kind })
  end
  if parsed.prerelease ~= nil and parsed.prerelease ~= "" then
    return review_inconclusive("prerelease_ambiguous", { source_kind = source_kind })
  end

  local canonical = strict
  if type(parsed.canonical) == "string" and parsed.canonical ~= "" then
    canonical = parsed.canonical
  end

  local ok_m, batch, match_err = pcall(release.match_rules, strict, REDIS_RULES, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not ok_m or type(batch) ~= "table" or (match_err ~= nil and match_err ~= "") then
    return review_inconclusive("release_match_failed", { observed_release = canonical, source_kind = source_kind })
  end

  if type(batch.release) == "table" then
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
    if batch.release.prerelease ~= nil and batch.release.prerelease ~= "" then
      return review_inconclusive("prerelease_ambiguous", { observed_release = canonical, source_kind = source_kind })
    end
    if batch.release.backport_risk == true then
      return review_inconclusive("backport_risk",
        { observed_release = canonical, backport_risk = true, source_kind = source_kind })
    end
  end

  local rule_results = batch.results
  if type(rule_results) ~= "table" then
    return review_inconclusive("release_match_invalid_result", { observed_release = canonical, source_kind = source_kind })
  end

  local findings = {}
  local saw_unknown = false
  local unknown_reason = nil
  for _, r in ipairs(rule_results) do
    if type(r) == "table" then
      local cve = r.id
      if r.in_range == true and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
        local meta = RULE_META[cve]
        if meta then
          local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "unknown"
          local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or match_outcome
          findings[#findings + 1] = {
            id = "review-" .. string.lower(cve),
            title = meta.title,
            severity = "info",
            evidence = string.format(SOURCE_TEXT[source_kind], canonical, cve),
            references = meta.references,
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = cve,
              advisory_id = cve,
              product = "redis",
              observed_release = canonical,
              source_kind = source_kind,
              match_outcome = match_outcome,
              match_reason = match_reason,
              exploitation_verified = false,
              backport_risk = false,
            },
          }
        end
      elseif r.outcome == "unknown" then
        saw_unknown = true
        if not unknown_reason and type(r.reason) == "string" and r.reason ~= "" then
          unknown_reason = r.reason
        end
      end
    end
  end

  local data = {
    product = "redis",
    observed_release = canonical,
    source_kind = source_kind,
    evaluated_rules = #REDIS_RULES,
    matched_count = #findings,
    backport_risk = false,
  }
  if #findings > 0 then
    data.outcome = "matched"
    return { verdict = "unknown", data = data, findings = findings }
  end
  if saw_unknown then
    data.outcome = "inconclusive"
    data.reason = unknown_reason or "unknown"
    return { verdict = "unknown", data = data }
  end
  data.outcome = "not_matched"
  return { verdict = "not_vulnerable", data = data }
end

-- Review the release from the HELLO declaration already received for the
-- lifecycle check. Only when HELLO produced no greeting does the review send
-- its own bounded INFO server exchange.
local function review_redis(ok, greeting)
  if ok and type(greeting) == "table" then
    if greeting.server ~= "redis" then
      return review_inconclusive("different_declared_product", { source_kind = "redis_hello_resp3" })
    end
    if greeting.standard_fields ~= true then
      return review_inconclusive("unrecognized_redis_greeting", { source_kind = "redis_hello_resp3" })
    end
    local version = trim(greeting.version)
    if version == "" then
      return review_inconclusive("incomplete_or_unparseable_release", { source_kind = "redis_hello_resp3" })
    end
    return evaluate_redis(version, "redis_hello_resp3")
  end
  local raw_version, err_reason = probe_redis_version()
  if not raw_version then
    return review_inconclusive(err_reason, { source_kind = "redis_info_server" })
  end
  return evaluate_redis(raw_version, "redis_info_server")
end

local function combine(life, review)
  local data = {}
  for key, value in pairs(life.data) do
    data[key] = value
  end
  review.data.verdict = review.verdict
  data.affected_release_review = review.data
  local findings = {}
  for _, finding in ipairs(life.findings or {}) do
    findings[#findings + 1] = finding
  end
  for _, finding in ipairs(review.findings or {}) do
    findings[#findings + 1] = finding
  end
  local result = { verdict = "unknown", data = data }
  if #findings > 0 then
    result.findings = findings
  end
  return result
end

return {
  api_version = 1,
  rule = function(target, args)
    if selected(target) then
      return true
    end
    local review, valid = review_args(args)
    return valid and review and mongodb_selected(target)
  end,
  action = function(target, args)
    local review, valid = review_args(args)
    if not valid then
      return unknown("unsupported_policy_args")
    end
    if not review then
      if not selected(target) then
        return unknown("endpoint_not_selected")
      end
      local ok, greeting = pcall(sirius.call, "tcp.exchange", { frame = "redis_hello" })
      return lifecycle(ok, greeting)
    end

    -- Review selected: guard on the release helper before any dial.
    if type(release) ~= "table"
        or type(release.parse) ~= "function"
        or type(release.match_rules) ~= "function" then
      return unknown("release_helper_unavailable")
    end
    if mongodb_selected(target) then
      -- MongoDB Server buildInfo/hello uses binary BSON wire framing with non-UTF8 bytes
      -- (>= 0x80 and NULs) that cannot cross Lua's UTF-8 tcp.exchange bridge.
      return {
        verdict = "unknown",
        data = {
          outcome = "inconclusive",
          reason = "evidence_limited",
          product = "mongodb",
          missing_capability = "mongodb.buildinfo",
          binary_wire_utf8_boundary = true,
        },
      }
    end
    if not selected(target) then
      return unknown("endpoint_not_selected")
    end
    local ok, greeting = pcall(sirius.call, "tcp.exchange", { frame = "redis_hello" })
    return combine(lifecycle(ok, greeting), review_redis(ok, greeting))
  end,
}
