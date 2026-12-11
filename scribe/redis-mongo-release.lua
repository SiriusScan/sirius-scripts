-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local has_release, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  product = true,
}

local valid_products = {
  redis = true,
  mongodb = true,
}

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
  "ubuntu",
  "debian",
  "red hat",
  "redhat",
  "centos",
  "fedora",
  "alpine",
  "opensuse",
  "sles",
  "amazon linux",
  "oracle linux",
  "rocky",
  "almalinux",
  "mageia",
  "gentoo",
  "cloudlinux",
  "raspbian",
  "backport",
  "dfsg",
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

local SECONDARY_KEYS = {
  redis_mode = true,
  os = true,
  tcp_port = true,
  uptime_in_seconds = true,
  process_id = true,
  redis_git_sha1 = true,
}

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

local function evaluate_redis(raw_version)
  local lower_ver = raw_version:lower()
  if has_backport_marker(lower_ver) then
    local prefix = raw_version:match("^(%d+%.%d+%.%d+)")
    local clean_prefix = prefix and parse_strict_triplet(prefix) or nil
    if clean_prefix then
      pcall(release.match_rules, clean_prefix, REDIS_RULES, { scheme = "numeric", backport_risk = true })
    end
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "backport_risk",
        product = "redis",
        backport_risk = true,
      },
    }
  end

  local strict = parse_strict_triplet(raw_version)
  if not strict then
    if lower_ver:match("rc%d*$")
      or lower_ver:match("alpha%d*$")
      or lower_ver:match("beta%d*$")
      or lower_ver:match("%-dev$") then
      pcall(release.match_rules, raw_version, REDIS_RULES, { scheme = "numeric" })
      return {
        verdict = "unknown",
        data = {
          outcome = "inconclusive",
          reason = "prerelease_ambiguous",
          product = "redis",
          backport_risk = false,
        },
      }
    end
    if raw_version:match("[%+%-~]") then
      return {
        verdict = "unknown",
        data = {
          outcome = "inconclusive",
          reason = "backport_risk",
          product = "redis",
          backport_risk = true,
        },
      }
    end
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "incomplete_or_unparseable_release",
        product = "redis",
        backport_risk = false,
      },
    }
  end

  local ok_p, parsed, parse_err = pcall(release.parse, strict, "numeric")
  if not ok_p or type(parsed) ~= "table" or (parse_err ~= nil and parse_err ~= "") then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_parse_failed",
        product = "redis",
        backport_risk = false,
      },
    }
  end
  if parsed.prerelease ~= nil and parsed.prerelease ~= "" then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "prerelease_ambiguous",
        product = "redis",
        backport_risk = false,
      },
    }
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
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_match_failed",
        product = "redis",
        observed_release = canonical,
        backport_risk = false,
      },
    }
  end

  if type(batch.release) == "table" then
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
    if batch.release.prerelease ~= nil and batch.release.prerelease ~= "" then
      return {
        verdict = "unknown",
        data = {
          outcome = "inconclusive",
          reason = "prerelease_ambiguous",
          product = "redis",
          observed_release = canonical,
          backport_risk = false,
        },
      }
    end
    if batch.release.backport_risk == true then
      return {
        verdict = "unknown",
        data = {
          outcome = "inconclusive",
          reason = "backport_risk",
          product = "redis",
          observed_release = canonical,
          backport_risk = true,
        },
      }
    end
  end

  local rule_results = batch.results
  if type(rule_results) ~= "table" then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_match_invalid_result",
        product = "redis",
        observed_release = canonical,
        backport_risk = false,
      },
    }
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
            evidence = string.format(
              "Unauthenticated Redis INFO server reported redis_version %s within affected range for %s; configuration, ACL/command availability, and vendor backports remain unverified.",
              canonical,
              cve
            ),
            references = meta.references,
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = cve,
              advisory_id = cve,
              product = "redis",
              observed_release = canonical,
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

  if #findings > 0 then
    return {
      verdict = "unknown",
      data = {
        outcome = "matched",
        product = "redis",
        observed_release = canonical,
        source_kind = "redis_info_server",
        evaluated_rules = #REDIS_RULES,
        matched_count = #findings,
        backport_risk = false,
      },
      findings = findings,
    }
  end

  if saw_unknown then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = unknown_reason or "unknown",
        product = "redis",
        observed_release = canonical,
        source_kind = "redis_info_server",
        evaluated_rules = #REDIS_RULES,
        matched_count = 0,
        backport_risk = false,
      },
    }
  end

  return {
    verdict = "not_vulnerable",
    data = {
      outcome = "not_matched",
      product = "redis",
      observed_release = canonical,
      source_kind = "redis_info_server",
      evaluated_rules = #REDIS_RULES,
      matched_count = 0,
      backport_risk = false,
    },
  }
end

local function action(target, args)
  if type(args) ~= "table" then return {} end
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if type(target) ~= "table"
    or target.protocol ~= "tcp"
    or type(target.ip) ~= "string"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or target.port ~= args.endpoint_port
    or type(args.product) ~= "string"
    or not valid_products[args.product] then
    return {}
  end

  if not has_release or type(release) ~= "table"
    or type(release.parse) ~= "function"
    or type(release.match_rules) ~= "function" then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_helper_unavailable",
      },
    }
  end

  if args.product == "mongodb" then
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

  local raw_version, err_reason = probe_redis_version()
  if not raw_version then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = err_reason,
        product = "redis",
      },
    }
  end

  return evaluate_redis(raw_version)
end

return { api_version = 1, action = action }
