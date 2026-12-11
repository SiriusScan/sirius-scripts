-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local has_release, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  product = true,
  path = true,
}

local valid_products = {
  auto = true,
  nginx = true,
  lighttpd = true,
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

local function header_values(headers, name)
  if type(headers) ~= "table" then return nil end
  local direct = headers[name]
  if type(direct) == "table" then
    return direct
  end
  local target_lower = name:lower()
  for k, v in pairs(headers) do
    if type(k) == "string" and k:lower() == target_lower and type(v) == "table" then
      return v
    end
  end
  return nil
end

local BACKPORT_SUBSTRINGS = {
  "ubuntu",
  "debian",
  "red hat",
  "redhat",
  "rhel",
  "centos",
  "fedora",
  "alpine",
  "suse",
  "opensuse",
  "sles",
  "amzn",
  "amazon linux",
  "oracle",
  "rocky",
  "almalinux",
  "mageia",
  "gentoo",
  "cloudlinux",
  "raspbian",
  "kali",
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
}

local function has_backport_marker(lower_text)
  for _, sub in ipairs(BACKPORT_SUBSTRINGS) do
    if find_plain(lower_text, sub, 1) then
      return true
    end
  end
  for _, pat in ipairs(BACKPORT_PATTERNS) do
    if lower_text:find(pat) then
      return true
    end
  end
  return false
end

local NON_OSS_NGINX_TOKENS = {
  "openresty",
  "nginx-plus",
  "tengine",
  "angie",
  "cloudflare",
}

local function is_non_oss_nginx(lower_text)
  for _, tok in ipairs(NON_OSS_NGINX_TOKENS) do
    if find_plain(lower_text, tok, 1) then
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

local NGINX_RULES = {
  {
    id = "CVE-2026-113425",
    ranges = {
      { min = "0.5.33", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-15176",
    ranges = {
      { min = "0.1.29", max = "1.30.6", max_exclusive = true },
      { min = "1.31.0", max = "1.31.7", max_exclusive = true },
    },
    has_unverified_prerequisites = false,
  },
  {
    id = "CVE-2026-42055",
    ranges = {
      { min = "1.0.0", max = "1.30.2" },
      { min = "1.31.0", max = "1.31.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-42530",
    ranges = {
      { min = "1.31.0", max = "1.31.2", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-42533",
    ranges = {
      { min = "0.9.6", max = "1.30.4", max_exclusive = true },
      { min = "1.31.0", max = "1.31.3", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-42945",
    ranges = {
      { min = "0.6.27", max = "1.30.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-48142",
    ranges = {
      { min = "1.0.0", max = "1.30.2" },
      { min = "1.31.0", max = "1.31.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-56434",
    ranges = {
      { min = "0.8.11", max = "1.30.4", max_exclusive = true },
      { min = "1.31.0", max = "1.31.3", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-60005",
    ranges = {
      { min = "1.15.8", max = "1.30.4", max_exclusive = true },
      { min = "1.31.0", max = "1.31.3", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-53859",
    ranges = {
      { min = "0.7.22", max = "1.29.1", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-123007",
    ranges = {
      { min = "1.9.5", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-123633",
    ranges = {
      { min = "1.19.7", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-123634",
    ranges = {
      { min = "0.6.18", max = "0.8.55", max_exclusive = true },
      { min = "1.0.0", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-1642",
    ranges = {
      { min = "1.3.0", max = "1.28.2", max_exclusive = true },
      { min = "1.29.0", max = "1.29.5", max_exclusive = true },
    },
    has_unverified_prerequisites = false,
  },
  {
    id = "CVE-2026-121810",
    ranges = {
      { min = "1.25.0", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-27651",
    ranges = {
      { min = "0.5.15", max = "0.9.7" },
      { min = "1.0.0", max = "1.28.3", max_exclusive = true },
      { min = "1.29.0", max = "1.29.7", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-27654",
    ranges = {
      { min = "0.5.13", max = "0.9.7" },
      { min = "1.0.0", max = "1.28.3", max_exclusive = true },
      { min = "1.29.0", max = "1.29.7", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-28753",
    ranges = {
      { min = "0.6.27", max = "0.9.7" },
      { min = "1.0.0", max = "1.28.3", max_exclusive = true },
      { min = "1.29.0", max = "1.29.7", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-24989",
    ranges = {
      { exact = "1.25.3" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-24990",
    ranges = {
      { min = "1.25.0", max = "1.25.4", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2021-23017",
    ranges = {
      { min = "0.6.18", max = "1.20.1", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
}

local LIGHTTPD_RULES = {
  {
    id = "CVE-2018-19052",
    ranges = {
      { max = "1.4.50", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2015-3200",
    ranges = {
      { max = "1.4.35" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2014-2323",
    ranges = {
      { max = "1.4.35", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2013-4508",
    ranges = {
      { min = "1.4.24", max = "1.4.33" },
    },
    has_unverified_prerequisites = true,
  },
}

local RULE_META = {
  ["CVE-2026-113425"] = {
    title = "NGINX ngx_mail_proxy_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-113425",
      "https://my.f5.com/manage/s/article/K000163931",
    },
  },
  ["CVE-2026-15176"] = {
    title = "NGINX ngx_http_core_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-15176",
      "https://my.f5.com/manage/s/article/K000162416",
    },
  },
  ["CVE-2026-42055"] = {
    title = "NGINX ngx_http_proxy_v2_module and ngx_http_grpc_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-42055",
      "https://my.f5.com/manage/s/article/K000161584",
    },
  },
  ["CVE-2026-42530"] = {
    title = "NGINX Open-Source ngx_http_v3_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-42530",
      "https://my.f5.com/manage/s/article/K000161616",
    },
  },
  ["CVE-2026-42533"] = {
    title = "NGINX Map directive and Regex matching vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-42533",
      "https://my.f5.com/manage/s/article/K000162097",
    },
  },
  ["CVE-2026-42945"] = {
    title = "NGINX ngx_http_rewrite_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-42945",
      "https://my.f5.com/manage/s/article/K000161019",
    },
  },
  ["CVE-2026-48142"] = {
    title = "NGINX ngx_http_charset_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-48142",
      "https://my.f5.com/manage/s/article/K000161585",
    },
  },
  ["CVE-2026-56434"] = {
    title = "NGINX ngx_http_ssi_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-56434",
      "https://my.f5.com/manage/s/article/K000162098",
    },
  },
  ["CVE-2026-60005"] = {
    title = "NGINX ngx_http_slice_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-60005",
      "https://my.f5.com/manage/s/article/K000162100",
    },
  },
  ["CVE-2025-53859"] = {
    title = "NGINX ngx_mail_smtp_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-53859",
      "https://my.f5.com/manage/s/article/K000152786",
    },
  },
  ["CVE-2026-123007"] = {
    title = "NGINX ngx_http_v2_module vulnerability CVE-2026-123007 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-123007",
      "https://my.f5.com/manage/s/article/K000163926",
    },
  },
  ["CVE-2026-123633"] = {
    title = "NGINX ngx_http_v2_module vulnerability CVE-2026-123633 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-123633",
      "https://my.f5.com/manage/s/article/K000163928",
    },
  },
  ["CVE-2026-123634"] = {
    title = "NGINX resolver vulnerability CVE-2026-123634 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-123634",
      "https://my.f5.com/manage/s/article/K000163925",
    },
  },
  ["CVE-2026-1642"] = {
    title = "NGINX vulnerability CVE-2026-1642 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-1642",
      "https://my.f5.com/manage/s/article/K000159824",
    },
  },
  ["CVE-2026-121810"] = {
    title = "NGINX ngx_http_v3_module vulnerability CVE-2026-121810 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-121810",
      "https://my.f5.com/manage/s/article/K000163927",
    },
  },
  ["CVE-2026-27651"] = {
    title = "NGINX ngx_mail_auth_http_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-27651",
      "https://my.f5.com/manage/s/article/K000160383",
    },
  },
  ["CVE-2026-27654"] = {
    title = "NGINX ngx_http_dav_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-27654",
      "https://my.f5.com/manage/s/article/K000160382",
    },
  },
  ["CVE-2026-28753"] = {
    title = "NGINX ngx_mail_proxy_module vulnerability CVE-2026-28753 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-28753",
      "https://my.f5.com/manage/s/article/K000160367",
    },
  },
  ["CVE-2024-24989"] = {
    title = "NGINX HTTP/3 QUIC vulnerability CVE-2024-24989 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-24989",
      "https://my.f5.com/manage/s/article/K000138444",
    },
  },
  ["CVE-2024-24990"] = {
    title = "NGINX HTTP/3 QUIC vulnerability CVE-2024-24990 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-24990",
      "https://my.f5.com/manage/s/article/K000138445",
    },
  },
  ["CVE-2021-23017"] = {
    title = "NGINX resolver vulnerability CVE-2021-23017 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-23017",
      "https://www.cve.org/CVERecord?id=CVE-2021-23017",
    },
  },
  ["CVE-2018-19052"] = {
    title = "lighttpd path traversal in mod_alias_physical_handler (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-19052",
      "https://github.com/lighttpd/lighttpd1.4/commit/2105dae0f9d7a964375ce681e53cb165375f84c1",
    },
  },
  ["CVE-2015-3200"] = {
    title = "lighttpd injection in mod_auth (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2015-3200",
      "https://h20566.www2.hpe.com/portal/site/hpsc/public/kb/docDisplay?docId=emr_na-c05247375",
    },
  },
  ["CVE-2014-2323"] = {
    title = "lighttpd SQL injection in mod_mysql_vhost (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2014-2323",
      "https://www.cve.org/CVERecord?id=CVE-2014-2323",
    },
  },
  ["CVE-2013-4508"] = {
    title = "lighttpd information disclosure CVE-2013-4508 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2013-4508",
      "https://www.cve.org/CVERecord?id=CVE-2013-4508",
    },
  },
}

local function parse_server_banner(headers, requested_product)
  local vals = header_values(headers, "server")
  if not vals or #vals == 0 or type(vals[1]) ~= "string" then
    return nil, "missing_server_header", false
  end
  local raw = trim(vals[1])
  if raw == "" then
    return nil, "missing_server_header", false
  end
  for i = 2, #vals do
    if type(vals[i]) ~= "string" or trim(vals[i]) ~= raw then
      return nil, "ambiguous_server_header", false
    end
  end

  local lower = raw:lower()
  if is_non_oss_nginx(lower) then
    return nil, "non_oss_variant", false
  end

  local product = nil
  local prefix_len = 0
  if lower == "nginx" or lower:sub(1, 6) == "nginx/" or lower:sub(1, 6) == "nginx " then
    product = "nginx"
    prefix_len = 6
  elseif lower == "lighttpd" or lower:sub(1, 9) == "lighttpd/" or lower:sub(1, 9) == "lighttpd " then
    product = "lighttpd"
    prefix_len = 9
  else
    return nil, "target_product_not_observed", false
  end

  if requested_product ~= "auto" and requested_product ~= product then
    return nil, "product_mismatch", false
  end

  if has_backport_marker(lower) then
    local candidate = nil
    if #raw > prefix_len and raw:sub(prefix_len, prefix_len) == "/" then
      local ver_prefix = raw:sub(prefix_len + 1):match("^(%d+%.%d+%.%d+)")
      if ver_prefix then
        candidate = parse_strict_triplet(ver_prefix)
      end
    end
    return { product = product, version = candidate }, "backport_risk", true
  end

  if #raw <= prefix_len or raw:sub(prefix_len, prefix_len) ~= "/" then
    return { product = product }, "incomplete_release", false
  end

  local ver_raw = raw:sub(prefix_len + 1)
  local canonical = parse_strict_triplet(ver_raw)
  if not canonical then
    local ver_lower = ver_raw:lower()
    if ver_lower:match("%-rc%d*$") or ver_lower:match("%-alpha%d*$")
      or ver_lower:match("%-beta%d*$") or ver_lower:match("%-dev$") then
      return { product = product }, "prerelease_ambiguous", false
    end
    if ver_raw:match("[%+%-~%s%(%)]") then
      return { product = product }, "backport_risk", true
    end
    return { product = product }, "incomplete_or_unparseable_release", false
  end

  return { product = product, version = canonical }, nil, false
end

local function evaluate_rules(product, ver_str, backport_risk)
  local scheme = (product == "nginx") and "nginx-oss" or "numeric"
  local rules = (product == "nginx") and NGINX_RULES or LIGHTTPD_RULES

  local ok_p, parsed, parse_err = pcall(release.parse, ver_str, scheme)
  if not ok_p or type(parsed) ~= "table" or (parse_err ~= nil and parse_err ~= "") then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_parse_failed",
        product = product,
        backport_risk = backport_risk,
      },
    }
  end
  if parsed.prerelease ~= nil and parsed.prerelease ~= "" then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "prerelease_ambiguous",
        product = product,
        backport_risk = backport_risk,
      },
    }
  end

  local canonical = ver_str
  if type(parsed.canonical) == "string" and parsed.canonical ~= "" then
    canonical = parsed.canonical
  end

  local opts = {
    scheme = scheme,
    backport_risk = backport_risk,
  }
  local ok_m, batch, match_err = pcall(release.match_rules, ver_str, rules, opts)
  if not ok_m or type(batch) ~= "table" or (match_err ~= nil and match_err ~= "") then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_match_failed",
        product = product,
        observed_release = canonical,
        backport_risk = backport_risk,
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
          product = product,
          observed_release = canonical,
          backport_risk = backport_risk,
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
        product = product,
        observed_release = canonical,
        backport_risk = backport_risk,
      },
    }
  end

  if backport_risk or (type(batch.release) == "table" and batch.release.backport_risk == true) then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "backport_risk",
        product = product,
        observed_release = canonical,
        backport_risk = true,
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
              "HTTP Server header reported %s %s within affected range for %s; module configuration, edition, and vendor backports remain unverified.",
              product,
              canonical,
              cve
            ),
            references = meta.references,
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = cve,
              advisory_id = cve,
              product = product,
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
        product = product,
        observed_release = canonical,
        source_kind = "http_server_header",
        evaluated_rules = #rules,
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
        product = product,
        observed_release = canonical,
        source_kind = "http_server_header",
        evaluated_rules = #rules,
        matched_count = 0,
        backport_risk = false,
      },
    }
  end

  return {
    verdict = "not_vulnerable",
    data = {
      outcome = "not_matched",
      product = product,
      observed_release = canonical,
      source_kind = "http_server_header",
      evaluated_rules = #rules,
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
    or target.port ~= args.endpoint_port then
    return {}
  end

  local requested_product = "auto"
  if args.product ~= nil then
    if type(args.product) ~= "string" or not valid_products[args.product] then
      return {}
    end
    requested_product = args.product
  end

  local req_path = "/"
  if args.path ~= nil then
    if not valid_path(args.path) then
      return {}
    end
    req_path = args.path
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

  local ok, resp = pcall(sirius.call, "http.head", req_path)
  if not ok or type(resp) ~= "table"
    or type(resp.status) ~= "number"
    or resp.status < 100 or resp.status > 599
    or type(resp.headers) ~= "table" then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "http_request_failed",
      },
    }
  end
  if resp.header_truncated == true then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "header_truncated",
      },
    }
  end

  local info, reason, backport_risk = parse_server_banner(resp.headers, requested_product)
  if backport_risk then
    if info and info.product and info.version then
      return evaluate_rules(info.product, info.version, true)
    end
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "backport_risk",
        product = info and info.product or nil,
        backport_risk = true,
      },
    }
  end

  if not info or not info.version then
    return {
      verdict = "unknown",
      data = {
        outcome = (reason == "target_product_not_observed" or reason == "product_mismatch") and "not_matched" or "inconclusive",
        reason = reason or "incomplete_release",
        product = info and info.product or nil,
        backport_risk = false,
      },
    }
  end

  return evaluate_rules(info.product, info.version, false)
end

return { api_version = 1, action = action }
