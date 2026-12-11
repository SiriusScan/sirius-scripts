-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local release_ok, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local NON_ORACLE_FORK_TOKENS = {
  "mariadb",
  "percona",
  "tidb",
  "aurora",
  "azure",
  "amazon",
  "-rds",
  ".rds",
  "_rds",
  "vitess",
  "dolt",
  "singlestore",
  "memsql",
  "planetscale",
  "oceanbase",
  "polardb",
  "starrocks",
  "doris",
  "proxysql",
  "maxscale",
  "galera",
  "wsrep",
  "ndb",
  "cluster",
}

local BACKPORT_TOKENS = {
  "ubuntu",
  "debian",
  "+deb",
  "~deb",
  "-deb",
  ".deb",
  "rhel",
  "redhat",
  "red hat",
  "centos",
  "fedora",
  "alma",
  "rocky",
  "oraclelinux",
  "alpine",
  "suse",
  "opensuse",
  "sles",
  "amzn",
  "freebsd",
  "openbsd",
  "netbsd",
  "gentoo",
  "homebrew",
  "bitnami",
  "backport",
  "+dfsg",
  "-dfsg",
  ".dfsg",
}

local PRERELEASE_TOKENS = {
  "-rc",
  ".rc",
  "-dmr",
  "-alpha",
  "-beta",
  "-dev",
  "-snapshot",
  "-preview",
  "-pre",
  "-nightly",
}

local ALLOWED_UPSTREAM_SUFFIXES = {
  [""] = "unspecified",
  ["-log"] = "unspecified",
  ["-community"] = "community",
  ["-community-log"] = "community",
  ["-gpl"] = "community",
  ["-gpl-log"] = "community",
  ["-commercial"] = "commercial",
  ["-commercial-log"] = "commercial",
  ["-enterprise-commercial-advanced"] = "enterprise",
  ["-enterprise-commercial-advanced-log"] = "enterprise",
  ["-enterprise-gpl-advanced"] = "enterprise",
  ["-enterprise-gpl-advanced-log"] = "enterprise",
}

-- Audited 30 Wave 3 Oracle MySQL Server affected-release catalog advisories
-- (sorted by catalog rank). All rules set has_unverified_prerequisites = true
-- because pre-login greeting inspection cannot verify component enablement,
-- deployment configuration, privilege prerequisites, OS platform, or vendor
-- backport state.
local CATALOG_ADVISORIES = {
  {
    rank = 235,
    cve = "CVE-2026-101720",
    title = "MySQL Server release review: Connection Handling (CVE-2026-101720)",
    threshold = ">= 26.7.0 and <= 26.7.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-101720",
      "https://www.oracle.com/security-alerts/cpuoct2026.html",
    },
    ranges = {
      { min = "26.7.0", max = "26.7.1" },
    },
  },
  {
    rank = 240,
    cve = "CVE-2026-101761",
    title = "MySQL Server release review: Security: Encryption (CVE-2026-101761)",
    threshold = ">= 26.7.0 and <= 26.7.1 OR >= 8.4.0 and <= 8.4.12 OR >= 9.7.0 and <= 9.7.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-101761",
      "https://www.oracle.com/security-alerts/cpuoct2026.html",
    },
    ranges = {
      { min = "26.7.0", max = "26.7.1" },
      { min = "8.4.0", max = "8.4.12" },
      { min = "9.7.0", max = "9.7.3" },
    },
  },
  {
    rank = 243,
    cve = "CVE-2026-101774",
    title = "MySQL Server release review: Pluggable Auth (CVE-2026-101774)",
    threshold = ">= 26.7.0 and <= 26.7.1 OR >= 8.4.0 and <= 8.4.12 OR >= 9.7.0 and <= 9.7.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-101774",
      "https://www.oracle.com/security-alerts/cpuoct2026.html",
    },
    ranges = {
      { min = "26.7.0", max = "26.7.1" },
      { min = "8.4.0", max = "8.4.12" },
      { min = "9.7.0", max = "9.7.3" },
    },
  },
  {
    rank = 250,
    cve = "CVE-2026-101788",
    title = "MySQL Server release review: Components Services (CVE-2026-101788)",
    threshold = ">= 26.7.0 and <= 26.7.1 OR >= 8.4.0 and <= 8.4.12 OR >= 9.7.0 and <= 9.7.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-101788",
      "https://www.oracle.com/security-alerts/cpuoct2026.html",
    },
    ranges = {
      { min = "26.7.0", max = "26.7.1" },
      { min = "8.4.0", max = "8.4.12" },
      { min = "9.7.0", max = "9.7.3" },
    },
  },
  {
    rank = 254,
    cve = "CVE-2026-46863",
    title = "MySQL Server release review: Connection Handling (CVE-2026-46863)",
    threshold = ">= 8.4.0 and <= 8.4.9 OR >= 9.0.0 and <= 9.7.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-46863",
      "https://www.oracle.com/security-alerts/cspujun2026.html",
    },
    ranges = {
      { min = "8.4.0", max = "8.4.9" },
      { min = "9.0.0", max = "9.7.0" },
    },
  },
  {
    rank = 258,
    cve = "CVE-2026-60315",
    title = "MySQL Server release review: X Plugin (CVE-2026-60315)",
    threshold = "exactly 9.7.0 OR exactly 9.7.1 OR >= 8.4.0 and <= 8.4.10",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-60315",
      "https://www.oracle.com/security-alerts/cpujul2026.html",
    },
    ranges = {
      { min = "8.4.0", max = "8.4.10" },
      { exact = "9.7.0" },
      { exact = "9.7.1" },
    },
  },
  {
    rank = 267,
    cve = "CVE-2025-21521",
    title = "MySQL Server release review: Thread Pooling (CVE-2025-21521)",
    threshold = ">= 8.0.0 and <= 8.0.39 OR >= 8.4.0 and <= 8.4.2 OR >= 9.0.0 and <= 9.0.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-21521",
      "https://www.oracle.com/security-alerts/cpujan2025.html",
    },
    ranges = {
      { min = "8.0.0", max = "8.0.39" },
      { min = "8.4.0", max = "8.4.2" },
      { min = "9.0.0", max = "9.0.1" },
    },
  },
  {
    rank = 284,
    cve = "CVE-2023-21912",
    title = "MySQL Server release review: Security: Privileges (CVE-2023-21912)",
    threshold = ">= 5.7.0 and <= 5.7.41 OR >= 8.0.0 and <= 8.0.30",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-21912",
      "https://www.oracle.com/security-alerts/cpuapr2023.html",
    },
    ranges = {
      { min = "5.7.0", max = "5.7.41" },
      { min = "8.0.0", max = "8.0.30" },
    },
  },
  {
    rank = 294,
    cve = "CVE-2022-21457",
    title = "MySQL Server release review: PAM Auth Plugin (CVE-2022-21457)",
    threshold = ">= 8.0.0 and <= 8.0.28",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-21457",
      "https://www.oracle.com/security-alerts/cpuapr2022.html",
    },
    ranges = {
      { min = "8.0.0", max = "8.0.28" },
    },
  },
  {
    rank = 308,
    cve = "CVE-2021-2389",
    title = "MySQL Server release review: InnoDB (CVE-2021-2389)",
    threshold = ">= 5.7.0 and <= 5.7.34 OR >= 8.0.0 and <= 8.0.25",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-2389",
      "https://www.oracle.com/security-alerts/cpujul2021.html",
    },
    ranges = {
      { min = "5.7.0", max = "5.7.34" },
      { min = "8.0.0", max = "8.0.25" },
    },
  },
  {
    rank = 315,
    cve = "CVE-2021-2390",
    title = "MySQL Server release review: InnoDB (CVE-2021-2390)",
    threshold = ">= 5.7.0 and <= 5.7.34 OR >= 8.0.0 and <= 8.0.25",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-2390",
      "https://www.oracle.com/security-alerts/cpujul2021.html",
    },
    ranges = {
      { min = "5.7.0", max = "5.7.34" },
      { min = "8.0.0", max = "8.0.25" },
    },
  },
  {
    rank = 322,
    cve = "CVE-2021-2429",
    title = "MySQL Server release review: InnoDB (CVE-2021-2429)",
    threshold = ">= 8.0.0 and <= 8.0.25",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-2429",
      "https://www.oracle.com/security-alerts/cpujul2021.html",
    },
    ranges = {
      { min = "8.0.0", max = "8.0.25" },
    },
  },
  {
    rank = 329,
    cve = "CVE-2021-35583",
    title = "MySQL Server release review: Windows (CVE-2021-35583)",
    threshold = ">= 8.0.0 and <= 8.0.25",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-35583",
      "https://www.oracle.com/security-alerts/cpuoct2021.html",
    },
    ranges = {
      { min = "8.0.0", max = "8.0.25" },
    },
  },
  {
    rank = 342,
    cve = "CVE-2020-2804",
    title = "MySQL Server release review: Memcached (CVE-2020-2804)",
    threshold = ">= 5.6.0 and <= 5.6.47 OR >= 5.7.0 and <= 5.7.29 OR >= 8.0.0 and <= 8.0.19",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-2804",
      "https://www.oracle.com/security-alerts/cpuapr2020.html",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.47" },
      { min = "5.7.0", max = "5.7.29" },
      { min = "8.0.0", max = "8.0.19" },
    },
  },
  {
    rank = 357,
    cve = "CVE-2018-3123",
    title = "MySQL Server release review: libmysqld (CVE-2018-3123)",
    threshold = ">= 5.6.0 and <= 5.6.42 OR >= 5.7.0 and <= 5.7.24 OR >= 8.0.0 and <= 8.0.13",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-3123",
      "https://www.cve.org/CVERecord?id=CVE-2018-3123",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.42" },
      { min = "5.7.0", max = "5.7.24" },
      { min = "8.0.0", max = "8.0.13" },
    },
  },
  {
    rank = 366,
    cve = "CVE-2019-2632",
    title = "MySQL Server release review: Pluggable Auth (CVE-2019-2632)",
    threshold = ">= 5.7.0 and <= 5.7.25 OR >= 8.0.0 and <= 8.0.15",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2019-2632",
      "https://www.cve.org/CVERecord?id=CVE-2019-2632",
    },
    ranges = {
      { min = "5.7.0", max = "5.7.25" },
      { min = "8.0.0", max = "8.0.15" },
    },
  },
  {
    rank = 381,
    cve = "CVE-2018-2696",
    title = "MySQL Server release review: Security: Privileges (CVE-2018-2696)",
    threshold = ">= 5.6.0 and <= 5.6.38 OR >= 5.7.0 and <= 5.7.20",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-2696",
      "https://www.cve.org/CVERecord?id=CVE-2018-2696",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.38" },
      { min = "5.7.0", max = "5.7.20" },
    },
  },
  {
    rank = 390,
    cve = "CVE-2018-3144",
    title = "MySQL Server release review: Security: Audit (CVE-2018-3144)",
    threshold = ">= 5.7.0 and <= 5.7.23 OR >= 8.0.0 and <= 8.0.12",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-3144",
      "https://www.cve.org/CVERecord?id=CVE-2018-3144",
    },
    ranges = {
      { min = "5.7.0", max = "5.7.23" },
      { min = "8.0.0", max = "8.0.12" },
    },
  },
  {
    rank = 436,
    cve = "CVE-2019-2910",
    title = "MySQL Server release review: Security: Encryption (CVE-2019-2910)",
    threshold = ">= 5.6.0 and <= 5.6.45 OR >= 5.7.0 and <= 5.7.27",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2019-2910",
      "https://www.cve.org/CVERecord?id=CVE-2019-2910",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.45" },
      { min = "5.7.0", max = "5.7.27" },
    },
  },
  {
    rank = 447,
    cve = "CVE-2019-2922",
    title = "MySQL Server release review: Security: Encryption (CVE-2019-2922)",
    threshold = ">= 5.6.0 and <= 5.6.45 OR >= 5.7.0 and <= 5.7.27",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2019-2922",
      "https://www.cve.org/CVERecord?id=CVE-2019-2922",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.45" },
      { min = "5.7.0", max = "5.7.27" },
    },
  },
  {
    rank = 459,
    cve = "CVE-2019-2923",
    title = "MySQL Server release review: Security: Encryption (CVE-2019-2923)",
    threshold = ">= 5.6.0 and <= 5.6.45 OR >= 5.7.0 and <= 5.7.27",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2019-2923",
      "https://www.cve.org/CVERecord?id=CVE-2019-2923",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.45" },
      { min = "5.7.0", max = "5.7.27" },
    },
  },
  {
    rank = 470,
    cve = "CVE-2019-2924",
    title = "MySQL Server release review: Security: Encryption (CVE-2019-2924)",
    threshold = ">= 5.6.0 and <= 5.6.45 OR >= 5.7.0 and <= 5.7.27",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2019-2924",
      "https://www.cve.org/CVERecord?id=CVE-2019-2924",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.45" },
      { min = "5.7.0", max = "5.7.27" },
    },
  },
  {
    rank = 503,
    cve = "CVE-2017-10155",
    title = "MySQL Server release review: Pluggable Auth (CVE-2017-10155)",
    threshold = "5.6.0..5.6.37 (excluding 5.6.18..5.6.20, 5.6.24..5.6.25) OR 5.7.0..5.7.19",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-10155",
      "https://www.cve.org/CVERecord?id=CVE-2017-10155",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.37" },
      { min = "5.7.0", max = "5.7.19" },
    },
    exclude = { "5.6.18", "5.6.19", "5.6.20", "5.6.24", "5.6.25" },
  },
  {
    rank = 516,
    cve = "CVE-2017-3329",
    title = "MySQL Server release review: Thread Pooling (CVE-2017-3329)",
    threshold = ">= 5.5.0 and <= 5.5.54 OR >= 5.6.0 and <= 5.6.35 OR >= 5.7.0 and <= 5.7.17",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-3329",
      "https://www.cve.org/CVERecord?id=CVE-2017-3329",
    },
    ranges = {
      { min = "5.5.0", max = "5.5.54" },
      { min = "5.6.0", max = "5.6.35" },
      { min = "5.7.0", max = "5.7.17" },
    },
  },
  {
    rank = 530,
    cve = "CVE-2017-3450",
    title = "MySQL Server release review: Memcached (CVE-2017-3450)",
    threshold = ">= 5.6.0 and <= 5.6.35 OR >= 5.7.0 and <= 5.7.17",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-3450",
      "https://www.cve.org/CVERecord?id=CVE-2017-3450",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.35" },
      { min = "5.7.0", max = "5.7.17" },
    },
  },
  {
    rank = 545,
    cve = "CVE-2017-3599",
    title = "MySQL Server release review: Pluggable Auth (CVE-2017-3599)",
    threshold = ">= 5.6.0 and <= 5.6.35 OR >= 5.7.0 and <= 5.7.17",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-3599",
      "https://www.cve.org/CVERecord?id=CVE-2017-3599",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.35" },
      { min = "5.7.0", max = "5.7.17" },
    },
  },
  {
    rank = 561,
    cve = "CVE-2017-3633",
    title = "MySQL Server release review: Memcached (CVE-2017-3633)",
    threshold = ">= 5.6.0 and <= 5.6.36 OR >= 5.7.0 and <= 5.7.18",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-3633",
      "https://www.cve.org/CVERecord?id=CVE-2017-3633",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.36" },
      { min = "5.7.0", max = "5.7.18" },
    },
  },
  {
    rank = 693,
    cve = "CVE-2016-0639",
    title = "MySQL Server release review: Oracle MySQL Server vulnerability (CVE-2016-0639)",
    threshold = ">= 5.6.0 and <= 5.6.29 OR >= 5.7.0 and <= 5.7.11",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-0639",
      "https://www.cve.org/CVERecord?id=CVE-2016-0639",
    },
    ranges = {
      { min = "5.6.0", max = "5.6.29" },
      { min = "5.7.0", max = "5.7.11" },
    },
  },
  {
    rank = 710,
    cve = "CVE-2016-3452",
    title = "MySQL Server release review: Oracle MySQL Server vulnerability (CVE-2016-3452)",
    threshold = ">= 5.5.0 and <= 5.5.48 OR >= 5.6.0 and <= 5.6.29 OR >= 5.7.0 and <= 5.7.10",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-3452",
      "https://mariadb.com/kb/en/mariadb/mariadb-10025-release-notes/",
    },
    ranges = {
      { min = "5.5.0", max = "5.5.48" },
      { min = "5.6.0", max = "5.6.29" },
      { min = "5.7.0", max = "5.7.10" },
    },
  },
  {
    rank = 724,
    cve = "CVE-2016-5444",
    title = "MySQL Server release review: Oracle MySQL Server vulnerability (CVE-2016-5444)",
    threshold = ">= 5.5.0 and <= 5.5.48 OR >= 5.6.0 and <= 5.6.29 OR >= 5.7.0 and <= 5.7.11",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-5444",
      "https://mariadb.com/kb/en/mariadb/mariadb-10025-release-notes/",
    },
    ranges = {
      { min = "5.5.0", max = "5.5.48" },
      { min = "5.6.0", max = "5.6.29" },
      { min = "5.7.0", max = "5.7.11" },
    },
  },
}

local ADVISORIES_BY_ID = {}
local RELEASE_RULES = {}

for _, entry in ipairs(CATALOG_ADVISORIES) do
  ADVISORIES_BY_ID[entry.cve] = entry
  local rule_entry = {
    id = entry.cve,
    ranges = entry.ranges,
    has_unverified_prerequisites = true,
  }
  if entry.exclude then
    rule_entry.exclude = entry.exclude
  end
  RELEASE_RULES[#RELEASE_RULES + 1] = rule_entry
end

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
  return s:match("^[ \t\r\n]*(.-)[ \t\r\n]*$") or ""
end

local function is_valid_port(value)
  return type(value) == "number"
    and value == value
    and value >= 1
    and value <= 65535
    and math.floor(value) == value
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

local function has_backport_indicator(lower_text)
  if contains_any_token(lower_text, BACKPORT_TOKENS) then
    return true
  end
  if lower_text:find("[%.%-_%+]el%d") then
    return true
  end
  if lower_text:find("[%.%-_%+]ol%d") then
    return true
  end
  return false
end

local function has_prerelease_indicator(lower_text)
  if contains_any_token(lower_text, PRERELEASE_TOKENS) then
    return true
  end
  if lower_text:find("%-m%d") then
    return true
  end
  return false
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
  if target.protocol ~= "tcp" then
    return false
  end
  if target.tls == true then
    return false
  end
  if type(target.ip) ~= "string" or target.ip == "" then
    return false
  end
  if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == "" then
    return false
  end
  if target.ip ~= args.endpoint_ip then
    return false
  end
  if not is_valid_port(args.endpoint_port) or not is_valid_port(target.port) then
    return false
  end
  if target.port ~= args.endpoint_port then
    return false
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return false
  end
  return true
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

local function parse_oracle_mysql_greeting_version(raw)
  if type(raw) ~= "string" then
    return nil, "missing_server_version"
  end
  local trimmed = trim(raw)
  if trimmed == "" or #trimmed > 128 then
    return nil, "invalid_server_version"
  end

  local lower_raw = trimmed:lower()

  if contains_any_token(lower_raw, NON_ORACLE_FORK_TOKENS) then
    return nil, "non_oracle_mysql_fork"
  end

  if has_backport_indicator(lower_raw) then
    return nil, "backport_risk"
  end

  if has_prerelease_indicator(lower_raw) then
    return nil, "prerelease_version"
  end

  local major_s, minor_s, patch_s, suffix = trimmed:match("^(%d+)%.(%d+)%.(%d+)(.*)$")
  if not major_s or not minor_s or not patch_s then
    return nil, "non_upstream_or_malformed_version"
  end

  local parts = { major_s, minor_s, patch_s }
  for _, p in ipairs(parts) do
    if (#p > 1 and p:sub(1, 1) == "0") or #p > 6 then
      return nil, "non_upstream_or_malformed_version"
    end
  end

  local major = tonumber(major_s)
  if not major or major < 1 then
    return nil, "non_upstream_or_malformed_version"
  end

  local suffix_lower = (suffix or ""):lower()
  local edition = ALLOWED_UPSTREAM_SUFFIXES[suffix_lower]
  if not edition then
    return nil, "unknown_version_suffix"
  end

  return {
    version = major_s .. "." .. minor_s .. "." .. patch_s,
    branch = major_s .. "." .. minor_s,
    edition = edition,
  }, nil
end

local function collect_matched_rules(batch)
  if type(batch) ~= "table" or type(batch.results) ~= "table" then
    return {}
  end

  local matched = {}
  local seen = {}
  for _, r in ipairs(batch.results) do
    if type(r) == "table"
      and type(r.id) == "string"
      and ADVISORIES_BY_ID[r.id] ~= nil
      and not seen[r.id]
      and r.in_range == true
      and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
      seen[r.id] = true
      matched[#matched + 1] = r
    end
  end
  return matched
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return { verdict = "unknown" }
  end

  if not release_ok
    or type(release) ~= "table"
    or type(release.parse) ~= "function"
    or type(release.match_rules) ~= "function" then
    return unknown_result("unavailable", "release_module_unavailable")
  end

  local ok, greeting = pcall(sirius.call, "tcp.exchange", "", { frame = "mysql_greeting" })
  if not ok or type(greeting) ~= "table" then
    return unknown_result("inconclusive", "mysql_greeting_failed")
  end

  local parsed_greeting, parse_reason = parse_oracle_mysql_greeting_version(greeting.server_version)
  if not parsed_greeting then
    if parse_reason == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    return unknown_result("inconclusive", parse_reason)
  end

  local parse_ok, parsed = pcall(release.parse, parsed_greeting.version, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed")
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end
  if #parsed.components ~= 3 then
    return unknown_result("inconclusive", "release_component_mismatch")
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version")
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "")
    and parsed.canonical or parsed_greeting.version

  local match_ok, batch, match_err = pcall(release.match_rules, canonical, RELEASE_RULES, {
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
    if type(batch.release.components) == "table" and #batch.release.components ~= 3 then
      return unknown_result("inconclusive", "release_component_mismatch")
    end
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
  end

  local matched = collect_matched_rules(batch)
  if #matched == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        product = "MySQL Server",
        edition = parsed_greeting.edition,
        release_branch = parsed_greeting.branch,
        observed_release = canonical,
        matched_count = 0,
        source_kind = "mysql_protocol_v10_greeting",
        backport_risk = false,
      },
    }
  end

  local findings = {}
  for _, r in ipairs(matched) do
    local entry = ADVISORIES_BY_ID[r.id]
    local cve = entry.cve
    local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "unknown"
    local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or "prerequisites_unverified"
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed MySQL protocol v10 greeting version %s (edition: %s) matching affected-release review range (%s) for %s; component, configuration, privilege, and backport prerequisites were not verified.",
        canonical, parsed_greeting.edition, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "MySQL Server",
        edition = parsed_greeting.edition,
        release_branch = parsed_greeting.branch,
        observed_release = canonical,
        source_kind = "mysql_protocol_v10_greeting",
        match_outcome = match_outcome,
        match_reason = match_reason,
        exploitation_verified = false,
        backport_risk = false,
      },
    }
  end

  return {
    verdict = "unknown",
    data = {
      outcome = "review",
      product = "MySQL Server",
      edition = parsed_greeting.edition,
      release_branch = parsed_greeting.branch,
      observed_release = canonical,
      matched_count = #findings,
      source_kind = "mysql_protocol_v10_greeting",
      backport_risk = false,
    },
    findings = findings,
  }
end

return { api_version = 1, rule = rule, action = action }
