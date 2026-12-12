-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}


local mysql_notices = "https://www.mysql.com/support/eol-notice.html"
local mysql_model = "https://dev.mysql.com/doc/refman/26.10/en/mysql-releases.html"
local maria_policy = "https://mariadb.org/about/#maintenance-policy"
local maria_model = "https://mariadb.com/docs/release-notes/community-server/about/release-model"
local mysql_notes = "https://dev.mysql.com/doc/relnotes/mysql/"
local maria_notes = "https://mariadb.com/docs/release-notes/community-server/"

-- Fields are first GA date, first ended date, minimum GA patch, final patch
-- where confirmed, and the vendor notice or successor release notes.
local mysql = {
  ["5.5"] = {"2010-12-03", "2018-12-31", 8, 63, mysql_notices},
  ["5.6"] = {"2013-02-01", "2021-02-01", 10, 51, mysql_notices},
  ["5.7"] = {"2015-10-21", "2023-10-25", 9, 44, mysql_notices},
  ["8.0"] = {"2018-04-19", "2026-04-21", 11, 46, mysql_notices},
  ["8.4"] = {"2024-04-30"},
  ["9.7"] = {"2026-04-21"},
  ["26.10"] = {"2026-10-20"},
  ["8.1"] = {"2023-07-18", "2023-10-25", 0, 0, mysql_notes .. "8.4/en/news-8-2-0.html"},
  ["8.2"] = {"2023-10-25", "2024-01-16", 0, 0, mysql_notes .. "8.4/en/news-8-3-0.html"},
  ["8.3"] = {"2024-01-16", "2024-04-30", 0, 0, mysql_notes .. "8.4/en/news-8-4-0.html"},
  ["9.0"] = {"2024-07-01", "2024-10-15", 0, 1, mysql_notes .. "9.7/en/news-9-1-0.html"},
  ["9.1"] = {"2024-10-15", "2025-01-21", 0, 2, mysql_notes .. "9.7/en/news-9-2-0.html"},
  ["9.2"] = {"2025-01-21", "2025-04-15", 0, 2, mysql_notes .. "9.7/en/news-9-3-0.html"},
  ["9.3"] = {"2025-04-15", "2025-07-22", 0, 2, mysql_notes .. "9.7/en/news-9-4-0.html"},
  ["9.4"] = {"2025-07-22", "2025-10-21", 0, 2, mysql_notes .. "9.7/en/news-9-5-0.html"},
  ["9.5"] = {"2025-10-21", "2026-01-20", 0, 2, mysql_notes .. "9.7/en/news-9-6-0.html"},
  ["9.6"] = {"2026-01-20", "2026-04-21", 0, 1, mysql_notes .. "9.7/en/news-9-7-0.html"},
  ["26.7"] = {"2026-07-28", "2026-10-20", 0, 1, mysql_notes .. "26.10/en/news-26-10-0.html"},
}

local mariadb = {
  ["5.1"] = {"2010-02-01", "2015-02-01", 42, 67},
  ["5.2"] = {"2010-11-10", "2015-11-10", 3, 14},
  ["5.3"] = {"2012-02-29", "2017-03-01", 5, 12},
  ["5.5"] = {"2012-04-11", "2020-04-11", 23, 68},
  ["10.0"] = {"2014-03-31", "2019-03-31", 10, 38},
  ["10.1"] = {"2015-10-17", "2020-10-17", 8, 48},
  ["10.2"] = {"2017-05-23", "2022-05-23", 6, 44},
  ["10.3"] = {"2018-05-25", "2023-05-25", 7, 39},
  ["10.4"] = {"2019-06-18", "2024-06-18", 6, 34},
  ["10.5"] = {"2020-06-24", "2025-06-24", 4, 29},
  ["10.6"] = {"2021-07-06", "2026-07-06", 3, 28},
  ["10.11"] = {"2023-02-16", "2028-02-16", 2},
  ["11.4"] = {"2024-05-29", "2029-05-29", 2},
  -- The Foundation publishes two extra years of source security fixes
  -- after the Community binary window for these newer LTS series.
  ["11.8"] = {"2025-06-04", "2030-06-04", 2},
  ["12.3"] = {"2026-05-28", "2031-06-12", 2},
  ["12.0"] = {"2025-08-07", "2025-11-18", 2, 2, maria_notes .. "old-releases/12.1/12.1.2"},
  ["12.1"] = {"2025-11-18", "2026-02-12", 2, 2, maria_notes .. "old-releases/12.2/12.2.2"},
  ["12.2"] = {"2026-02-12", "2026-05-28", 2, 2, maria_notes .. "12.3/12.3.2"},
}

local function selected(target)
  if target.protocol ~= "tcp" or target.port == nil or target.port <= 0
      or target.tls or (target.state and target.state ~= "" and target.state ~= "open") then
    return false
  end
  local service = (target.service or ""):lower()
  return service == "mysql" or service == "mariadb"
    or ((service == "" or service == "unknown") and target.port == 3306)
end

local mysql_editions = {
  community = "community",
  ["community-log"] = "community",
  commercial = "commercial",
  ["commercial-log"] = "commercial",
}
local maria_editions = { MariaDB = true, ["MariaDB-log"] = true }

local function identify(version)
  -- The optional 5.5.5 compatibility prefix is meaningful only alongside
  -- MariaDB's own suffix. A bare version can also be sent by a fork or proxy.
  local core, suffix = version:match("^([^-]+)%-(.+)$")
  if core == "5.5.5" and suffix then
    local actual, marker = suffix:match("^([^-]+)%-(.+)$")
    if maria_editions[marker] then
      return actual, "MariaDB Server", "unverified", mariadb, "mariadb-server-eol"
    end
    return nil
  end
  if maria_editions[suffix] then
    return core, "MariaDB Server", "unverified", mariadb, "mariadb-server-eol"
  end
  if mysql_editions[suffix] then
    return core, "MySQL Server", mysql_editions[suffix], mysql, "mysql-server-eol"
  end
end

local function result(outcome, reason, observations)
  return { verdict = "unknown", data = { outcome = outcome, reason = reason, observations = observations } }
end

-- Oracle MySQL Server affected-release review (opt-in through review_affected_releases).
-- The same greeting read serves both evaluations; review adds no network request.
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

local function review_status(outcome, reason, extra)
  local data = {
    outcome = outcome,
    reason = reason,
  }
  if type(extra) == "table" then
    for k, v in pairs(extra) do
      data[k] = v
    end
  end
  return data
end

-- Affected-release review runs only when the profile selects it explicitly.
local function review_selected(args)
  return type(args) == "table" and args.review_affected_releases == true
end

-- The scanner exposes the shared helper as the `release` global (the same
-- table `require("release")` returns) only when it is pinned.
local function review_release_available()
  return type(release) == "table"
    and type(release.parse) == "function"
    and type(release.match_rules) == "function"
end

-- Optional endpoint binding narrows the endpoints the module evaluates.
-- Without endpoint_ip and endpoint_port, endpoint selection is unchanged.
local function endpoint_bound(target, args)
  if type(args) ~= "table" or (args.endpoint_ip == nil and args.endpoint_port == nil) then
    return true
  end
  return type(args.endpoint_ip) == "string"
    and args.endpoint_ip ~= ""
    and target.ip == args.endpoint_ip
    and is_valid_port(args.endpoint_port)
    and target.port == args.endpoint_port
end

local function eligible(target, args)
  return type(target) == "table" and selected(target) and endpoint_bound(target, args)
end

-- Evaluates the same greeting against the audited Oracle MySQL Server
-- affected-release rows. Returns the review data and the review findings.
local function affected_release(ok, greeting)
  if not ok or type(greeting) ~= "table" then
    return review_status("inconclusive", "mysql_greeting_failed"), {}
  end

  local parsed_greeting, parse_reason = parse_oracle_mysql_greeting_version(greeting.server_version)
  if not parsed_greeting then
    if parse_reason == "backport_risk" then
      return review_status("inconclusive", "backport_risk", { backport_risk = true }), {}
    end
    return review_status("inconclusive", parse_reason), {}
  end

  local parse_ok, parsed = pcall(release.parse, parsed_greeting.version, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return review_status("inconclusive", "release_parse_failed"), {}
  end
  if parsed.backport_risk == true then
    return review_status("inconclusive", "backport_risk", { backport_risk = true }), {}
  end
  if #parsed.components ~= 3 then
    return review_status("inconclusive", "release_component_mismatch"), {}
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return review_status("inconclusive", "prerelease_version"), {}
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "")
    and parsed.canonical or parsed_greeting.version

  local match_ok, batch, match_err = pcall(release.match_rules, canonical, RELEASE_RULES, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not match_ok or type(batch) ~= "table" or type(batch.results) ~= "table" then
    return review_status("inconclusive", "release_match_failed"), {}
  end
  if type(match_err) == "string" and match_err ~= "" then
    return review_status("inconclusive", "release_match_error"), {}
  end
  if type(batch.release) == "table" then
    if batch.release.backport_risk == true then
      return review_status("inconclusive", "backport_risk", { backport_risk = true }), {}
    end
    if type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "" then
      return review_status("inconclusive", "prerelease_version"), {}
    end
    if type(batch.release.components) == "table" and #batch.release.components ~= 3 then
      return review_status("inconclusive", "release_component_mismatch"), {}
    end
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
  end

  local matched = collect_matched_rules(batch)
  local summary = {
    outcome = #matched == 0 and "not_matched" or "review",
    product = "MySQL Server",
    edition = parsed_greeting.edition,
    release_branch = parsed_greeting.branch,
    observed_release = canonical,
    matched_count = #matched,
    source_kind = "mysql_protocol_v10_greeting",
    backport_risk = false,
  }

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
  return summary, findings
end

local function lifecycle(ok, greeting)
  if not ok or type(greeting) ~= "table" or type(greeting.server_version) ~= "string" then
    return result("inconclusive", "greeting_unavailable")
  end
  local observed_at = greeting.observed_at
  local day = type(observed_at) == "string" and observed_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%dZ$")
  if not day or day < "2023-01-01" or day >= "2027-01-01" then
    return result("inconclusive", "unsupported_clock")
  end
  local core, product, edition, calendar, id = identify(greeting.server_version)
  if not core or type(release) ~= "table" then
    return result("inconclusive", "product_or_release_unavailable")
  end
  local parsed = release.parse(core, "numeric")
  if not parsed or parsed.prerelease or #parsed.components ~= 3 then
    return result("inconclusive", "release_unrecognized")
  end
  local train = calendar[parsed.branch]
  local patch = parsed.components[3]
  if not train or day < train[1] or patch < (train[3] or 0) or (train[4] and patch > train[4]) then
    return result("inconclusive", "release_outside_calendar")
  end

  local model = mysql_model
  local source = train[5] or mysql_model
  local tier = "oracle_upstream_security_fixes"
  if calendar == mariadb then
    model = train[5] and maria_model or maria_policy
    source = train[5] or maria_policy
    tier = "mariadb_upstream_community_security_fixes"
  end
  local ended = train[2] ~= nil and day >= train[2]
  local evidence = {
    schema_version = 1,
    catalog_condition_id = "SCRIBE-MYSQL-GREETING-" .. id:upper(),
    evidence_class = "lifecycle",
    decision_scope = "upstream_lifecycle_observation",
    source_kind = "mysql_protocol_v10_greeting",
    product = product,
    edition = edition,
    release = parsed.canonical,
    release_train = parsed.branch,
    support_tier = tier,
    end_of_support_date = train[2],
    evaluated_at = observed_at,
    end_of_support_reached = ended,
    prerequisites_verified = true,
    deployment_support_verified = false,
  }
  if not ended then
    return result("not_matched", "upstream_end_of_support_not_reached", evidence)
  end
  local output = result("matched", "upstream_end_of_support_reached", evidence)
  output.findings = {{
    id = id,
    title = product .. " release has reached upstream end of security support",
    severity = "info",
    evidence = product .. " " .. parsed.canonical
      .. " was observed in the server greeting. The upstream security-fix period ended on " .. train[2] .. ".",
    references = source == model and {source} or {source, model},
    metadata = evidence,
  }}
  return output
end

return {
  api_version = 1,
  rule = eligible,
  action = function(target, args)
    if not eligible(target, args) then
      return result("inconclusive", "endpoint_not_selected")
    end
    local review = review_selected(args)
    -- Fail closed before any dial when review is selected on an engine
    -- without the release helper.
    if review and not review_release_available() then
      local output = result("inconclusive", "release_module_unavailable")
      output.data.affected_release = review_status("unavailable", "release_module_unavailable")
      return output
    end
    local ok, greeting = pcall(sirius.call, "tcp.exchange", "", {frame = "mysql_greeting"})
    local output = lifecycle(ok, greeting)
    if review then
      local summary, findings = affected_release(ok, greeting)
      output.data.affected_release = summary
      if #findings > 0 then
        output.findings = output.findings or {}
        for _, finding in ipairs(findings) do
          output.findings[#output.findings + 1] = finding
        end
      end
    end
    return output
  end,
}
