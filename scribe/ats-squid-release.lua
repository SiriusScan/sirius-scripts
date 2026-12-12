-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local release_ok, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  product = true,
  path = true,
  proxy_release_header = true,
  attest_proxy_release_header = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local ALLOWED_PRODUCTS = {
  ats = true,
  squid = true,
}

-- Proxy listeners commonly return 200 (reverse proxy / status), 400 (forward
-- proxy invalid origin-form request), 404 (ATS unmapped accelerator), or
-- 502/503 (upstream unreachable) while emitting proxy-owned headers. Auth
-- challenges (401/403/407) and all 3xx redirects are explicitly rejected.
local ALLOWED_HTTP_STATUS = {
  [200] = true,
  [400] = true,
  [404] = true,
  [502] = true,
  [503] = true,
}

local AUTH_REJECT_STATUS = {
  [401] = true,
  [403] = true,
  [407] = true,
}

local PRERELEASE_TOKENS = {
  "-rc",
  ".rc",
  "rc0",
  "rc1",
  "rc2",
  "rc3",
  "alpha",
  "beta",
  "snapshot",
  "milestone",
  "preview",
  "nightly",
  "canary",
  "-dev",
  ".dev",
  "-pre",
  ".pre",
  ".bzr",
  "-bzr",
  ".stable",
}

local DOWNSTREAM_TOKENS = {
  "debian",
  "ubuntu",
  "redhat",
  "red hat",
  "rhel",
  "centos",
  "fedora",
  "alma",
  "rocky",
  "suse",
  "opensuse",
  "alpine",
  "gentoo",
  "freebsd",
  "openbsd",
  "netbsd",
  "pkgsrc",
  "homebrew",
  "bitnami",
  "backport",
  "+dfsg",
  "-dfsg",
  ".dfsg",
  ".el7",
  ".el8",
  ".el9",
  ".el10",
  "-deb",
  "~deb",
  "~bpo",
  "-ubuntu",
  "oracle",
  "amzn",
  "amazon",
  "fips",
  "patched",
  "custom",
  "enterprise",
}

local COMPETING_PROXY_TOKENS = {
  "squid",
  "varnish",
  "haproxy",
  "envoy",
  "nginx",
  "cloudflare",
  "cloudfront",
  "akamai",
  "fastly",
  "caddy",
  "traefik",
  "zuul",
  "kong",
  "iis",
}

-- Audited 12 Wave 3 Apache Traffic Server catalog advisories (sorted by rank).
local ATS_ADVISORIES = {
  {
    rank = 502,
    cve = "CVE-2023-38522",
    title = "Apache Traffic Server release review: incomplete field name check request smuggling (CVE-2023-38522)",
    threshold = ">= 8.0.0 and < 8.1.11 OR >= 9.0.0 and < 9.2.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-38522",
      "https://lists.apache.org/thread/c4mcmpblgl8kkmyt56t23543gp8v56m0",
    },
    ranges = {
      { min = "8.0.0", max = "8.1.11", max_exclusive = true },
      { min = "9.0.0", max = "9.2.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 515,
    cve = "CVE-2024-35161",
    title = "Apache Traffic Server release review: chunked trailer validation request smuggling (CVE-2024-35161)",
    threshold = ">= 8.0.0 and < 8.1.11 OR >= 9.0.0 and < 9.2.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-35161",
      "https://lists.apache.org/thread/c4mcmpblgl8kkmyt56t23543gp8v56m0",
    },
    ranges = {
      { min = "8.0.0", max = "8.1.11", max_exclusive = true },
      { min = "9.0.0", max = "9.2.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 529,
    cve = "CVE-2024-35296",
    title = "Apache Traffic Server release review: invalid Accept-Encoding forced forwarding (CVE-2024-35296)",
    threshold = ">= 8.0.0 and < 8.1.11 OR >= 9.0.0 and < 9.2.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-35296",
      "https://lists.apache.org/thread/c4mcmpblgl8kkmyt56t23543gp8v56m0",
    },
    ranges = {
      { min = "8.0.0", max = "8.1.11", max_exclusive = true },
      { min = "9.0.0", max = "9.2.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 581,
    cve = "CVE-2021-37147",
    title = "Apache Traffic Server release review: LF line ending request smuggling (CVE-2021-37147)",
    threshold = ">= 8.0.0 and <= 8.1.2 OR >= 9.0.0 and <= 9.1.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-37147",
      "https://lists.apache.org/thread/k01797hyncx53659wr3o72s5cvkc3164",
    },
    ranges = {
      { min = "8.0.0", max = "8.1.2" },
      { min = "9.0.0", max = "9.1.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 599,
    cve = "CVE-2021-37148",
    title = "Apache Traffic Server release review: Transfer-Encoding validation request smuggling (CVE-2021-37148)",
    threshold = ">= 8.0.0 and <= 8.1.2 OR >= 9.0.0 and <= 9.0.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-37148",
      "https://lists.apache.org/thread/k01797hyncx53659wr3o72s5cvkc3164",
    },
    ranges = {
      { min = "8.0.0", max = "8.1.2" },
      { min = "9.0.0", max = "9.0.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 618,
    cve = "CVE-2021-37149",
    title = "Apache Traffic Server release review: multiple request smuggling issues (CVE-2021-37149)",
    threshold = ">= 8.0.0 and <= 8.1.2 OR >= 9.0.0 and <= 9.1.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-37149",
      "https://lists.apache.org/thread/k01797hyncx53659wr3o72s5cvkc3164",
    },
    ranges = {
      { min = "8.0.0", max = "8.1.2" },
      { min = "9.0.0", max = "9.1.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 633,
    cve = "CVE-2021-41585",
    title = "Apache Traffic Server release review: FreeBSD connection acceptance DoS (CVE-2021-41585)",
    threshold = ">= 8.0.0 and <= 8.1.2 OR >= 9.0.0 and <= 9.1.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-41585",
      "https://lists.apache.org/thread/k01797hyncx53659wr3o72s5cvkc3164",
    },
    ranges = {
      { min = "8.0.0", max = "8.1.2" },
      { min = "9.0.0", max = "9.1.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 651,
    cve = "CVE-2021-43082",
    title = "Apache Traffic Server release review: stats-over-http plugin heap buffer overflow (CVE-2021-43082)",
    threshold = ">= 8.0.0 and <= 8.1.2 OR >= 9.0.0 and <= 9.1.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-43082",
      "https://lists.apache.org/thread/k01797hyncx53659wr3o72s5cvkc3164",
    },
    ranges = {
      { min = "8.0.0", max = "8.1.2" },
      { min = "9.0.0", max = "9.1.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 754,
    cve = "CVE-2017-5660",
    title = "Apache Traffic Server release review: improper input validation (CVE-2017-5660)",
    threshold = "<= 6.2.0 OR 6.2.1 OR 6.2.2 OR 7.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-5660",
      "https://www.cve.org/CVERecord?id=CVE-2017-5660",
    },
    ranges = {
      { max = "6.2.0" },
      { exact = "6.2.1" },
      { exact = "6.2.2" },
      { exact = "7.0.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 770,
    cve = "CVE-2017-7671",
    title = "Apache Traffic Server release review: TLS improper input validation (CVE-2017-7671)",
    threshold = ">= 5.2.0 and <= 5.3.2 OR > 6.0.0 and <= 6.2.0 OR 7.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-7671",
      "https://www.cve.org/CVERecord?id=CVE-2017-7671",
    },
    ranges = {
      { min = "5.2.0", max = "5.3.2" },
      { min = "6.0.0", min_exclusive = true, max = "6.2.0" },
      { exact = "7.0.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 800,
    cve = "CVE-2014-3624",
    title = "Apache Traffic Server release review: access-control weakness (CVE-2014-3624)",
    threshold = "exactly 5.1.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2014-3624",
      "https://issues.apache.org/jira/browse/TS-2677",
    },
    ranges = {
      { exact = "5.1.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 813,
    cve = "CVE-2015-5168",
    title = "Apache Traffic Server release review: experimental HTTP/2 vulnerability (CVE-2015-5168)",
    threshold = "5.3.0 OR 5.3.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2015-5168",
      "https://www.cve.org/CVERecord?id=CVE-2015-5168",
    },
    ranges = {
      { exact = "5.3.0" },
      { exact = "5.3.1" },
    },
    has_unverified_prerequisites = true,
  },
}

-- Audited 25 Wave 3 Squid catalog advisories (sorted by rank). Evaluated only
-- when the operator explicitly attests a listener-owned custom release header.
local SQUID_ADVISORIES = {
  {
    rank = 299,
    cve = "CVE-2026-32748",
    title = "Squid release review: ICP response handling denial of service (CVE-2026-32748)",
    threshold = "< 7.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-32748",
      "https://github.com/squid-cache/squid/security/advisories/GHSA-f9p7-3jqg-hhvq",
    },
    ranges = {
      { max = "7.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 305,
    cve = "CVE-2026-33515",
    title = "Squid release review: ICP message handling issues (CVE-2026-33515)",
    threshold = "< 7.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-33515",
      "https://github.com/squid-cache/squid/security/advisories/GHSA-84p4-hcx7-jj7c",
    },
    ranges = {
      { max = "7.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 312,
    cve = "CVE-2026-33526",
    title = "Squid release review: ICP request handling denial of service (CVE-2026-33526)",
    threshold = "< 7.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-33526",
      "https://github.com/squid-cache/squid/security/advisories/GHSA-hpfx-h48q-gvwg",
    },
    ranges = {
      { max = "7.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 327,
    cve = "CVE-2025-62168",
    title = "Squid release review: error handling credential disclosure (CVE-2025-62168)",
    threshold = "< 7.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-62168",
      "https://www.cve.org/CVERecord?id=CVE-2025-62168",
    },
    ranges = {
      { max = "7.2", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 340,
    cve = "CVE-2024-45802",
    title = "Squid release review: denial of service (CVE-2024-45802)",
    threshold = ">= 3.0 and < 6.10",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-45802",
      "https://www.cve.org/CVERecord?id=CVE-2024-45802",
    },
    ranges = {
      { min = "3.0", max = "6.10", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 404,
    cve = "CVE-2020-25097",
    title = "Squid release review: HTTP request smuggling (CVE-2020-25097)",
    threshold = ">= 2.0 and < 4.14 OR >= 5.0.1 and < 5.0.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-25097",
      "https://www.cve.org/CVERecord?id=CVE-2020-25097",
    },
    ranges = {
      { min = "2.0", max = "4.14", max_exclusive = true },
      { min = "5.0.1", max = "5.0.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 429,
    cve = "CVE-2020-14058",
    title = "Squid release review: TLS denial of service (CVE-2020-14058)",
    threshold = ">= 3.1 and <= 3.5.28 OR >= 4.0 and < 4.12 OR >= 5.0 and < 5.0.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-14058",
      "https://www.cve.org/CVERecord?id=CVE-2020-14058",
    },
    ranges = {
      { min = "3.1", max = "3.5.28" },
      { min = "4.0", max = "4.12", max_exclusive = true },
      { min = "5.0", max = "5.0.3", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 465,
    cve = "CVE-2018-1000024",
    title = "Squid release review: HTTP denial of service (CVE-2018-1000024)",
    threshold = ">= 3.0 and <= 3.5.27 OR >= 4.0 and <= 4.0.22",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1000024",
      "https://www.cve.org/CVERecord?id=CVE-2018-1000024",
    },
    ranges = {
      { min = "3.0", max = "3.5.27" },
      { min = "4.0", max = "4.0.22" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 476,
    cve = "CVE-2018-1000027",
    title = "Squid release review: HTTP denial of service (CVE-2018-1000027)",
    threshold = "< 4.0.23",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1000027",
      "https://www.cve.org/CVERecord?id=CVE-2018-1000027",
    },
    ranges = {
      { max = "4.0.23", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 487,
    cve = "CVE-2018-1172",
    title = "Squid release review: sslBumpAccessCheck denial of service (CVE-2018-1172)",
    threshold = "exactly 3.5.27",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1172",
      "https://www.cve.org/CVERecord?id=CVE-2018-1172",
    },
    ranges = {
      { exact = "3.5.27" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 499,
    cve = "CVE-2018-19132",
    title = "Squid release review: SNMP memory leak (CVE-2018-19132)",
    threshold = "< 4.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-19132",
      "https://www.cve.org/CVERecord?id=CVE-2018-19132",
    },
    ranges = {
      { max = "4.4", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 522,
    cve = "CVE-2016-10002",
    title = "Squid release review: HTTP information exposure (CVE-2016-10002)",
    threshold = "3.1.10..3.1.23 OR 3.2.0.3..3.2.14 OR 3.3.0.1..3.3.14 OR 3.4.0.1..3.4.14 OR 3.5.0.1..3.5.22 OR 4.0.1..4.0.16",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-10002",
      "https://www.cve.org/CVERecord?id=CVE-2016-10002",
    },
    ranges = {
      { min = "3.1.10", max = "3.1.23" },
      { min = "3.2.0.3", max = "3.2.14" },
      { min = "3.3.0.1", max = "3.3.14" },
      { min = "3.4.0.1", max = "3.4.14" },
      { min = "3.5.0.1", max = "3.5.22" },
      { min = "4.0.1", max = "4.0.16" },
    },
    exclude = { "3.1.13" },
    has_unverified_prerequisites = true,
  },
  {
    rank = 537,
    cve = "CVE-2016-10003",
    title = "Squid release review: Collapsed Forwarding header comparison disclosure (CVE-2016-10003)",
    threshold = ">= 3.5.0.1 and < 3.5.23 OR >= 4.0.1 and < 4.0.17",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-10003",
      "https://www.cve.org/CVERecord?id=CVE-2016-10003",
    },
    ranges = {
      { min = "3.5.0.1", max = "3.5.23", max_exclusive = true },
      { min = "4.0.1", max = "4.0.17", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 566,
    cve = "CVE-2016-2390",
    title = "Squid release review: HTTP denial of service (CVE-2016-2390)",
    threshold = "<= 3.5.13 OR 4.0.4 OR 4.0.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-2390",
      "https://www.cve.org/CVERecord?id=CVE-2016-2390",
    },
    ranges = {
      { max = "3.5.13" },
      { exact = "4.0.4" },
      { exact = "4.0.5" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 578,
    cve = "CVE-2016-2569",
    title = "Squid release review: HTTP denial of service (CVE-2016-2569)",
    threshold = "3.0 OR 3.1..3.1.15 OR 3.2.0.1..3.2.13 OR 3.3.0..3.3.13 OR 3.4.0.1..3.4.13 OR 3.5.0.1..3.5.1 OR 4.0.1..4.0.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-2569",
      "https://www.cve.org/CVERecord?id=CVE-2016-2569",
    },
    ranges = {
      { exact = "3.0" },
      { min = "3.1", max = "3.1.15" },
      { min = "3.2.0.1", max = "3.2.13" },
      { min = "3.3.0", max = "3.3.13" },
      { min = "3.4.0.1", max = "3.4.13" },
      { min = "3.5.0.1", max = "3.5.1" },
      { min = "4.0.1", max = "4.0.6" },
    },
    exclude = { "3.3.0.1", "3.4.5", "3.4.6", "3.4.7" },
    has_unverified_prerequisites = true,
  },
  {
    rank = 593,
    cve = "CVE-2016-2570",
    title = "Squid release review: ESI XML denial of service (CVE-2016-2570)",
    threshold = "3.0 OR 3.1..3.1.15 OR 3.2.0.1..3.2.13 OR 3.3.0..3.3.13 OR 3.4.0.1..3.4.13 OR 3.5.0.1..3.5.1 OR 4.0.1..4.0.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-2570",
      "https://www.cve.org/CVERecord?id=CVE-2016-2570",
    },
    ranges = {
      { exact = "3.0" },
      { min = "3.1", max = "3.1.15" },
      { min = "3.2.0.1", max = "3.2.13" },
      { min = "3.3.0", max = "3.3.13" },
      { min = "3.4.0.1", max = "3.4.13" },
      { min = "3.5.0.1", max = "3.5.1" },
      { min = "4.0.1", max = "4.0.6" },
    },
    exclude = { "3.3.0.1", "3.4.5", "3.4.6", "3.4.7" },
    has_unverified_prerequisites = true,
  },
  {
    rank = 611,
    cve = "CVE-2016-2571",
    title = "Squid release review: HTTP response handling denial of service (CVE-2016-2571)",
    threshold = "3.0 OR 3.1..3.1.15 OR 3.2.0.1..3.2.13 OR 3.3.0..3.3.13 OR 3.4.0.1..3.4.13 OR 3.5.0.1..3.5.1 OR 4.0.1..4.0.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-2571",
      "https://www.cve.org/CVERecord?id=CVE-2016-2571",
    },
    ranges = {
      { exact = "3.0" },
      { min = "3.1", max = "3.1.15" },
      { min = "3.2.0.1", max = "3.2.13" },
      { min = "3.3.0", max = "3.3.13" },
      { min = "3.4.0.1", max = "3.4.13" },
      { min = "3.5.0.1", max = "3.5.1" },
      { min = "4.0.1", max = "4.0.6" },
    },
    exclude = { "3.3.0.1", "3.4.5", "3.4.6", "3.4.7" },
    has_unverified_prerequisites = true,
  },
  {
    rank = 627,
    cve = "CVE-2016-2572",
    title = "Squid release review: HTTP response assertion denial of service (CVE-2016-2572)",
    threshold = "4.0.1..4.0.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-2572",
      "https://www.cve.org/CVERecord?id=CVE-2016-2572",
    },
    ranges = {
      { min = "4.0.1", max = "4.0.6" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 646,
    cve = "CVE-2016-4052",
    title = "Squid release review: ESI stack buffer overflow (CVE-2016-4052)",
    threshold = "3.0 OR 3.1..3.1.22 OR 3.2.0.1..3.2.13 OR 3.3.0..3.3.14 OR 3.4.0.1..3.4.14 OR 3.5.0.1..3.5.16 OR 4.0.1..4.0.8",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-4052",
      "https://www.cve.org/CVERecord?id=CVE-2016-4052",
    },
    ranges = {
      { exact = "3.0" },
      { min = "3.1", max = "3.1.22" },
      { min = "3.2.0.1", max = "3.2.13" },
      { min = "3.3.0", max = "3.3.14" },
      { min = "3.4.0.1", max = "3.4.14" },
      { min = "3.5.0.1", max = "3.5.16" },
      { min = "4.0.1", max = "4.0.8" },
    },
    exclude = { "3.4.5", "3.4.6", "3.4.7" },
    has_unverified_prerequisites = true,
  },
  {
    rank = 659,
    cve = "CVE-2016-4053",
    title = "Squid release review: ESI memory bounds violation (CVE-2016-4053)",
    threshold = "3.0 OR 3.1..3.1.22 OR 3.2.0.1..3.2.13 OR 3.3.0..3.3.14 OR 3.4.0.1..3.4.14 OR 3.5.0.1..3.5.16 OR 4.0.1..4.0.8",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-4053",
      "https://www.cve.org/CVERecord?id=CVE-2016-4053",
    },
    ranges = {
      { exact = "3.0" },
      { min = "3.1", max = "3.1.22" },
      { min = "3.2.0.1", max = "3.2.13" },
      { min = "3.3.0", max = "3.3.14" },
      { min = "3.4.0.1", max = "3.4.14" },
      { min = "3.5.0.1", max = "3.5.16" },
      { min = "4.0.1", max = "4.0.8" },
    },
    exclude = { "3.4.5", "3.4.6", "3.4.7" },
    has_unverified_prerequisites = true,
  },
  {
    rank = 671,
    cve = "CVE-2016-4054",
    title = "Squid release review: ESI buffer overflow (CVE-2016-4054)",
    threshold = "3.0 OR 3.1..3.1.22 OR 3.2.0.1..3.2.13 OR 3.3.0..3.3.14 OR 3.4.0.1..3.4.14 OR 3.5.0.1..3.5.16 OR 4.0.1..4.0.8",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-4054",
      "https://www.cve.org/CVERecord?id=CVE-2016-4054",
    },
    ranges = {
      { exact = "3.0" },
      { min = "3.1", max = "3.1.22" },
      { min = "3.2.0.1", max = "3.2.13" },
      { min = "3.3.0", max = "3.3.14" },
      { min = "3.4.0.1", max = "3.4.14" },
      { min = "3.5.0.1", max = "3.5.16" },
      { min = "4.0.1", max = "4.0.8" },
    },
    exclude = { "3.4.5", "3.4.6", "3.4.7" },
    has_unverified_prerequisites = true,
  },
  {
    rank = 684,
    cve = "CVE-2016-4553",
    title = "Squid release review: Host header cache poisoning (CVE-2016-4553)",
    threshold = "<= 3.5.17 OR 4.0.1..4.0.9",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-4553",
      "https://www.cve.org/CVERecord?id=CVE-2016-4553",
    },
    ranges = {
      { max = "3.5.17" },
      { min = "4.0.1", max = "4.0.9" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 699,
    cve = "CVE-2016-4554",
    title = "Squid release review: HTTP header smuggling access-control weakness (CVE-2016-4554)",
    threshold = "<= 3.5.17",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-4554",
      "https://www.cve.org/CVERecord?id=CVE-2016-4554",
    },
    ranges = {
      { max = "3.5.17" },
    },
    has_unverified_prerequisites = true,
  },
  {
    rank = 715,
    cve = "CVE-2016-4555",
    title = "Squid release review: ESI denial of service (CVE-2016-4555)",
    threshold = "3.0 OR 3.1..3.1.22 OR 3.2.0.1..3.2.13 OR 3.3.0..3.3.14 OR 3.4.0.1..3.4.14 OR 3.5.0.1..3.5.17 OR 4.0.1..4.0.9",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-4555",
      "https://www.cve.org/CVERecord?id=CVE-2016-4555",
    },
    ranges = {
      { exact = "3.0" },
      { min = "3.1", max = "3.1.22" },
      { min = "3.2.0.1", max = "3.2.13" },
      { min = "3.3.0", max = "3.3.14" },
      { min = "3.4.0.1", max = "3.4.14" },
      { min = "3.5.0.1", max = "3.5.17" },
      { min = "4.0.1", max = "4.0.9" },
    },
    exclude = { "3.4.5", "3.4.6", "3.4.7" },
    has_unverified_prerequisites = true,
  },
  {
    rank = 730,
    cve = "CVE-2016-4556",
    title = "Squid release review: ESI reference counting denial of service (CVE-2016-4556)",
    threshold = "3.0 OR 3.1..3.1.22 OR 3.2.0.1..3.2.13 OR 3.3.0..3.3.14 OR 3.4.0.1..3.4.14 OR 3.5.0.1..3.5.17 OR 4.0.1..4.0.9",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2016-4556",
      "https://www.cve.org/CVERecord?id=CVE-2016-4556",
    },
    ranges = {
      { exact = "3.0" },
      { min = "3.1", max = "3.1.22" },
      { min = "3.2.0.1", max = "3.2.13" },
      { min = "3.3.0", max = "3.3.14" },
      { min = "3.4.0.1", max = "3.4.14" },
      { min = "3.5.0.1", max = "3.5.17" },
      { min = "4.0.1", max = "4.0.9" },
    },
    exclude = { "3.4.5", "3.4.6", "3.4.7" },
    has_unverified_prerequisites = true,
  },
}

local function build_rule_index(advisories)
  local by_id = {}
  local rules = {}
  for _, entry in ipairs(advisories) do
    by_id[entry.cve] = entry
    local rule = {
      id = entry.cve,
      ranges = entry.ranges,
      has_unverified_prerequisites = entry.has_unverified_prerequisites == true,
    }
    if entry.exclude then
      rule.exclude = entry.exclude
    end
    rules[#rules + 1] = rule
  end
  return by_id, rules
end

local ATS_BY_ID, ATS_RULES = build_rule_index(ATS_ADVISORIES)
local SQUID_BY_ID, SQUID_RULES = build_rule_index(SQUID_ADVISORIES)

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

local function is_valid_port(v)
  return type(v) == "number" and v >= 1 and v <= 65535 and v == math.floor(v)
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

local function valid_proxy_release_header(value)
  if type(value) ~= "string" then
    return false
  end
  local n = #value
  if n < 3 or n > 64 then
    return false
  end
  local prefix = value:sub(1, 2)
  if prefix ~= "X-" and prefix ~= "x-" then
    return false
  end
  local has_alnum = false
  for i = 3, n do
    local b = value:byte(i)
    local is_upper = (b >= 65 and b <= 90)
    local is_lower = (b >= 97 and b <= 122)
    local is_digit = (b >= 48 and b <= 57)
    local is_dash = (b == 45)
    if not (is_upper or is_lower or is_digit or is_dash) then
      return false
    end
    if is_upper or is_lower or is_digit then
      has_alnum = true
    end
  end
  if not has_alnum or value:byte(n) == 45 then
    return false
  end
  return true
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

local function validate_http_status(status, product_label)
  if type(status) ~= "number" then
    return unknown_result("inconclusive", "invalid_http_response", { product = product_label })
  end
  if AUTH_REJECT_STATUS[status] then
    return unknown_result("inconclusive", "http_auth_or_access_denied", {
      product = product_label,
      http_status = status,
    })
  end
  if status >= 300 and status < 400 then
    return unknown_result("inconclusive", "http_redirect_rejected", {
      product = product_label,
      http_status = status,
    })
  end
  if not ALLOWED_HTTP_STATUS[status] then
    return unknown_result("inconclusive", "unexpected_http_status", {
      product = product_label,
      http_status = status,
    })
  end
  return nil
end

local function parse_strict_ats_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil
  end
  local a, b, c = raw:match("^(%d+)%.(%d+)%.(%d+)$")
  if not a or not b or not c then
    return nil
  end
  local parts = { a, b, c }
  for _, p in ipairs(parts) do
    if (#p > 1 and p:sub(1, 1) == "0") or #p > 6 then
      return nil
    end
  end
  local major = tonumber(a)
  if not major or major < 1 then
    return nil
  end
  return 3
end

local function parse_strict_squid_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil
  end
  local count = 0
  local pos = 1
  local n = #raw
  local major_str = nil
  while pos <= n do
    local dot = find_plain(raw, ".", pos)
    local seg
    if dot then
      seg = raw:sub(pos, dot - 1)
      if dot == n then
        return nil
      end
      pos = dot + 1
    else
      seg = raw:sub(pos, n)
      pos = n + 1
    end
    if #seg == 0 or #seg > 6 then
      return nil
    end
    if not seg:match("^%d+$") then
      return nil
    end
    if #seg > 1 and seg:sub(1, 1) == "0" then
      return nil
    end
    count = count + 1
    if count == 1 then
      major_str = seg
    end
    if count > 4 then
      return nil
    end
  end
  if count < 2 then
    return nil
  end
  local major = tonumber(major_str)
  if not major or major < 1 then
    return nil
  end
  return count
end

local function extract_via_ats_version(via_str)
  local pos = find_plain(via_str, "ApacheTrafficServer/", 1)
  local offset = 20
  if not pos then
    pos = find_plain(via_str, "ATS/", 1)
    offset = 4
  end
  if not pos then
    return nil
  end
  local rest = via_str:sub(pos + offset)
  local token = rest:match("^([^%s%)%,;]+)")
  if type(token) ~= "string" or token == "" then
    return nil
  end
  return token
end

local function inspect_ats_via_and_headers(headers, observed_ver)
  for k, vals in pairs(headers) do
    if type(k) == "string" and type(vals) == "table" then
      local lk = k:lower()
      if lk == "x-ats-version" or lk == "x-traffic-server" or lk == "x-powered-by" then
        for _, v in ipairs(vals) do
          if type(v) == "string" and contains_any_token(v:lower(), DOWNSTREAM_TOKENS) then
            return "backport_risk"
          end
        end
      end
    end
  end

  local via_vals = header_values(headers, "via")
  if type(via_vals) ~= "table" or #via_vals == 0 then
    return nil
  end
  if #via_vals > 1 then
    return "ambiguous_via_chain"
  end
  local via_raw = via_vals[1]
  if type(via_raw) ~= "string" then
    return "ambiguous_via_chain"
  end
  local trimmed_via = trim(via_raw)
  if trimmed_via == "" then
    return nil
  end
  if #trimmed_via > 256 or find_plain(trimmed_via, ",", 1) then
    return "ambiguous_via_chain"
  end
  local lower_via = trimmed_via:lower()
  if contains_any_token(lower_via, DOWNSTREAM_TOKENS) then
    return "backport_risk"
  end
  if contains_any_token(lower_via, COMPETING_PROXY_TOKENS) then
    return "ambiguous_via_chain"
  end
  if not find_plain(lower_via, "apachetrafficserver", 1) and not find_plain(lower_via, "ats/", 1) then
    return "ambiguous_via_chain"
  end
  local via_ver = extract_via_ats_version(trimmed_via)
  if via_ver then
    local lv = via_ver:lower()
    if contains_any_token(lv, PRERELEASE_TOKENS) or find_plain(lv, "-", 1) or find_plain(lv, "+", 1) then
      return "prerelease_version"
    end
    if via_ver ~= observed_ver then
      return "conflicting_version_signals"
    end
  end
  return nil
end

local function collect_matched_rules(batch, by_id)
  if type(batch) ~= "table" or type(batch.results) ~= "table" then
    return {}
  end
  local matched = {}
  local seen = {}
  for _, r in ipairs(batch.results) do
    if type(r) == "table"
      and type(r.id) == "string"
      and by_id[r.id] ~= nil
      and not seen[r.id]
      and r.in_range == true
      and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
      seen[r.id] = true
      matched[#matched + 1] = r
    end
  end
  return matched
end

local function evaluate_rules(raw_version, strict_part_count, product_label, provenance, extra_data, by_id, rules)
  local parse_ok, parsed = pcall(release.parse, raw_version, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed", {
      product = product_label,
      release_provenance = provenance,
    })
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", {
      product = product_label,
      release_provenance = provenance,
      backport_risk = true,
    })
  end
  if #parsed.components ~= strict_part_count then
    return unknown_result("inconclusive", "release_component_mismatch", {
      product = product_label,
      release_provenance = provenance,
    })
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version", {
      product = product_label,
      release_provenance = provenance,
    })
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or raw_version

  local match_ok, batch, match_err = pcall(release.match_rules, canonical, rules, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not match_ok or type(batch) ~= "table" or type(batch.results) ~= "table" then
    return unknown_result("inconclusive", "release_match_failed", {
      product = product_label,
      release_provenance = provenance,
    })
  end
  if type(match_err) == "string" and match_err ~= "" then
    return unknown_result("inconclusive", "release_match_error", {
      product = product_label,
      release_provenance = provenance,
    })
  end
  if type(batch.release) == "table" then
    if batch.release.backport_risk == true then
      return unknown_result("inconclusive", "backport_risk", {
        product = product_label,
        release_provenance = provenance,
        backport_risk = true,
      })
    end
    if type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "" then
      return unknown_result("inconclusive", "prerelease_version", {
        product = product_label,
        release_provenance = provenance,
      })
    end
    if type(batch.release.components) == "table" and #batch.release.components ~= strict_part_count then
      return unknown_result("inconclusive", "release_component_mismatch", {
        product = product_label,
        release_provenance = provenance,
      })
    end
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
  end

  local matched = collect_matched_rules(batch, by_id)
  if #matched == 0 then
    local data = {
      outcome = "not_matched",
      product = product_label,
      observed_release = canonical,
      release_provenance = provenance,
      matched_count = 0,
      backport_risk = false,
    }
    if type(extra_data) == "table" then
      for k, v in pairs(extra_data) do
        data[k] = v
      end
    end
    return {
      verdict = "not_vulnerable",
      data = data,
    }
  end

  local findings = {}
  for _, r in ipairs(matched) do
    local entry = by_id[r.id]
    local cve = entry.cve
    local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "unknown"
    local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or "prerequisites_unverified"
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed %s release %s (%s) matching affected-release review range (%s) for %s; backport status, optional components, and exploitability were not verified.",
        product_label, canonical, provenance, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = product_label,
        observed_release = canonical,
        release_provenance = provenance,
        match_outcome = match_outcome,
        match_reason = match_reason,
        exploitation_verified = false,
        backport_risk = false,
      },
    }
  end

  local data = {
    outcome = "review",
    product = product_label,
    observed_release = canonical,
    release_provenance = provenance,
    matched_count = #findings,
    backport_risk = false,
  }
  if type(extra_data) == "table" then
    for k, v in pairs(extra_data) do
      data[k] = v
    end
  end
  return {
    verdict = "unknown",
    data = data,
    findings = findings,
  }
end

local function handle_ats(resp)
  local status_err = validate_http_status(resp.status, "Apache Traffic Server")
  if status_err then
    return status_err
  end

  local server_vals = header_values(resp.headers, "server")
  if type(server_vals) ~= "table" or #server_vals == 0 or type(server_vals[1]) ~= "string" then
    return unknown_result("inconclusive", "missing_server_header", { product = "Apache Traffic Server" })
  end
  local raw_server = trim(server_vals[1])
  if raw_server == "" or #raw_server > 128 then
    return unknown_result("inconclusive", "invalid_server_header", { product = "Apache Traffic Server" })
  end
  for i = 2, #server_vals do
    if type(server_vals[i]) ~= "string" or trim(server_vals[i]) ~= raw_server then
      return unknown_result("inconclusive", "conflicting_server_headers", { product = "Apache Traffic Server" })
    end
  end

  local header_product = nil
  local remainder = nil
  if raw_server:sub(1, 4) == "ATS/" then
    header_product = "ATS"
    remainder = raw_server:sub(5)
  elseif raw_server:sub(1, 20) == "ApacheTrafficServer/" then
    header_product = "ApacheTrafficServer"
    remainder = raw_server:sub(21)
  else
    return unknown_result("inconclusive", "non_ats_server_banner", { product = "Apache Traffic Server" })
  end

  local lower_rem = remainder:lower()
  if contains_any_token(lower_rem, DOWNSTREAM_TOKENS) then
    return unknown_result("inconclusive", "backport_risk", {
      product = "Apache Traffic Server",
      backport_risk = true,
    })
  end
  if contains_any_token(lower_rem, PRERELEASE_TOKENS)
    or find_plain(remainder, "-", 1)
    or find_plain(remainder, "+", 1) then
    return unknown_result("inconclusive", "prerelease_version", { product = "Apache Traffic Server" })
  end

  local strict_parts = parse_strict_ats_version(remainder)
  if not strict_parts then
    return unknown_result("inconclusive", "non_upstream_or_malformed_version", { product = "Apache Traffic Server" })
  end

  local via_err = inspect_ats_via_and_headers(resp.headers, remainder)
  if via_err then
    if via_err == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", {
        product = "Apache Traffic Server",
        backport_risk = true,
      })
    end
    return unknown_result("inconclusive", via_err, { product = "Apache Traffic Server" })
  end

  return evaluate_rules(
    remainder,
    strict_parts,
    "Apache Traffic Server",
    "http_server_banner",
    { header_product = header_product },
    ATS_BY_ID,
    ATS_RULES
  )
end

local function handle_squid(resp, header_name)
  local status_err = validate_http_status(resp.status, "Squid")
  if status_err then
    return status_err
  end

  local header_lower = header_name:lower()
  local vals = header_values(resp.headers, header_lower)
  if type(vals) ~= "table" or #vals == 0 then
    return unknown_result("inconclusive", "missing_attested_release_header", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
    })
  end
  if #vals > 1 then
    return unknown_result("inconclusive", "duplicate_attested_release_header", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
    })
  end
  if type(vals[1]) ~= "string" then
    return unknown_result("inconclusive", "invalid_attested_release_header", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
    })
  end

  local raw_val = trim(vals[1])
  if raw_val == "" or #raw_val > 64 then
    return unknown_result("inconclusive", "invalid_attested_release_header", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
    })
  end
  if raw_val:sub(1, 6) ~= "Squid/" then
    return unknown_result("inconclusive", "non_squid_attested_release_header", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
    })
  end

  local remainder = raw_val:sub(7)
  local lower_rem = remainder:lower()
  if contains_any_token(lower_rem, DOWNSTREAM_TOKENS) then
    return unknown_result("inconclusive", "backport_risk", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
      backport_risk = true,
    })
  end
  if contains_any_token(lower_rem, PRERELEASE_TOKENS)
    or find_plain(remainder, "-", 1)
    or find_plain(remainder, "+", 1) then
    return unknown_result("inconclusive", "prerelease_version", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
    })
  end

  local raw_ver = raw_val:match("^Squid/(%d+%.%d+[%.%d]*)$")
  if not raw_ver then
    return unknown_result("inconclusive", "non_upstream_or_malformed_version", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
    })
  end

  local strict_parts = parse_strict_squid_version(raw_ver)
  if not strict_parts then
    return unknown_result("inconclusive", "non_upstream_or_malformed_version", {
      product = "Squid",
      release_provenance = "operator_attested",
      attested_header = header_lower,
    })
  end

  return evaluate_rules(
    raw_ver,
    strict_parts,
    "Squid",
    "operator_attested",
    { attested_header = header_lower },
    SQUID_BY_ID,
    SQUID_RULES
  )
end

local function action(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return { verdict = "unknown" }
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return { verdict = "unknown" }
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string" or target.ip == ""
    or type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or target.ip ~= args.endpoint_ip
    or not is_valid_port(args.endpoint_port)
    or target.port ~= args.endpoint_port then
    return { verdict = "unknown" }
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return { verdict = "unknown" }
  end
  if type(args.product) ~= "string" or not ALLOWED_PRODUCTS[args.product] then
    return unknown_result("inconclusive", "invalid_product")
  end

  local req_path = "/"
  if args.path ~= nil then
    if not valid_path(args.path) then
      return unknown_result("inconclusive", "invalid_path")
    end
    req_path = args.path
  end

  if args.attest_proxy_release_header ~= nil and type(args.attest_proxy_release_header) ~= "boolean" then
    return unknown_result("inconclusive", "invalid_attest_proxy_release_header")
  end
  if args.proxy_release_header ~= nil then
    if not valid_proxy_release_header(args.proxy_release_header) then
      return unknown_result("inconclusive", "invalid_proxy_release_header")
    end
  end

  if not release_ok
    or type(release) ~= "table"
    or type(release.parse) ~= "function"
    or type(release.match_rules) ~= "function" then
    return unknown_result("unavailable", "release_module_unavailable")
  end

  if args.product == "squid" then
    if args.attest_proxy_release_header ~= true or type(args.proxy_release_header) ~= "string" or args.proxy_release_header == "" then
      return {
        verdict = "unknown",
        data = {
          outcome = "evidence_limited",
          reason = "missing_operator_header_attestation",
          product = "Squid",
        },
      }
    end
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

  if args.product == "ats" then
    return handle_ats(resp)
  end
  return handle_squid(resp, args.proxy_release_header)
end

return { api_version = 1, action = action }
