-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp","tcp"]}}

local release_ok, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  endpoint_protocol = true,
}

local ALLOWED_PROTOCOLS = {
  udp = true,
  tcp = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local NON_BIND_TOKENS = {
  "dnsmasq",
  "unbound",
  "powerdns",
  "pdns",
  "knot",
  "nsd",
  "coredns",
  "maradns",
  "yadifa",
  "djbdns",
  "tinydns",
  "microsoft",
  "infoblox",
  "technitium",
  "adguard",
  "pihole",
  "pi-hole",
  "cloudflare",
  "akamai",
  "route53",
  "nominum",
  "poweradmin",
}

local MASKED_TOKENS = {
  "not disclosed",
  "undisclosed",
  "hidden",
  "secured",
  "none",
  "unknown",
  "private",
  "redacted",
  "n/a",
  "classified",
  "refused",
  "disabled",
  "masked",
  "go away",
  "no version",
  "not available",
  "secret",
  "custom",
  "generic",
  "null",
  "nil",
}

local DOWNSTREAM_TOKENS = {
  "ubuntu",
  "debian",
  "redhat",
  "red hat",
  "el7",
  "el8",
  "el9",
  "el10",
  "+deb",
  "~deb",
  "~bpo",
  "amzn",
  "alpine",
  "freebsd",
  "netbsd",
  "openbsd",
  "suse",
  "opensuse",
  "sles",
  "centos",
  "fedora",
  "rocky",
  "alma",
  "gentoo",
  "oracle",
  "backport",
  "+dfsg",
  "-dfsg",
  ".dfsg",
  "pkgsrc",
  "homebrew",
  "macports",
  "raspbian",
  "kali",
  "nixos",
  "solaris",
  "aix",
  "tru64",
}

local PRERELEASE_TOKENS = {
  "-rc",
  ".rc",
  "alpha",
  "beta",
  "snapshot",
  "dev",
  "pre",
}

-- Audited 62 ISC BIND 9 catalog advisories (sorted by catalog rank).
-- Standard releases (X.Y.Z, X.Y.Z-P#, X.Y.Z-W#) are encoded as X.Y.Z[.P]
-- under the "standard" track; Supported Preview Edition releases (X.Y.Z-S#)
-- are encoded as X.Y.Z.S under the separate "supported_preview" track so
-- subscription-only advisories and patch levels never cross-match.
local CATALOG_ADVISORIES = {
  {
    rank = 214,
    cve = "CVE-2026-5950",
    title = "ISC BIND release review: Unbounded resend loop in BIND 9 resolver (CVE-2026-5950)",
    threshold = ">= 9.18.36 and < 9.18.49 OR >= 9.20.8 and < 9.20.23 OR >= 9.21.7 and < 9.21.21",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-5950", "https://kb.isc.org/docs/cve-2026-5950" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.18.36", max = "9.18.49", max_exclusive = true }, { min = "9.20.8", max = "9.20.23", max_exclusive = true }, { min = "9.21.7", max = "9.21.21", max_exclusive = true } },
    supported_preview = nil,
  },
  {
    rank = 247,
    cve = "CVE-2026-1519",
    title = "ISC BIND release review: Excessive NSEC3 iterations cause high CPU load during insecure delegation validation (CVE-2026-1519)",
    threshold = ">= 9.11.0 and <= 9.16.50 OR >= 9.18.0 and < 9.18.47 OR >= 9.20.0 and < 9.20.21 OR >= 9.21.0 and < 9.21.20",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-1519", "https://kb.isc.org/docs/cve-2026-1519" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.18.0", max = "9.18.47", max_exclusive = true },
      { min = "9.20.0", max = "9.20.21", max_exclusive = true },
      { min = "9.21.0", max = "9.21.20", max_exclusive = true },
      { min = "9.11.0", max = "9.16.50" },
    },
    supported_preview = nil,
  },
  {
    rank = 252,
    cve = "CVE-2026-3039",
    title = "ISC BIND release review: BIND 9 server memory exhaustion during GSS-API TKEY negotiation (CVE-2026-3039)",
    threshold = ">= 9.0.0 and <= 9.16.50 OR >= 9.18.0 and < 9.18.49 OR >= 9.20.0 and < 9.20.23 OR >= 9.21.0 and < 9.21.22",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-3039", "https://kb.isc.org/docs/cve-2026-3039" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.18.0", max = "9.18.49", max_exclusive = true },
      { min = "9.20.0", max = "9.20.23", max_exclusive = true },
      { min = "9.21.0", max = "9.21.22", max_exclusive = true },
      { min = "9.0.0", max = "9.16.50" },
    },
    supported_preview = nil,
  },
  {
    rank = 256,
    cve = "CVE-2026-3104",
    title = "ISC BIND release review: Memory leak in code preparing DNSSEC proofs of non-existence (CVE-2026-3104)",
    threshold = ">= 9.20.0 and < 9.20.21 OR >= 9.21.0 and < 9.21.20",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-3104", "https://kb.isc.org/docs/cve-2026-3104" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.20.0", max = "9.20.21", max_exclusive = true }, { min = "9.21.0", max = "9.21.20", max_exclusive = true } },
    supported_preview = nil,
  },
  {
    rank = 260,
    cve = "CVE-2026-3592",
    title = "ISC BIND release review: Amplification vulnerabilities via self-pointed glue records (CVE-2026-3592)",
    threshold = ">= 9.11.0 and <= 9.16.50 OR >= 9.18.0 and < 9.18.49 OR >= 9.20.0 and < 9.20.23 OR >= 9.21.0 and < 9.21.22",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-3592", "https://kb.isc.org/docs/cve-2026-3592" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.18.0", max = "9.18.49", max_exclusive = true },
      { min = "9.20.0", max = "9.20.23", max_exclusive = true },
      { min = "9.21.0", max = "9.21.22", max_exclusive = true },
      { min = "9.11.0", max = "9.16.50" },
    },
    supported_preview = nil,
  },
  {
    rank = 265,
    cve = "CVE-2026-3593",
    title = "ISC BIND release review: Heap use-after-free vulnerability in BIND 9 DNS-over-HTTPS implementation (CVE-2026-3593)",
    threshold = ">= 9.20.0 and < 9.20.23 OR >= 9.21.0 and < 9.21.22",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-3593", "https://kb.isc.org/docs/cve-2026-3593" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.20.0", max = "9.20.23", max_exclusive = true }, { min = "9.21.0", max = "9.21.22", max_exclusive = true } },
    supported_preview = nil,
  },
  {
    rank = 272,
    cve = "CVE-2026-5946",
    title = "ISC BIND release review: Invalid handling of CLASS != IN (CVE-2026-5946)",
    threshold = ">= 9.11.0 and <= 9.16.50 OR >= 9.18.0 and < 9.18.49 OR >= 9.20.0 and < 9.20.23 OR >= 9.21.0 and < 9.21.22",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-5946", "https://kb.isc.org/docs/cve-2026-5946" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.18.0", max = "9.18.49", max_exclusive = true },
      { min = "9.20.0", max = "9.20.23", max_exclusive = true },
      { min = "9.21.0", max = "9.21.22", max_exclusive = true },
      { min = "9.11.0", max = "9.16.50" },
    },
    supported_preview = nil,
  },
  {
    rank = 278,
    cve = "CVE-2026-5947",
    title = "ISC BIND release review: SIG(0) validation during query flood may lead to undefined behavior (CVE-2026-5947)",
    threshold = ">= 9.20.0 and < 9.20.23 OR >= 9.21.0 and < 9.21.22",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-5947", "https://kb.isc.org/docs/cve-2026-5947" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.20.0", max = "9.20.23", max_exclusive = true }, { min = "9.21.0", max = "9.21.22", max_exclusive = true } },
    supported_preview = nil,
  },
  {
    rank = 293,
    cve = "CVE-2023-4408",
    title = "ISC BIND release review: Parsing large DNS messages may cause excessive CPU load (CVE-2023-4408)",
    threshold = "exactly 9.16.11 s1 OR exactly 9.16.12 s1 OR exactly 9.16.13 s1 OR exactly 9.16.14 s1 OR exactly 9.16.21 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-4408", "https://kb.isc.org/docs/cve-2023-4408" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.0.0", max = "9.16.45" }, { min = "9.18.0", max = "9.18.21" }, { min = "9.19.0", max = "9.19.19" } },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.12.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
      { exact = "9.16.43.1" },
      { exact = "9.18.0.1" },
      { exact = "9.18.11.1" },
      { exact = "9.18.18.1" },
    },
  },
  {
    rank = 301,
    cve = "CVE-2023-5517",
    title = "ISC BIND release review: Querying RFC 1918 reverse zones may cause an assertion failure when \"nxdomain-redirect\" is enabled (CVE-2023-5517)",
    threshold = "exactly 9.16.11 s1 OR exactly 9.16.12 s1 OR exactly 9.16.13 s1 OR exactly 9.16.14 s1 OR exactly 9.16.21 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-5517", "https://kb.isc.org/docs/cve-2023-5517" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.12.0", max = "9.16.45" }, { min = "9.18.0", max = "9.18.21" }, { min = "9.19.0", max = "9.19.19" } },
    supported_preview = {
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.12.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
      { exact = "9.16.43.1" },
      { exact = "9.16.45.1" },
      { exact = "9.18.11.1" },
      { exact = "9.18.18.1" },
      { exact = "9.18.21.1" },
    },
  },
  {
    rank = 307,
    cve = "CVE-2023-5679",
    title = "ISC BIND release review: Enabling both DNS64 and serve-stale may cause an assertion failure during recursive resolution (CVE-2023-5679)",
    threshold = "exactly 9.16.12 s1 OR exactly 9.16.13 s1 OR exactly 9.16.14 s1 OR exactly 9.16.21 s1 OR exactly 9.16.32 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-5679", "https://kb.isc.org/docs/cve-2023-5679" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.16.12", max = "9.16.45" }, { min = "9.18.0", max = "9.18.21" }, { min = "9.19.0", max = "9.19.19" } },
    supported_preview = {
      { exact = "9.16.12.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
      { exact = "9.16.43.1" },
      { exact = "9.16.45.1" },
      { exact = "9.18.11.1" },
      { exact = "9.18.18.1" },
      { exact = "9.18.21.1" },
    },
  },
  {
    rank = 314,
    cve = "CVE-2023-5680",
    title = "ISC BIND release review: Cleaning an ECS-enabled cache may cause excessive CPU load (CVE-2023-5680)",
    threshold = "exactly 9.11.12 s1 OR exactly 9.11.21 s1 OR exactly 9.11.27 s1 OR exactly 9.11.29 s1 OR exactly 9.11.3 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-5680", "https://kb.isc.org/docs/cve-2023-5680" },
    has_unverified_prerequisites = true,
    standard = nil,
    supported_preview = {
      { exact = "9.11.3.1" },
      { exact = "9.11.3.4" },
      { exact = "9.11.4.1" },
      { exact = "9.11.5.3" },
      { min = "9.11.5.5", max = "9.11.5.6" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.12.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.11.29.1" },
      { exact = "9.11.35.1" },
      { exact = "9.11.37.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.12.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
      { exact = "9.16.43.1" },
      { exact = "9.18.11.1" },
      { exact = "9.18.18.1" },
      { exact = "9.18.21.1" },
    },
  },
  {
    rank = 321,
    cve = "CVE-2023-6516",
    title = "ISC BIND release review: Specific recursive query patterns may lead to an out-of-memory condition (CVE-2023-6516)",
    threshold = "exactly 9.16.11 s1 OR exactly 9.16.12 s1 OR exactly 9.16.13 s1 OR exactly 9.16.14 s1 OR exactly 9.16.21 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-6516", "https://kb.isc.org/docs/cve-2023-6516" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.16.0", max = "9.16.45" } },
    supported_preview = {
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.12.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
      { exact = "9.16.43.1" },
      { exact = "9.16.45.1" },
    },
  },
  {
    rank = 331,
    cve = "CVE-2020-8616",
    title = "ISC BIND release review: BIND does not sufficiently limit the number of fetches performed when processing referrals (CVE-2020-8616)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.7 s1 OR exactly 9.11.3 s1 OR exactly 9.11.5 s3 OR exactly 9.11.5 s5 OR exactly 9.11...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-8616", "https://kb.isc.org/docs/cve-2020-8616" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.0.0", max = "9.11.18" },
      { min = "9.12.0", max = "9.12.4.2" },
      { min = "9.13.0", max = "9.13.7" },
      { min = "9.14.0", max = "9.14.11" },
      { min = "9.15.0", max = "9.15.6" },
      { min = "9.16.0", max = "9.16.2" },
      { min = "9.17.0", max = "9.17.1" },
    },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.7.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.5.3" },
      { exact = "9.11.5.5" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
    },
  },
  {
    rank = 338,
    cve = "CVE-2020-8617",
    title = "ISC BIND release review: A logic error in code which checks TSIG validity can be used to trigger an assertion failure in tsig.c (CVE-2020-8617)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.7 s1 OR exactly 9.11.3 s1 OR exactly 9.11.5 s3 OR exactly 9.11.5 s5 OR exactly 9.11...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-8617", "https://kb.isc.org/docs/cve-2020-8617" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.0.0", max = "9.11.18" },
      { min = "9.12.0", max = "9.12.4.2" },
      { min = "9.13.0", max = "9.13.7" },
      { min = "9.14.0", max = "9.14.11" },
      { min = "9.15.0", max = "9.15.6" },
      { min = "9.16.0", max = "9.16.2" },
      { min = "9.17.0", max = "9.17.1" },
    },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.7.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.5.3" },
      { exact = "9.11.5.5" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
    },
  },
  {
    rank = 348,
    cve = "CVE-2022-3094",
    title = "ISC BIND release review: An UPDATE message flood may cause named to exhaust all available memory (CVE-2022-3094)",
    threshold = "exactly 9.16.11 s1 OR exactly 9.16.13 s1 OR exactly 9.16.14 s1 OR exactly 9.16.21 s1 OR exactly 9.16.32 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-3094", "https://kb.isc.org/docs/cve-2022-3094" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.16.0", max = "9.16.37", max_exclusive = true }, { min = "9.18.0", max = "9.18.11", max_exclusive = true }, { min = "9.19.0", max = "9.19.9", max_exclusive = true } },
    supported_preview = {
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
    },
  },
  {
    rank = 356,
    cve = "CVE-2022-3488",
    title = "ISC BIND release review: named may terminate unexpectedly when processing ECS options in repeated responses to iterative queries (CVE-2022-3488)",
    threshold = "exactly 9.11.37 s1 OR exactly 9.11.4 s1 OR exactly 9.16.36 s1 OR exactly 9.16.8 s1",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-3488", "https://kb.isc.org/docs/cve-2022-3488" },
    has_unverified_prerequisites = true,
    standard = nil,
    supported_preview = {
      { exact = "9.11.4.1" },
      { exact = "9.11.37.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.36.1" },
    },
  },
  {
    rank = 365,
    cve = "CVE-2022-3736",
    title = "ISC BIND release review: named configured to answer from stale cache may terminate unexpectedly while processing RRSIG queries (CVE-2022-3736)",
    threshold = "exactly 9.16.11 s1 OR exactly 9.16.13 s1 OR exactly 9.16.14 s1 OR exactly 9.16.21 s1 OR exactly 9.16.32 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-3736", "https://kb.isc.org/docs/cve-2022-3736" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.16.12", max = "9.16.37", max_exclusive = true }, { min = "9.18.0", max = "9.18.11", max_exclusive = true }, { min = "9.19.0", max = "9.19.9", max_exclusive = true } },
    supported_preview = {
      { exact = "9.16.11.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
    },
  },
  {
    rank = 374,
    cve = "CVE-2022-3924",
    title = "ISC BIND release review: named configured to answer from stale cache may terminate unexpectedly at recursive-clients soft quota (CVE-2022-3924)",
    threshold = "exactly 9.16.12 s1 OR exactly 9.16.13 s1 OR exactly 9.16.14 s1 OR exactly 9.16.21 s1 OR exactly 9.16.32 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-3924", "https://kb.isc.org/docs/cve-2022-3924" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.16.12", max = "9.16.37", max_exclusive = true }, { min = "9.18.0", max = "9.18.11", max_exclusive = true }, { min = "9.19.0", max = "9.19.9", max_exclusive = true } },
    supported_preview = {
      { exact = "9.16.12.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
    },
  },
  {
    rank = 384,
    cve = "CVE-2023-2828",
    title = "ISC BIND release review: named's configured cache size limit can be significantly exceeded (CVE-2023-2828)",
    threshold = ">= 9.11.0 and <= 9.16.41 OR >= 9.11.3 and <= 9.16.41 OR >= 9.18.0 and <= 9.18.15 OR >= 9.18.11 and <= 9.18.15 OR >= 9...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-2828", "https://kb.isc.org/docs/cve-2023-2828" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.11.0", max = "9.16.41" }, { min = "9.18.0", max = "9.18.15" }, { min = "9.19.0", max = "9.19.13" } },
    supported_preview = { { min = "9.11.3.1", max = "9.16.41.9999" }, { min = "9.18.11.1", max = "9.18.15.9999" } },
  },
  {
    rank = 392,
    cve = "CVE-2023-2829",
    title = "ISC BIND release review: Malformed NSEC records can cause named to terminate unexpectedly when synth-from-dnssec is enabled (CVE-2023-2829)",
    threshold = ">= 9.16.8 and <= 9.16.41 OR >= 9.18.11 and <= 9.18.15",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-2829", "https://kb.isc.org/docs/cve-2023-2829" },
    has_unverified_prerequisites = true,
    standard = nil,
    supported_preview = { { min = "9.16.8.1", max = "9.16.41.9999" }, { min = "9.18.11.1", max = "9.18.15.9999" } },
  },
  {
    rank = 400,
    cve = "CVE-2023-2911",
    title = "ISC BIND release review: Exceeding the recursive-clients quota may cause named to terminate unexpectedly when stale-answer-client-ti... (CVE-2023-2911)",
    threshold = ">= 9.16.33 and <= 9.16.41 OR >= 9.18.11 and <= 9.18.15 OR >= 9.18.7 and <= 9.18.15",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-2911", "https://kb.isc.org/docs/cve-2023-2911" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.16.33", max = "9.16.41" }, { min = "9.18.7", max = "9.18.15" } },
    supported_preview = { { min = "9.16.33.1", max = "9.16.41.9999" }, { min = "9.18.11.1", max = "9.18.15.9999" } },
  },
  {
    rank = 410,
    cve = "CVE-2023-3341",
    title = "ISC BIND release review: A stack exhaustion flaw in control channel code may cause named to terminate unexpectedly (CVE-2023-3341)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.7 s1 OR exactly 9.11.12 s1 OR exactly 9.11.21 s1 OR exactly 9.11.27 s1 OR exactly 9...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-3341", "https://kb.isc.org/docs/cve-2023-3341" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.2.0", max = "9.16.44", max_exclusive = true }, { min = "9.18.0", max = "9.18.19", max_exclusive = true }, { min = "9.19.0", max = "9.19.17", max_exclusive = true } },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.9.12.1" },
      { exact = "9.9.13.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.7.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.3.4" },
      { exact = "9.11.4.1" },
      { exact = "9.11.5.3" },
      { min = "9.11.5.5", max = "9.11.5.6" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.12.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.11.29.1" },
      { exact = "9.11.35.1" },
      { exact = "9.11.37.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.12.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.14.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
      { exact = "9.16.36.1" },
      { exact = "9.16.43.1" },
      { exact = "9.18.0.1" },
      { exact = "9.18.18.1" },
    },
  },
  {
    rank = 426,
    cve = "CVE-2023-4236",
    title = "ISC BIND release review: named may terminate unexpectedly under high DNS-over-TLS query load (CVE-2023-4236)",
    threshold = "exactly 9.18.11 s1 OR exactly 9.18.18 s1 OR >= 9.18.0 and < 9.18.18",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-4236", "https://kb.isc.org/docs/cve-2023-4236" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.18.0", max = "9.18.18", max_exclusive = true } },
    supported_preview = { { exact = "9.18.11.1" }, { exact = "9.18.18.1" } },
  },
  {
    rank = 444,
    cve = "CVE-2019-6471",
    title = "ISC BIND release review: A race condition when discarding malformed packets can cause BIND to exit with an assertion failure (CVE-2019-6471)",
    threshold = "exactly 9.11.3 s1 OR exactly 9.11.7 s1 OR exactly 9.12.4 OR exactly 9.12.4 p1 OR >= 9.11.0 and <= 9.11.7 OR >= 9.12.0...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6471", "https://www.cve.org/CVERecord?id=CVE-2019-6471" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.11.0", max = "9.11.7" },
      { min = "9.12.0", max = "9.12.4.1" },
      { min = "9.13.0", max = "9.13.7" },
      { min = "9.14.0", max = "9.14.2" },
      { min = "9.15.0", max = "9.15.5" },
    },
    supported_preview = { { exact = "9.11.3.1" }, { exact = "9.11.7.1" } },
  },
  {
    rank = 463,
    cve = "CVE-2022-0396",
    title = "ISC BIND release review: DoS from specifically crafted TCP packets (CVE-2022-0396)",
    threshold = ">= 9.16.11 and < 9.16.27 OR >= 9.17.0 and <= 9.18.0",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-0396", "https://kb.isc.org/v1/docs/cve-2022-0396" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.17.0", max = "9.18.0" }, { min = "9.16.11", max = "9.16.27", max_exclusive = true } },
    supported_preview = { { min = "9.16.11.1", max = "9.16.27", max_exclusive = true } },
  },
  {
    rank = 473,
    cve = "CVE-2022-0667",
    title = "ISC BIND release review: Assertion failure on delayed DS lookup (CVE-2022-0667)",
    threshold = "exactly 9.18.0",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-0667", "https://kb.isc.org/v1/docs/cve-2022-0667" },
    has_unverified_prerequisites = true,
    standard = { { exact = "9.18.0" } },
    supported_preview = nil,
  },
  {
    rank = 485,
    cve = "CVE-2022-1183",
    title = "ISC BIND release review: Destroying a TLS session early causes assertion failure (CVE-2022-1183)",
    threshold = "exactly 9.19.0 OR >= 9.18.0 and <= 9.18.2",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-1183", "https://kb.isc.org/docs/cve-2022-1183" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.18.0", max = "9.18.2" }, { exact = "9.19.0" } },
    supported_preview = nil,
  },
  {
    rank = 496,
    cve = "CVE-2022-2795",
    title = "ISC BIND release review: Processing large delegations may severely degrade resolver performance (CVE-2022-2795)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.7 s1 OR exactly 9.11.12 s1 OR exactly 9.11.14-s1 OR exactly 9.11.19-s1 OR exactly 9...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-2795", "https://kb.isc.org/docs/cve-2022-2795" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.0.0", max = "9.16.33", max_exclusive = true }, { min = "9.18.0", max = "9.18.7", max_exclusive = true }, { min = "9.19.0", max = "9.19.5", max_exclusive = true } },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.9.12.1" },
      { exact = "9.9.13.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.7.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.5.3" },
      { min = "9.11.5.5", max = "9.11.5.6" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.12.1" },
      { exact = "9.11.14.1" },
      { exact = "9.11.19.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.11.29.1" },
      { exact = "9.11.35.1" },
      { exact = "9.11.37.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
    },
  },
  {
    rank = 508,
    cve = "CVE-2022-2906",
    title = "ISC BIND release review: Memory leaks in code handling Diffie-Hellman key exchange via TKEY RRs (OpenSSL 3.0.0+ only) (CVE-2022-2906)",
    threshold = ">= 9.18.0 and < 9.18.7 OR >= 9.19.0 and < 9.19.5",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-2906", "https://kb.isc.org/docs/cve-2022-2906" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.18.0", max = "9.18.7", max_exclusive = true }, { min = "9.19.0", max = "9.19.5", max_exclusive = true } },
    supported_preview = nil,
  },
  {
    rank = 521,
    cve = "CVE-2022-3080",
    title = "ISC BIND release review: BIND 9 resolvers configured to answer from stale cache with zero stale-answer-client-timeout may terminate... (CVE-2022-3080)",
    threshold = "exactly 9.16.14 s1 OR exactly 9.16.21 s1 OR exactly 9.16.32 s1 OR >= 9.16.14 and < 9.16.33 OR >= 9.18.0 and < 9.18.7...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-3080", "https://kb.isc.org/docs/cve-2022-3080" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.16.14", max = "9.16.33", max_exclusive = true }, { min = "9.18.0", max = "9.18.7", max_exclusive = true }, { min = "9.19.0", max = "9.19.5", max_exclusive = true } },
    supported_preview = { { exact = "9.16.14.1" }, { exact = "9.16.21.1" }, { exact = "9.16.32.1" } },
  },
  {
    rank = 535,
    cve = "CVE-2022-38177",
    title = "ISC BIND release review: Memory leak in ECDSA DNSSEC verification code (CVE-2022-38177)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.7 s1 OR exactly 9.11.12 s1 OR exactly 9.11.14-s1 OR exactly 9.11.19-s1 OR exactly 9...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-38177", "https://www.cve.org/CVERecord?id=CVE-2022-38177" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.8.4", max = "9.16.32" } },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.9.12.1" },
      { exact = "9.9.13.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.7.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.5.3" },
      { min = "9.11.5.5", max = "9.11.5.6" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.12.1" },
      { exact = "9.11.14.1" },
      { exact = "9.11.19.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.11.29.1" },
      { exact = "9.11.35.1" },
      { exact = "9.11.37.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
    },
  },
  {
    rank = 550,
    cve = "CVE-2022-38178",
    title = "ISC BIND release review: Memory leaks in EdDSA DNSSEC verification code (CVE-2022-38178)",
    threshold = "exactly 9.11.12 s1 OR exactly 9.11.14-s1 OR exactly 9.11.19-s1 OR exactly 9.11.21 s1 OR exactly 9.11.27 s1 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-38178", "https://www.cve.org/CVERecord?id=CVE-2022-38178" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.10.7", max = "9.10.8" }, { min = "9.11.3", max = "9.16.32" }, { min = "9.9.12", max = "9.9.13" } },
    supported_preview = {
      { exact = "9.11.3.1" },
      { exact = "9.11.3.4" },
      { exact = "9.11.5.3" },
      { min = "9.11.5.5", max = "9.11.5.6" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.12.1" },
      { exact = "9.11.14.1" },
      { exact = "9.11.19.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.11.29.1" },
      { exact = "9.11.35.1" },
      { exact = "9.11.37.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.21.1" },
      { exact = "9.16.32.1" },
    },
  },
  {
    rank = 576,
    cve = "CVE-2020-8625",
    title = "ISC BIND release review: A vulnerability in BIND's GSSAPI security policy negotiation can be targeted by a buffer overflow attack (CVE-2020-8625)",
    threshold = "exactly 9.11.21 s1 OR exactly 9.11.27 s1 OR exactly 9.11.3 s1 OR exactly 9.11.5 s3 OR exactly 9.11.5 s5 OR exactly 9....",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-8625", "https://kb.isc.org/v1/docs/cve-2020-8625" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.5.0", max = "9.11.27" },
      { min = "9.12.0", max = "9.16.11" },
      { exact = "9.17.0" },
      { exact = "9.17.1" },
    },
    supported_preview = {
      { exact = "9.11.3.1" },
      { exact = "9.11.5.3" },
      { exact = "9.11.5.5" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
    },
  },
  {
    rank = 591,
    cve = "CVE-2021-25215",
    title = "ISC BIND release review: An assertion check can fail while answering queries for DNAME records that require the DNAME to be processe... (CVE-2021-25215)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.7 s1 OR exactly 9.11.12 s1 OR exactly 9.11.21 s1 OR exactly 9.11.27 s1 OR exactly 9...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-25215", "https://kb.isc.org/v1/docs/cve-2021-25215" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.0.0", max = "9.11.31", max_exclusive = true }, { min = "9.12.0", max = "9.16.15", max_exclusive = true }, { min = "9.17.0", max = "9.17.12", max_exclusive = true } },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.9.12.1" },
      { exact = "9.9.13.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.7.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.5.3" },
      { min = "9.11.5.5", max = "9.11.5.6" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.12.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.11.29.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.13.1" },
    },
  },
  {
    rank = 610,
    cve = "CVE-2021-25216",
    title = "ISC BIND release review: A second vulnerability in BIND's GSSAPI security policy negotiation can be targeted by a buffer overflow at... (CVE-2021-25216)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.7 s1 OR exactly 9.11.12 s1 OR exactly 9.11.21 s1 OR exactly 9.11.27 s1 OR exactly 9...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-25216", "https://www.cve.org/CVERecord?id=CVE-2021-25216" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.0.0", max = "9.11.31", max_exclusive = true }, { min = "9.12.0", max = "9.16.15", max_exclusive = true }, { min = "9.17.0", max = "9.17.12", max_exclusive = true } },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.9.12.1" },
      { exact = "9.9.13.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.7.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.5.3" },
      { min = "9.11.5.5", max = "9.11.5.6" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.12.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.11.29.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.13.1" },
    },
  },
  {
    rank = 626,
    cve = "CVE-2021-25218",
    title = "ISC BIND release review: A too-strict assertion check could be triggered when responses in BIND 9.16.19 and 9.17.16 require UDP frag... (CVE-2021-25218)",
    threshold = "exactly 9.16.19 OR exactly 9.17.16 OR exactly 9.17.16 s1",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-25218", "https://kb.isc.org/v1/docs/cve-2021-25218" },
    has_unverified_prerequisites = true,
    standard = { { exact = "9.16.19" }, { exact = "9.17.16" } },
    supported_preview = { { exact = "9.17.16.1" } },
  },
  {
    rank = 645,
    cve = "CVE-2021-25219",
    title = "ISC BIND release review: Lame cache can be abused to severely degrade resolver performance (CVE-2021-25219)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.7 s1 OR exactly 9.11.12 s1 OR exactly 9.11.21 s1 OR exactly 9.11.27 s1 OR exactly 9...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-25219", "https://kb.isc.org/v1/docs/cve-2021-25219" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.3.0", max = "9.11.36", max_exclusive = true }, { min = "9.12.0", max = "9.16.22", max_exclusive = true }, { min = "9.17.0", max = "9.17.19", max_exclusive = true } },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.9.12.1" },
      { exact = "9.9.13.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.7.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.5.3" },
      { min = "9.11.5.5", max = "9.11.5.6" },
      { exact = "9.11.6.1" },
      { exact = "9.11.7.1" },
      { exact = "9.11.8.1" },
      { exact = "9.11.12.1" },
      { exact = "9.11.21.1" },
      { exact = "9.11.27.1" },
      { exact = "9.11.29.1" },
      { exact = "9.11.35.1" },
      { exact = "9.16.8.1" },
      { exact = "9.16.11.1" },
      { exact = "9.16.13.1" },
      { exact = "9.16.21.1" },
    },
  },
  {
    rank = 668,
    cve = "CVE-2023-50387",
    title = "ISC BIND release review: denial of service in DNSSEC (CVE-2023-50387) (CVE-2023-50387)",
    threshold = ">= 9.0.0 and <= 9.16.46 OR >= 9.18.0 and <= 9.18.22 OR >= 9.19.0 and <= 9.19.20",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-50387", "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-50387" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.0.0", max = "9.16.46" }, { min = "9.18.0", max = "9.18.22" }, { min = "9.19.0", max = "9.19.20" } },
    supported_preview = nil,
  },
  {
    rank = 680,
    cve = "CVE-2023-50868",
    title = "ISC BIND release review: denial of service in DNSSEC (CVE-2023-50868) (CVE-2023-50868)",
    threshold = ">= 9.0.0 and < 9.16.48 OR >= 9.18.0 and < 9.18.24 OR >= 9.18.11 and < 9.18.24 OR >= 9.19.0 and < 9.19.21 OR >= 9.9.3...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-50868", "https://access.redhat.com/security/cve/CVE-2023-50868" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.0.0", max = "9.16.48", max_exclusive = true }, { min = "9.18.0", max = "9.18.24", max_exclusive = true }, { min = "9.19.0", max = "9.19.21", max_exclusive = true } },
    supported_preview = { { min = "9.9.3.1", max = "9.16.48", max_exclusive = true }, { min = "9.18.11.1", max = "9.18.24", max_exclusive = true } },
  },
  {
    rank = 697,
    cve = "CVE-2020-8620",
    title = "ISC BIND release review: denial of service (CVE-2020-8620) (CVE-2020-8620)",
    threshold = "exactly 9.11.21 s1 OR exactly 9.11.3 s1 OR exactly 9.9.12 s1 OR exactly 9.9.13 s1 OR >= 9.15.6 and <= 9.16.5 OR >= 9....",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-8620", "https://kb.isc.org/docs/cve-2020-8620" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.15.6", max = "9.16.5" }, { min = "9.17.0", max = "9.17.3" } },
    supported_preview = {
      { exact = "9.9.12.1" },
      { exact = "9.9.13.1" },
      { exact = "9.11.3.1" },
      { exact = "9.11.21.1" },
    },
  },
  {
    rank = 714,
    cve = "CVE-2020-8621",
    title = "ISC BIND release review: Attempting QNAME minimization after forwarding can lead to an assertion failure in resolver.c (CVE-2020-8621)",
    threshold = ">= 9.14.0 and <= 9.16.5 OR >= 9.17.0 and <= 9.17.3",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-8621", "https://kb.isc.org/docs/cve-2020-8621" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.14.0", max = "9.16.5" }, { min = "9.17.0", max = "9.17.3" } },
    supported_preview = nil,
  },
  {
    rank = 728,
    cve = "CVE-2020-8623",
    title = "ISC BIND release review: A flaw in native PKCS#11 code can lead to a remotely triggerable assertion failure in pk11.c (CVE-2020-8623)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.11.21 s1 OR >= 9.10.0 and <= 9.11.21 OR >= 9.12.1 and <= 9.16.5 OR >= 9.17.0 and <= 9....",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-8623", "https://kb.isc.org/docs/cve-2020-8623" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.10.0", max = "9.11.21" }, { min = "9.12.1", max = "9.16.5" }, { min = "9.17.0", max = "9.17.3" } },
    supported_preview = { { exact = "9.10.5.1" }, { exact = "9.11.21.1" } },
  },
  {
    rank = 757,
    cve = "CVE-2016-9778",
    title = "ISC BIND release review: An error handling certain queries using the nxdomain-redirect feature could cause a REQUIRE assertion failu... (CVE-2016-9778)",
    threshold = "exactly 9.11.0 OR exactly 9.11.0 p1 OR exactly 9.9.8 s1 OR exactly 9.9.8 s2 OR exactly 9.9.8 s3 OR exactly 9.9.9 s1 O...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-9778", "https://kb.isc.org/article/AA-01442/" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.11.0", max = "9.11.0.1" } },
    supported_preview = { { min = "9.9.8.1", max = "9.9.8.3" }, { exact = "9.9.9.1" }, { exact = "9.9.9.6" } },
  },
  {
    rank = 772,
    cve = "CVE-2017-3135",
    title = "ISC BIND release review: Combination of DNS64 and RPZ Can Lead to Crash (CVE-2017-3135)",
    threshold = "exactly 9.10.0 OR exactly 9.10.4 p1 OR exactly 9.10.4 p2 OR exactly 9.10.4 p3 OR exactly 9.10.4 p4 OR exactly 9.10.4...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-3135", "https://kb.isc.org/docs/aa-01453" },
    has_unverified_prerequisites = true,
    standard = {
      { exact = "9.9.3" },
      { exact = "9.9.8" },
      { exact = "9.9.9.5" },
      { exact = "9.10.0" },
      { min = "9.10.4.1", max = "9.10.4.5" },
      { min = "9.11.0", max = "9.11.0.2" },
    },
    supported_preview = { { exact = "9.9.3.1" }, { exact = "9.9.9.7" } },
  },
  {
    rank = 788,
    cve = "CVE-2017-3136",
    title = "ISC BIND release review: An error handling synthesized records could cause an assertion failure when using DNS64 with \"break-dnssec... (CVE-2017-3136)",
    threshold = "exactly 9.10.4 p1 OR exactly 9.10.4 p2 OR exactly 9.10.4 p3 OR exactly 9.10.4 p4 OR exactly 9.10.4 p5 OR exactly 9.10...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-3136", "https://kb.isc.org/docs/aa-01465" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.10.0", max = "9.10.4.6" },
      { min = "9.8.0", max = "9.8.8" },
      { min = "9.9.0", max = "9.9.9" },
      { min = "9.11.0", max = "9.11.0.3" },
    },
    supported_preview = { { exact = "9.9.3.1" } },
  },
  {
    rank = 803,
    cve = "CVE-2017-3137",
    title = "ISC BIND release review: A response packet can cause a resolver to terminate when processing an answer containing a CNAME or DNAME (CVE-2017-3137)",
    threshold = "exactly 9.10.4 p6 OR exactly 9.10.5 b1 OR exactly 9.10.5 rc1 OR exactly 9.11.0 p3 OR exactly 9.11.1 b1 OR exactly 9.1...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-3137", "https://kb.isc.org/docs/aa-01466" },
    has_unverified_prerequisites = true,
    standard = { { exact = "9.9.9.6" }, { exact = "9.10.4.6" }, { exact = "9.11.0.3" } },
    supported_preview = { { exact = "9.9.9.8" } },
  },
  {
    rank = 816,
    cve = "CVE-2017-3140",
    title = "ISC BIND release review: An error processing RPZ rules can cause named to loop endlessly after handling a query (CVE-2017-3140)",
    threshold = "exactly 9.10.5 OR exactly 9.10.5 s1 OR exactly 9.9.10 OR exactly 9.9.10 s1 OR >= 9.11.0 and <= 9.11.1",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-3140", "https://kb.isc.org/docs/aa-01495" },
    has_unverified_prerequisites = true,
    standard = { { min = "9.11.0", max = "9.11.1" }, { exact = "9.9.10" }, { exact = "9.10.5" } },
    supported_preview = { { exact = "9.9.10.1" }, { exact = "9.10.5.1" } },
  },
  {
    rank = 829,
    cve = "CVE-2017-3142",
    title = "ISC BIND release review: An error in TSIG authentication can permit unauthorized zone transfers (CVE-2017-3142)",
    threshold = "exactly 9.10.5 p1 OR exactly 9.10.5 s1 OR exactly 9.10.5 s2 OR exactly 9.11.1 p1 OR exactly 9.9.0 p1 OR exactly 9.9.1...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-3142", "https://kb.isc.org/docs/aa-01504" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.10.0", max = "9.10.5.1" },
      { min = "9.11.0", max = "9.11.1.1" },
      { min = "9.4.0", max = "9.8.8" },
      { min = "9.9.0", max = "9.9.10" },
    },
    supported_preview = { { exact = "9.9.3.1" }, { exact = "9.9.10.2" }, { min = "9.10.5.1", max = "9.10.5.2" } },
  },
  {
    rank = 841,
    cve = "CVE-2017-3143",
    title = "ISC BIND release review: An error in TSIG authentication can permit unauthorized dynamic updates (CVE-2017-3143)",
    threshold = "exactly 9.10.5 p1 OR exactly 9.10.5 s1 OR exactly 9.10.5 s2 OR exactly 9.11.1 p1 OR exactly 9.9.0 p1 OR exactly 9.9.1...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-3143", "https://kb.isc.org/docs/aa-01503" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.10.0", max = "9.10.5.1" },
      { min = "9.11.0", max = "9.11.1.1" },
      { min = "9.4.0", max = "9.8.8" },
      { min = "9.9.0", max = "9.9.10" },
    },
    supported_preview = { { exact = "9.9.3.1" }, { exact = "9.9.10.2" }, { min = "9.10.5.1", max = "9.10.5.2" } },
  },
  {
    rank = 856,
    cve = "CVE-2017-3145",
    title = "ISC BIND release review: Improper fetch cleanup sequencing in the resolver can cause named to crash (CVE-2017-3145)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.6 s1 OR exactly 9.12.0 alpha1 OR exactly 9.12.0 b1 OR exactly 9.12.0 b2 OR exactly...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-3145", "https://kb.isc.org/docs/aa-01542" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.10.0", max = "9.10.6" },
      { min = "9.11.0", max = "9.11.2" },
      { min = "9.4.0", max = "9.8.8" },
      { min = "9.9.0", max = "9.9.11" },
    },
    supported_preview = {
      { exact = "9.9.3.1" },
      { exact = "9.9.11.1" },
      { exact = "9.10.5.1" },
      { exact = "9.10.6.1" },
    },
  },
  {
    rank = 866,
    cve = "CVE-2018-5734",
    title = "ISC BIND release review: A malformed request can trigger an assertion failure in badcache.c (CVE-2018-5734)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.10.5 s4 OR exactly 9.10.6 s1 OR exactly 9.10.6 s2",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-5734", "https://kb.isc.org/docs/aa-01562" },
    has_unverified_prerequisites = true,
    standard = nil,
    supported_preview = { { exact = "9.10.5.1" }, { exact = "9.10.5.4" }, { min = "9.10.6.1", max = "9.10.6.2" } },
  },
  {
    rank = 877,
    cve = "CVE-2018-5737",
    title = "ISC BIND release review: BIND 9.12's serve-stale implementation can cause an assertion failure in rbtdb.c or other undesirable behav... (CVE-2018-5737)",
    threshold = "exactly 9.12.0 OR exactly 9.12.1",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-5737", "https://kb.isc.org/docs/aa-01606" },
    has_unverified_prerequisites = true,
    standard = { { exact = "9.12.0" }, { exact = "9.12.1" } },
    supported_preview = nil,
  },
  {
    rank = 887,
    cve = "CVE-2018-5738",
    title = "ISC BIND release review: Some versions of BIND can improperly permit recursive query service to unauthorized clients (CVE-2018-5738)",
    threshold = "exactly 9.10.7 OR exactly 9.10.7 s1 OR exactly 9.11.3 OR exactly 9.11.3 s1 OR exactly 9.11.3 s2 OR exactly 9.12.0 OR...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-5738", "https://kb.isc.org/docs/aa-01616" },
    has_unverified_prerequisites = true,
    standard = {
      { exact = "9.9.12" },
      { exact = "9.10.7" },
      { exact = "9.11.3" },
      { exact = "9.12.0" },
      { min = "9.12.1", max = "9.12.1.2" },
      { exact = "9.13.0" },
    },
    supported_preview = { { exact = "9.9.12.1" }, { exact = "9.10.7.1" }, { min = "9.11.3.1", max = "9.11.3.2" } },
  },
  {
    rank = 898,
    cve = "CVE-2018-5740",
    title = "ISC BIND release review: A flaw in the \"deny-answer-aliases\" feature can cause an assertion failure in named (CVE-2018-5740)",
    threshold = ">= 9.10.0 and < 9.10.8 OR >= 9.11.0 and < 9.11.4 OR >= 9.12.0 and < 9.12.2 OR >= 9.13.0 and < 9.13.2 OR >= 9.7.0 and...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-5740", "https://kb.isc.org/docs/aa-01639" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.10.0", max = "9.10.8", max_exclusive = true },
      { min = "9.11.0", max = "9.11.4", max_exclusive = true },
      { min = "9.12.0", max = "9.12.2", max_exclusive = true },
      { min = "9.13.0", max = "9.13.2", max_exclusive = true },
      { min = "9.7.0", max = "9.8.8", max_exclusive = true },
      { min = "9.9.0", max = "9.9.13", max_exclusive = true },
    },
    supported_preview = nil,
  },
  {
    rank = 910,
    cve = "CVE-2018-5744",
    title = "ISC BIND release review: A specially crafted packet can cause named to leak memory (CVE-2018-5744)",
    threshold = "exactly 9.10.7 s1 OR exactly 9.10.8 OR exactly 9.10.8 p1 OR exactly 9.10.8 rc1 OR exactly 9.10.8 rc2 OR exactly 9.11....",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-5744", "https://kb.isc.org/docs/cve-2018-5744" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.10.7", max = "9.10.8.1" },
      { min = "9.11.3", max = "9.11.5.1" },
      { min = "9.12.0", max = "9.12.3.1" },
      { min = "9.13.0", max = "9.13.6", max_exclusive = true },
    },
    supported_preview = { { exact = "9.10.7.1" }, { exact = "9.11.5.3" } },
  },
  {
    rank = 921,
    cve = "CVE-2019-6465",
    title = "ISC BIND release review: Zone transfer controls for writable DLZ zones were not effective (CVE-2019-6465)",
    threshold = "exactly 9.10.8 OR exactly 9.10.8 p1 OR exactly 9.11.5 OR exactly 9.11.5 p1 OR exactly 9.11.5 p2 OR exactly 9.11.5 s3...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6465", "https://www.cve.org/CVERecord?id=CVE-2019-6465" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.9.0", max = "9.10.8.1" },
      { min = "9.11.0", max = "9.11.5.2" },
      { min = "9.12.0", max = "9.12.3.2" },
      { min = "9.13.0", max = "9.13.6" },
    },
    supported_preview = { { exact = "9.9.3.1" }, { exact = "9.11.5.3" } },
  },
  {
    rank = 929,
    cve = "CVE-2019-6469",
    title = "ISC BIND release review: BIND Supported Preview Edition can exit with an assertion failure if ECS is in use (CVE-2019-6469)",
    threshold = "exactly 9.10.5 s1 OR exactly 9.11.6 s1",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6469", "https://www.cve.org/CVERecord?id=CVE-2019-6469" },
    has_unverified_prerequisites = true,
    standard = nil,
    supported_preview = { { exact = "9.10.5.1" }, { exact = "9.11.6.1" } },
  },
  {
    rank = 946,
    cve = "CVE-2022-0635",
    title = "ISC BIND release review: denial of service (CVE-2022-0635) (CVE-2022-0635)",
    threshold = "exactly 9.18.0",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-0635", "https://kb.isc.org/v1/docs/cve-2022-0635" },
    has_unverified_prerequisites = true,
    standard = { { exact = "9.18.0" } },
    supported_preview = nil,
  },
  {
    rank = 984,
    cve = "CVE-2016-9131",
    title = "ISC BIND release review: denial of service (CVE-2016-9131) (CVE-2016-9131)",
    threshold = "exactly 9.10.4 b2 OR exactly 9.10.4 b3 OR exactly 9.10.4 p2 OR exactly 9.10.4 p3 OR exactly 9.10.4 p4 OR exactly 9.10...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-9131", "https://kb.isc.org/article/AA-01439/74/CVE-2016-9131" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.10.0", max = "9.10.3" },
      { min = "9.0.0", max = "9.9.9.1" },
      { min = "9.9.9.3", max = "9.9.9.4" },
      { min = "9.10.4.2", max = "9.10.4.4" },
      { exact = "9.11.0.1" },
    },
    supported_preview = nil,
  },
  {
    rank = 990,
    cve = "CVE-2016-9147",
    title = "ISC BIND release review: denial of service in DNSSEC (CVE-2016-9147) (CVE-2016-9147)",
    threshold = "exactly 9.10.4 p4 OR exactly 9.11.0 p1 OR exactly 9.9.9 p4 OR exactly 9.9.9 s6",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-9147", "https://kb.isc.org/article/AA-01440/74/CVE-2016-9147" },
    has_unverified_prerequisites = true,
    standard = { { exact = "9.9.9.4" }, { exact = "9.10.4.4" }, { exact = "9.11.0.1" } },
    supported_preview = { { exact = "9.9.9.6" } },
  },
  {
    rank = 996,
    cve = "CVE-2016-9444",
    title = "ISC BIND release review: denial of service (CVE-2016-9444) (CVE-2016-9444)",
    threshold = "exactly 9.0 OR exactly 9.0.0 rc1 OR exactly 9.0.0 rc2 OR exactly 9.0.0 rc3 OR exactly 9.0.0 rc4 OR exactly 9.0.0 rc5...",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-9444", "https://kb.isc.org/article/AA-01441/74/CVE-2016-9444" },
    has_unverified_prerequisites = true,
    standard = {
      { min = "9.0.0", max = "9.0.1" },
      { min = "9.1.0", max = "9.1.3" },
      { min = "9.2.0", max = "9.2.9" },
      { min = "9.3.0", max = "9.3.6" },
      { min = "9.4.0", max = "9.4.3.5" },
      { min = "9.5.0", max = "9.5.2.4" },
      { min = "9.6.0", max = "9.6.3" },
      { min = "9.7.0", max = "9.7.7" },
      { min = "9.8.0", max = "9.8.1" },
      { min = "9.9.8.2", max = "9.9.8.4" },
      { min = "9.9.9", max = "9.9.9.4" },
      { min = "9.10.0", max = "9.10.3.1" },
    },
    standard_exclude = { "9.2.2.1", "9.8.0.3", "9.9.9.2", "9.10.2" },
    supported_preview = { { min = "9.9.8.1", max = "9.9.8.6" } },
  },
}

local ADVISORIES_BY_ID = {}
local STANDARD_RULES = {}
local PREVIEW_RULES = {}

for _, entry in ipairs(CATALOG_ADVISORIES) do
  ADVISORIES_BY_ID[entry.cve] = entry
  if entry.standard then
    local rule_def = {
      id = entry.cve,
      ranges = entry.standard,
      has_unverified_prerequisites = entry.has_unverified_prerequisites == true,
    }
    if entry.standard_exclude then
      rule_def.exclude = entry.standard_exclude
    end
    STANDARD_RULES[#STANDARD_RULES + 1] = rule_def
  end
  if entry.supported_preview then
    PREVIEW_RULES[#PREVIEW_RULES + 1] = {
      id = entry.cve,
      ranges = entry.supported_preview,
      has_unverified_prerequisites = entry.has_unverified_prerequisites == true,
    }
  end
end

local function find_plain(s, needle)
  return s:find(needle, 1, true)
end

local function trim(s)
  if type(s) ~= "string" then return "" end
  return s:match("^[ \t\r\n]*(.-)[ \t\r\n]*$") or ""
end

local function is_valid_port(v)
  return type(v) == "number" and v >= 1 and v <= 65535 and math.floor(v) == v
end

local function contains_any_token(lower_text, tokens)
  if type(lower_text) ~= "string" or lower_text == "" then
    return false
  end
  for _, tok in ipairs(tokens) do
    if find_plain(lower_text, tok) then
      return true
    end
  end
  return false
end

local function has_valid_numeric_parts(parts)
  for _, p in ipairs(parts) do
    if type(p) ~= "string" or #p == 0 or #p > 6 then
      return false
    end
    if #p > 1 and p:sub(1, 1) == "0" then
      return false
    end
  end
  return true
end

local function is_downstream_banner(lower_text)
  if contains_any_token(lower_text, DOWNSTREAM_TOKENS) then
    return true
  end
  if lower_text:match("%-rh$") or lower_text:match("%-rh[^a-z]") then
    return true
  end
  if lower_text:match("[%.%-]fc%d+") then
    return true
  end
  if lower_text:match("[%.%-]el%d+") then
    return true
  end
  return false
end

local function has_prerelease_marker(lower_text)
  if contains_any_token(lower_text, PRERELEASE_TOKENS) then
    return true
  end
  if lower_text:match("%-[ab]%d+") or lower_text:match("%-rc%d*") then
    return true
  end
  return false
end

-- Parse an upstream ISC BIND 9 version from a single CHAOS version.bind TXT string.
-- Returns: { observed = ..., match_version = ..., track = "standard"|"supported_preview" }, nil
-- or: nil, error_reason
local function parse_bind_version(raw)
  if type(raw) ~= "string" then
    return nil, "invalid_version_record"
  end
  local trimmed = trim(raw)
  if #trimmed == 0 or #trimmed > 128 then
    return nil, "masked_or_unrecognized_version"
  end
  for i = 1, #trimmed do
    local b = trimmed:byte(i)
    if b < 32 or b >= 127 then
      return nil, "invalid_version_characters"
    end
  end

  local lower = trimmed:lower()
  if contains_any_token(lower, NON_BIND_TOKENS) then
    return nil, "non_bind_implementation"
  end
  if contains_any_token(lower, MASKED_TOKENS) then
    return nil, "masked_or_overridden_version"
  end
  if is_downstream_banner(lower) then
    return nil, "backport_risk"
  end

  local body = trimmed
  local after_bind = trimmed:match("^[Bb][Ii][Nn][Dd]%s+(.+)$")
  if after_bind then
    body = trim(after_bind)
  end

  local lower_body = body:lower()
  if has_prerelease_marker(lower_body) then
    return nil, "prerelease_version"
  end
  if find_plain(lower_body, "-esv") or lower_body:match("%-r%d+") then
    return nil, "unsupported_esv_release"
  end

  local a, b, c, p, s, w

  -- 1. Plain X.Y.Z
  a, b, c = body:match("^(%d+)%.(%d+)%.(%d+)$")
  if a and b and c then
    if not has_valid_numeric_parts({ a, b, c }) then
      return nil, "malformed_version"
    end
    if tonumber(a) ~= 9 then
      return nil, "non_bind9_major_version"
    end
    local canon = a .. "." .. b .. "." .. c
    return {
      observed = canon,
      match_version = canon,
      track = "standard",
    }, nil
  end

  -- 2. Standard patch level X.Y.Z-P#
  a, b, c, p = body:match("^(%d+)%.(%d+)%.(%d+)%-[Pp](%d+)$")
  if a and b and c and p then
    if not has_valid_numeric_parts({ a, b, c, p }) or tonumber(p) < 1 then
      return nil, "malformed_version"
    end
    if tonumber(a) ~= 9 then
      return nil, "non_bind9_major_version"
    end
    return {
      observed = a .. "." .. b .. "." .. c .. "-P" .. p,
      match_version = a .. "." .. b .. "." .. c .. "." .. p,
      track = "standard",
    }, nil
  end

  -- 3. Standard Windows maintenance rebuild X.Y.Z-W#
  a, b, c, w = body:match("^(%d+)%.(%d+)%.(%d+)%-[Ww](%d+)$")
  if a and b and c and w then
    if not has_valid_numeric_parts({ a, b, c, w }) or tonumber(w) < 1 then
      return nil, "malformed_version"
    end
    if tonumber(a) ~= 9 then
      return nil, "non_bind9_major_version"
    end
    return {
      observed = a .. "." .. b .. "." .. c .. "-W" .. w,
      match_version = a .. "." .. b .. "." .. c,
      track = "standard",
    }, nil
  end

  -- 4. Standard patch + Windows maintenance rebuild X.Y.Z-P#-W#
  a, b, c, p, w = body:match("^(%d+)%.(%d+)%.(%d+)%-[Pp](%d+)%-[Ww](%d+)$")
  if a and b and c and p and w then
    if not has_valid_numeric_parts({ a, b, c, p, w }) or tonumber(p) < 1 or tonumber(w) < 1 then
      return nil, "malformed_version"
    end
    if tonumber(a) ~= 9 then
      return nil, "non_bind9_major_version"
    end
    return {
      observed = a .. "." .. b .. "." .. c .. "-P" .. p .. "-W" .. w,
      match_version = a .. "." .. b .. "." .. c .. "." .. p,
      track = "standard",
    }, nil
  end

  -- 5. Supported Preview Edition X.Y.Z-S#
  a, b, c, s = body:match("^(%d+)%.(%d+)%.(%d+)%-[Ss](%d+)$")
  if a and b and c and s then
    if not has_valid_numeric_parts({ a, b, c, s }) or tonumber(s) < 1 then
      return nil, "malformed_version"
    end
    if tonumber(a) ~= 9 then
      return nil, "non_bind9_major_version"
    end
    return {
      observed = a .. "." .. b .. "." .. c .. "-S" .. s,
      match_version = a .. "." .. b .. "." .. c .. "." .. s,
      track = "supported_preview",
    }, nil
  end

  return nil, "masked_or_unrecognized_version"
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

local function validate_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false
    end
  end
  if not ALLOWED_PROTOCOLS[args.endpoint_protocol] then
    return false
  end
  if target.protocol ~= args.endpoint_protocol then
    return false
  end
  if target.tls == true then
    return false
  end
  if type(target.ip) ~= "string" or target.ip == ""
    or type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or target.ip ~= args.endpoint_ip then
    return false
  end
  if not is_valid_port(args.endpoint_port) or target.port ~= args.endpoint_port then
    return false
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return false
  end
  return true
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

  local ok, res = pcall(sirius.call, "dns.chaos_txt", "version.bind")
  if not ok or type(res) ~= "table" then
    return unknown_result("inconclusive", "dns_chaos_txt_failed")
  end
  if res.truncated == true then
    return unknown_result("inconclusive", "truncated_response")
  end
  if res.rcode ~= "NOERROR" then
    return unknown_result("inconclusive", "dns_non_noerror", {
      rcode = type(res.rcode) == "string" and res.rcode or "UNKNOWN",
    })
  end
  if type(res.answers) ~= "table" or #res.answers == 0 then
    return unknown_result("inconclusive", "missing_version_record")
  end
  if #res.answers ~= 1 then
    return unknown_result("inconclusive", "multiple_version_records", {
      answer_count = #res.answers,
    })
  end

  local ver_info, parse_err = parse_bind_version(res.answers[1])
  if not ver_info then
    if parse_err == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    return unknown_result("inconclusive", parse_err)
  end

  local r_ok, parsed = pcall(release.parse, ver_info.match_version, "numeric")
  if not r_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed")
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version")
  end

  local rules = (ver_info.track == "supported_preview") and PREVIEW_RULES or STANDARD_RULES
  local match_ok, batch, match_err = pcall(release.match_rules, ver_info.match_version, rules, {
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
  end

  local matched = collect_matched_rules(batch)
  if #matched == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        product = "ISC BIND",
        release_track = ver_info.track,
        observed_release = ver_info.observed,
        matched_count = 0,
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
    local prereqs_verified = not (entry.has_unverified_prerequisites == true)
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed upstream ISC BIND %s release %s via CHAOS version.bind matching affected-release review range (%s) for %s; server role, feature prerequisites, and exploitability were not verified.",
        ver_info.track, ver_info.observed, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "ISC BIND",
        release_track = ver_info.track,
        observed_release = ver_info.observed,
        match_outcome = match_outcome,
        match_reason = match_reason,
        prerequisites_verified = prereqs_verified,
        exploitation_verified = false,
        backport_risk = false,
      },
    }
  end

  return {
    verdict = "unknown",
    data = {
      outcome = "review",
      product = "ISC BIND",
      release_track = ver_info.track,
      observed_release = ver_info.observed,
      matched_count = #findings,
      backport_risk = false,
    },
    findings = findings,
  }
end

return { api_version = 1, rule = rule, action = action }
