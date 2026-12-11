-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local release_ok, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  path = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local PRERELEASE_TOKENS = {
  "-rc",
  ".rc",
  "_rc",
  "-alpha",
  ".alpha",
  "alpha",
  "-beta",
  ".beta",
  "beta",
  "-pre",
  ".pre",
  "-dev",
  ".dev",
  "+dev",
  "-snapshot",
  ".snapshot",
  "snapshot",
  "-nightly",
  "nightly",
  "-canary",
  "canary",
}

-- Downstream distribution / custom backport markers.
-- Note: "omnibus" is intentionally excluded so clean upstream GitLab Omnibus
-- releases (e.g. 16.0.0-ee) remain auditable while distro-packaged builds fail closed.
local DOWNSTREAM_TOKENS = {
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
  "alpine",
  "amzn",
  "suse",
  "opensuse",
  "fedora",
  "alma",
  "rocky",
  "gentoo",
  "freebsd",
  "archlinux",
  "pkgsrc",
  "homebrew",
  "bitnami",
  "backport",
  "+dfsg",
  "-dfsg",
  ".dfsg",
  "custom",
  "patched",
}

local MAX_JSON_SCAN_BYTES = 16384
local MAX_HTML_SCAN_BYTES = 131072
local MAX_HTML_LINES = 2000
local JSON_NULL = {}

-- Audited 44 Wave 4 GitLab CE/EE catalog advisories (sorted by catalog rank).
local CATALOG_ADVISORIES = {
  {
    rank = 189,
    cve = "CVE-2021-22205",
    title = "GitLab release review: uploaded image parser affected release (CVE-2021-22205)",
    threshold = ">= 11.9.0 and < 13.8.8 OR >= 13.10.0 and < 13.10.3 OR >= 13.9.0 and < 13.9.6",
    references = {
      "https://about.gitlab.com/releases/2021/04/14/security-release-gitlab-13-10-3-released/",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-22205",
    },
    ranges = {
      { min = "11.9.0", max = "13.8.8", max_exclusive = true },
      { min = "13.10.0", max = "13.10.3", max_exclusive = true },
      { min = "13.9.0", max = "13.9.6", max_exclusive = true },
    },
  },
  {
    rank = 355,
    cve = "CVE-2025-10497",
    title = "GitLab release review: Allocation of Resources Without Limits or Throttling (CVE-2025-10497)",
    threshold = "exactly 18.5.0 OR >= 17.10.0 and < 18.3.5 OR >= 18.4.0 and < 18.4.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-10497",
      "https://about.gitlab.com/releases/2025/10/22/patch-release-gitlab-18-5-1-released/",
    },
    ranges = {
      { exact = "18.5.0" },
      { min = "17.10.0", max = "18.3.5", max_exclusive = true },
      { min = "18.4.0", max = "18.4.3", max_exclusive = true },
    },
  },
  {
    rank = 364,
    cve = "CVE-2025-11447",
    title = "GitLab release review: Allocation of Resources Without Limits or Throttling (CVE-2025-11447)",
    threshold = "exactly 18.5.0 OR >= 11.0.0 and < 18.3.5 OR >= 18.4.0 and < 18.4.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-11447",
      "https://about.gitlab.com/releases/2025/10/22/patch-release-gitlab-18-5-1-released/",
    },
    ranges = {
      { exact = "18.5.0" },
      { min = "11.0.0", max = "18.3.5", max_exclusive = true },
      { min = "18.4.0", max = "18.4.3", max_exclusive = true },
    },
  },
  {
    rank = 373,
    cve = "CVE-2025-1754",
    title = "GitLab release review: Missing Authentication for Critical Function (CVE-2025-1754)",
    threshold = "exactly 18.1.0 OR >= 17.2.0 and < 17.11.5 OR >= 18.0.0 and < 18.0.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1754",
      "https://www.cve.org/CVERecord?id=CVE-2025-1754",
    },
    ranges = {
      { exact = "18.1.0" },
      { min = "17.2.0", max = "17.11.5", max_exclusive = true },
      { min = "18.0.0", max = "18.0.3", max_exclusive = true },
    },
  },
  {
    rank = 383,
    cve = "CVE-2025-4225",
    title = "GitLab release review: Allocation of Resources Without Limits or Throttling (CVE-2025-4225)",
    threshold = "exactly 18.3.0 OR >= 14.1.0 and < 18.1.5 OR >= 18.2.0 and < 18.2.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-4225",
      "https://www.cve.org/CVERecord?id=CVE-2025-4225",
    },
    ranges = {
      { exact = "18.3.0" },
      { min = "14.1.0", max = "18.1.5", max_exclusive = true },
      { min = "18.2.0", max = "18.2.5", max_exclusive = true },
    },
  },
  {
    rank = 398,
    cve = "CVE-2024-9596",
    title = "GitLab release review: Inclusion of Sensitive Information in Source Code (CVE-2024-9596)",
    threshold = ">= 16.6.0 and < 17.2.9 OR >= 17.3.0 and < 17.3.5 OR >= 17.4.0 and < 17.4.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-9596",
      "https://www.cve.org/CVERecord?id=CVE-2024-9596",
    },
    ranges = {
      { min = "16.6.0", max = "17.2.9", max_exclusive = true },
      { min = "17.3.0", max = "17.3.5", max_exclusive = true },
      { min = "17.4.0", max = "17.4.2", max_exclusive = true },
    },
  },
  {
    rank = 424,
    cve = "CVE-2023-3362",
    title = "GitLab release review: Generation of Error Message Containing Sensitive Information (CVE-2023-3362)",
    threshold = "exactly 16.1.0 OR >= 16.0.0 and < 16.0.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-3362",
      "https://gitlab.com/gitlab-org/gitlab/-/issues/415131",
    },
    ranges = {
      { exact = "16.1.0" },
      { min = "16.0.0", max = "16.0.6", max_exclusive = true },
    },
  },
  {
    rank = 480,
    cve = "CVE-2023-2825",
    title = "GitLab release review: path traversal (CVE-2023-2825)",
    threshold = "exactly 16.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-2825",
      "https://www.cve.org/CVERecord?id=CVE-2023-2825",
    },
    ranges = {
      { exact = "16.0.0" },
    },
  },
  {
    rank = 500,
    cve = "CVE-2026-0723",
    title = "GitLab release review: Unchecked Return Value (CVE-2026-0723)",
    threshold = ">= 18.6.0 and < 18.6.4 OR >= 18.7.0 and < 18.7.2 OR >= 18.8.0 and < 18.8.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-0723",
      "https://about.gitlab.com/releases/2026/01/21/patch-release-gitlab-18-8-2-released/",
    },
    ranges = {
      { min = "18.6.0", max = "18.6.4", max_exclusive = true },
      { min = "18.7.0", max = "18.7.2", max_exclusive = true },
      { min = "18.8.0", max = "18.8.2", max_exclusive = true },
    },
  },
  {
    rank = 511,
    cve = "CVE-2026-112203",
    title = "GitLab release review: Acceptance of Extraneous Untrusted Data With Trusted Data (CVE-2026-112203)",
    threshold = ">= 18.2.0 and < 19.3.9 OR >= 19.4.0 and < 19.4.8 OR >= 19.5.0 and < 19.5.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-112203",
      "https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-5-6-released/",
    },
    ranges = {
      { min = "18.2.0", max = "19.3.9", max_exclusive = true },
      { min = "19.4.0", max = "19.4.8", max_exclusive = true },
      { min = "19.5.0", max = "19.5.6", max_exclusive = true },
    },
  },
  {
    rank = 525,
    cve = "CVE-2026-12053",
    title = "GitLab release review: Insertion of Sensitive Information into Log File (CVE-2026-12053)",
    threshold = "exactly 19.1.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-12053",
      "https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-1-1-released/",
    },
    ranges = {
      { exact = "19.1.0" },
    },
  },
  {
    rank = 539,
    cve = "CVE-2026-6336",
    title = "GitLab release review: Incorrect Authorization (CVE-2026-6336)",
    threshold = "exactly 19.2.0 OR >= 16.6.0 and < 19.0.5 OR >= 19.1.0 and < 19.1.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-6336",
      "https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-2-1-released/",
    },
    ranges = {
      { exact = "19.2.0" },
      { min = "16.6.0", max = "19.0.5", max_exclusive = true },
      { min = "19.1.0", max = "19.1.3", max_exclusive = true },
    },
  },
  {
    rank = 554,
    cve = "CVE-2026-6713",
    title = "GitLab release review: Incorrect Authorization (CVE-2026-6713)",
    threshold = "exactly 19.0.0 OR >= 18.11.0 and < 18.11.4 OR >= 18.2.0 and < 18.10.7",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-6713",
      "https://about.gitlab.com/releases/2026/05/27/patch-release-gitlab-19-0-1-released/",
    },
    ranges = {
      { exact = "19.0.0" },
      { min = "18.11.0", max = "18.11.4", max_exclusive = true },
      { min = "18.2.0", max = "18.10.7", max_exclusive = true },
    },
  },
  {
    rank = 580,
    cve = "CVE-2025-0673",
    title = "GitLab release review: Loop with Unreachable Exit Condition ('Infinite Loop') (CVE-2025-0673)",
    threshold = ">= 17.11.0 and < 17.11.4 OR >= 17.7.0 and < 17.10.8 OR >= 18.0.0 and < 18.0.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-0673",
      "https://www.cve.org/CVERecord?id=CVE-2025-0673",
    },
    ranges = {
      { min = "17.11.0", max = "17.11.4", max_exclusive = true },
      { min = "17.7.0", max = "17.10.8", max_exclusive = true },
      { min = "18.0.0", max = "18.0.2", max_exclusive = true },
    },
  },
  {
    rank = 596,
    cve = "CVE-2025-10004",
    title = "GitLab release review: Allocation of Resources Without Limits or Throttling (CVE-2025-10004)",
    threshold = ">= 13.12.0 and < 18.2.8 OR >= 18.3.0 and < 18.3.4 OR >= 18.4.0 and < 18.4.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-10004",
      "https://about.gitlab.com/releases/2025/10/08/patch-release-gitlab-18-4-2-released/",
    },
    ranges = {
      { min = "13.12.0", max = "18.2.8", max_exclusive = true },
      { min = "18.3.0", max = "18.3.4", max_exclusive = true },
      { min = "18.4.0", max = "18.4.2", max_exclusive = true },
    },
  },
  {
    rank = 614,
    cve = "CVE-2025-1278",
    title = "GitLab release review: Insufficient Granularity of Access Control (CVE-2025-1278)",
    threshold = ">= 12.0.0 and < 17.9.8 OR >= 17.10.0 and < 17.10.6 OR >= 17.11.0 and < 17.11.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1278",
      "https://www.cve.org/CVERecord?id=CVE-2025-1278",
    },
    ranges = {
      { min = "12.0.0", max = "17.9.8", max_exclusive = true },
      { min = "17.10.0", max = "17.10.6", max_exclusive = true },
      { min = "17.11.0", max = "17.11.2", max_exclusive = true },
    },
  },
  {
    rank = 630,
    cve = "CVE-2025-2256",
    title = "GitLab release review: Improper Validation of Specified Quantity in Input (CVE-2025-2256)",
    threshold = ">= 18.2.0 and < 18.2.6 OR >= 18.3.0 and < 18.3.2 OR >= 7.12.0 and < 18.1.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-2256",
      "https://about.gitlab.com/releases/2025/09/10/patch-release-gitlab-18-3-2-released/",
    },
    ranges = {
      { min = "18.2.0", max = "18.2.6", max_exclusive = true },
      { min = "18.3.0", max = "18.3.2", max_exclusive = true },
      { min = "7.12.0", max = "18.1.6", max_exclusive = true },
    },
  },
  {
    rank = 648,
    cve = "CVE-2025-2408",
    title = "GitLab release review: Insufficient Granularity of Access Control (CVE-2025-2408)",
    threshold = ">= 13.12.0 and < 17.8.7 OR >= 17.10.0 and < 17.10.4 OR >= 17.9.0 and < 17.9.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-2408",
      "https://www.cve.org/CVERecord?id=CVE-2025-2408",
    },
    ranges = {
      { min = "13.12.0", max = "17.8.7", max_exclusive = true },
      { min = "17.10.0", max = "17.10.4", max_exclusive = true },
      { min = "17.9.0", max = "17.9.6", max_exclusive = true },
    },
  },
  {
    rank = 662,
    cve = "CVE-2025-5982",
    title = "GitLab release review: Insufficient Granularity of Access Control (CVE-2025-5982)",
    threshold = ">= 12.0.0 and < 17.10.8 OR >= 17.11.0 and < 17.11.4 OR >= 18.0.0 and < 18.0.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-5982",
      "https://www.cve.org/CVERecord?id=CVE-2025-5982",
    },
    ranges = {
      { min = "12.0.0", max = "17.10.8", max_exclusive = true },
      { min = "17.11.0", max = "17.11.4", max_exclusive = true },
      { min = "18.0.0", max = "18.0.2", max_exclusive = true },
    },
  },
  {
    rank = 678,
    cve = "CVE-2021-22175",
    title = "GitLab release review: server-side request forgery (CVE-2021-22175)",
    threshold = ">= 10.5.0 and < 13.6.7 OR >= 13.7.0 and < 13.7.7 OR >= 13.8.0 and < 13.8.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-22175",
      "https://gitlab.com/gitlab-org/cves/-/blob/master/2021/CVE-2021-22175.json",
    },
    ranges = {
      { min = "10.5.0", max = "13.6.7", max_exclusive = true },
      { min = "13.7.0", max = "13.7.7", max_exclusive = true },
      { min = "13.8.0", max = "13.8.4", max_exclusive = true },
    },
  },
  {
    rank = 702,
    cve = "CVE-2023-5612",
    title = "GitLab release review: Missing Authorization (CVE-2023-5612)",
    threshold = "< 16.6.6 OR exactly 16.8.0 OR >= 16.7.0 and < 16.7.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-5612",
      "https://about.gitlab.com/releases/2024/01/25/critical-security-release-gitlab-16-8-1-released/",
    },
    ranges = {
      { max = "16.6.6", max_exclusive = true },
      { exact = "16.8.0" },
      { min = "16.7.0", max = "16.7.4", max_exclusive = true },
    },
  },
  {
    rank = 719,
    cve = "CVE-2023-7028",
    title = "GitLab release review: Weak Password Recovery Mechanism for Forgotten Password (CVE-2023-7028)",
    threshold = ">= 16.1.0 and < 16.1.6 OR >= 16.2.0 and < 16.2.9 OR >= 16.3.0 and < 16.3.7 OR >= 16.4.0 and < 16.4.5 OR >= 16.5.0 and < 16.5.6 OR >= 16.6.0 and < 16.6.4 OR >= 16.7.0 and < 16.7.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-7028",
      "https://gitlab.com/gitlab-org/gitlab/-/issues/436084",
    },
    ranges = {
      { min = "16.1.0", max = "16.1.6", max_exclusive = true },
      { min = "16.2.0", max = "16.2.9", max_exclusive = true },
      { min = "16.3.0", max = "16.3.7", max_exclusive = true },
      { min = "16.4.0", max = "16.4.5", max_exclusive = true },
      { min = "16.5.0", max = "16.5.6", max_exclusive = true },
      { min = "16.6.0", max = "16.6.4", max_exclusive = true },
      { min = "16.7.0", max = "16.7.2", max_exclusive = true },
    },
  },
  {
    rank = 732,
    cve = "CVE-2024-2191",
    title = "GitLab release review: Improper Access Control (CVE-2024-2191)",
    threshold = "exactly 17.1.0 OR >= 16.9.0 and < 16.11.5 OR >= 17.0.0 and < 17.0.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-2191",
      "https://www.cve.org/CVERecord?id=CVE-2024-2191",
    },
    ranges = {
      { exact = "17.1.0" },
      { min = "16.9.0", max = "16.11.5", max_exclusive = true },
      { min = "17.0.0", max = "17.0.3", max_exclusive = true },
    },
  },
  {
    rank = 744,
    cve = "CVE-2024-2829",
    title = "GitLab release review: Inefficient Regular Expression Complexity (CVE-2024-2829)",
    threshold = "exactly 16.11.0 OR >= 12.5.0 and < 16.9.6 OR >= 16.10.0 and < 16.10.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-2829",
      "https://www.cve.org/CVERecord?id=CVE-2024-2829",
    },
    ranges = {
      { exact = "16.11.0" },
      { min = "12.5.0", max = "16.9.6", max_exclusive = true },
      { min = "16.10.0", max = "16.10.4", max_exclusive = true },
    },
  },
  {
    rank = 760,
    cve = "CVE-2024-6323",
    title = "GitLab release review: Improper Isolation or Compartmentalization (CVE-2024-6323)",
    threshold = "exactly 17.1.0 OR >= 16.11.0 and < 16.11.5 OR >= 17.0.0 and < 17.0.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-6323",
      "https://www.cve.org/CVERecord?id=CVE-2024-6323",
    },
    ranges = {
      { exact = "17.1.0" },
      { min = "16.11.0", max = "16.11.5", max_exclusive = true },
      { min = "17.0.0", max = "17.0.3", max_exclusive = true },
    },
  },
  {
    rank = 777,
    cve = "CVE-2024-8116",
    title = "GitLab release review: Incorrect Authorization (CVE-2024-8116)",
    threshold = ">= 16.9.0 and < 17.4.6 OR >= 17.5.0 and < 17.5.4 OR >= 17.6.0 and < 17.6.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-8116",
      "https://gitlab.com/gitlab-org/gitlab/-/issues/480509",
    },
    ranges = {
      { min = "16.9.0", max = "17.4.6", max_exclusive = true },
      { min = "17.5.0", max = "17.5.4", max_exclusive = true },
      { min = "17.6.0", max = "17.6.2", max_exclusive = true },
    },
  },
  {
    rank = 792,
    cve = "CVE-2024-8124",
    title = "GitLab release review: Inefficient Regular Expression Complexity (CVE-2024-8124)",
    threshold = ">= 16.4.0 and < 17.1.7 OR >= 17.2.0 and < 17.2.5 OR >= 17.3.0 and < 17.3.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-8124",
      "https://www.cve.org/CVERecord?id=CVE-2024-8124",
    },
    ranges = {
      { min = "16.4.0", max = "17.1.7", max_exclusive = true },
      { min = "17.2.0", max = "17.2.5", max_exclusive = true },
      { min = "17.3.0", max = "17.3.2", max_exclusive = true },
    },
  },
  {
    rank = 806,
    cve = "CVE-2024-8233",
    title = "GitLab release review: Inefficient Algorithmic Complexity (CVE-2024-8233)",
    threshold = ">= 17.5.0 and < 17.5.4 OR >= 17.6.0 and < 17.6.2 OR >= 9.4.0 and < 17.4.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-8233",
      "https://gitlab.com/gitlab-org/gitlab/-/issues/480867",
    },
    ranges = {
      { min = "17.5.0", max = "17.5.4", max_exclusive = true },
      { min = "17.6.0", max = "17.6.2", max_exclusive = true },
      { min = "9.4.0", max = "17.4.6", max_exclusive = true },
    },
  },
  {
    rank = 819,
    cve = "CVE-2024-8650",
    title = "GitLab release review: Incorrect Authorization (CVE-2024-8650)",
    threshold = ">= 15.0.0 and < 17.4.6 OR >= 17.5.0 and < 17.5.4 OR >= 17.6.0 and < 17.6.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-8650",
      "https://gitlab.com/gitlab-org/gitlab/-/issues/486300",
    },
    ranges = {
      { min = "15.0.0", max = "17.4.6", max_exclusive = true },
      { min = "17.5.0", max = "17.5.4", max_exclusive = true },
      { min = "17.6.0", max = "17.6.2", max_exclusive = true },
    },
  },
  {
    rank = 845,
    cve = "CVE-2023-3102",
    title = "GitLab release review: Insertion of Sensitive Information Into Sent Data (CVE-2023-3102)",
    threshold = "exactly 16.1.0 OR >= 16.0.0 and < 16.0.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-3102",
      "https://www.cve.org/CVERecord?id=CVE-2023-3102",
    },
    ranges = {
      { exact = "16.1.0" },
      { min = "16.0.0", max = "16.0.6", max_exclusive = true },
    },
  },
  {
    rank = 858,
    cve = "CVE-2023-3364",
    title = "GitLab release review: Inefficient Regular Expression Complexity (CVE-2023-3364)",
    threshold = ">= 16.1 and < 16.1.3 OR >= 16.2 and < 16.2.2 OR >= 8.14 and < 16.0.8",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-3364",
      "https://www.cve.org/CVERecord?id=CVE-2023-3364",
    },
    ranges = {
      { min = "16.1.0", max = "16.1.3", max_exclusive = true },
      { min = "16.2.0", max = "16.2.2", max_exclusive = true },
      { min = "8.14.0", max = "16.0.8", max_exclusive = true },
    },
  },
  {
    rank = 868,
    cve = "CVE-2023-3424",
    title = "GitLab release review: Inefficient Regular Expression Complexity (CVE-2023-3424)",
    threshold = ">= 10.3.0 and < 15.11.10 OR >= 16.0.0 and < 16.0.6 OR >= 16.1.0 and < 16.1.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-3424",
      "https://gitlab.com/gitlab-org/gitlab/-/issues/409802",
    },
    ranges = {
      { min = "10.3.0", max = "15.11.10", max_exclusive = true },
      { min = "16.0.0", max = "16.0.6", max_exclusive = true },
      { min = "16.1.0", max = "16.1.1", max_exclusive = true },
    },
  },
  {
    rank = 880,
    cve = "CVE-2023-3949",
    title = "GitLab release review: Insertion of Sensitive Information Into Sent Data (CVE-2023-3949)",
    threshold = "exactly 16.6.0 OR >= 11.3.0 and < 16.4.3 OR >= 16.5.0 and < 16.5.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-3949",
      "https://gitlab.com/gitlab-org/gitlab/-/issues/419664",
    },
    ranges = {
      { exact = "16.6.0" },
      { min = "11.3.0", max = "16.4.3", max_exclusive = true },
      { min = "16.5.0", max = "16.5.3", max_exclusive = true },
    },
  },
  {
    rank = 889,
    cve = "CVE-2023-3994",
    title = "GitLab release review: Inefficient Regular Expression Complexity (CVE-2023-3994)",
    threshold = ">= 16.1 and < 16.1.3 OR >= 16.2 and < 16.2.2 OR >= 9.3 and < 16.0.8",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-3994",
      "https://www.cve.org/CVERecord?id=CVE-2023-3994",
    },
    ranges = {
      { min = "16.1.0", max = "16.1.3", max_exclusive = true },
      { min = "16.2.0", max = "16.2.2", max_exclusive = true },
      { min = "9.3.0", max = "16.0.8", max_exclusive = true },
    },
  },
  {
    rank = 900,
    cve = "CVE-2023-4008",
    title = "GitLab release review: Incorrect Ownership Assignment (CVE-2023-4008)",
    threshold = ">= 15.9.0 and < 16.0.8 OR >= 16.1 and < 16.1.3 OR >= 16.2 and < 16.2.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-4008",
      "https://www.cve.org/CVERecord?id=CVE-2023-4008",
    },
    ranges = {
      { min = "15.9.0", max = "16.0.8", max_exclusive = true },
      { min = "16.1.0", max = "16.1.3", max_exclusive = true },
      { min = "16.2.0", max = "16.2.2", max_exclusive = true },
    },
  },
  {
    rank = 912,
    cve = "CVE-2023-5831",
    title = "GitLab release review: Insertion of Sensitive Information Into Sent Data (CVE-2023-5831)",
    threshold = "exactly 16.5.0 OR >= 16.0.0 and < 16.3.6 OR >= 16.4.0 and < 16.4.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-5831",
      "https://www.cve.org/CVERecord?id=CVE-2023-5831",
    },
    ranges = {
      { exact = "16.5.0" },
      { min = "16.0.0", max = "16.3.6", max_exclusive = true },
      { min = "16.4.0", max = "16.4.2", max_exclusive = true },
    },
  },
  {
    rank = 923,
    cve = "CVE-2023-6680",
    title = "GitLab release review: Improper Certificate Validation (CVE-2023-6680)",
    threshold = ">= 11.6 and < 16.4.4 OR >= 16.5 and < 16.5.4 OR >= 16.6 and < 16.6.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-6680",
      "https://www.cve.org/CVERecord?id=CVE-2023-6680",
    },
    ranges = {
      { min = "11.6.0", max = "16.4.4", max_exclusive = true },
      { min = "16.5.0", max = "16.5.4", max_exclusive = true },
      { min = "16.6.0", max = "16.6.2", max_exclusive = true },
    },
  },
  {
    rank = 961,
    cve = "CVE-2022-3482",
    title = "GitLab release review: access-control weakness (CVE-2022-3482)",
    threshold = "exactly 15.6.0 OR >= 11.3.0 and < 15.4.6 OR >= 15.5.0 and < 15.5.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-3482",
      "https://gitlab.com/gitlab-org/cves/-/blob/master/2022/CVE-2022-3482.json",
    },
    ranges = {
      { exact = "15.6.0" },
      { min = "11.3.0", max = "15.4.6", max_exclusive = true },
      { min = "15.5.0", max = "15.5.5", max_exclusive = true },
    },
  },
  {
    rank = 966,
    cve = "CVE-2022-3613",
    title = "GitLab release review: denial of service (CVE-2022-3613)",
    threshold = "< 15.5.7 OR >= 15.6.0 and < 15.6.4 OR >= 15.7.0 and < 15.7.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-3613",
      "https://gitlab.com/gitlab-org/cves/-/blob/master/2022/CVE-2022-3613.json",
    },
    ranges = {
      { max = "15.5.7", max_exclusive = true },
      { min = "15.6.0", max = "15.6.4", max_exclusive = true },
      { min = "15.7.0", max = "15.7.2", max_exclusive = true },
    },
  },
  {
    rank = 974,
    cve = "CVE-2023-0319",
    title = "GitLab release review: incorrect authorization (CVE-2023-0319)",
    threshold = "exactly 15.10.0 OR >= 13.6.0 and < 15.8.5 OR >= 15.9.0 and < 15.9.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-0319",
      "https://gitlab.com/gitlab-org/cves/-/blob/master/2023/CVE-2023-0319.json",
    },
    ranges = {
      { exact = "15.10.0" },
      { min = "13.6.0", max = "15.8.5", max_exclusive = true },
      { min = "15.9.0", max = "15.9.4", max_exclusive = true },
    },
  },
  {
    rank = 980,
    cve = "CVE-2023-1167",
    title = "GitLab release review: missing authorization (CVE-2023-1167)",
    threshold = "exactly 15.10.0 OR >= 12.3.0 and < 15.8.5 OR >= 15.9.0 and < 15.9.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-1167",
      "https://gitlab.com/gitlab-org/cves/-/blob/master/2023/CVE-2023-1167.json",
    },
    ranges = {
      { exact = "15.10.0" },
      { min = "12.3.0", max = "15.8.5", max_exclusive = true },
      { min = "15.9.0", max = "15.9.4", max_exclusive = true },
    },
  },
  {
    rank = 985,
    cve = "CVE-2023-1710",
    title = "GitLab release review: information disclosure (CVE-2023-1710)",
    threshold = "exactly 15.10.0 OR >= 15.0.0 and < 15.8.5 OR >= 15.9.0 and < 15.9.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-1710",
      "https://gitlab.com/gitlab-org/cves/-/blob/master/2023/CVE-2023-1710.json",
    },
    ranges = {
      { exact = "15.10.0" },
      { min = "15.0.0", max = "15.8.5", max_exclusive = true },
      { min = "15.9.0", max = "15.9.4", max_exclusive = true },
    },
  },
  {
    rank = 991,
    cve = "CVE-2023-1733",
    title = "GitLab release review: denial of service (CVE-2023-1733)",
    threshold = "exactly 15.10.0 OR >= 11.10.0 and < 15.8.5 OR >= 15.9.0 and < 15.9.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-1733",
      "https://gitlab.com/gitlab-org/cves/-/blob/master/2023/CVE-2023-1733.json",
    },
    ranges = {
      { exact = "15.10.0" },
      { min = "11.10.0", max = "15.8.5", max_exclusive = true },
      { min = "15.9.0", max = "15.9.4", max_exclusive = true },
    },
  },
  {
    rank = 998,
    cve = "CVE-2023-2132",
    title = "GitLab release review: regular-expression processing flaw (CVE-2023-2132)",
    threshold = ">= 15.11.0 and < 15.11.7 OR >= 15.4.0 and < 15.10.8 OR >= 16.0.0 and < 16.0.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-2132",
      "https://gitlab.com/gitlab-org/cves/-/blob/master/2023/CVE-2023-2132.json",
    },
    ranges = {
      { min = "15.11.0", max = "15.11.7", max_exclusive = true },
      { min = "15.4.0", max = "15.10.8", max_exclusive = true },
      { min = "16.0.0", max = "16.0.2", max_exclusive = true },
    },
  },
}

local ADVISORIES_BY_ID = {}
local MATCH_RULES = {}

for _, entry in ipairs(CATALOG_ADVISORIES) do
  ADVISORIES_BY_ID[entry.cve] = entry
  MATCH_RULES[#MATCH_RULES + 1] = {
    id = entry.cve,
    ranges = entry.ranges,
    has_unverified_prerequisites = true,
  }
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

local function is_valid_port(v)
  return type(v) == "number"
    and v >= 1
    and v <= 65535
    and math.floor(v) == v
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

local function valid_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string" or target.ip == ""
    or type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or target.ip ~= args.endpoint_ip
    or not is_valid_port(args.endpoint_port)
    or target.port ~= args.endpoint_port then
    return false
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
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

local function header_first(headers, name)
  local vals = header_values(headers, name)
  if type(vals) ~= "table" or type(vals[1]) ~= "string" then
    return nil
  end
  return vals[1]
end

local function media_type(headers)
  local raw = header_first(headers, "content-type")
  if not raw then return nil end
  local semi = find_plain(raw, ";", 1)
  if semi then
    raw = raw:sub(1, semi - 1)
  end
  return trim(raw):lower()
end

local function is_json_media(mt)
  if type(mt) ~= "string" or mt == "" then
    return false
  end
  if mt == "application/json" or mt == "text/json" or mt == "application/vnd.api+json" then
    return true
  end
  return mt:sub(-5) == "+json"
end

local function is_html_media(mt)
  return mt == nil or mt == "" or mt == "text/html" or mt == "application/xhtml+xml"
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

local function has_downstream_indicator(lower_text)
  if type(lower_text) ~= "string" or lower_text == "" then
    return false
  end
  if contains_any_token(lower_text, DOWNSTREAM_TOKENS) then
    return true
  end
  if lower_text:match("[%.%-%+~_%s%(]el%d") then
    return true
  end
  return false
end

local function has_downstream_header_indicator(headers)
  if type(headers) ~= "table" then
    return false
  end
  for k, vals in pairs(headers) do
    if type(k) == "string" and type(vals) == "table" then
      local lk = k:lower()
      local inspect = (lk:sub(1, 9) == "x-gitlab-" or lk == "x-powered-by")
      for _, val in ipairs(vals) do
        if type(val) == "string" then
          local lv = val:lower()
          if lk == "server" and (find_plain(lv, "gitlab", 1) or find_plain(lv, "backport", 1)) then
            if has_downstream_indicator(lv) then
              return true
            end
          elseif inspect and has_downstream_indicator(lv) then
            return true
          end
        end
      end
    end
  end
  return false
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function collect_header_gitlab_signals(headers, signals, seen)
  if type(headers) ~= "table" then
    return
  end
  local meta = header_first(headers, "x-gitlab-meta")
  if type(meta) == "string" and trim(meta) ~= "" then
    add_unique(signals, seen, "header_x_gitlab_meta")
  end
  local feat = header_first(headers, "x-gitlab-feature-category")
  if type(feat) == "string" and trim(feat) ~= "" then
    add_unique(signals, seen, "header_x_gitlab_feature")
  end
  local cookies = header_values(headers, "set-cookie")
  if type(cookies) == "table" then
    for _, c in ipairs(cookies) do
      if type(c) == "string" and find_plain(c:lower(), "_gitlab_session", 1) then
        add_unique(signals, seen, "header_gitlab_session")
        break
      end
    end
  end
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

-- Bounded pure-Lua JSON parser for /api/v4/version-style objects.
local function parse_json_object(src)
  if type(src) ~= "string" or #src == 0 or #src > MAX_JSON_SCAN_BYTES then
    return nil, "json_size_invalid"
  end
  local len = #src
  local pos = 1
  local steps = 0

  local function bump()
    steps = steps + 1
    return steps <= 2000
  end

  local function skip_ws()
    while pos <= len do
      local b = src:byte(pos)
      if b == 32 or b == 9 or b == 10 or b == 13 then
        pos = pos + 1
      else
        break
      end
    end
  end

  local parse_value

  local function parse_string()
    if src:byte(pos) ~= 34 then return nil end
    pos = pos + 1
    local out = {}
    while pos <= len do
      local b = src:byte(pos)
      if b == 34 then
        pos = pos + 1
        return table.concat(out)
      elseif b == 92 then
        pos = pos + 1
        if pos > len then return nil end
        local esc = src:sub(pos, pos)
        if esc == '"' or esc == "\\" or esc == "/" then
          out[#out + 1] = esc
          pos = pos + 1
        elseif esc == "b" then
          out[#out + 1] = "\b"
          pos = pos + 1
        elseif esc == "f" then
          out[#out + 1] = "\f"
          pos = pos + 1
        elseif esc == "n" then
          out[#out + 1] = "\n"
          pos = pos + 1
        elseif esc == "r" then
          out[#out + 1] = "\r"
          pos = pos + 1
        elseif esc == "t" then
          out[#out + 1] = "\t"
          pos = pos + 1
        elseif esc == "u" then
          if pos + 4 > len then return nil end
          local hex = src:sub(pos + 1, pos + 4)
          if not hex:match("^[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]$") then
            return nil
          end
          local cp = tonumber(hex, 16)
          if cp and cp >= 32 and cp <= 126 then
            out[#out + 1] = string.char(cp)
          else
            out[#out + 1] = "?"
          end
          pos = pos + 5
        else
          return nil
        end
      elseif b < 32 then
        return nil
      else
        out[#out + 1] = string.char(b)
        pos = pos + 1
      end
    end
    return nil
  end

  local function parse_number()
    local start = pos
    if src:sub(pos, pos) == "-" then pos = pos + 1 end
    if pos > len then return nil end
    local c = src:byte(pos)
    if c == 48 then
      pos = pos + 1
    elseif c >= 49 and c <= 57 then
      while pos <= len and src:byte(pos) >= 48 and src:byte(pos) <= 57 do
        pos = pos + 1
      end
    else
      return nil
    end
    if pos <= len and src:byte(pos) == 46 then
      pos = pos + 1
      local frac_start = pos
      while pos <= len and src:byte(pos) >= 48 and src:byte(pos) <= 57 do
        pos = pos + 1
      end
      if pos == frac_start then return nil end
    end
    if pos <= len and (src:byte(pos) == 101 or src:byte(pos) == 69) then
      pos = pos + 1
      if pos <= len and (src:byte(pos) == 43 or src:byte(pos) == 45) then
        pos = pos + 1
      end
      local exp_start = pos
      while pos <= len and src:byte(pos) >= 48 and src:byte(pos) <= 57 do
        pos = pos + 1
      end
      if pos == exp_start then return nil end
    end
    return tonumber(src:sub(start, pos - 1))
  end

  local function parse_array(depth)
    if depth > 8 then return nil end
    pos = pos + 1
    skip_ws()
    local arr = {}
    if pos <= len and src:byte(pos) == 93 then
      pos = pos + 1
      return arr
    end
    while pos <= len do
      if not bump() then return nil end
      local v, ok = parse_value(depth + 1)
      if not ok then return nil end
      arr[#arr + 1] = v
      skip_ws()
      if pos > len then return nil end
      local b = src:byte(pos)
      if b == 93 then
        pos = pos + 1
        return arr
      elseif b == 44 then
        pos = pos + 1
        skip_ws()
      else
        return nil
      end
    end
    return nil
  end

  local function parse_object(depth)
    if depth > 8 then return nil end
    pos = pos + 1
    skip_ws()
    local obj = {}
    if pos <= len and src:byte(pos) == 125 then
      pos = pos + 1
      return obj
    end
    while pos <= len do
      if not bump() then return nil end
      if src:byte(pos) ~= 34 then return nil end
      local key = parse_string()
      if key == nil then return nil end
      skip_ws()
      if pos > len or src:byte(pos) ~= 58 then return nil end
      pos = pos + 1
      skip_ws()
      local val, ok = parse_value(depth + 1)
      if not ok then return nil end
      obj[key] = val
      skip_ws()
      if pos > len then return nil end
      local b = src:byte(pos)
      if b == 125 then
        pos = pos + 1
        return obj
      elseif b == 44 then
        pos = pos + 1
        skip_ws()
      else
        return nil
      end
    end
    return nil
  end

  parse_value = function(depth)
    if not bump() or depth > 8 then return nil, false end
    skip_ws()
    if pos > len then return nil, false end
    local b = src:byte(pos)
    if b == 34 then
      local s = parse_string()
      return s, s ~= nil
    elseif b == 123 then
      local o = parse_object(depth)
      return o, o ~= nil
    elseif b == 91 then
      local a = parse_array(depth)
      return a, a ~= nil
    elseif b == 116 and src:sub(pos, pos + 3) == "true" then
      pos = pos + 4
      return true, true
    elseif b == 102 and src:sub(pos, pos + 4) == "false" then
      pos = pos + 5
      return false, true
    elseif b == 110 and src:sub(pos, pos + 3) == "null" then
      pos = pos + 4
      return JSON_NULL, true
    elseif b == 45 or (b >= 48 and b <= 57) then
      local n = parse_number()
      return n, n ~= nil
    end
    return nil, false
  end

  skip_ws()
  if pos > len or src:byte(pos) ~= 123 then
    return nil, "json_not_object"
  end
  local root = parse_object(1)
  if type(root) ~= "table" then
    return nil, "json_parse_failed"
  end
  skip_ws()
  if pos <= len then
    return nil, "json_trailing_content"
  end
  return root, nil
end

local function extract_from_json(resp)
  local obj, parse_err = parse_json_object(resp.body)
  if not obj then
    return nil, parse_err
  end
  if type(obj.version) ~= "string" then
    return nil, "missing_version_field"
  end
  local raw_ver = trim(obj.version)
  if raw_ver == "" or #raw_ver > 64 then
    return nil, "invalid_version_field"
  end

  local signals = {}
  local seen = {}
  local has_json_corr = false

  if type(obj.revision) == "string" then
    local rev = trim(obj.revision)
    if #rev >= 6 and #rev <= 64 and rev:match("^[0-9A-Za-z._%+%-]+$") then
      if has_downstream_indicator(rev:lower()) then
        return nil, "backport_risk"
      end
      add_unique(signals, seen, "json_revision")
      has_json_corr = true
    end
  end

  local edition_hint = nil
  if type(obj.enterprise) == "boolean" then
    edition_hint = obj.enterprise and "ee" or "ce"
    add_unique(signals, seen, "json_enterprise")
    has_json_corr = true
  end

  if type(obj.kas) == "table" and obj.kas ~= JSON_NULL then
    add_unique(signals, seen, "json_kas")
    has_json_corr = true
  end

  for k, v in pairs(obj) do
    if type(k) == "string" then
      local lk = k:lower()
      if lk:sub(1, 6) == "gitlab" then
        add_unique(signals, seen, "json_gitlab_field")
        has_json_corr = true
      end
      if (lk == "distribution" or lk == "distro" or lk == "package" or lk == "vendor"
        or lk == "build" or lk == "edition" or lk == "os" or lk:sub(1, 6) == "gitlab")
        and type(v) == "string" then
        if has_downstream_indicator(v:lower()) then
          return nil, "backport_risk"
        end
      end
    end
  end

  if type(obj.metadata) == "table" and obj.metadata ~= JSON_NULL then
    for _, v in pairs(obj.metadata) do
      if type(v) == "string" and has_downstream_indicator(v:lower()) then
        return nil, "backport_risk"
      end
    end
  end

  collect_header_gitlab_signals(resp.headers, signals, seen)

  if not has_json_corr then
    return nil, "uncorroborated_gitlab_json"
  end

  return {
    raw_version = raw_ver,
    edition_hint = edition_hint,
    context_line = "",
    source_kind = "api_v4_version",
    corroboration = signals,
  }, nil
end

local function tag_contains(lower_body, open_prefix, needle)
  local pos = 1
  for _ = 1, 8 do
    local s = find_plain(lower_body, open_prefix, pos)
    if not s then return false end
    local close_open = find_plain(lower_body, ">", s + #open_prefix)
    if not close_open then return false end
    local end_tag = "</" .. open_prefix:sub(2) .. ">"
    local e = find_plain(lower_body, end_tag, close_open + 1)
    if not e then return false end
    local inner = lower_body:sub(close_open + 1, e - 1)
    if find_plain(inner, needle, 1) then
      return true
    end
    pos = e + #end_tag
  end
  return false
end

local function strip_paired_blocks(src, open_pat, close_pat)
  local out = {}
  local lower = src:lower()
  local pos = 1
  local len = #src
  for _ = 1, 256 do
    local s = find_plain(lower, open_pat, pos)
    if not s then
      out[#out + 1] = src:sub(pos)
      return table.concat(out)
    end
    out[#out + 1] = src:sub(pos, s - 1)
    local e = find_plain(lower, close_pat, s + #open_pat)
    if not e then
      return table.concat(out)
    end
    out[#out + 1] = " "
    pos = e + #close_pat
    if pos > len then
      return table.concat(out)
    end
  end
  out[#out + 1] = src:sub(pos)
  return table.concat(out)
end

local function html_to_lines(html_slice)
  local cleaned = strip_paired_blocks(html_slice, "<script", "</script>")
  cleaned = strip_paired_blocks(cleaned, "<style", "</style>")
  cleaned = strip_paired_blocks(cleaned, "<!--", "-->")
  cleaned = cleaned:gsub("[\r\n]+", " ")
  cleaned = cleaned:gsub("</[Hh][1-6]>", "\n")
  cleaned = cleaned:gsub("</[Pp]>", "\n")
  cleaned = cleaned:gsub("</[Dd][Ii][Vv]>", "\n")
  cleaned = cleaned:gsub("</[Ll][Ii]>", "\n")
  cleaned = cleaned:gsub("</[Tt][RrDdHh]>", "\n")
  cleaned = cleaned:gsub("</[Ff][Oo][Oo][Tt][Ee][Rr]>", "\n")
  cleaned = cleaned:gsub("</[Ss][Ee][Cc][Tt][Ii][Oo][Nn]>", "\n")
  cleaned = cleaned:gsub("</[Hh][Ee][Aa][Dd][Ee][Rr]>", "\n")
  cleaned = cleaned:gsub("</[Tt][Ii][Tt][Ll][Ee]>", "\n")
  cleaned = cleaned:gsub("<[Bb][Rr][^<>]*>", "\n")
  cleaned = cleaned:gsub("<[^<>]*>", " ")
  cleaned = cleaned:gsub("&nbsp;", " ")
  cleaned = cleaned:gsub("&middot;", " ")
  cleaned = cleaned:gsub("&bull;", " ")

  local lines = {}
  local pos = 1
  local len = #cleaned
  while pos <= len and #lines < MAX_HTML_LINES do
    local nl = find_plain(cleaned, "\n", pos)
    local raw_line
    if not nl then
      raw_line = cleaned:sub(pos)
      pos = len + 1
    else
      raw_line = cleaned:sub(pos, nl - 1)
      pos = nl + 1
    end
    local norm = trim(raw_line:gsub("[ \t]+", " "))
    if norm ~= "" then
      lines[#lines + 1] = norm
    end
  end
  return lines
end

local function trim_trailing_sentence_punct(tok)
  if type(tok) ~= "string" or #tok < 2 then
    return tok
  end
  local last = tok:sub(-1)
  local prev = tok:sub(-2, -2)
  if (last == "." or last == ":" or last == "!") and prev:match("[0-9A-Za-z]") then
    return tok:sub(1, -2)
  end
  return tok
end

local function match_edition_phrase(line, lower_line, phrase)
  local s, e = find_plain(lower_line, phrase, 1)
  if not s then
    return nil
  end
  if s > 1 and lower_line:sub(s - 1, s - 1):match("[%w]") then
    return nil
  end
  local after = line:sub(e + 1)
  local after_lower = lower_line:sub(e + 1)
  local opt_omni = after_lower:match("^%s+omnibus%s+()")
  if opt_omni then
    after = after:sub(opt_omni)
  end
  local tok = after:match("^%s*[:%-]?%s*[vV]?(%d+%.%d+[^%s<>\"',;%)%]]*)")
  if not tok then
    return nil
  end
  return trim_trailing_sentence_punct(tok)
end

local function match_branded_gitlab_release(line, lower_line)
  local pos = 1
  for _ = 1, 8 do
    local s, e = find_plain(lower_line, "gitlab", pos)
    if not s then return nil, nil, nil end
    local prev_ok = (s == 1) or (lower_line:sub(s - 1, s - 1):match("[%w]") == nil)
    local next_ch = lower_line:sub(e + 1, e + 1)
    local next_ok = (next_ch == "" or next_ch:match("[%s:%-/]") ~= nil)
    if prev_ok and next_ok then
      local after = line:sub(e + 1)
      local after_lower = lower_line:sub(e + 1)
      local ce_idx = after_lower:match("^%s+ce[%s:%-]+()")
      if ce_idx then
        local tok = after:sub(ce_idx):match("^[vV]?(%d+%.%d+[^%s<>\"',;%)%]]*)")
        if tok then
          return trim_trailing_sentence_punct(tok), "ce", "html_gitlab_ce_marker"
        end
      end
      local ee_idx = after_lower:match("^%s+ee[%s:%-]+()")
      if ee_idx then
        local tok = after:sub(ee_idx):match("^[vV]?(%d+%.%d+[^%s<>\"',;%)%]]*)")
        if tok then
          return trim_trailing_sentence_punct(tok), "ee", "html_gitlab_ee_marker"
        end
      end
      local scan = after
      local scan_lower = after_lower
      local omni_idx = scan_lower:match("^%s+omnibus[%s:%-]+()")
      if omni_idx then
        scan = scan:sub(omni_idx)
        scan_lower = scan_lower:sub(omni_idx)
      end
      local ver_idx = scan_lower:match("^%s*version[%s:%-]+()")
      if ver_idx then
        scan = scan:sub(ver_idx)
      end
      local tok = scan:match("^%s*[:%-]?%s*[vV]?(%d+%.%d+[^%s<>\"',;%)%]]*)")
      if tok then
        return trim_trailing_sentence_punct(tok), nil, "html_gitlab_release_marker"
      end
    end
    pos = e + 1
  end
  return nil, nil, nil
end

local function extract_from_html(resp)
  local html_slice = resp.body:sub(1, MAX_HTML_SCAN_BYTES)
  local lower_html = html_slice:lower()

  local signals = {}
  local seen = {}
  local has_branding = false

  if tag_contains(lower_html, "<title", "gitlab") then
    add_unique(signals, seen, "html_title_gitlab")
    has_branding = true
  end
  if find_plain(lower_html, 'content="gitlab', 1)
    or find_plain(lower_html, "content='gitlab", 1) then
    add_unique(signals, seen, "html_meta_gitlab")
    has_branding = true
  end
  if find_plain(lower_html, 'data-page="help:index"', 1)
    or find_plain(lower_html, "data-page='help:index'", 1)
    or find_plain(lower_html, "about.gitlab.com", 1)
    or find_plain(lower_html, "docs.gitlab.com", 1)
    or find_plain(lower_html, "gitlab-org/gitlab", 1) then
    add_unique(signals, seen, "html_gitlab_brand")
    has_branding = true
  end

  local pre_header_count = #signals
  collect_header_gitlab_signals(resp.headers, signals, seen)
  if #signals > pre_header_count then
    has_branding = true
  end

  local lines = html_to_lines(html_slice)
  local found_ver = nil
  local found_edition = nil
  local found_context = ""

  local function record_match(tok, ed_hint, sig_name, line)
    if type(tok) ~= "string" or tok == "" or #tok > 64 then
      return nil
    end
    local tok_lower = tok:lower()
    local tok_suffix = nil
    local tok_core = tok_lower
    local base_ee = tok_lower:match("^(.+)%-ee$")
    local base_ce = tok_lower:match("^(.+)%-ce$")
    if base_ee then
      tok_core = base_ee
      tok_suffix = "ee"
    elseif base_ce then
      tok_core = base_ce
      tok_suffix = "ce"
    end
    if tok_suffix ~= nil and ed_hint ~= nil and tok_suffix ~= ed_hint then
      return "conflicting_edition_signals"
    end
    local effective_ed = tok_suffix or ed_hint
    if found_ver ~= nil then
      local prev_lower = found_ver:lower()
      local prev_core = prev_lower:match("^(.+)%-ee$") or prev_lower:match("^(.+)%-ce$") or prev_lower
      if tok_core ~= prev_core then
        return "conflicting_version_signals"
      end
      -- Prefer the raw token that retains an explicit qualifier/suffix when cores agree.
      if #tok > #found_ver then
        found_ver = tok
      end
    else
      found_ver = tok
      found_context = line
    end
    if effective_ed ~= nil then
      if found_edition ~= nil and found_edition ~= effective_ed then
        return "conflicting_edition_signals"
      end
      found_edition = effective_ed
    end
    if has_downstream_indicator(line:lower()) then
      return "backport_risk"
    end
    add_unique(signals, seen, sig_name)
    return nil
  end

  for _, line in ipairs(lines) do
    local lower_line = line:lower()
    if find_plain(lower_line, "gitlab", 1) then
      local ce_tok = match_edition_phrase(line, lower_line, "gitlab community edition")
      local ee_tok = match_edition_phrase(line, lower_line, "gitlab enterprise edition")
      if ce_tok and ee_tok then
        return nil, "conflicting_edition_signals"
      elseif ce_tok then
        local err = record_match(ce_tok, "ce", "html_gitlab_ce_release", line)
        if err then return nil, err end
      elseif ee_tok then
        local err = record_match(ee_tok, "ee", "html_gitlab_ee_release", line)
        if err then return nil, err end
      elseif has_branding then
        local tok, ed_hint, sig = match_branded_gitlab_release(line, lower_line)
        if tok then
          local err = record_match(tok, ed_hint, sig, line)
          if err then return nil, err end
        end
      end
    end
  end

  if not found_ver then
    if not has_branding then
      return nil, "missing_gitlab_attribution"
    end
    return nil, "missing_gitlab_version"
  end

  return {
    raw_version = found_ver,
    edition_hint = found_edition,
    context_line = found_context,
    source_kind = "help_html",
    corroboration = signals,
  }, nil
end

local function parse_strict_gitlab_version(core)
  if type(core) ~= "string" or #core == 0 or #core > 32 then
    return nil
  end
  local a, b, c = core:match("^(%d+)%.(%d+)%.(%d+)$")
  if not a or not b or not c then
    return nil
  end
  local parts = { a, b, c }
  for _, p in ipairs(parts) do
    if #p > 1 and p:sub(1, 1) == "0" then
      return nil
    end
    if #p > 6 then
      return nil
    end
  end
  local major = tonumber(a)
  if not major or major < 1 then
    return nil
  end
  return a .. "." .. b .. "." .. c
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
  return valid_target_and_args(target, args)
end

local function action(target, args)
  if not valid_target_and_args(target, args) then
    return unknown_result("inconclusive", "invalid_target_or_args")
  end

  local req_path = "/help"
  if args.path ~= nil then
    if not valid_path(args.path) then
      return unknown_result("inconclusive", "invalid_path")
    end
    req_path = args.path
  end

  if not release_ok
    or type(release) ~= "table"
    or type(release.parse) ~= "function"
    or type(release.match_rules) ~= "function" then
    return unknown_result("unavailable", "release_module_unavailable")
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
  if resp.status ~= 200 then
    return unknown_result("inconclusive", "unexpected_http_status", { http_status = resp.status })
  end
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return unknown_result("inconclusive", "empty_response_body")
  end

  if has_downstream_header_indicator(resp.headers) then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end

  local mt = media_type(resp.headers)
  local candidate, extract_err
  if is_json_media(mt) then
    candidate, extract_err = extract_from_json(resp)
  elseif is_html_media(mt) then
    local trimmed_start = trim(resp.body:sub(1, 64)):sub(1, 1)
    if (mt == nil or mt == "") and trimmed_start == "{" then
      candidate, extract_err = extract_from_json(resp)
    else
      candidate, extract_err = extract_from_html(resp)
    end
  else
    return unknown_result("inconclusive", "unsupported_media_type")
  end

  if not candidate then
    if extract_err == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    return unknown_result("inconclusive", extract_err or "missing_gitlab_attribution")
  end

  local raw_ver = candidate.raw_version
  local lower_raw = raw_ver:lower()

  -- Preserve and inspect prerelease/downstream qualifiers BEFORE stripping -ce/-ee.
  if contains_any_token(lower_raw, PRERELEASE_TOKENS) then
    return unknown_result("inconclusive", "prerelease_version")
  end
  if has_downstream_indicator(lower_raw) or has_downstream_indicator(candidate.context_line:lower()) then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end

  local core = raw_ver
  local suffix_edition = nil
  local base_ee = raw_ver:match("^(.+)%-[Ee][Ee]$")
  local base_ce = raw_ver:match("^(.+)%-[Cc][Ee]$")
  if base_ee then
    core = base_ee
    suffix_edition = "ee"
  elseif base_ce then
    core = base_ce
    suffix_edition = "ce"
  end

  if suffix_edition ~= nil and candidate.edition_hint ~= nil and suffix_edition ~= candidate.edition_hint then
    return unknown_result("inconclusive", "conflicting_edition_signals")
  end
  local edition = suffix_edition or candidate.edition_hint or "unknown"

  local strict_ver = parse_strict_gitlab_version(core)
  if not strict_ver then
    return unknown_result("inconclusive", "non_upstream_or_malformed_version")
  end

  local parse_ok, parsed = pcall(release.parse, strict_ver, "numeric")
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
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or strict_ver

  local match_ok, batch, match_err = pcall(release.match_rules, canonical, MATCH_RULES, {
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
        product = "GitLab",
        edition = edition,
        observed_release = canonical,
        source_kind = candidate.source_kind,
        matched_count = 0,
        corroboration = candidate.corroboration,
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
    local prerequisites_verified = (match_outcome == "matched" and match_reason ~= "prerequisites_unverified")
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed corroborated upstream GitLab (%s) release %s via %s matching affected-release review range (%s) for %s; backport status, deployment configuration, and exploitability were not verified.",
        edition, canonical, candidate.source_kind, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "GitLab",
        edition = edition,
        observed_release = canonical,
        match_outcome = match_outcome,
        match_reason = match_reason,
        prerequisites_verified = prerequisites_verified,
        exploitation_verified = false,
        backport_risk = false,
      },
    }
  end

  return {
    verdict = "unknown",
    data = {
      outcome = "review",
      product = "GitLab",
      edition = edition,
      observed_release = canonical,
      source_kind = candidate.source_kind,
      matched_count = #findings,
      corroboration = candidate.corroboration,
      backport_risk = false,
    },
    findings = findings,
  }
end

return { api_version = 1, rule = rule, action = action }
