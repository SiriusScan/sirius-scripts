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

local ALLOWED_HTTP_STATUS = {
  [200] = true,
  [404] = true,
}

local PRERELEASE_TOKENS = {
  "-rc",
  ".rc",
  "+rc",
  " rc",
  "(rc",
  "snapshot",
  "alpha",
  "beta",
  "milestone",
  "preview",
  "early access",
  "techpreview",
  "-ea",
  ".ea",
  "-dev",
  ".dev",
  "+dev",
  "nightly",
}

local DOWNSTREAM_TOKENS = {
  "debian",
  "ubuntu",
  "redhat",
  "red hat",
  "centos",
  "fedora",
  "alma",
  "rocky",
  "suse",
  "opensuse",
  "alpine",
  "gentoo",
  "freebsd",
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
  "ifix",
  "custom",
}

local MAX_HTML_SCAN_BYTES = 65536
local MAX_ANCHOR_HITS = 16

-- Audited 36 Wave 3 IBM WebSphere Application Server (Traditional & Liberty)
-- catalog advisories (sorted by catalog rank).
-- Traditional releases use 7.x/8.x/9.x 4-part fix-pack tuples (e.g. 8.5.5.24,
-- 9.0.5.18); Liberty releases use calendar-year 17.0.*..26.0.* 4-part tuples
-- (e.g. 23.0.0.9). Separate traditional and liberty range tables enforce
-- strict edition separation.
local CATALOG_ADVISORIES = {
  {
    rank = 415,
    cve = "CVE-2026-16184",
    title = "IBM WebSphere Application Server release review: authentication bypass (CVE-2026-16184)",
    threshold = ">= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-16184",
      "https://www.ibm.com/support/pages/node/7281628",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 433,
    cve = "CVE-2026-93905",
    title = "IBM WebSphere Application Server Liberty release review: deserialization of untrusted data (CVE-2026-93905)",
    threshold = ">= 17.0.0.3 and < 26.0.0.11",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-93905",
      "https://www.ibm.com/support/pages/node/7292232",
    },
    traditional = nil,
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.11", max_exclusive = true },
    },
  },
  {
    rank = 527,
    cve = "CVE-2026-10842",
    title = "IBM WebSphere Application Server release review: security bypass vulnerability (CVE-2026-10842)",
    threshold = ">= 17.0.0.3 and < 26.0.0.8 OR >= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-10842",
      "https://www.ibm.com/support/pages/node/7280131",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 543,
    cve = "CVE-2026-10845",
    title = "IBM WebSphere Application Server release review: authentication bypass vulnerability (CVE-2026-10845)",
    threshold = ">= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-10845",
      "https://www.ibm.com/support/pages/node/7276597",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 557,
    cve = "CVE-2026-11541",
    title = "IBM WebSphere Application Server release review: inconsistent HTTP request interpretation (CVE-2026-11541)",
    threshold = ">= 17.0.0.3 and <= 26.0.0.6 OR >= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-11541",
      "https://www.cve.org/CVERecord?id=CVE-2026-11541",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.6" },
    },
  },
  {
    rank = 571,
    cve = "CVE-2026-11897",
    title = "IBM WebSphere Application Server Liberty release review: HTTP/2 denial of service (CVE-2026-11897)",
    threshold = ">= 17.0.0.3 and < 26.0.0.8",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-11897",
      "https://www.ibm.com/support/pages/node/7280695",
    },
    traditional = nil,
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 583,
    cve = "CVE-2026-14446",
    title = "IBM WebSphere Application Server release review: privilege escalation (CVE-2026-14446)",
    threshold = ">= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.28",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-14446",
      "https://www.ibm.com/support/pages/node/7281631",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.28", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 600,
    cve = "CVE-2026-14512",
    title = "IBM WebSphere Application Server release review: unsafe deserialization and sensitive information exposure (CVE-2026-14512)",
    threshold = ">= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-14512",
      "https://www.ibm.com/support/pages/node/7281649",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 620,
    cve = "CVE-2026-14525",
    title = "IBM WebSphere Application Server Liberty release review: authentication bypass (CVE-2026-14525)",
    threshold = ">= 17.0.0.3 and < 26.0.0.9",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-14525",
      "https://www.ibm.com/support/pages/node/7283488",
    },
    traditional = nil,
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.9", max_exclusive = true },
    },
  },
  {
    rank = 635,
    cve = "CVE-2026-14528",
    title = "IBM WebSphere Application Server release review: unsafe deserialization and sensitive information exposure (CVE-2026-14528)",
    threshold = ">= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-14528",
      "https://www.ibm.com/support/pages/node/7281649",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 652,
    cve = "CVE-2026-14974",
    title = "IBM WebSphere Application Server release review: cross-site scripting and deserialization (CVE-2026-14974)",
    threshold = ">= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-14974",
      "https://www.ibm.com/support/pages/node/7281641",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 664,
    cve = "CVE-2026-14981",
    title = "IBM WebSphere Application Server release review: uncontrolled resource consumption (CVE-2026-14981)",
    threshold = ">= 17.0.0.3 and < 26.0.0.8 OR >= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-14981",
      "https://www.ibm.com/support/pages/node/7281625",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 676,
    cve = "CVE-2026-15057",
    title = "IBM WebSphere Application Server Liberty release review: denial of service vulnerability (CVE-2026-15057)",
    threshold = ">= 17.0.0.3 and < 26.0.0.8",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-15057",
      "https://www.ibm.com/support/pages/node/7280126",
    },
    traditional = nil,
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 690,
    cve = "CVE-2026-15064",
    title = "IBM WebSphere Application Server release review: HTTP request smuggling (CVE-2026-15064)",
    threshold = ">= 17.0.0.3 and < 26.0.0.8 OR >= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-15064",
      "https://www.ibm.com/support/pages/node/7281625",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 706,
    cve = "CVE-2026-15325",
    title = "IBM WebSphere Application Server release review: HTTP request smuggling (CVE-2026-15325)",
    threshold = ">= 17.0.0.3 and < 26.0.0.8 OR >= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-15325",
      "https://www.ibm.com/support/pages/node/7281625",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 721,
    cve = "CVE-2026-15328",
    title = "IBM WebSphere Application Server release review: inconsistent HTTP request interpretation (CVE-2026-15328)",
    threshold = ">= 17.0.0.3 and < 26.0.0.8 OR >= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-15328",
      "https://www.ibm.com/support/pages/node/7281625",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 736,
    cve = "CVE-2026-8644",
    title = "IBM WebSphere Application Server release review: identity spoofing vulnerability (CVE-2026-8644)",
    threshold = ">= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-8644",
      "https://www.ibm.com/support/pages/node/7274740",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 749,
    cve = "CVE-2026-8646",
    title = "IBM WebSphere Application Server release review: HTTP request smuggling (CVE-2026-8646)",
    threshold = ">= 17.0.0.3 and < 26.0.0.7 OR >= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-8646",
      "https://www.ibm.com/support/pages/node/7276579",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.7", max_exclusive = true },
    },
  },
  {
    rank = 765,
    cve = "CVE-2026-9006",
    title = "IBM WebSphere Application Server release review: server-side request forgery (CVE-2026-9006)",
    threshold = ">= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-9006",
      "https://www.ibm.com/support/pages/node/7276600",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 781,
    cve = "CVE-2026-9071",
    title = "IBM WebSphere Application Server release review: uncontrolled resource consumption (CVE-2026-9071)",
    threshold = ">= 17.0.0.3 and < 26.0.0.7 OR >= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-9071",
      "https://www.ibm.com/support/pages/node/7276579",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.7", max_exclusive = true },
    },
  },
  {
    rank = 795,
    cve = "CVE-2026-9311",
    title = "IBM WebSphere Application Server release review: remote code execution (CVE-2026-9311)",
    threshold = ">= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-9311",
      "https://www.ibm.com/support/pages/node/7274733",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 809,
    cve = "CVE-2026-9319",
    title = "IBM WebSphere Application Server release review: remote code execution via deserialization (CVE-2026-9319)",
    threshold = ">= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-9319",
      "https://www.ibm.com/support/pages/node/7274738",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 823,
    cve = "CVE-2026-9320",
    title = "IBM WebSphere Application Server release review: denial of service (CVE-2026-9320)",
    threshold = ">= 17.0.0.3 and < 26.0.0.7 OR >= 8.5.0.0 and < 8.5.5.30 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-9320",
      "https://www.ibm.com/support/pages/node/7276579",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.30", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.7", max_exclusive = true },
    },
  },
  {
    rank = 833,
    cve = "CVE-2026-9322",
    title = "IBM WebSphere Application Server release review: uncontrolled resource consumption (CVE-2026-9322)",
    threshold = ">= 17.0.0.3 and < 26.0.0.8 OR >= 8.5.0.0 and < 8.5.5.31 OR >= 9.0.0.0 and < 9.0.5.29",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-9322",
      "https://www.ibm.com/support/pages/node/7278576",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.31", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.29", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 849,
    cve = "CVE-2026-93909",
    title = "IBM WebSphere Application Server Liberty release review: authentication bypass (CVE-2026-93909)",
    threshold = ">= 17.0.0.3 and < 26.0.0.11",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-93909",
      "https://www.ibm.com/support/pages/node/7292236",
    },
    traditional = nil,
    liberty = {
      { min = "17.0.0.3", max = "26.0.0.11", max_exclusive = true },
    },
  },
  {
    rank = 872,
    cve = "CVE-2024-56339",
    title = "IBM WebSphere Application Server release review: information disclosure (CVE-2024-56339)",
    threshold = "exactly 9.0.0.0 OR >= 17.0.0.3 and <= 25.0.0.7",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-56339",
      "https://www.ibm.com/support/pages/node/7239955",
    },
    traditional = {
      { exact = "9.0.0.0" },
    },
    liberty = {
      { min = "17.0.0.3", max = "25.0.0.7" },
    },
  },
  {
    rank = 883,
    cve = "CVE-2025-36038",
    title = "IBM WebSphere Application Server release review: remote code execution (CVE-2025-36038)",
    threshold = ">= 8.5 and < 8.5.5.28 OR >= 9.0 and < 9.0.5.25",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-36038",
      "https://www.ibm.com/support/pages/node/7237967",
    },
    traditional = {
      { min = "8.5", max = "8.5.5.28", max_exclusive = true },
      { min = "9.0", max = "9.0.5.25", max_exclusive = true },
    },
    liberty = nil,
  },
  {
    rank = 893,
    cve = "CVE-2025-36047",
    title = "IBM WebSphere Application Server Liberty release review: denial of service (CVE-2025-36047)",
    threshold = ">= 18.0.0.2 and < 25.0.0.9",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-36047",
      "https://www.ibm.com/support/pages/node/7242086",
    },
    traditional = nil,
    liberty = {
      { min = "18.0.0.2", max = "25.0.0.9", max_exclusive = true },
    },
  },
  {
    rank = 904,
    cve = "CVE-2025-36097",
    title = "IBM WebSphere Application Server release review: denial of service (CVE-2025-36097)",
    threshold = ">= 17.0.0.3 and < 25.0.0.8 OR >= 9.0.0.0 and < 9.0.5.24",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-36097",
      "https://www.ibm.com/support/pages/node/7239856",
    },
    traditional = {
      { min = "9.0.0.0", max = "9.0.5.24", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "25.0.0.8", max_exclusive = true },
    },
  },
  {
    rank = 916,
    cve = "CVE-2025-36124",
    title = "IBM WebSphere Application Server Liberty release review: security bypass (CVE-2025-36124)",
    threshold = ">= 17.0.0.3 and < 25.0.0.9",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-36124",
      "https://www.ibm.com/support/pages/node/7242027",
    },
    traditional = nil,
    liberty = {
      { min = "17.0.0.3", max = "25.0.0.9", max_exclusive = true },
    },
  },
  {
    rank = 934,
    cve = "CVE-2024-22353",
    title = "IBM WebSphere Application Server Liberty release review: denial of service (CVE-2024-22353)",
    threshold = ">= 17.0.0.3 and <= 24.0.0.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-22353",
      "https://exchange.xforce.ibmcloud.com/vulnerabilities/280400",
    },
    traditional = nil,
    liberty = {
      { min = "17.0.0.3", max = "24.0.0.3" },
    },
  },
  {
    rank = 943,
    cve = "CVE-2024-22354",
    title = "IBM WebSphere Application Server release review: XML external entity injection (CVE-2024-22354)",
    threshold = ">= 17.0.0.3 and < 24.0.0.6 OR >= 8.5.0.0 and < 8.5.5.26 OR >= 9.0.0.0 and < 9.0.5.20",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-22354",
      "https://www.ibm.com/support/pages/node/7148426",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.26", max_exclusive = true },
      { min = "9.0.0.0", max = "9.0.5.20", max_exclusive = true },
    },
    liberty = {
      { min = "17.0.0.3", max = "24.0.0.6", max_exclusive = true },
    },
  },
  {
    rank = 952,
    cve = "CVE-2024-25026",
    title = "IBM WebSphere Application Server release review: denial of service (CVE-2024-25026)",
    threshold = ">= 17.0.0.3 and <= 24.0.0.4 OR >= 8.5.0.0 and <= 8.5.5.25 OR >= 9.0.0.0 and <= 9.0.5.19",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-25026",
      "https://exchange.xforce.ibmcloud.com/vulnerabilities/281516",
    },
    traditional = {
      { min = "8.5.0.0", max = "8.5.5.25" },
      { min = "9.0.0.0", max = "9.0.5.19" },
    },
    liberty = {
      { min = "17.0.0.3", max = "24.0.0.4" },
    },
  },
  {
    rank = 960,
    cve = "CVE-2024-27268",
    title = "IBM WebSphere Application Server Liberty release review: denial of service (CVE-2024-27268)",
    threshold = ">= 18.0.0.2 and < 24.0.0.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-27268",
      "https://exchange.xforce.ibmcloud.com/vulnerabilities/284574",
    },
    traditional = nil,
    liberty = {
      { min = "18.0.0.2", max = "24.0.0.5", max_exclusive = true },
    },
  },
  {
    rank = 971,
    cve = "CVE-2023-23477",
    title = "IBM WebSphere Application Server release review: remote code execution (CVE-2023-23477)",
    threshold = "exactly 8.5 OR exactly 9.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-23477",
      "https://exchange.xforce.ibmcloud.com/vulnerabilities/245513",
    },
    traditional = {
      { exact = "8.5" },
      { exact = "9.0" },
    },
    liberty = nil,
  },
  {
    rank = 979,
    cve = "CVE-2023-38737",
    title = "IBM WebSphere Application Server Liberty release review: denial of service (CVE-2023-38737)",
    threshold = ">= 22.0.0.13 and <= 23.0.0.7",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-38737",
      "https://exchange.xforce.ibmcloud.com/vulnerabilities/262567",
    },
    traditional = nil,
    liberty = {
      { min = "22.0.0.13", max = "23.0.0.7" },
    },
  },
}

local ADVISORIES_BY_ID = {}
local TRADITIONAL_RULES = {}
local LIBERTY_RULES = {}

for _, entry in ipairs(CATALOG_ADVISORIES) do
  ADVISORIES_BY_ID[entry.cve] = entry
  if entry.traditional then
    TRADITIONAL_RULES[#TRADITIONAL_RULES + 1] = {
      id = entry.cve,
      ranges = entry.traditional,
      has_unverified_prerequisites = true,
    }
  end
  if entry.liberty then
    LIBERTY_RULES[#LIBERTY_RULES + 1] = {
      id = entry.cve,
      ranges = entry.liberty,
      has_unverified_prerequisites = true,
    }
  end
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
    and v == v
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

local function validate_target_and_args(target, args)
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
    or not is_valid_port(target.port)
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

-- Parse a strict 4-part IBM WebSphere release tuple X.Y.Z.W and classify its
-- edition strictly:
--   traditional: 7.x / 8.x / 9.x
--   liberty:     17.0.* .. 26.0.*
-- Truncated 2-part (e.g. 8.5, 9.0) or 3-part (e.g. 8.5.5, 9.0.5) releases,
-- prereleases, distro suffixes, and unrecognized lines fail closed.
local function classify_websphere_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 64 then
    return nil, nil, "non_upstream_or_malformed_version"
  end
  local lower_raw = raw:lower()
  if contains_any_token(lower_raw, PRERELEASE_TOKENS) then
    return nil, nil, "prerelease_version"
  end
  if contains_any_token(lower_raw, DOWNSTREAM_TOKENS) then
    return nil, nil, "backport_risk"
  end
  if raw:match("^%d+%.%d+$") or raw:match("^%d+%.%d+%.%d+$") then
    return nil, nil, "truncated_version"
  end
  local a, b, c, d = raw:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a or not b or not c or not d then
    return nil, nil, "non_upstream_or_malformed_version"
  end
  local parts = { a, b, c, d }
  for _, p in ipairs(parts) do
    if (#p > 1 and p:sub(1, 1) == "0") or #p > 6 then
      return nil, nil, "non_upstream_or_malformed_version"
    end
  end
  local major = tonumber(a)
  local minor = tonumber(b)
  if not major or not minor then
    return nil, nil, "non_upstream_or_malformed_version"
  end
  if major == 7 or major == 8 or major == 9 then
    return raw, "traditional", nil
  end
  if major >= 17 and major <= 26 and minor == 0 then
    return raw, "liberty", nil
  end
  return nil, nil, "unrecognized_websphere_release_line"
end

local function infer_explicit_edition(lower_descriptor, is_liberty_anchor)
  if is_liberty_anchor or find_plain(lower_descriptor, "liberty", 1) then
    return "liberty"
  end
  if find_plain(lower_descriptor, "traditional", 1)
    or find_plain(lower_descriptor, "network deployment", 1)
    or find_plain(lower_descriptor, "- nd", 1)
    or find_plain(lower_descriptor, "integrated solutions console", 1) then
    return "traditional"
  end
  return nil
end

-- Extract version token and descriptor immediately following a matched anchor
-- inside a bounded single-line snippet.
local function extract_from_anchor_tail(tail, is_liberty_anchor, is_ibm_was_anchor)
  local cut = tail:find("[<\r\n]")
  if cut then
    tail = tail:sub(1, cut - 1)
  end
  local lower_tail = tail:lower()
  local stop_copy = find_plain(lower_tail, "copyright", 1)
  if stop_copy then
    tail = tail:sub(1, stop_copy - 1)
    lower_tail = lower_tail:sub(1, stop_copy - 1)
  end

  local digit_pos = tail:find("%d")
  if not digit_pos then
    return nil, nil
  end
  local descriptor = lower_tail:sub(1, digit_pos - 1)
  if #descriptor > 64 then
    return nil, nil
  end
  -- Allow only expected WebSphere product/edition label characters between
  -- the product anchor and its version token (no unrelated prose sentences).
  if not descriptor:match("^[a-z \t/%-,:%(%)]*$") then
    return nil, nil
  end

  local rest = tail:sub(digit_pos)
  local ver_tok = rest:match("^([0-9][^ \t\r\n<\"',;()%[%]]*)")
  if not ver_tok or not find_plain(ver_tok, ".", 1) then
    return nil, nil
  end
  local after_ver = rest:sub(#ver_tok + 1):lower()
  if ver_tok:sub(-1) == "." and ver_tok:sub(1, -2):match("^%d+%.%d+%.%d+%.%d+$") then
    ver_tok = ver_tok:sub(1, -2)
  end
  if contains_any_token(after_ver, PRERELEASE_TOKENS) or contains_any_token(descriptor, PRERELEASE_TOKENS) then
    return nil, "prerelease_version"
  end
  if contains_any_token(after_ver, DOWNSTREAM_TOKENS) or contains_any_token(descriptor, DOWNSTREAM_TOKENS) then
    return nil, "backport_risk"
  end

  local raw_ver, ver_edition, ver_err = classify_websphere_version(ver_tok)
  if ver_err then
    return nil, ver_err
  end
  local explicit_edition = infer_explicit_edition(descriptor, is_liberty_anchor)
  if explicit_edition and explicit_edition ~= ver_edition then
    return nil, "conflicting_edition_and_version"
  end

  return {
    version = raw_ver,
    edition = ver_edition,
    explicit_edition = explicit_edition,
    is_ibm_was_liberty = (is_ibm_was_anchor and explicit_edition == "liberty") or false,
  }, nil
end

local function parse_server_headers(headers)
  local vals = header_values(headers, "server")
  if type(vals) ~= "table" or #vals == 0 then
    return nil, { saw_ihs = false, saw_open_liberty = false, saw_was_mention = false }, nil
  end

  local candidate = nil
  local flags = {
    saw_ihs = false,
    saw_open_liberty = false,
    saw_was_mention = false,
  }

  local anchors = {
    { text = "ibm websphere application server", liberty = false, ibm_was = true },
    { text = "websphere application server", liberty = false, ibm_was = false },
    { text = "ibm websphere liberty", liberty = true, ibm_was = false },
    { text = "websphere liberty", liberty = true, ibm_was = false },
  }

  for _, raw_hdr in ipairs(vals) do
    if type(raw_hdr) == "string" then
      local trimmed = trim(raw_hdr)
      if #trimmed > 0 and #trimmed <= 512 then
        local lower_hdr = trimmed:lower()
        if find_plain(lower_hdr, "ibm_http_server", 1) then
          flags.saw_ihs = true
        end
        if find_plain(lower_hdr, "open liberty", 1) or find_plain(lower_hdr, "openliberty", 1) then
          flags.saw_open_liberty = true
        end

        local matched_in_hdr = false
        for _, anchor in ipairs(anchors) do
          local pos = find_plain(lower_hdr, anchor.text, 1)
          if pos then
            -- Skip shorter alias when already preceded by "ibm ".
            local skip_alias = false
            if anchor.text == "websphere application server" and pos >= 5 and lower_hdr:sub(pos - 4, pos - 1) == "ibm " then
              skip_alias = true
            elseif anchor.text == "websphere liberty" and pos >= 5 and lower_hdr:sub(pos - 4, pos - 1) == "ibm " then
              skip_alias = true
            end
            if not skip_alias then
              flags.saw_was_mention = true
              local tail = trimmed:sub(pos + #anchor.text)
              local parsed, err = extract_from_anchor_tail(tail, anchor.liberty, anchor.ibm_was)
              if err then
                return nil, flags, err
              end
              if parsed then
                matched_in_hdr = true
                if candidate then
                  if candidate.version ~= parsed.version or candidate.edition ~= parsed.edition then
                    return nil, flags, "conflicting_server_headers"
                  end
                  if parsed.is_ibm_was_liberty then
                    candidate.is_ibm_was_liberty = true
                  end
                else
                  candidate = parsed
                end
              end
            end
          end
        end

        if matched_in_hdr then
          -- Also check the full header for explicit downstream/prerelease tags
          -- outside the immediate version segment.
          if contains_any_token(lower_hdr, PRERELEASE_TOKENS) then
            return nil, flags, "prerelease_version"
          end
          if contains_any_token(lower_hdr, DOWNSTREAM_TOKENS) then
            return nil, flags, "backport_risk"
          end
        end
      end
    end
  end

  return candidate, flags, nil
end

local function parse_html_attribution(resp)
  local flags = {
    saw_open_liberty = false,
    saw_was_mention = false,
    has_ibm_was_liberty = false,
  }
  if type(resp.body) ~= "string" or #resp.body == 0 or not is_html_media(media_type(resp.headers)) then
    return nil, flags, nil
  end

  local scan_body = resp.body:sub(1, MAX_HTML_SCAN_BYTES)
  local lower_body = scan_body:lower()

  if find_plain(lower_body, "open liberty", 1) or find_plain(lower_body, "openliberty", 1) then
    flags.saw_open_liberty = true
  end

  local anchors = {
    { text = "ibm websphere application server", liberty = false, ibm_was = true },
    { text = "websphere application server", liberty = false, ibm_was = false },
    { text = "ibm websphere liberty", liberty = true, ibm_was = false },
    { text = "websphere liberty", liberty = true, ibm_was = false },
  }

  local candidate = nil
  local first_err = nil

  for _, anchor in ipairs(anchors) do
    local pos = 1
    for _ = 1, MAX_ANCHOR_HITS do
      local found = find_plain(lower_body, anchor.text, pos)
      if not found then
        break
      end
      local skip_alias = false
      if anchor.text == "websphere application server" and found >= 5 and lower_body:sub(found - 4, found - 1) == "ibm " then
        skip_alias = true
      elseif anchor.text == "websphere liberty" and found >= 5 and lower_body:sub(found - 4, found - 1) == "ibm " then
        skip_alias = true
      end
      if not skip_alias then
        flags.saw_was_mention = true
        local tail = scan_body:sub(found + #anchor.text, found + #anchor.text + 128)
        local lower_tail = tail:lower()
        if anchor.ibm_was and find_plain(lower_tail, "liberty", 1) then
          local cut = lower_tail:find("[<\r\n]")
          local before_cut = cut and lower_tail:sub(1, cut - 1) or lower_tail
          if find_plain(before_cut, "liberty", 1) then
            flags.has_ibm_was_liberty = true
          end
        end
        local parsed, err = extract_from_anchor_tail(tail, anchor.liberty, anchor.ibm_was)
        if err then
          if not first_err then
            first_err = err
          end
        elseif parsed then
          if parsed.is_ibm_was_liberty then
            flags.has_ibm_was_liberty = true
          end
          if candidate then
            if candidate.version ~= parsed.version or candidate.edition ~= parsed.edition then
              return nil, flags, "conflicting_version_signals"
            end
            if parsed.is_ibm_was_liberty then
              candidate.is_ibm_was_liberty = true
            end
          else
            candidate = parsed
          end
        end
      end
      pos = found + #anchor.text
    end
  end

  if first_err then
    return nil, flags, first_err
  end
  return candidate, flags, nil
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
    return unknown_result("inconclusive", "invalid_target_or_args")
  end

  local req_path = "/"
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
  if resp.status == 401 then
    return unknown_result("inconclusive", "auth_required_status", { http_status = resp.status })
  end
  if resp.status == 403 then
    return unknown_result("inconclusive", "forbidden_status", { http_status = resp.status })
  end
  if resp.status >= 300 and resp.status <= 399 then
    return unknown_result("inconclusive", "redirect_status", { http_status = resp.status })
  end
  if not ALLOWED_HTTP_STATUS[resp.status] then
    return unknown_result("inconclusive", "unexpected_http_status", { http_status = resp.status })
  end

  local srv_cand, srv_flags, srv_err = parse_server_headers(resp.headers)
  if srv_err then
    if srv_err == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    return unknown_result("inconclusive", srv_err)
  end

  local html_cand, html_flags, html_err = parse_html_attribution(resp)
  if html_err then
    if html_err == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    return unknown_result("inconclusive", html_err)
  end

  local saw_open_liberty = srv_flags.saw_open_liberty or html_flags.saw_open_liberty
  local has_ibm_was_liberty = (srv_cand and srv_cand.is_ibm_was_liberty)
    or (html_cand and html_cand.is_ibm_was_liberty)
    or html_flags.has_ibm_was_liberty

  if saw_open_liberty and not has_ibm_was_liberty then
    return unknown_result("inconclusive", "open_liberty_not_websphere")
  end

  local chosen = nil
  local source_kind = nil
  local attribution = {}

  if srv_cand and html_cand then
    if srv_cand.version ~= html_cand.version or srv_cand.edition ~= html_cand.edition then
      return unknown_result("inconclusive", "conflicting_version_signals")
    end
    chosen = srv_cand
    source_kind = "server_header"
    attribution = { "server_header", "html_attribution" }
  elseif srv_cand then
    chosen = srv_cand
    source_kind = "server_header"
    attribution = { "server_header" }
  elseif html_cand then
    chosen = html_cand
    source_kind = "html_attribution"
    attribution = { "html_attribution" }
  else
    if srv_flags.saw_ihs then
      return unknown_result("inconclusive", "bare_ibm_http_server")
    end
    if srv_flags.saw_was_mention or html_flags.saw_was_mention then
      return unknown_result("inconclusive", "missing_websphere_version")
    end
    return unknown_result("inconclusive", "missing_websphere_attribution")
  end

  local raw_ver = chosen.version
  local edition = chosen.edition

  local parse_ok, parsed = pcall(release.parse, raw_ver, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed")
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end
  if #parsed.components ~= 4 then
    return unknown_result("inconclusive", "release_component_mismatch")
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version")
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or raw_ver

  local rules = (edition == "liberty") and LIBERTY_RULES or TRADITIONAL_RULES
  local match_ok, batch, match_err = pcall(release.match_rules, canonical, rules, {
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
    if type(batch.release.components) == "table" and #batch.release.components ~= 4 then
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
        product = "IBM WebSphere Application Server",
        edition = edition,
        observed_release = canonical,
        source_kind = source_kind,
        matched_count = 0,
        attribution = attribution,
        backport_risk = false,
      },
    }
  end

  local findings = {}
  local edition_label = (edition == "liberty") and "Liberty" or "Traditional"
  for _, r in ipairs(matched) do
    local entry = ADVISORIES_BY_ID[r.id]
    local cve = entry.cve
    local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "matched"
    local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or "version_in_affected_range"
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed attributed IBM WebSphere Application Server (%s) release %s via %s matching affected-release review range (%s) for %s; interim fix status, enabled features, and exploitability were not verified.",
        edition_label, canonical, source_kind, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "IBM WebSphere Application Server",
        edition = edition,
        observed_release = canonical,
        source_kind = source_kind,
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
      product = "IBM WebSphere Application Server",
      edition = edition,
      observed_release = canonical,
      source_kind = source_kind,
      matched_count = #findings,
      attribution = attribution,
      backport_risk = false,
    },
    findings = findings,
  }
end

return { api_version = 1, rule = rule, action = action }
