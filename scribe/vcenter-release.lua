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

local DEFAULT_SDK_PATH = "/sdk"
local MAX_XML_SCAN_BYTES = 65536

local SOAP_BODY = '<?xml version="1.0" encoding="UTF-8"?>'
  .. '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">'
  .. '<soapenv:Body>'
  .. '<vim25:RetrieveServiceContent>'
  .. '<vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this>'
  .. '</vim25:RetrieveServiceContent>'
  .. '</soapenv:Body>'
  .. '</soapenv:Envelope>'

local PRERELEASE_TOKENS = {
  "beta",
  "alpha",
  "preview",
  "snapshot",
  "nightly",
  "prerelease",
  "pre-release",
  "milestone",
  "canary",
  "-rc",
  ".rc",
  " rc",
  "-dev",
  ".dev",
  " dev",
}

local FAULT_MARKERS = {
  "<faultcode",
  "<faultstring",
  ":fault>",
  ":fault ",
  "<fault>",
  "<fault ",
}

-- Verified VMware / Broadcom vCenter Server build numbers mapped to synthetic
-- 4-part numeric tuples (major.minor.update.letter_index, where a=1..z=26).
-- Synthetic tuples are passed ONLY internally to release.match_rules; user-facing
-- metadata.observed_release and data.observed_release always carry the real
-- SOAP "<version> build-<build>" string.
local VERIFIED_BUILDS = {
  -- vCenter Server 6.5
  ["5973321"]  = { major = 6, minor = 5, update = 1, letter = 0,  tuple = "6.5.1.0",  label = "6.5 Update 1" },
  ["16613358"] = { major = 6, minor = 5, update = 3, letter = 11, tuple = "6.5.3.11", label = "6.5 Update 3k" },
  ["17590285"] = { major = 6, minor = 5, update = 3, letter = 14, tuple = "6.5.3.14", label = "6.5 Update 3n" },
  ["17994927"] = { major = 6, minor = 5, update = 3, letter = 16, tuple = "6.5.3.16", label = "6.5 Update 3p" },
  ["18499837"] = { major = 6, minor = 5, update = 3, letter = 17, tuple = "6.5.3.17", label = "6.5 Update 3q" },
  ["18711281"] = { major = 6, minor = 5, update = 3, letter = 18, tuple = "6.5.3.18", label = "6.5 Update 3r" },
  ["19261680"] = { major = 6, minor = 5, update = 3, letter = 19, tuple = "6.5.3.19", label = "6.5 Update 3s" },
  ["19757181"] = { major = 6, minor = 5, update = 3, letter = 20, tuple = "6.5.3.20", label = "6.5 Update 3t" },
  ["20510539"] = { major = 6, minor = 5, update = 3, letter = 21, tuple = "6.5.3.21", label = "6.5 Update 3u" },

  -- vCenter Server 6.7 (ISO/appliance and vpxd/MOB build variants)
  ["16708996"] = { major = 6, minor = 7, update = 3, letter = 10, tuple = "6.7.3.10", label = "6.7 Update 3j" },
  ["16709110"] = { major = 6, minor = 7, update = 3, letter = 10, tuple = "6.7.3.10", label = "6.7 Update 3j" },
  ["16709044"] = { major = 6, minor = 7, update = 3, letter = 10, tuple = "6.7.3.10", label = "6.7 Update 3j" },
  ["17138064"] = { major = 6, minor = 7, update = 3, letter = 12, tuple = "6.7.3.12", label = "6.7 Update 3l" },
  ["17137327"] = { major = 6, minor = 7, update = 3, letter = 12, tuple = "6.7.3.12", label = "6.7 Update 3l" },
  ["17137232"] = { major = 6, minor = 7, update = 3, letter = 12, tuple = "6.7.3.12", label = "6.7 Update 3l" },
  ["17713310"] = { major = 6, minor = 7, update = 3, letter = 13, tuple = "6.7.3.13", label = "6.7 Update 3m" },
  ["17712750"] = { major = 6, minor = 7, update = 3, letter = 13, tuple = "6.7.3.13", label = "6.7 Update 3m" },
  ["17712713"] = { major = 6, minor = 7, update = 3, letter = 13, tuple = "6.7.3.13", label = "6.7 Update 3m" },
  ["18010531"] = { major = 6, minor = 7, update = 3, letter = 14, tuple = "6.7.3.14", label = "6.7 Update 3n" },
  ["18010599"] = { major = 6, minor = 7, update = 3, letter = 14, tuple = "6.7.3.14", label = "6.7 Update 3n" },
  ["18010560"] = { major = 6, minor = 7, update = 3, letter = 14, tuple = "6.7.3.14", label = "6.7 Update 3n" },
  ["19300125"] = { major = 6, minor = 7, update = 3, letter = 17, tuple = "6.7.3.17", label = "6.7 Update 3q" },
  ["19299595"] = { major = 6, minor = 7, update = 3, letter = 17, tuple = "6.7.3.17", label = "6.7 Update 3q" },
  ["19299562"] = { major = 6, minor = 7, update = 3, letter = 17, tuple = "6.7.3.17", label = "6.7 Update 3q" },
  ["19832974"] = { major = 6, minor = 7, update = 3, letter = 18, tuple = "6.7.3.18", label = "6.7 Update 3r" },
  ["19832280"] = { major = 6, minor = 7, update = 3, letter = 18, tuple = "6.7.3.18", label = "6.7 Update 3r" },
  ["19832247"] = { major = 6, minor = 7, update = 3, letter = 18, tuple = "6.7.3.18", label = "6.7 Update 3r" },
  ["20540798"] = { major = 6, minor = 7, update = 3, letter = 19, tuple = "6.7.3.19", label = "6.7 Update 3s" },
  ["20504362"] = { major = 6, minor = 7, update = 3, letter = 19, tuple = "6.7.3.19", label = "6.7 Update 3s" },
  ["20504301"] = { major = 6, minor = 7, update = 3, letter = 19, tuple = "6.7.3.19", label = "6.7 Update 3s" },

  -- vCenter Server 7.0
  ["17004997"] = { major = 7, minor = 0, update = 1, letter = 1,  tuple = "7.0.1.1",  label = "7.0 Update 1a" },
  ["17005016"] = { major = 7, minor = 0, update = 1, letter = 1,  tuple = "7.0.1.1",  label = "7.0 Update 1a" },
  ["17327517"] = { major = 7, minor = 0, update = 1, letter = 3,  tuple = "7.0.1.3",  label = "7.0 Update 1c" },
  ["17327586"] = { major = 7, minor = 0, update = 1, letter = 3,  tuple = "7.0.1.3",  label = "7.0 Update 1c" },
  ["17920168"] = { major = 7, minor = 0, update = 2, letter = 1,  tuple = "7.0.2.1",  label = "7.0 Update 2a" },
  ["17958471"] = { major = 7, minor = 0, update = 2, letter = 2,  tuple = "7.0.2.2",  label = "7.0 Update 2b" },
  ["18700403"] = { major = 7, minor = 0, update = 3, letter = 0,  tuple = "7.0.3.0",  label = "7.0 Update 3" },
  ["21477706"] = { major = 7, minor = 0, update = 3, letter = 12, tuple = "7.0.3.12", label = "7.0 Update 3l" },
  ["21784236"] = { major = 7, minor = 0, update = 3, letter = 13, tuple = "7.0.3.13", label = "7.0 Update 3m" },
  ["21958406"] = { major = 7, minor = 0, update = 3, letter = 14, tuple = "7.0.3.14", label = "7.0 Update 3n" },
  ["22357613"] = { major = 7, minor = 0, update = 3, letter = 15, tuple = "7.0.3.15", label = "7.0 Update 3o" },
  ["22837322"] = { major = 7, minor = 0, update = 3, letter = 16, tuple = "7.0.3.16", label = "7.0 Update 3p" },
  ["23788036"] = { major = 7, minor = 0, update = 3, letter = 17, tuple = "7.0.3.17", label = "7.0 Update 3q" },
  ["24026615"] = { major = 7, minor = 0, update = 3, letter = 18, tuple = "7.0.3.18", label = "7.0 Update 3r" },
  ["24201990"] = { major = 7, minor = 0, update = 3, letter = 19, tuple = "7.0.3.19", label = "7.0 Update 3s" },
  ["24322018"] = { major = 7, minor = 0, update = 3, letter = 20, tuple = "7.0.3.20", label = "7.0 Update 3t" },

  -- vCenter Server 8.0
  ["21815093"] = { major = 8, minor = 0, update = 1, letter = 1,  tuple = "8.0.1.1",  label = "8.0 Update 1a" },
  ["21860503"] = { major = 8, minor = 0, update = 1, letter = 2,  tuple = "8.0.1.2",  label = "8.0 Update 1b" },
  ["22088981"] = { major = 8, minor = 0, update = 1, letter = 3,  tuple = "8.0.1.3",  label = "8.0 Update 1c" },
  ["22368047"] = { major = 8, minor = 0, update = 1, letter = 4,  tuple = "8.0.1.4",  label = "8.0 Update 1d" },
  ["24005165"] = { major = 8, minor = 0, update = 1, letter = 5,  tuple = "8.0.1.5",  label = "8.0 Update 1e" },
  ["22385739"] = { major = 8, minor = 0, update = 2, letter = 0,  tuple = "8.0.2.0",  label = "8.0 Update 2" },
  ["22617221"] = { major = 8, minor = 0, update = 2, letter = 1,  tuple = "8.0.2.1",  label = "8.0 Update 2a" },
  ["23319993"] = { major = 8, minor = 0, update = 2, letter = 2,  tuple = "8.0.2.2",  label = "8.0 Update 2b" },
  ["23504390"] = { major = 8, minor = 0, update = 2, letter = 3,  tuple = "8.0.2.3",  label = "8.0 Update 2c" },
  ["23929136"] = { major = 8, minor = 0, update = 2, letter = 4,  tuple = "8.0.2.4",  label = "8.0 Update 2d" },
  ["24321653"] = { major = 8, minor = 0, update = 2, letter = 5,  tuple = "8.0.2.5",  label = "8.0 Update 2e" },
  ["24022515"] = { major = 8, minor = 0, update = 3, letter = 0,  tuple = "8.0.3.0",  label = "8.0 Update 3" },
  ["24091160"] = { major = 8, minor = 0, update = 3, letter = 1,  tuple = "8.0.3.1",  label = "8.0 Update 3a" },
  ["24262298"] = { major = 8, minor = 0, update = 3, letter = 2,  tuple = "8.0.3.2",  label = "8.0 Update 3b" },
  ["24262322"] = { major = 8, minor = 0, update = 3, letter = 2,  tuple = "8.0.3.2",  label = "8.0 Update 3b" },
  ["24322831"] = { major = 8, minor = 0, update = 3, letter = 4,  tuple = "8.0.3.4",  label = "8.0 Update 3d" },
  ["24674346"] = { major = 8, minor = 0, update = 3, letter = 5,  tuple = "8.0.3.5",  label = "8.0 Update 3e" },
  ["24853646"] = { major = 8, minor = 0, update = 3, letter = 7,  tuple = "8.0.3.7",  label = "8.0 Update 3g" },
  ["25092719"] = { major = 8, minor = 0, update = 3, letter = 8,  tuple = "8.0.3.8",  label = "8.0 Update 3h" },
  ["25197330"] = { major = 8, minor = 0, update = 3, letter = 9,  tuple = "8.0.3.9",  label = "8.0 Update 3i" },
  ["25413364"] = { major = 8, minor = 0, update = 3, letter = 10, tuple = "8.0.3.10", label = "8.0 Update 3j" },
  ["25600417"] = { major = 8, minor = 0, update = 3, letter = 11, tuple = "8.0.3.11", label = "8.0 Update 3k" },
  ["25934264"] = { major = 8, minor = 0, update = 3, letter = 13, tuple = "8.0.3.13", label = "8.0 Update 3m" },
}

-- Audited 23 Wave 4 VMware vCenter Server advisories with verifiable update/build
-- thresholds (sorted by catalog rank). The remaining 13 rows in the 36-row slice
-- (VMSA-2021-0020, CVE-2021-22049, CVE-2020-3952) carry only bare major.minor
-- CPE entries (6.5:-, 6.7:-, 7.0:-) without update upper bounds in the catalog
-- workbook and are honestly excluded as evidence-limited in accounting.json.
local CATALOG_ADVISORIES = {
  {
    rank = 203,
    cve = "CVE-2021-21972",
    title = "VMware vCenter release review: vRealize Operations plugin RCE (CVE-2021-21972)",
    threshold = "6.5 < 6.5 U3n OR 6.7 < 6.7 U3l OR 7.0 < 7.0 U1c",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21972",
      "https://www.cve.org/CVERecord?id=CVE-2021-21972",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.14", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.12", max_exclusive = true },
      { min = "7.0.0.0", max = "7.0.1.3",  max_exclusive = true },
    },
  },
  {
    rank = 349,
    cve = "CVE-2026-123890",
    title = "VMware vCenter release review: authentication bypass (CVE-2026-123890)",
    threshold = "7.0.* OR 8.0 <= 8.0 U3k OR 9.0 < 9.0.2.0200 OR 9.1 < 9.1.1.0200",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-123890",
      "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495",
    },
    ranges = {
      { min = "7.0.0.0", max = "7.0.999.999" },
      { min = "8.0.0.0", max = "8.0.3.11" },
      { min = "9.0.0.0", max = "9.0.2.200", max_exclusive = true },
      { min = "9.1.0.0", max = "9.1.1.200", max_exclusive = true },
    },
  },
  {
    rank = 358,
    cve = "CVE-2026-59309",
    title = "VMware vCenter release review: authentication bypass (CVE-2026-59309)",
    threshold = "<= 8.0 U3j OR 9.0 < 9.0.2.0100 OR 9.1 < 9.1.0.0300",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-59309",
      "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/38017",
    },
    ranges = {
      { max = "8.0.3.10" },
      { min = "9.0.0.0", max = "9.0.2.100", max_exclusive = true },
      { min = "9.1.0.0", max = "9.1.0.300", max_exclusive = true },
    },
  },
  {
    rank = 368,
    cve = "CVE-2026-59310",
    title = "VMware vCenter release review: directory traversal (CVE-2026-59310)",
    threshold = "<= 8.0 U3j OR 9.0 < 9.0.2.0100 OR 9.1 < 9.1.0.0300",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-59310",
      "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/38017",
    },
    ranges = {
      { max = "8.0.3.10" },
      { min = "9.0.0.0", max = "9.0.2.100", max_exclusive = true },
      { min = "9.1.0.0", max = "9.1.0.300", max_exclusive = true },
    },
  },
  {
    rank = 387,
    cve = "CVE-2021-21986",
    title = "VMware vCenter release review: missing authentication (CVE-2021-21986)",
    threshold = "6.5 < 6.5 U3p OR 6.7 < 6.7 U3n OR 7.0 < 7.0 U2b",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21986",
      "https://www.vmware.com/security/advisories/VMSA-2021-0010.html",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.16", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.14", max_exclusive = true },
      { min = "7.0.0.0", max = "7.0.2.2",  max_exclusive = true },
    },
  },
  {
    rank = 425,
    cve = "CVE-2024-38812",
    title = "VMware vCenter release review: DCERPC heap overflow (CVE-2024-38812)",
    threshold = "7.0 < 7.0 U3t OR 8.0 < 8.0 U2e OR 8.0 U3 .. < 8.0 U3d",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-38812",
      "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24968",
    },
    ranges = {
      { min = "7.0.0.0", max = "7.0.3.20", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.2.5",  max_exclusive = true },
      { min = "8.0.3.0", max = "8.0.3.4",  max_exclusive = true },
    },
  },
  {
    rank = 450,
    cve = "CVE-2023-20892",
    title = "VMware vCenter release review: DCERPC heap overflow (CVE-2023-20892)",
    threshold = "< 7.0 U3m OR 8.0 < 8.0 U1b",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-20892",
      "https://www.vmware.com/security/advisories/VMSA-2023-0014.html",
    },
    ranges = {
      { max = "7.0.3.13", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.1.2", max_exclusive = true },
    },
  },
  {
    rank = 461,
    cve = "CVE-2023-34048",
    title = "VMware vCenter release review: DCERPC out-of-bounds write (CVE-2023-34048)",
    threshold = "4.0 .. 5.5 OR 7.0 < 7.0 U3o OR 8.0 < 8.0 U1d",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-34048",
      "https://www.vmware.com/security/advisories/VMSA-2023-0023.html",
    },
    ranges = {
      { min = "4.0.0.0", max = "5.5.999.999" },
      { min = "7.0.0.0", max = "7.0.3.15", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.1.4",  max_exclusive = true },
    },
  },
  {
    rank = 504,
    cve = "CVE-2024-37079",
    title = "VMware vCenter release review: DCERPC code execution (CVE-2024-37079)",
    threshold = "7.0 < 7.0 U3r OR 8.0 < 8.0 U1e OR 8.0 U2 .. < 8.0 U2d",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-37079",
      "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24453",
    },
    ranges = {
      { min = "7.0.0.0", max = "7.0.3.18", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.1.5",  max_exclusive = true },
      { min = "8.0.2.0", max = "8.0.2.4",  max_exclusive = true },
    },
  },
  {
    rank = 518,
    cve = "CVE-2024-37080",
    title = "VMware vCenter release review: DCERPC code execution (CVE-2024-37080)",
    threshold = "7.0 < 7.0 U3r OR 8.0 < 8.0 U1e OR 8.0 U2 .. < 8.0 U2d",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-37080",
      "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24453",
    },
    ranges = {
      { min = "7.0.0.0", max = "7.0.3.18", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.1.5",  max_exclusive = true },
      { min = "8.0.2.0", max = "8.0.2.4",  max_exclusive = true },
    },
  },
  {
    rank = 531,
    cve = "CVE-2024-37087",
    title = "VMware vCenter release review: denial of service (CVE-2024-37087)",
    threshold = "7.0 < 7.0 U3q OR 8.0 < 8.0 U3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-37087",
      "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24505",
    },
    ranges = {
      { min = "7.0.0.0", max = "7.0.3.17", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.3.0",  max_exclusive = true },
    },
  },
  {
    rank = 560,
    cve = "CVE-2023-20893",
    title = "VMware vCenter release review: DCERPC use-after-free (CVE-2023-20893)",
    threshold = "< 7.0 U3m OR 8.0 < 8.0 U1b",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-20893",
      "https://www.vmware.com/security/advisories/VMSA-2023-0014.html",
    },
    ranges = {
      { max = "7.0.3.13", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.1.2", max_exclusive = true },
    },
  },
  {
    rank = 574,
    cve = "CVE-2023-20894",
    title = "VMware vCenter release review: DCERPC out-of-bounds write (CVE-2023-20894)",
    threshold = "< 7.0 U3m OR 8.0 < 8.0 U1b",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-20894",
      "https://www.vmware.com/security/advisories/VMSA-2023-0014.html",
    },
    ranges = {
      { max = "7.0.3.13", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.1.2", max_exclusive = true },
    },
  },
  {
    rank = 587,
    cve = "CVE-2023-20895",
    title = "VMware vCenter release review: DCERPC authentication bypass (CVE-2023-20895)",
    threshold = "< 7.0 U3m OR 8.0 < 8.0 U1b",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-20895",
      "https://www.vmware.com/security/advisories/VMSA-2023-0014.html",
    },
    ranges = {
      { max = "7.0.3.13", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.1.2", max_exclusive = true },
    },
  },
  {
    rank = 604,
    cve = "CVE-2023-20896",
    title = "VMware vCenter release review: DCERPC out-of-bounds read (CVE-2023-20896)",
    threshold = "4.0 .. < 7.0 U3m OR 8.0 < 8.0 U1b",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-20896",
      "https://www.vmware.com/security/advisories/VMSA-2023-0014.html",
    },
    ranges = {
      { min = "4.0.0.0", max = "7.0.3.13", max_exclusive = true },
      { min = "8.0.0.0", max = "8.0.1.2",  max_exclusive = true },
    },
  },
  {
    rank = 638,
    cve = "CVE-2022-22982",
    title = "VMware vCenter release review: server-side request forgery (CVE-2022-22982)",
    threshold = "6.5 < 6.5 U3t OR 6.7 < 6.7 U3r OR 7.0 < 7.0 U3f",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-22982",
      "https://www.vmware.com/security/advisories/VMSA-2022-0018.html",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.20", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.18", max_exclusive = true },
      { min = "7.0.0.0", max = "7.0.3.6",  max_exclusive = true },
    },
  },
  {
    rank = 655,
    cve = "CVE-2022-31698",
    title = "VMware vCenter release review: Content Library denial of service (CVE-2022-31698)",
    threshold = "6.5 < 6.5 U3u OR 6.7 < 6.7 U3s OR 7.0 < 7.0 U3i",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-31698",
      "https://www.vmware.com/security/advisories/VMSA-2022-0030.html",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.21", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.19", max_exclusive = true },
      { min = "7.0.0.0", max = "7.0.3.9",  max_exclusive = true },
    },
  },
  {
    rank = 677,
    cve = "CVE-2021-21973",
    title = "VMware vCenter release review: vRealize Operations plugin SSRF (CVE-2021-21973)",
    threshold = "6.5 < 6.5 U3n OR 6.7 < 6.7 U3l OR 7.0 < 7.0 U1c",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21973",
      "https://www.vmware.com/security/advisories/VMSA-2021-0002.html",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.14", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.12", max_exclusive = true },
      { min = "7.0.0.0", max = "7.0.1.3",  max_exclusive = true },
    },
  },
  {
    rank = 691,
    cve = "CVE-2021-21980",
    title = "VMware vCenter release review: arbitrary file read (CVE-2021-21980)",
    threshold = "6.5 < 6.5 U3r OR 6.7 < 6.7 U3p",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21980",
      "https://www.vmware.com/security/advisories/VMSA-2021-0027.html",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.18", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.16", max_exclusive = true },
    },
  },
  {
    rank = 707,
    cve = "CVE-2021-21985",
    title = "VMware vCenter release review: Virtual SAN Health Check RCE (CVE-2021-21985)",
    threshold = "6.5 < 6.5 U3p OR 6.7 < 6.7 U3n OR 7.0 < 7.0 U2b",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21985",
      "https://www.vmware.com/security/advisories/VMSA-2021-0010.html",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.16", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.14", max_exclusive = true },
      { min = "7.0.0.0", max = "7.0.2.2",  max_exclusive = true },
    },
  },
  {
    rank = 884,
    cve = "CVE-2020-3976",
    title = "VMware vCenter release review: denial of service (CVE-2020-3976)",
    threshold = "6.5 < 6.5 U3k OR 6.7 < 6.7 U3j OR 7.0 < 7.0b",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-3976",
      "https://www.vmware.com/security/advisories/VMSA-2020-0018.html",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.11", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.10", max_exclusive = true },
      { min = "7.0.0.0", max = "7.0.0.2",  max_exclusive = true },
    },
  },
  {
    rank = 894,
    cve = "CVE-2020-3994",
    title = "VMware vCenter release review: VAMI session hijack (CVE-2020-3994)",
    threshold = "6.5 < 6.5 U3k OR 6.7 < 6.7 U3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-3994",
      "https://www.vmware.com/security/advisories/VMSA-2020-0023.html",
    },
    ranges = {
      { min = "6.5.0.0", max = "6.5.3.11", max_exclusive = true },
      { min = "6.7.0.0", max = "6.7.3.0",  max_exclusive = true },
    },
  },
  {
    rank = 933,
    cve = "CVE-2017-4927",
    title = "VMware vCenter release review: LDAP denial of service (CVE-2017-4927)",
    threshold = "6.0 < 6.0 U3c OR 6.5 < 6.5 U1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-4927",
      "https://www.vmware.com/security/advisories/VMSA-2017-0017.html",
    },
    ranges = {
      { min = "6.0.0.0", max = "6.0.3.3", max_exclusive = true },
      { min = "6.5.0.0", max = "6.5.1.0", max_exclusive = true },
    },
  },
}

local ADVISORIES_BY_ID = {}
local CATALOG_RULES = {}

for _, entry in ipairs(CATALOG_ADVISORIES) do
  ADVISORIES_BY_ID[entry.cve] = entry
  CATALOG_RULES[#CATALOG_RULES + 1] = {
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
  return type(v) == "number" and v >= 1 and v <= 65535 and math.floor(v) == v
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

local function is_xml_media(mt)
  return mt == nil or mt == "" or mt == "text/xml" or mt == "application/xml" or mt == "application/soap+xml"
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

local function is_valid_ns_prefix(prefix)
  if prefix == "" then return true end
  return prefix:match("^[A-Za-z_][A-Za-z0-9_%-%.]*$") ~= nil
end

-- Extract the inner body of a single XML element with local name `local_name`
-- (matching either <local_name ...> or <prefix:local_name ...>). Returns:
--   value, err_reason
-- Fails closed if the element appears more than once or is unclosed.
local function extract_unique_xml_element(xml, local_name, allow_nested)
  local pos = 1
  local found_value = nil
  local count = 0

  for _ = 1, 256 do
    local lt = find_plain(xml, "<", pos)
    if not lt then break end
    local gt = find_plain(xml, ">", lt + 1)
    if not gt then
      return nil, "malformed_xml"
    end

    local tag_inner = xml:sub(lt + 1, gt - 1)
    local first_ch = tag_inner:sub(1, 1)
    if first_ch == "/" or first_ch == "!" or first_ch == "?" then
      pos = gt + 1
    else
      local self_closing = (tag_inner:sub(-1) == "/")
      local raw_name = tag_inner:match("^([^%s/]+)")
      local matched_qname = nil
      if raw_name then
        if raw_name == local_name then
          matched_qname = raw_name
        else
          local colon = find_plain(raw_name, ":", 1)
          if colon then
            local prefix = raw_name:sub(1, colon - 1)
            local lname = raw_name:sub(colon + 1)
            if lname == local_name and is_valid_ns_prefix(prefix) then
              matched_qname = raw_name
            end
          end
        end
      end

      if matched_qname then
        if self_closing then
          return nil, "empty_xml_element"
        end
        local close_tag = "</" .. matched_qname .. ">"
        local close_pos = find_plain(xml, close_tag, gt + 1)
        if not close_pos then
          return nil, "truncated_xml_element"
        end
        local inner = xml:sub(gt + 1, close_pos - 1)
        if not allow_nested and find_plain(inner, "<", 1) then
          return nil, "nested_xml_in_field"
        end
        count = count + 1
        if count > 1 then
          return nil, "conflicting_xml_fields"
        end
        found_value = inner
        pos = close_pos + #close_tag
      else
        pos = gt + 1
      end
    end
  end

  if count == 0 then
    return nil, "missing_xml_element"
  end
  return found_value, nil
end

local function parse_version_parts(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil
  end
  local a, b, c, d = raw:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  local raw_parts
  if a then
    raw_parts = { a, b, c, d }
  else
    a, b, c = raw:match("^(%d+)%.(%d+)%.(%d+)$")
    if a then
      raw_parts = { a, b, c }
    else
      a, b = raw:match("^(%d+)%.(%d+)$")
      if not a then
        return nil
      end
      raw_parts = { a, b }
    end
  end

  local nums = {}
  for i, part in ipairs(raw_parts) do
    if #part == 0 or #part > 6 then
      return nil
    end
    -- Leading zeros are allowed only on the 4th segment of VCF 9.x versions
    -- (e.g. 9.0.2.0100, 9.0.2.0200).
    if i < 4 and #part > 1 and part:sub(1, 1) == "0" then
      return nil
    end
    local n = tonumber(part)
    if not n then
      return nil
    end
    nums[i] = n
  end
  if nums[1] < 1 then
    return nil
  end
  return nums
end

local function is_valid_build(raw)
  if type(raw) ~= "string" or #raw < 4 or #raw > 10 then
    return false
  end
  if raw:sub(1, 1) == "0" then
    return false
  end
  return raw:match("^%d+$") ~= nil
end

local function letter_to_index(ch)
  if ch == nil or ch == "" then
    return 0
  end
  if #ch ~= 1 then
    return nil
  end
  local b = ch:lower():byte(1)
  if b >= 97 and b <= 122 then
    return b - 96
  end
  return nil
end

local function parse_fullname_update(full_name)
  if type(full_name) ~= "string" or full_name == "" then
    return nil
  end

  local maj, min, pat, upd, let, after
  maj, min, pat, upd, let, after = full_name:match("(%d+)%.(%d+)%.(%d+)%s+[Uu]pdate%s*(%d+)([a-zA-Z]?)(.?)")
  if maj and (after == "" or not after:match("[A-Za-z0-9]")) then
    local lidx = letter_to_index(let)
    local maj_n, min_n, pat_n, upd_n = tonumber(maj), tonumber(min), tonumber(pat), tonumber(upd)
    if lidx and maj_n and min_n and pat_n and upd_n then
      if maj_n >= 7 and pat_n ~= upd_n then
        return nil, "conflicting_version_signals"
      end
      local lstr = (let or ""):lower()
      return {
        major = maj_n,
        minor = min_n,
        update = upd_n,
        letter = lidx,
        tuple = string.format("%d.%d.%d.%d", maj_n, min_n, upd_n, lidx),
        label = string.format("%d.%d Update %d%s", maj_n, min_n, upd_n, lstr),
      }, nil
    end
  end

  maj, min, upd, let, after = full_name:match("(%d+)%.(%d+)%s+[Uu]pdate%s*(%d+)([a-zA-Z]?)(.?)")
  if maj and (after == "" or not after:match("[A-Za-z0-9]")) then
    local lidx = letter_to_index(let)
    local maj_n, min_n, upd_n = tonumber(maj), tonumber(min), tonumber(upd)
    if lidx and maj_n and min_n and upd_n then
      local lstr = (let or ""):lower()
      return {
        major = maj_n,
        minor = min_n,
        update = upd_n,
        letter = lidx,
        tuple = string.format("%d.%d.%d.%d", maj_n, min_n, upd_n, lidx),
        label = string.format("%d.%d Update %d%s", maj_n, min_n, upd_n, lstr),
      }, nil
    end
  end

  maj, min, upd, let, after = full_name:match("(%d+)%.(%d+)[_%s]?[Uu](%d+)([a-zA-Z]?)(.?)")
  if maj and (after == "" or not after:match("[A-Za-z0-9]")) then
    local lidx = letter_to_index(let)
    local maj_n, min_n, upd_n = tonumber(maj), tonumber(min), tonumber(upd)
    if lidx and maj_n and min_n and upd_n then
      local lstr = (let or ""):lower()
      return {
        major = maj_n,
        minor = min_n,
        update = upd_n,
        letter = lidx,
        tuple = string.format("%d.%d.%d.%d", maj_n, min_n, upd_n, lidx),
        label = string.format("%d.%d Update %d%s", maj_n, min_n, upd_n, lstr),
      }, nil
    end
  end

  maj, min, let, after = full_name:match("(%d+)%.(%d+)([a-fA-F])(.?)")
  if maj and (after == "" or not after:match("[A-Za-z0-9%.]")) then
    local lidx = letter_to_index(let)
    local maj_n, min_n = tonumber(maj), tonumber(min)
    if lidx and maj_n and min_n then
      local lstr = let:lower()
      return {
        major = maj_n,
        minor = min_n,
        update = 0,
        letter = lidx,
        tuple = string.format("%d.%d.0.%d", maj_n, min_n, lidx),
        label = string.format("%d.%d%s", maj_n, min_n, lstr),
      }, nil
    end
  end

  return nil, nil
end

local function validate_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return nil
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return nil
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string" or target.ip == ""
    or type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or target.ip ~= args.endpoint_ip
    or not is_valid_port(args.endpoint_port)
    or target.port ~= args.endpoint_port then
    return nil
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return nil
  end
  local req_path = DEFAULT_SDK_PATH
  if args.path ~= nil then
    if not valid_path(args.path) then
      return nil
    end
    req_path = args.path
  end
  return req_path
end

local function rule(target, args)
  return validate_target_and_args(target, args) ~= nil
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

local function action(target, args)
  local req_path = validate_target_and_args(target, args)
  if not req_path then
    return { verdict = "unknown" }
  end

  if not release_ok
    or type(release) ~= "table"
    or type(release.parse) ~= "function"
    or type(release.match_rules) ~= "function" then
    return unknown_result("unavailable", "release_module_unavailable")
  end

  local ok, resp = pcall(sirius.call, "http.post", req_path, SOAP_BODY, {
    ["Content-Type"] = "text/xml; charset=utf-8",
    ["SOAPAction"] = '"urn:vim25/7.0"',
  })
  if not ok or type(resp) ~= "table" then
    return unknown_result("inconclusive", "http_request_failed")
  end
  if resp.truncated == true then
    return unknown_result("inconclusive", "truncated_response")
  end
  if type(resp.status) ~= "number" or type(resp.headers) ~= "table" or type(resp.body) ~= "string" or #resp.body == 0 then
    return unknown_result("inconclusive", "invalid_http_response")
  end
  if resp.status ~= 200 then
    return unknown_result("inconclusive", "unexpected_http_status", { http_status = resp.status })
  end
  if not is_xml_media(media_type(resp.headers)) then
    return unknown_result("inconclusive", "unexpected_content_type")
  end
  if #resp.body > MAX_XML_SCAN_BYTES then
    return unknown_result("inconclusive", "oversized_xml_response")
  end

  local body = resp.body
  local lower_body = body:lower()
  if contains_any_token(lower_body, FAULT_MARKERS) then
    return unknown_result("inconclusive", "soap_fault")
  end

  local svc_resp, svc_err = extract_unique_xml_element(body, "RetrieveServiceContentResponse", true)
  if not svc_resp then
    return unknown_result("inconclusive", svc_err == "truncated_xml_element" and "truncated_response" or "invalid_soap_response")
  end

  local about_xml, about_err = extract_unique_xml_element(svc_resp, "about", true)
  if not about_xml then
    return unknown_result("inconclusive", about_err == "truncated_xml_element" and "truncated_response" or "missing_about_info")
  end

  local api_type, api_err = extract_unique_xml_element(about_xml, "apiType", false)
  if api_err then
    return unknown_result("inconclusive", api_err == "conflicting_xml_fields" and "conflicting_xml_fields" or "unattributed_vcenter_identity")
  end
  api_type = trim(api_type)
  if api_type == "HostAgent" then
    return unknown_result("inconclusive", "non_vcenter_esxi_hostagent")
  end
  if api_type ~= "VirtualCenter" then
    return unknown_result("inconclusive", "unattributed_vcenter_identity")
  end

  local product_line_id, pl_err = extract_unique_xml_element(about_xml, "productLineId", false)
  if pl_err then
    return unknown_result("inconclusive", pl_err == "conflicting_xml_fields" and "conflicting_xml_fields" or "unattributed_vcenter_identity")
  end
  product_line_id = trim(product_line_id)
  if product_line_id ~= "vpx" then
    return unknown_result("inconclusive", "unattributed_vcenter_identity")
  end

  local raw_version, ver_err = extract_unique_xml_element(about_xml, "version", false)
  if ver_err then
    return unknown_result("inconclusive", ver_err == "conflicting_xml_fields" and "conflicting_xml_fields" or "missing_version_field")
  end
  raw_version = trim(raw_version)

  local raw_build, bld_err = extract_unique_xml_element(about_xml, "build", false)
  if bld_err then
    return unknown_result("inconclusive", bld_err == "conflicting_xml_fields" and "conflicting_xml_fields" or "missing_build_field")
  end
  raw_build = trim(raw_build)

  local raw_full_name, fn_err = extract_unique_xml_element(about_xml, "fullName", false)
  if fn_err and fn_err ~= "missing_xml_element" then
    return unknown_result("inconclusive", fn_err == "conflicting_xml_fields" and "conflicting_xml_fields" or "invalid_fullname_field")
  end
  raw_full_name = trim(raw_full_name or "")

  local raw_name, name_err = extract_unique_xml_element(about_xml, "name", false)
  if name_err and name_err ~= "missing_xml_element" then
    return unknown_result("inconclusive", name_err == "conflicting_xml_fields" and "conflicting_xml_fields" or "invalid_name_field")
  end
  raw_name = trim(raw_name or "")

  if contains_any_token(raw_version:lower(), PRERELEASE_TOKENS)
    or contains_any_token(raw_build:lower(), PRERELEASE_TOKENS)
    or contains_any_token(raw_full_name:lower(), PRERELEASE_TOKENS)
    or contains_any_token(raw_name:lower(), PRERELEASE_TOKENS) then
    return unknown_result("inconclusive", "prerelease_version")
  end

  local ver_parts = parse_version_parts(raw_version)
  if not ver_parts then
    return unknown_result("inconclusive", "malformed_version_field")
  end
  if not is_valid_build(raw_build) then
    return unknown_result("inconclusive", "malformed_build_field")
  end

  -- Cross-check fullName build and major.minor against <build> and <version>.
  if raw_full_name ~= "" then
    local fn_build = raw_full_name:match("[Bb]uild[-%s]+(%d+)")
    if fn_build and fn_build ~= raw_build then
      return unknown_result("inconclusive", "conflicting_version_signals")
    end
    local fn_maj_s, fn_min_s = raw_full_name:match("(%d+)%.(%d+)")
    if fn_maj_s and fn_min_s then
      if tonumber(fn_maj_s) ~= ver_parts[1] or tonumber(fn_min_s) ~= ver_parts[2] then
        return unknown_result("inconclusive", "conflicting_version_signals")
      end
    end
  end

  local observed_release = raw_version .. " build-" .. raw_build

  local fn_info, fn_parse_err = parse_fullname_update(raw_full_name)
  if fn_parse_err then
    return unknown_result("inconclusive", fn_parse_err)
  end
  if fn_info then
    if fn_info.major ~= ver_parts[1] or fn_info.minor ~= ver_parts[2] then
      return unknown_result("inconclusive", "conflicting_version_signals")
    end
    if ver_parts[1] >= 7 and ver_parts[3] ~= nil and ver_parts[3] ~= fn_info.update then
      return unknown_result("inconclusive", "conflicting_version_signals")
    end
  end

  local build_info = VERIFIED_BUILDS[raw_build]
  if build_info then
    if build_info.major ~= ver_parts[1] or build_info.minor ~= ver_parts[2] then
      return unknown_result("inconclusive", "conflicting_version_signals")
    end
    if ver_parts[1] >= 7 and ver_parts[3] ~= nil and ver_parts[3] ~= build_info.update then
      return unknown_result("inconclusive", "conflicting_version_signals")
    end
  end

  if fn_info and build_info and fn_info.tuple ~= build_info.tuple then
    return unknown_result("inconclusive", "conflicting_version_signals")
  end

  local synthetic_tuple = nil
  local release_label = nil
  local attribution_source = nil

  if fn_info and build_info then
    synthetic_tuple = build_info.tuple
    release_label = build_info.label
    attribution_source = "fullname_and_verified_build"
  elseif fn_info then
    synthetic_tuple = fn_info.tuple
    release_label = fn_info.label
    attribution_source = "fullname_update_label"
  elseif build_info then
    synthetic_tuple = build_info.tuple
    release_label = build_info.label
    attribution_source = "verified_build"
  elseif ver_parts[1] >= 9 and #ver_parts == 4 then
    synthetic_tuple = string.format("%d.%d.%d.%d", ver_parts[1], ver_parts[2], ver_parts[3], ver_parts[4])
    release_label = raw_version
    attribution_source = "numeric_9x_version"
  else
    return unknown_result("inconclusive", "build_update_ambiguous", {
      product = "VMware vCenter Server",
      observed_release = observed_release,
      build = raw_build,
    })
  end

  local parse_ok, parsed = pcall(release.parse, synthetic_tuple, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed")
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version")
  end
  if #parsed.components ~= 4 then
    return unknown_result("inconclusive", "release_component_mismatch")
  end
  local canonical_tuple = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or synthetic_tuple

  local match_ok, batch, match_err = pcall(release.match_rules, canonical_tuple, CATALOG_RULES, {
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
  end

  local matched = collect_matched_rules(batch)
  if #matched == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        product = "VMware vCenter Server",
        observed_release = observed_release,
        release_label = release_label,
        build = raw_build,
        attribution_source = attribution_source,
        matched_count = 0,
        backport_risk = false,
      },
    }
  end

  local findings = {}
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
        "Observed corroborated VMware vCenter Server %s (%s) matching affected-release review range (%s) for %s; plugin state, async patches, workarounds, and exploitability were not verified.",
        observed_release, release_label, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "VMware vCenter Server",
        observed_release = observed_release,
        release_label = release_label,
        build = raw_build,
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
      product = "VMware vCenter Server",
      observed_release = observed_release,
      release_label = release_label,
      build = raw_build,
      attribution_source = attribution_source,
      matched_count = #findings,
      backport_risk = false,
    },
    findings = findings,
  }
end

return { api_version = 1, rule = rule, action = action }
