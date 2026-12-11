-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local has_release, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  path = true,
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
  "[%s%(%+%-%.,;/]remi[%s%)%+%-%.,;/]",
  "[%s%(%+%-%.,;/]rhel[%s%)%+%-%.,;/]",
  "[%s%(%+%-%.,;/]suse[%s%)%+%-%.,;/]",
  "[%s%(%+%-%.,;/]kali[%s%)%+%-%.,;/]",
  "[%s%(%+%-%.,;/]el[6789][%s%)%+%-%.,;/]",
  "[%s%(%+%-%.,;/]el10[%s%)%+%-%.,;/]",
  "[%s%(%+%-%.,;/]amzn%d*[%s%)%+%-%.,;/]",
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

local PHP_RULES = {
  {
    id = "CVE-2026-7262",
    ranges = {
      { min = "8.2.0", max = "8.2.31", max_exclusive = true },
      { min = "8.3.0", max = "8.3.31", max_exclusive = true },
      { min = "8.4.0", max = "8.4.21", max_exclusive = true },
      { min = "8.5.0", max = "8.5.6", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-14355",
    ranges = {
      { min = "8.2.0", max = "8.2.32", max_exclusive = true },
      { min = "8.3.0", max = "8.3.32", max_exclusive = true },
      { min = "8.4.0", max = "8.4.23", max_exclusive = true },
      { min = "8.5.0", max = "8.5.8", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-17543",
    ranges = {
      { min = "8.2.0", max = "8.2.33", max_exclusive = true },
      { min = "8.3.0", max = "8.3.33", max_exclusive = true },
      { min = "8.4.0", max = "8.4.24", max_exclusive = true },
      { min = "8.5.0", max = "8.5.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-17544",
    ranges = {
      { min = "8.4.0", max = "8.4.24", max_exclusive = true },
      { min = "8.5.0", max = "8.5.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-17545",
    require_platform = "windows",
    ranges = {
      { min = "8.2.0", max = "8.2.34", max_exclusive = true },
      { min = "8.3.0", max = "8.3.35", max_exclusive = true },
      { min = "8.4.0", max = "8.4.26", max_exclusive = true },
      { min = "8.5.0", max = "8.5.11", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-6104",
    ranges = {
      { min = "8.4.0", max = "8.4.21", max_exclusive = true },
      { min = "8.5.0", max = "8.5.6", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-6722",
    ranges = {
      { min = "8.2.0", max = "8.2.31", max_exclusive = true },
      { min = "8.3.0", max = "8.3.31", max_exclusive = true },
      { min = "8.4.0", max = "8.4.21", max_exclusive = true },
      { min = "8.5.0", max = "8.5.6", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-7258",
    require_platform = "netbsd",
    ranges = {
      { min = "8.2.0", max = "8.2.21", max_exclusive = true },
      { min = "8.3.0", max = "8.3.31", max_exclusive = true },
      { min = "8.4.0", max = "8.4.21", max_exclusive = true },
      { min = "8.5.0", max = "8.5.6", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-7261",
    ranges = {
      { min = "8.2.0", max = "8.2.31", max_exclusive = true },
      { min = "8.3.0", max = "8.3.31", max_exclusive = true },
      { min = "8.4.0", max = "8.4.21", max_exclusive = true },
      { min = "8.5.0", max = "8.5.6", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-7263",
    ranges = {
      { min = "8.4.0", max = "8.4.21", max_exclusive = true },
      { min = "8.5.0", max = "8.5.6", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-7568",
    ranges = {
      { min = "8.2.0", max = "8.2.31", max_exclusive = true },
      { min = "8.3.0", max = "8.3.31", max_exclusive = true },
      { min = "8.4.0", max = "8.4.21", max_exclusive = true },
      { min = "8.5.0", max = "8.5.6", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2022-31631",
    ranges = {
      { min = "8.0.0", max = "8.0.27", max_exclusive = true },
      { min = "8.1.0", max = "8.1.15", max_exclusive = true },
      { min = "8.2.0", max = "8.2.2", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-11235",
    ranges = {
      { min = "8.3.0", max = "8.3.19", max_exclusive = true },
      { min = "8.4.0", max = "8.4.5", max_exclusive = true },
    },
    has_unverified_prerequisites = false,
  },
  {
    id = "CVE-2025-1217",
    ranges = {
      { min = "8.1.0", max = "8.1.32", max_exclusive = true },
      { min = "8.2.0", max = "8.2.28", max_exclusive = true },
      { min = "8.3.0", max = "8.3.19", max_exclusive = true },
      { min = "8.4.0", max = "8.4.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-1219",
    ranges = {
      { min = "8.1.0", max = "8.1.32", max_exclusive = true },
      { min = "8.2.0", max = "8.2.28", max_exclusive = true },
      { min = "8.3.0", max = "8.3.19", max_exclusive = true },
      { min = "8.4.0", max = "8.4.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-1220",
    ranges = {
      { min = "8.1.0", max = "8.1.33", max_exclusive = true },
      { min = "8.2.0", max = "8.2.29", max_exclusive = true },
      { min = "8.3.0", max = "8.3.23", max_exclusive = true },
      { min = "8.4.0", max = "8.4.10", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-14177",
    ranges = {
      { min = "8.1.0", max = "8.1.34", max_exclusive = true },
      { min = "8.2.0", max = "8.2.30", max_exclusive = true },
      { min = "8.3.0", max = "8.3.29", max_exclusive = true },
      { min = "8.4.0", max = "8.4.16", max_exclusive = true },
      { exact = "8.5.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-14178",
    ranges = {
      { min = "8.1.0", max = "8.1.34", max_exclusive = true },
      { min = "8.2.0", max = "8.2.30", max_exclusive = true },
      { min = "8.3.0", max = "8.3.29", max_exclusive = true },
      { min = "8.4.0", max = "8.4.16", max_exclusive = true },
      { min = "8.5.0", max = "8.5.1", max_exclusive = true },
    },
    has_unverified_prerequisites = false,
  },
  {
    id = "CVE-2025-14180",
    ranges = {
      { min = "8.1.0", max = "8.1.34", max_exclusive = true },
      { min = "8.2.0", max = "8.2.30", max_exclusive = true },
      { min = "8.3.0", max = "8.3.29", max_exclusive = true },
      { min = "8.4.0", max = "8.4.16", max_exclusive = true },
      { min = "8.5.0", max = "8.5.1", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-1734",
    ranges = {
      { min = "8.1.0", max = "8.1.32", max_exclusive = true },
      { min = "8.2.0", max = "8.2.28", max_exclusive = true },
      { min = "8.3.0", max = "8.3.19", max_exclusive = true },
      { min = "8.4.0", max = "8.4.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-1735",
    ranges = {
      { min = "8.1.0", max = "8.1.33", max_exclusive = true },
      { min = "8.2.0", max = "8.2.29", max_exclusive = true },
      { min = "8.3.0", max = "8.3.23", max_exclusive = true },
      { min = "8.4.0", max = "8.4.10", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-1736",
    ranges = {
      { min = "8.1.0", max = "8.1.32", max_exclusive = true },
      { min = "8.2.0", max = "8.2.28", max_exclusive = true },
      { min = "8.3.0", max = "8.3.19", max_exclusive = true },
      { min = "8.4.0", max = "8.4.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-1861",
    ranges = {
      { min = "8.1.0", max = "8.1.31", max_exclusive = true },
      { min = "8.2.0", max = "8.2.26", max_exclusive = true },
      { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      { min = "8.4.0", max = "8.4.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-6491",
    ranges = {
      { min = "8.1.0", max = "8.1.33", max_exclusive = true },
      { min = "8.2.0", max = "8.2.29", max_exclusive = true },
      { min = "8.3.0", max = "8.3.23", max_exclusive = true },
      { min = "8.4.0", max = "8.4.10", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-11233",
    ranges = {
      { min = "8.1.0", max = "8.1.31", max_exclusive = true },
      { min = "8.2.0", max = "8.2.26", max_exclusive = true },
      { min = "8.3.0", max = "8.3.14", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-11234",
    ranges = {
      { min = "8.1.0", max = "8.1.31", max_exclusive = true },
      { min = "8.2.0", max = "8.2.26", max_exclusive = true },
      { min = "8.3.0", max = "8.3.14", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-11236",
    ranges = {
      { min = "8.1.0", max = "8.1.31", max_exclusive = true },
      { min = "8.2.0", max = "8.2.26", max_exclusive = true },
      { min = "8.3.0", max = "8.3.14", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-1874",
    ranges = {
      { min = "8.1.0", max = "8.1.28", max_exclusive = true },
      { min = "8.2.0", max = "8.2.18", max_exclusive = true },
      { min = "8.3.0", max = "8.3.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-2757",
    ranges = {
      { min = "8.3.0", max = "8.3.5", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-4577",
    ranges = {
      { min = "8.1.0", max = "8.1.29", max_exclusive = true },
      { min = "8.2.0", max = "8.2.20", max_exclusive = true },
      { min = "8.3.0", max = "8.3.8", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-5458",
    ranges = {
      { min = "7.3.27", max = "7.3.33" },
      { min = "7.4.15", max = "7.4.33" },
      { min = "8.0.2", max = "8.0.30" },
      { min = "8.1.0", max = "8.1.29", max_exclusive = true },
      { min = "8.2.0", max = "8.2.20", max_exclusive = true },
      { min = "8.3.0", max = "8.3.8", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-8927",
    ranges = {
      { min = "8.1.0", max = "8.1.30", max_exclusive = true },
      { min = "8.2.0", max = "8.2.24", max_exclusive = true },
      { min = "8.3.0", max = "8.3.12", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-8932",
    ranges = {
      { min = "8.1.0", max = "8.1.31", max_exclusive = true },
      { min = "8.2.0", max = "8.2.26", max_exclusive = true },
      { min = "8.3.0", max = "8.3.14", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2023-0662",
    ranges = {
      { min = "8.0.0", max = "8.0.28", max_exclusive = true },
      { min = "8.1.0", max = "8.1.16", max_exclusive = true },
      { min = "8.2.0", max = "8.2.3", max_exclusive = true },
    },
    has_unverified_prerequisites = false,
  },
  {
    id = "CVE-2023-3823",
    ranges = {
      { min = "8.0.0", max = "8.0.30", max_exclusive = true },
      { min = "8.1.0", max = "8.1.22", max_exclusive = true },
      { min = "8.2.0", max = "8.2.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2023-3824",
    ranges = {
      { min = "8.0.0", max = "8.0.30", max_exclusive = true },
      { min = "8.1.0", max = "8.1.22", max_exclusive = true },
      { min = "8.2.0", max = "8.2.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2021-21708",
    ranges = {
      { min = "7.4.0", max = "7.4.28", max_exclusive = true },
      { min = "8.0.0", max = "8.0.16", max_exclusive = true },
      { min = "8.1.0", max = "8.1.3", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2022-31625",
    ranges = {
      { min = "7.4.0", max = "7.4.30", max_exclusive = true },
      { min = "8.0.0", max = "8.0.20", max_exclusive = true },
      { min = "8.1.0", max = "8.1.7", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
}

local RULE_META = {
  ["CVE-2026-7262"] = {
    title = "PHP SOAP apache:Map decoder NULL pointer dereference (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-7262",
      "https://github.com/php/php-src/security/advisories/GHSA-hmxp-6pc4-f3vv",
    },
  },
  ["CVE-2026-14355"] = {
    title = "PHP ext/openssl AES-WRAP-PAD memory corruption (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-14355",
      "https://github.com/php/php-src/security/advisories/GHSA-7jrw-539f-x6vr",
    },
  },
  ["CVE-2026-17543"] = {
    title = "PHP ext-pgsql SQL injection via backslash breakout (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-17543",
      "https://github.com/php/php-src/security/advisories/GHSA-7qpv-r5mr-78m4",
    },
  },
  ["CVE-2026-17544"] = {
    title = "PHP bccomp() out-of-bounds write (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-17544",
      "https://github.com/php/php-src/security/advisories/GHSA-x692-q9x7-8c3f",
    },
  },
  ["CVE-2026-17545"] = {
    title = "PHP on Windows reserved device names DoS (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-17545",
      "https://github.com/php/php-src/security/advisories/GHSA-9f67-6fw4-hpfp",
    },
  },
  ["CVE-2026-6104"] = {
    title = "PHP mb_convert_encoding() global buffer over-read (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-6104",
      "https://github.com/php/php-src/security/advisories/GHSA-74r9-qxhc-fx53",
    },
  },
  ["CVE-2026-6722"] = {
    title = "PHP SOAP Apache map use-after-free (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-6722",
      "https://github.com/php/php-src/security/advisories/GHSA-85c2-q967-79q5",
    },
  },
  ["CVE-2026-7258"] = {
    title = "PHP urldecode() out-of-bounds read on NetBSD (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-7258",
      "https://github.com/php/php-src/security/advisories/GHSA-m8rr-4c36-8gq4",
    },
  },
  ["CVE-2026-7261"] = {
    title = "PHP SoapServer session-persisted object use-after-free (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-7261",
      "https://github.com/php/php-src/security/advisories/GHSA-m33r-qmcv-p97q",
    },
  },
  ["CVE-2026-7263"] = {
    title = "PHP DOMNode::C14N() DoS (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-7263",
      "https://github.com/php/php-src/security/advisories/GHSA-4jhr-8w89-j733",
    },
  },
  ["CVE-2026-7568"] = {
    title = "PHP metaphone() signed integer overflow (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-7568",
      "https://github.com/php/php-src/security/advisories/GHSA-96wq-48vp-hh57",
    },
  },
  ["CVE-2022-31631"] = {
    title = "PHP PDO::quote() unquoted string return (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-31631",
      "https://bugs.php.net/bug.php?id=81740",
    },
  },
  ["CVE-2024-11235"] = {
    title = "PHP php_request_shutdown reference counting use-after-free (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-11235",
      "https://github.com/php/php-src/security/advisories/GHSA-rwp7-7vc6-8477",
    },
  },
  ["CVE-2025-1217"] = {
    title = "PHP HTTP stream wrapper folded header parser issue (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1217",
      "https://github.com/php/php-src/security/advisories/GHSA-v8xr-gpvj-cx9g",
    },
  },
  ["CVE-2025-1219"] = {
    title = "PHP libxml streams redirect content-type confusion (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1219",
      "https://github.com/php/php-src/security/advisories/GHSA-p3x9-6h7p-cgfc",
    },
  },
  ["CVE-2025-1220"] = {
    title = "PHP null byte termination in hostnames (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1220",
      "https://github.com/php/php-src/security/advisories/GHSA-3cr5-j632-f35r",
    },
  },
  ["CVE-2025-14177"] = {
    title = "PHP getimagesize memory information leak (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-14177",
      "https://www.cve.org/CVERecord?id=CVE-2025-14177",
    },
  },
  ["CVE-2025-14178"] = {
    title = "PHP array_merge() heap buffer overflow (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-14178",
      "https://github.com/php/php-src/security/advisories/GHSA-h96m-rvf9-jgm2",
    },
  },
  ["CVE-2025-14180"] = {
    title = "PHP PDO quoting NULL pointer dereference (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-14180",
      "https://github.com/php/php-src/security/advisories/GHSA-8xr5-qppj-gvwj",
    },
  },
  ["CVE-2025-1734"] = {
    title = "PHP HTTP stream wrapper invalid header name acceptance (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1734",
      "https://github.com/php/php-src/security/advisories/GHSA-pcmh-g36c-qc44",
    },
  },
  ["CVE-2025-1735"] = {
    title = "PHP pgsql extension missing escape error check (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1735",
      "https://github.com/php/php-src/security/advisories/GHSA-hrwm-9436-5mv3",
    },
  },
  ["CVE-2025-1736"] = {
    title = "PHP HTTP stream wrapper basic auth header check issue (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1736",
      "https://github.com/php/php-src/security/advisories/GHSA-hgf5-96fm-v528",
    },
  },
  ["CVE-2025-1861"] = {
    title = "PHP HTTP stream wrapper redirect location truncation (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-1861",
      "https://github.com/php/php-src/security/advisories/GHSA-52jp-hrpf-2jff",
    },
  },
  ["CVE-2025-6491"] = {
    title = "PHP SOAP extension XML namespace prefix NULL pointer dereference (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-6491",
      "https://github.com/php/php-src/security/advisories/GHSA-453j-q27h-5p8x",
    },
  },
  ["CVE-2024-11233"] = {
    title = "PHP convert.quoted-printable-decode filter overread (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-11233",
      "https://github.com/php/php-src/security/advisories/GHSA-r977-prxv-hc43",
    },
  },
  ["CVE-2024-11234"] = {
    title = "PHP stream context proxy URI CRLF injection (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-11234",
      "https://www.cve.org/CVERecord?id=CVE-2024-11234",
    },
  },
  ["CVE-2024-11236"] = {
    title = "PHP firebird and dblib quoter integer overflow (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-11236",
      "https://www.cve.org/CVERecord?id=CVE-2024-11236",
    },
  },
  ["CVE-2024-1874"] = {
    title = "PHP proc_open() command injection via array parameter (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-1874",
      "https://github.com/php/php-src/security/advisories/GHSA-pc52-254m-w9w7",
    },
  },
  ["CVE-2024-2757"] = {
    title = "PHP mb_encode_mimeheader infinite loop DoS (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-2757",
      "https://github.com/php/php-src/security/advisories/GHSA-fjp9-9hwx-59fq",
    },
  },
  ["CVE-2024-4577"] = {
    title = "PHP-CGI argument injection (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
      "https://www.cve.org/CVERecord?id=CVE-2024-4577",
    },
  },
  ["CVE-2024-5458"] = {
    title = "PHP filter_var FILTER_VALIDATE_URL bypass (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-5458",
      "https://github.com/php/php-src/security/advisories/GHSA-w8qr-v226-r27w",
    },
  },
  ["CVE-2024-8927"] = {
    title = "PHP-CGI cgi.force_redirect bypass (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-8927",
      "https://github.com/php/php-src/security/advisories/GHSA-94p6-54jq-9mwp",
    },
  },
  ["CVE-2024-8932"] = {
    title = "PHP ldap_escape out-of-bounds access (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-8932",
      "https://github.com/php/php-src/security/advisories/GHSA-g665-fm4p-vhff",
    },
  },
  ["CVE-2023-0662"] = {
    title = "PHP multipart request body parsing DoS (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-0662",
      "https://www.cve.org/CVERecord?id=CVE-2023-0662",
    },
  },
  ["CVE-2023-3823"] = {
    title = "PHP XML external entity loading issue (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-3823",
      "https://www.cve.org/CVERecord?id=CVE-2023-3823",
    },
  },
  ["CVE-2023-3824"] = {
    title = "PHP phar_dir_read() buffer overflow and overread (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-3824",
      "https://www.cve.org/CVERecord?id=CVE-2023-3824",
    },
  },
  ["CVE-2021-21708"] = {
    title = "PHP php_filter_float() use-after-free (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21708",
      "https://bugs.php.net/bug.php?id=81708",
    },
  },
  ["CVE-2022-31625"] = {
    title = "PHP php_pgsql_free_params() invalid free (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-31625",
      "https://bugs.php.net/bug.php?id=81720",
    },
  },
}

local function detect_platform(headers)
  local saw_windows = false
  local saw_netbsd = false
  local saw_other = false
  for _, hname in ipairs({ "server", "x-powered-by" }) do
    local vals = header_values(headers, hname)
    if vals then
      for _, raw in ipairs(vals) do
        if type(raw) == "string" then
          local lower = raw:lower()
          if find_plain(lower, "microsoft-iis", 1)
            or find_plain(lower, "win32", 1)
            or find_plain(lower, "win64", 1)
            or find_plain(lower, "(windows)", 1) then
            saw_windows = true
          elseif find_plain(lower, "netbsd", 1) then
            saw_netbsd = true
          elseif find_plain(lower, "(unix)", 1)
            or find_plain(lower, "(linux)", 1)
            or find_plain(lower, "freebsd", 1)
            or find_plain(lower, "openbsd", 1)
            or find_plain(lower, "darwin", 1) then
            saw_other = true
          end
        end
      end
    end
  end
  if saw_windows and not saw_netbsd and not saw_other then
    return "windows"
  end
  if saw_netbsd and not saw_windows and not saw_other then
    return "netbsd"
  end
  if saw_other and not saw_windows and not saw_netbsd then
    return "unix"
  end
  return nil
end

local function extract_php_from_headers(headers)
  local observed_versions = {}
  local backport_candidate = nil
  local saw_backport = false
  local saw_prerelease = false
  local saw_incomplete = false
  local source_kind = nil

  local sources = {
    { name = "x-powered-by", kind = "http_x_powered_by" },
    { name = "server", kind = "http_server_header" },
  }

  for _, src in ipairs(sources) do
    local vals = header_values(headers, src.name)
    if vals then
      for _, raw in ipairs(vals) do
        if type(raw) == "string" then
          local trimmed = trim(raw)
          if trimmed ~= "" then
            local lower = trimmed:lower()
            if has_backport_marker(lower) then
              saw_backport = true
            end
            for tok in trimmed:gmatch("[^%s,;]+") do
              local tlower = tok:lower()
              if tlower == "php" and src.name == "x-powered-by" then
                saw_incomplete = true
              elseif tlower:sub(1, 4) == "php/" then
                local ver_part = tok:sub(5)
                local ver_lower = ver_part:lower()
                if has_backport_marker(ver_lower) then
                  saw_backport = true
                end
                local strict = parse_strict_triplet(ver_part)
                if strict then
                  observed_versions[strict] = true
                  if not source_kind then
                    source_kind = src.kind
                  end
                else
                  local prefix = ver_part:match("^(%d+%.%d+%.%d+)")
                  if prefix then
                    local clean_prefix = parse_strict_triplet(prefix)
                    if clean_prefix then
                      backport_candidate = clean_prefix
                    end
                  end
                  if ver_lower:match("rc%d*$")
                    or ver_lower:match("alpha%d*$")
                    or ver_lower:match("beta%d*$")
                    or ver_lower:match("%-dev$") then
                    saw_prerelease = true
                  elseif ver_part:match("[%+%-~]") then
                    saw_backport = true
                  else
                    saw_incomplete = true
                  end
                end
              end
            end
          end
        end
      end
    end
  end

  local distinct = {}
  for v in pairs(observed_versions) do
    distinct[#distinct + 1] = v
  end

  if saw_backport then
    return {
      version = (#distinct == 1) and distinct[1] or backport_candidate,
      source_kind = source_kind or "http_header",
      backport_risk = true,
      reason = "backport_risk",
    }
  end

  if saw_prerelease then
    return { reason = "prerelease_ambiguous", backport_risk = false }
  end

  if #distinct > 1 then
    return { reason = "ambiguous_php_release", backport_risk = false }
  end

  if #distinct == 1 then
    if saw_incomplete then
      return { reason = "ambiguous_php_release", backport_risk = false }
    end
    return {
      version = distinct[1],
      source_kind = source_kind,
      backport_risk = false,
      platform = detect_platform(headers),
    }
  end

  if saw_incomplete then
    return { reason = "incomplete_release", backport_risk = false }
  end

  return { reason = "php_release_not_observed", backport_risk = false }
end

local function evaluate_php(parsed_hdr)
  local ver_str = parsed_hdr.version
  local backport_risk = parsed_hdr.backport_risk == true

  local ok_p, parsed, parse_err = pcall(release.parse, ver_str, "numeric")
  if not ok_p or type(parsed) ~= "table" or (parse_err ~= nil and parse_err ~= "") then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_parse_failed",
        product = "php",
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
        product = "php",
        backport_risk = backport_risk,
      },
    }
  end

  local canonical = ver_str
  if type(parsed.canonical) == "string" and parsed.canonical ~= "" then
    canonical = parsed.canonical
  end

  local opts = {
    scheme = "numeric",
    backport_risk = backport_risk,
  }
  if type(parsed_hdr.platform) == "string" and parsed_hdr.platform ~= "" then
    opts.platform = parsed_hdr.platform
  end

  local ok_m, batch, match_err = pcall(release.match_rules, ver_str, PHP_RULES, opts)
  if not ok_m or type(batch) ~= "table" or (match_err ~= nil and match_err ~= "") then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_match_failed",
        product = "php",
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
          product = "php",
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
        product = "php",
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
        product = "php",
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
              "HTTP response exposed PHP/%s within affected range for %s; extension, SAPI, platform, and vendor backport state remain unverified.",
              canonical,
              cve
            ),
            references = meta.references,
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = cve,
              advisory_id = cve,
              product = "php",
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
        product = "php",
        observed_release = canonical,
        source_kind = parsed_hdr.source_kind,
        evaluated_rules = #PHP_RULES,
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
        product = "php",
        observed_release = canonical,
        source_kind = parsed_hdr.source_kind,
        evaluated_rules = #PHP_RULES,
        matched_count = 0,
        backport_risk = false,
      },
    }
  end

  return {
    verdict = "not_vulnerable",
    data = {
      outcome = "not_matched",
      product = "php",
      observed_release = canonical,
      source_kind = parsed_hdr.source_kind,
      evaluated_rules = #PHP_RULES,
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

  local ok, resp = pcall(sirius.call, "http.get", req_path)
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

  local parsed_hdr = extract_php_from_headers(resp.headers)
  if parsed_hdr.backport_risk then
    if parsed_hdr.version then
      return evaluate_php(parsed_hdr)
    end
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "backport_risk",
        product = "php",
        backport_risk = true,
      },
    }
  end

  if not parsed_hdr.version then
    return {
      verdict = "unknown",
      data = {
        outcome = (parsed_hdr.reason == "php_release_not_observed") and "not_matched" or "inconclusive",
        reason = parsed_hdr.reason or "incomplete_release",
        product = "php",
        backport_risk = false,
      },
    }
  end

  return evaluate_php(parsed_hdr)
end

return { api_version = 1, action = action }
