-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local release_ok, release = pcall(require, "release")

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  product = true,
  path = true,
}

local VALID_PRODUCTS = {
  nagios_xi = true,
  weblogic = true,
  teamcity = true,
  exchange = true,
  webmin = true,
}

local DEFAULT_PATHS = {
  nagios_xi = "/nagiosxi/login.php",
  weblogic = "/console/login/LoginForm.jsp",
  teamcity = "/login.html",
  exchange = "/owa/auth/logon.aspx",
  webmin = "/",
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local MAX_SCAN_BYTES = 131072
local MAX_TAG_SCAN = 128

local PRERELEASE_TOKENS = {
  "-rc",
  ".rc",
  "snapshot",
  "alpha",
  "beta",
  "milestone",
  "preview",
  "-dev",
  ".dev",
  "nightly",
  "canary",
  "-pre",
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
  "custom",
}

-- Audited 10 Wave 4 Nagios XI advisories (sorted by catalog rank).
-- CalVer releases (e.g. 2024R1.2.2, 2014R1.3) are normalized to dotted numeric
-- form (2024.1.2.2, 2014.1.3) for range matching while preserving the raw
-- observed release string in observed_release.
local NAGIOS_XI_ADVISORIES = {
  {
    rank = 695,
    cve = "CVE-2024-54960",
    title = "Nagios XI release review: SQL injection (CVE-2024-54960)",
    threshold = "exactly 2024R1.2.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-54960",
      "https://www.cve.org/CVERecord?id=CVE-2024-54960",
    },
    ranges = {
      { exact = "2024.1.2.2" },
    },
  },
  {
    rank = 726,
    cve = "CVE-2023-48082",
    title = "Nagios XI release review: cross-site scripting (CVE-2023-48082)",
    threshold = "5.x < 5.11.3 OR CalVer < 2014 OR 2014R1.0..2014R2.7",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-48082",
      "https://www.cve.org/CVERecord?id=CVE-2023-48082",
    },
    ranges = {
      { min = "5.0.0", max = "5.11.3", max_exclusive = true },
      { min = "2009.0", max = "2014.0", max_exclusive = true },
      { exact = "2014.1.0" },
      { exact = "2014.1.1" },
      { exact = "2014.1.2" },
      { exact = "2014.1.3" },
      { exact = "2014.1.4" },
      { exact = "2014.2.0" },
      { exact = "2014.2.1" },
      { exact = "2014.2.2" },
      { exact = "2014.2.3" },
      { exact = "2014.2.4" },
      { exact = "2014.2.5" },
      { exact = "2014.2.6" },
      { exact = "2014.2.7" },
    },
  },
  {
    rank = 740,
    cve = "CVE-2024-24401",
    title = "Nagios XI release review: SQL injection (CVE-2024-24401)",
    threshold = "exactly 2024R1.0.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-24401",
      "https://www.cve.org/CVERecord?id=CVE-2024-24401",
    },
    ranges = {
      { exact = "2024.1.0.1" },
    },
  },
  {
    rank = 756,
    cve = "CVE-2024-24402",
    title = "Nagios XI release review: improper privilege management (CVE-2024-24402)",
    threshold = "exactly 2024R1.0.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-24402",
      "https://www.cve.org/CVERecord?id=CVE-2024-24402",
    },
    ranges = {
      { exact = "2024.1.0.1" },
    },
  },
  {
    rank = 786,
    cve = "CVE-2023-48084",
    title = "Nagios XI release review: SQL injection (CVE-2023-48084)",
    threshold = "< 5.11.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-48084",
      "https://www.nagios.com/products/security/",
    },
    ranges = {
      { max = "5.11.3", max_exclusive = true },
    },
  },
  {
    rank = 801,
    cve = "CVE-2023-48085",
    title = "Nagios XI release review: code execution (CVE-2023-48085)",
    threshold = "< 5.11.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-48085",
      "https://www.nagios.com/products/security/",
    },
    ranges = {
      { max = "5.11.3", max_exclusive = true },
    },
  },
  {
    rank = 839,
    cve = "CVE-2021-36363",
    title = "Nagios XI release review: incorrect default permissions (CVE-2021-36363)",
    threshold = "< 5.8.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-36363",
      "https://assets.nagios.com/downloads/nagiosxi/CHANGES-5.TXT",
    },
    ranges = {
      { max = "5.8.5", max_exclusive = true },
    },
  },
  {
    rank = 854,
    cve = "CVE-2021-36365",
    title = "Nagios XI release review: incorrect default permissions (CVE-2021-36365)",
    threshold = "< 5.8.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-36365",
      "https://assets.nagios.com/downloads/nagiosxi/CHANGES-5.TXT",
    },
    ranges = {
      { max = "5.8.5", max_exclusive = true },
    },
  },
  {
    rank = 863,
    cve = "CVE-2021-37348",
    title = "Nagios XI release review: local file inclusion in index.php (CVE-2021-37348)",
    threshold = "< 5.8.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-37348",
      "https://www.nagios.com/downloads/nagios-xi/change-log/",
    },
    ranges = {
      { max = "5.8.5", max_exclusive = true },
    },
  },
  {
    rank = 876,
    cve = "CVE-2021-37350",
    title = "Nagios XI release review: SQL injection (CVE-2021-37350)",
    threshold = "< 5.8.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-37350",
      "https://www.nagios.com/downloads/nagios-xi/change-log/",
    },
    ranges = {
      { max = "5.8.5", max_exclusive = true },
    },
  },
}

-- Audited 5 Wave 4 Oracle WebLogic Server advisories (sorted by catalog rank).
-- CPU patch level cannot be established unauthenticated from the base 5-part
-- version string alone; has_unverified_prerequisites is always true.
local WEBLOGIC_ADVISORIES = {
  {
    rank = 484,
    cve = "CVE-2020-14750",
    title = "Oracle WebLogic Server release review: Console vulnerability (CVE-2020-14750)",
    threshold = "exactly 10.3.6.0.0 OR 12.1.3.0.0 OR 12.2.1.3.0 OR 12.2.1.4.0 OR 14.1.1.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-14750",
      "https://www.oracle.com/security-alerts/alert-cve-2020-14750.html",
    },
    ranges = {
      { exact = "10.3.6.0.0" },
      { exact = "12.1.3.0.0" },
      { exact = "12.2.1.3.0" },
      { exact = "12.2.1.4.0" },
      { exact = "14.1.1.0.0" },
    },
  },
  {
    rank = 494,
    cve = "CVE-2020-14882",
    title = "Oracle WebLogic Server release review: Console vulnerability (CVE-2020-14882)",
    threshold = "exactly 10.3.6.0.0 OR 12.1.3.0.0 OR 12.2.1.3.0 OR 12.2.1.4.0 OR 14.1.1.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-14882",
      "https://www.oracle.com/security-alerts/cpuoct2020.html",
    },
    ranges = {
      { exact = "10.3.6.0.0" },
      { exact = "12.1.3.0.0" },
      { exact = "12.2.1.3.0" },
      { exact = "12.2.1.4.0" },
      { exact = "14.1.1.0.0" },
    },
  },
  {
    rank = 506,
    cve = "CVE-2020-2883",
    title = "Oracle WebLogic Server release review: Core vulnerability (CVE-2020-2883)",
    threshold = "exactly 10.3.6.0.0 OR 12.1.3.0.0 OR 12.2.1.3.0 OR 12.2.1.4.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-2883",
      "https://www.oracle.com/security-alerts/cpuapr2020.html",
    },
    ranges = {
      { exact = "10.3.6.0.0" },
      { exact = "12.1.3.0.0" },
      { exact = "12.2.1.3.0" },
      { exact = "12.2.1.4.0" },
    },
  },
  {
    rank = 548,
    cve = "CVE-2018-3191",
    title = "Oracle WebLogic Server release review: WLS Core Components vulnerability (CVE-2018-3191)",
    threshold = "exactly 10.3.6.0.0 OR 12.1.3.0.0 OR 12.2.1.3.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-3191",
      "https://www.cve.org/CVERecord?id=CVE-2018-3191",
    },
    ranges = {
      { exact = "10.3.6.0.0" },
      { exact = "12.1.3.0.0" },
      { exact = "12.2.1.3.0" },
    },
  },
  {
    rank = 563,
    cve = "CVE-2018-3245",
    title = "Oracle WebLogic Server release review: WLS Core Components vulnerability (CVE-2018-3245)",
    threshold = "exactly 10.3.6.0.0 OR 12.1.3.0.0 OR 12.2.1.3.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-3245",
      "https://www.cve.org/CVERecord?id=CVE-2018-3245",
    },
    ranges = {
      { exact = "10.3.6.0.0" },
      { exact = "12.1.3.0.0" },
      { exact = "12.2.1.3.0" },
    },
  },
}

-- Audited Wave 4 JetBrains TeamCity advisory (Rank 204).
local TEAMCITY_ADVISORIES = {
  {
    rank = 204,
    cve = "CVE-2024-27198",
    title = "JetBrains TeamCity release review: authentication bypass (CVE-2024-27198)",
    threshold = "< 2023.11.4",
    references = {
      "https://www.jetbrains.com/privacy-security/issues-fixed/",
      "https://nvd.nist.gov/vuln/detail/CVE-2024-27198",
    },
    ranges = {
      { max = "2023.11.4", max_exclusive = true },
    },
  },
}

-- Audited Wave 4 Microsoft Exchange Server advisory (Rank 202, ProxyLogon).
-- Exact per-CU Mar21SU (KB5000871) fixed build boundaries across Exchange
-- Server 2013 (15.0), 2016 (15.1), and 2019 (15.2) so patched CUs do not
-- falsely match higher CU upper bounds.
local EXCHANGE_ADVISORIES = {
  {
    rank = 202,
    cve = "CVE-2021-26855",
    title = "Microsoft Exchange Server release review: SSRF ProxyLogon affected build (CVE-2021-26855)",
    threshold = "Exchange 2013 CU<=23 (< 15.0.1497.12 per CU), Exchange 2016 CU<=19 (< 15.1.2176.9 per CU), Exchange 2019 CU<=8 (< 15.2.792.10 per CU)",
    references = {
      "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-26855",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-26855",
    },
    ranges = {
      -- Exchange Server 2013 (15.0)
      { min = "15.0.0.0", max = "15.0.1395.0", max_exclusive = true },
      { min = "15.0.1395.0", max = "15.0.1395.12", max_exclusive = true },
      { min = "15.0.1473.0", max = "15.0.1473.6", max_exclusive = true },
      { min = "15.0.1497.0", max = "15.0.1497.12", max_exclusive = true },
      -- Exchange Server 2016 (15.1)
      { min = "15.1.0.0", max = "15.1.1415.0", max_exclusive = true },
      { min = "15.1.1415.0", max = "15.1.1415.10", max_exclusive = true },
      { min = "15.1.1466.0", max = "15.1.1466.16", max_exclusive = true },
      { min = "15.1.1531.0", max = "15.1.1531.12", max_exclusive = true },
      { min = "15.1.1591.0", max = "15.1.1591.18", max_exclusive = true },
      { min = "15.1.1713.0", max = "15.1.1713.10", max_exclusive = true },
      { min = "15.1.1779.0", max = "15.1.1779.8", max_exclusive = true },
      { min = "15.1.1847.0", max = "15.1.1847.12", max_exclusive = true },
      { min = "15.1.1913.0", max = "15.1.1913.12", max_exclusive = true },
      { min = "15.1.1979.0", max = "15.1.1979.8", max_exclusive = true },
      { min = "15.1.2044.0", max = "15.1.2044.13", max_exclusive = true },
      { min = "15.1.2106.0", max = "15.1.2106.13", max_exclusive = true },
      { min = "15.1.2176.0", max = "15.1.2176.9", max_exclusive = true },
      -- Exchange Server 2019 (15.2)
      { min = "15.2.221.0", max = "15.2.221.18", max_exclusive = true },
      { min = "15.2.330.0", max = "15.2.330.11", max_exclusive = true },
      { min = "15.2.397.0", max = "15.2.397.11", max_exclusive = true },
      { min = "15.2.464.0", max = "15.2.464.15", max_exclusive = true },
      { min = "15.2.529.0", max = "15.2.529.13", max_exclusive = true },
      { min = "15.2.595.0", max = "15.2.595.8", max_exclusive = true },
      { min = "15.2.659.0", max = "15.2.659.12", max_exclusive = true },
      { min = "15.2.721.0", max = "15.2.721.13", max_exclusive = true },
      { min = "15.2.792.0", max = "15.2.792.10", max_exclusive = true },
    },
  },
}

-- Audited Wave 4 Webmin / Usermin advisory (Rank 206).
-- Separate rule tables enforce distinct thresholds (< 2.680 vs < 2.580).
local WEBMIN_ADVISORIES = {
  {
    rank = 206,
    cve = "CVE-2026-149213",
    title = "Webmin release review: MiniServ external authentication bypass (CVE-2026-149213)",
    threshold = "Webmin < 2.680",
    references = {
      "https://www.vulncheck.com/advisories/webmin-before-2.680-and-usermin-before-2.580-authentication-bypass-via-miniserv-external-authentication-newline-injection",
      "https://nvd.nist.gov/vuln/detail/CVE-2026-149213",
    },
    ranges = {
      { max = "2.680", max_exclusive = true },
    },
  },
}

local USERMIN_ADVISORIES = {
  {
    rank = 206,
    cve = "CVE-2026-149213",
    title = "Usermin release review: MiniServ external authentication bypass (CVE-2026-149213)",
    threshold = "Usermin < 2.580",
    references = {
      "https://www.vulncheck.com/advisories/webmin-before-2.680-and-usermin-before-2.580-authentication-bypass-via-miniserv-external-authentication-newline-injection",
      "https://nvd.nist.gov/vuln/detail/CVE-2026-149213",
    },
    ranges = {
      { max = "2.580", max_exclusive = true },
    },
  },
}

local function compile_catalog(advisories)
  local by_id = {}
  local rules = {}
  for _, entry in ipairs(advisories) do
    by_id[entry.cve] = entry
    rules[#rules + 1] = {
      id = entry.cve,
      ranges = entry.ranges,
      has_unverified_prerequisites = true,
    }
  end
  return by_id, rules
end

local NAGIOS_XI_BY_ID, NAGIOS_XI_RULES = compile_catalog(NAGIOS_XI_ADVISORIES)
local WEBLOGIC_BY_ID, WEBLOGIC_RULES = compile_catalog(WEBLOGIC_ADVISORIES)
local TEAMCITY_BY_ID, TEAMCITY_RULES = compile_catalog(TEAMCITY_ADVISORIES)
local EXCHANGE_BY_ID, EXCHANGE_RULES = compile_catalog(EXCHANGE_ADVISORIES)
local WEBMIN_BY_ID, WEBMIN_RULES = compile_catalog(WEBMIN_ADVISORIES)
local USERMIN_BY_ID, USERMIN_RULES = compile_catalog(USERMIN_ADVISORIES)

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

local function is_valid_port(port)
  return type(port) == "number"
    and port >= 1
    and port <= 65535
    and math.floor(port) == port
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

local function validate_invocation(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false, nil
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false, nil
    end
  end
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string" or target.ip == ""
    or type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
    or target.ip ~= args.endpoint_ip
    or not is_valid_port(args.endpoint_port)
    or target.port ~= args.endpoint_port
    or type(args.product) ~= "string"
    or not VALID_PRODUCTS[args.product] then
    return false, nil
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return false, nil
  end
  local req_path = DEFAULT_PATHS[args.product]
  if args.path ~= nil then
    if not valid_path(args.path) then
      return false, nil
    end
    req_path = args.path
  end
  return true, req_path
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

local function extract_html_attr(tag_orig, tag_lower, attr_name)
  local pos = 1
  local len = #tag_lower
  for _ = 1, 24 do
    local s = find_plain(tag_lower, attr_name, pos)
    if not s then return nil end
    local prev = (s > 1) and tag_lower:sub(s - 1, s - 1) or " "
    if prev:match("[%s/<]") then
      local after = s + #attr_name
      local rest_lower = tag_lower:sub(after)
      local eq_rel = rest_lower:match("^%s*=%s*()")
      if eq_rel then
        local val_start = after + eq_rel - 1
        local ch = tag_orig:sub(val_start, val_start)
        if ch == '"' or ch == "'" then
          local end_q = find_plain(tag_orig, ch, val_start + 1)
          if end_q then
            return trim(tag_orig:sub(val_start + 1, end_q - 1))
          end
        else
          local raw = tag_orig:sub(val_start):match("^([^%s/>]+)")
          if raw then
            return trim(raw)
          end
        end
      end
    end
    pos = s + #attr_name
    if pos > len then break end
  end
  return nil
end

local function valid_numeric_parts(parts)
  for _, p in ipairs(parts) do
    if #p == 0 or #p > 6 then
      return false
    end
    if #p > 1 and p:sub(1, 1) == "0" then
      return false
    end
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

-- =========================================================================
-- Product 1: Nagios XI
-- =========================================================================

local function normalize_nagios_xi_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil, nil, nil
  end
  local lower_raw = raw:lower()
  if contains_any_token(lower_raw, PRERELEASE_TOKENS) then
    return nil, nil, "prerelease_version"
  end
  if contains_any_token(lower_raw, DOWNSTREAM_TOKENS) then
    return nil, nil, "backport_risk"
  end

  local y, a, b, c = raw:match("^(20%d%d)[Rr](%d+)%.(%d+)%.(%d+)$")
  if y and a and b and c then
    if not valid_numeric_parts({ y, a, b, c }) then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    local obs = y .. "R" .. a .. "." .. b .. "." .. c
    local norm = y .. "." .. a .. "." .. b .. "." .. c
    return obs, norm, 4
  end

  y, a, b = raw:match("^(20%d%d)[Rr](%d+)%.(%d+)$")
  if y and a and b then
    if not valid_numeric_parts({ y, a, b }) then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    local obs = y .. "R" .. a .. "." .. b
    local norm = y .. "." .. a .. "." .. b
    return obs, norm, 3
  end

  y, a = raw:match("^(20%d%d)[Rr](%d+)$")
  if y and a then
    if not valid_numeric_parts({ y, a }) then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    local obs = y .. "R" .. a
    local norm = y .. "." .. a
    return obs, norm, 2
  end

  a, b, c = raw:match("^(%d+)%.(%d+)%.(%d+)$")
  if a and b and c then
    if not valid_numeric_parts({ a, b, c }) then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    local major = tonumber(a)
    if not major or major < 1 or major >= 100 then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    return raw, raw, 3
  end

  return nil, nil, "non_upstream_or_malformed_version"
end

local function extract_nagios_xi(resp)
  local mt = media_type(resp.headers)
  if not is_html_media(mt) then
    return nil, "unsupported_content_type"
  end
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return nil, "empty_http_body"
  end
  local body = resp.body:sub(1, MAX_SCAN_BYTES)
  local lower_body = body:lower()

  local signals = {}
  if tag_contains(lower_body, "<title", "nagios xi") then
    signals[#signals + 1] = "html_title_nagios_xi"
  end
  if find_plain(lower_body, "nagios xi", 1) then
    signals[#signals + 1] = "html_brand_nagios_xi"
  end
  if #signals == 0 then
    return nil, "uncorroborated_nagios_xi_identity"
  end

  -- 1) Hidden input <input type="hidden" name="version" value="...">
  local input_ver = nil
  local pos = 1
  for _ = 1, MAX_TAG_SCAN do
    local s = find_plain(lower_body, "<input", pos)
    if not s then break end
    local next_ch = lower_body:sub(s + 6, s + 6)
    if next_ch:match("[%s/>]") then
      local close = find_plain(lower_body, ">", s + 6)
      if not close then break end
      local tag_orig = body:sub(s, close)
      local tag_lower = lower_body:sub(s, close)
      local name_val = extract_html_attr(tag_orig, tag_lower, "name")
      local type_val = extract_html_attr(tag_orig, tag_lower, "type")
      if name_val and name_val:lower() == "version"
        and (type_val == nil or type_val:lower() == "hidden") then
        local val = extract_html_attr(tag_orig, tag_lower, "value")
        if val and val ~= "" then
          if input_ver and input_ver:lower() ~= val:lower() then
            return nil, "conflicting_version_signals"
          end
          input_ver = val
        end
      end
      pos = close + 1
    else
      pos = s + 6
    end
  end
  if input_ver then
    signals[#signals + 1] = "html_hidden_version_input"
  end

  -- 2) Footer / explicit text "Nagios XI <version>" or "Nagios XI Version <version>"
  local text_ver = nil
  local tpos = 1
  for _ = 1, 24 do
    local s = find_plain(lower_body, "nagios xi", tpos)
    if not s then break end
    local after_orig = body:sub(s + 9, s + 96)
    local line = after_orig:match("^([^<\r\n]+)") or ""
    local cand = line:match("^%s+[Vv]ersion%s+([0-9][%w%.%-_%+]+)")
      or line:match("^%s+([0-9][%w%.%-_%+]+)")
    if cand then
      local lower_line = line:lower()
      if contains_any_token(lower_line, DOWNSTREAM_TOKENS) then
        return nil, "backport_risk"
      end
      if contains_any_token(lower_line, PRERELEASE_TOKENS) then
        return nil, "prerelease_version"
      end
      if text_ver and text_ver:lower() ~= cand:lower() then
        return nil, "conflicting_version_signals"
      end
      text_ver = cand
    end
    tpos = s + 9
  end
  if text_ver then
    signals[#signals + 1] = "html_nagios_xi_version_text"
  end

  if input_ver and text_ver and input_ver:lower() ~= text_ver:lower() then
    return nil, "conflicting_version_signals"
  end

  local raw_ver = input_ver or text_ver
  if not raw_ver then
    return nil, "missing_version_evidence"
  end

  local obs, norm, parts_or_err = normalize_nagios_xi_version(raw_ver)
  if not obs then
    return nil, parts_or_err
  end

  local source_kind = input_ver and "nagios_xi_hidden_input" or "nagios_xi_login_footer"
  return {
    product_name = "Nagios XI",
    observed_release = obs,
    normalized_release = norm,
    part_count = parts_or_err,
    source_kind = source_kind,
    corroboration = signals,
    rules = NAGIOS_XI_RULES,
    advisories = NAGIOS_XI_BY_ID,
  }, nil
end

-- =========================================================================
-- Product 2: Oracle WebLogic Server
-- =========================================================================

local function parse_strict_weblogic_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil, "non_upstream_or_malformed_version"
  end
  local lower_raw = raw:lower()
  if contains_any_token(lower_raw, PRERELEASE_TOKENS) then
    return nil, "prerelease_version"
  end
  if contains_any_token(lower_raw, DOWNSTREAM_TOKENS) then
    return nil, "backport_risk"
  end
  local a, b, c, d, e = raw:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a or not b or not c or not d or not e then
    return nil, "non_upstream_or_malformed_version"
  end
  if not valid_numeric_parts({ a, b, c, d, e }) then
    return nil, "non_upstream_or_malformed_version"
  end
  local major = tonumber(a)
  if not major or major < 1 then
    return nil, "non_upstream_or_malformed_version"
  end
  return 5, nil
end

local function extract_weblogic(resp)
  local signals = {}
  local hdr_ver = nil
  local server_vals = header_values(resp.headers, "server")
  if type(server_vals) == "table" then
    for _, val in ipairs(server_vals) do
      if type(val) == "string" then
        local lv = val:lower()
        local pos = find_plain(lv, "weblogic server", 1)
        if pos then
          if contains_any_token(lv, DOWNSTREAM_TOKENS) then
            return nil, "backport_risk"
          end
          if contains_any_token(lv, PRERELEASE_TOKENS) then
            return nil, "prerelease_version"
          end
          signals[#signals + 1] = "header_weblogic_server"
          local after = val:sub(pos + 15)
          local v = after:match("^%s+[Vv]ersion:?%s*([0-9][%w%.%-_%+]+)")
            or after:match("^%s+([0-9][%w%.%-_%+]+)")
          if v then
            if hdr_ver and hdr_ver ~= v then
              return nil, "conflicting_version_signals"
            end
            hdr_ver = v
          end
        end
      end
    end
  end

  local body_ver = nil
  local mt = media_type(resp.headers)
  if type(resp.body) == "string" and #resp.body > 0 and is_html_media(mt) then
    local body = resp.body:sub(1, MAX_SCAN_BYTES)
    local lower_body = body:lower()
    if tag_contains(lower_body, "<title", "weblogic server") then
      signals[#signals + 1] = "html_title_weblogic"
    end
    if find_plain(lower_body, "weblogic server", 1) then
      signals[#signals + 1] = "html_brand_weblogic_server"
    end
    local pos = 1
    for _ = 1, 16 do
      local s = find_plain(lower_body, "weblogic server version:", pos)
      if not s then break end
      local after = body:sub(s + 24, s + 120)
      local line = after:match("^([^<\r\n]+)") or ""
      local lower_line = line:lower()
      if contains_any_token(lower_line, DOWNSTREAM_TOKENS) then
        return nil, "backport_risk"
      end
      if contains_any_token(lower_line, PRERELEASE_TOKENS) then
        return nil, "prerelease_version"
      end
      local v = line:match("^%s*([0-9][%w%.%-_%+]+)")
      if v then
        if body_ver and body_ver ~= v then
          return nil, "conflicting_version_signals"
        end
        body_ver = v
      end
      pos = s + 24
    end
    if body_ver then
      signals[#signals + 1] = "html_weblogic_version"
    end
  end

  if #signals == 0 then
    return nil, "uncorroborated_weblogic_identity"
  end
  if hdr_ver and body_ver and hdr_ver ~= body_ver then
    return nil, "conflicting_version_signals"
  end

  local raw_ver = body_ver or hdr_ver
  if not raw_ver then
    return nil, "missing_version_evidence"
  end

  local parts, err = parse_strict_weblogic_version(raw_ver)
  if not parts then
    return nil, err
  end

  local source_kind = body_ver and "weblogic_console_login" or "weblogic_server_header"
  return {
    product_name = "Oracle WebLogic Server",
    observed_release = raw_ver,
    normalized_release = raw_ver,
    part_count = parts,
    source_kind = source_kind,
    corroboration = signals,
    rules = WEBLOGIC_RULES,
    advisories = WEBLOGIC_BY_ID,
  }, nil
end

-- =========================================================================
-- Product 3: JetBrains TeamCity
-- =========================================================================

local function normalize_teamcity_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil, nil, "non_upstream_or_malformed_version"
  end
  local lower_raw = raw:lower()
  if contains_any_token(lower_raw, PRERELEASE_TOKENS) or find_plain(lower_raw, "eap", 1) then
    return nil, nil, "prerelease_version"
  end
  if contains_any_token(lower_raw, DOWNSTREAM_TOKENS) then
    return nil, nil, "backport_risk"
  end

  -- CalVer: YYYY.MM.P or YYYY.MM (allowing 01..09 month normalization to 1..9)
  local y, m, p = raw:match("^(20%d%d)%.(%d%d?)%.(%d+)$")
  if y and m and p then
    if (#p > 1 and p:sub(1, 1) == "0") or #p > 6 or m == "00" or m == "0" then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    local mn = tonumber(m)
    if not mn or mn < 1 or mn > 12 then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    return raw, y .. "." .. tostring(mn) .. "." .. p, 3
  end

  y, m = raw:match("^(20%d%d)%.(%d%d?)$")
  if y and m then
    if m == "00" or m == "0" then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    local mn = tonumber(m)
    if not mn or mn < 1 or mn > 12 then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    return raw, y .. "." .. tostring(mn), 2
  end

  -- Legacy TeamCity versions (e.g., 10.0.5, 9.1.7)
  local a, b, c = raw:match("^(%d+)%.(%d+)%.(%d+)$")
  if a and b and c then
    if not valid_numeric_parts({ a, b, c }) then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    local maj = tonumber(a)
    if not maj or maj < 1 or maj > 20 then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    return raw, raw, 3
  end

  a, b = raw:match("^(%d+)%.(%d+)$")
  if a and b then
    if not valid_numeric_parts({ a, b }) then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    local maj = tonumber(a)
    if not maj or maj < 1 or maj > 20 then
      return nil, nil, "non_upstream_or_malformed_version"
    end
    return raw, raw, 2
  end

  return nil, nil, "non_upstream_or_malformed_version"
end

local function extract_teamcity(resp)
  local mt = media_type(resp.headers)
  if not is_html_media(mt) then
    return nil, "unsupported_content_type"
  end
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return nil, "empty_http_body"
  end
  local body = resp.body:sub(1, MAX_SCAN_BYTES)
  local lower_body = body:lower()

  local has_jetbrains = find_plain(lower_body, "jetbrains", 1) ~= nil
  local has_teamcity = find_plain(lower_body, "teamcity", 1) ~= nil
  if not (has_jetbrains and has_teamcity) then
    return nil, "uncorroborated_teamcity_identity"
  end

  local signals = { "html_brand_jetbrains_teamcity" }
  if tag_contains(lower_body, "<title", "teamcity") then
    signals[#signals + 1] = "html_title_teamcity"
  end

  local raw_ver = nil
  local function record_ver(v, line_lower)
    if contains_any_token(line_lower, DOWNSTREAM_TOKENS) then
      return "backport_risk"
    end
    if contains_any_token(line_lower, PRERELEASE_TOKENS)
      or find_plain(line_lower, " eap", 1)
      or find_plain(line_lower, "(eap", 1)
      or find_plain(line_lower, "-eap", 1) then
      return "prerelease_version"
    end
    if raw_ver and raw_ver ~= v then
      return "conflicting_version_signals"
    end
    raw_ver = v
    return nil
  end

  -- Pattern 1: "TeamCity [Enterprise|Professional] <ver>"
  local pos = 1
  for _ = 1, 24 do
    local s = find_plain(lower_body, "teamcity", pos)
    if not s then break end
    local after = body:sub(s + 8, s + 120)
    local line = after:match("^([^<\r\n]+)") or ""
    local v = line:match("^%s+[Ee]nterprise%s+([0-9][%w%.%-_%+]+)")
      or line:match("^%s+[Pp]rofessional%s+([0-9][%w%.%-_%+]+)")
      or line:match("^%s+[Vv]ersion%s+([0-9][%w%.%-_%+]+)")
      or line:match("^%s+([0-9][%w%.%-_%+]+)")
    if v then
      local err = record_ver(v, line:lower())
      if err then return nil, err end
    end
    pos = s + 8
  end

  -- Pattern 2: "Version <ver>" (e.g. footer "Version 2023.11.3 (build 147512)")
  local vpos = 1
  for _ = 1, 24 do
    local s = find_plain(lower_body, "version", vpos)
    if not s then break end
    local prev = (s > 1) and lower_body:sub(s - 1, s - 1) or " "
    if not prev:match("[%w_]") then
      local after = body:sub(s + 7, s + 96)
      local line = after:match("^([^<\r\n]+)") or ""
      local v = line:match("^%s*:?%s*([0-9]+%.[0-9][%w%.%-_%+]*)")
      if v then
        local err = record_ver(v, line:lower())
        if err then return nil, err end
      end
    end
    vpos = s + 7
  end

  if not raw_ver then
    return nil, "missing_version_evidence"
  end

  local obs, norm, parts_or_err = normalize_teamcity_version(raw_ver)
  if not obs then
    return nil, parts_or_err
  end

  signals[#signals + 1] = "html_teamcity_version"
  return {
    product_name = "JetBrains TeamCity",
    observed_release = obs,
    normalized_release = norm,
    part_count = parts_or_err,
    source_kind = "teamcity_login_html",
    corroboration = signals,
    rules = TEAMCITY_RULES,
    advisories = TEAMCITY_BY_ID,
  }, nil
end

-- =========================================================================
-- Product 4: Microsoft Exchange Server (ProxyLogon)
-- =========================================================================

local function parse_strict_exchange_build(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil, "non_upstream_or_malformed_version"
  end
  local lower_raw = raw:lower()
  if contains_any_token(lower_raw, PRERELEASE_TOKENS) then
    return nil, "prerelease_version"
  end
  if contains_any_token(lower_raw, DOWNSTREAM_TOKENS) then
    return nil, "backport_risk"
  end
  local a, b, c, d = raw:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a or not b or not c or not d then
    return nil, "truncated_or_malformed_build"
  end
  if not valid_numeric_parts({ a, b, c, d }) then
    return nil, "non_upstream_or_malformed_version"
  end
  if a ~= "15" then
    return nil, "unsupported_exchange_major"
  end
  return 4, nil
end

local function extract_exchange(resp)
  local signals = {}
  local hdr_ver = nil

  local owa_vals = header_values(resp.headers, "x-owa-version")
  if type(owa_vals) == "table" and #owa_vals > 0 then
    for _, val in ipairs(owa_vals) do
      if type(val) == "string" then
        local t = trim(val)
        if t ~= "" then
          if hdr_ver and hdr_ver ~= t then
            return nil, "conflicting_version_signals"
          end
          hdr_ver = t
        end
      end
    end
  end

  local fe = header_first(resp.headers, "x-feserver")
  if type(fe) == "string" and trim(fe) ~= "" then
    signals[#signals + 1] = "header_x_feserver"
  end
  local be = header_first(resp.headers, "x-beserver")
  if type(be) == "string" and trim(be) ~= "" then
    signals[#signals + 1] = "header_x_beserver"
  end
  local cbe = header_first(resp.headers, "x-calculatedbetarget")
  if type(cbe) == "string" and trim(cbe) ~= "" then
    signals[#signals + 1] = "header_x_calculatedbetarget"
  end
  local corr = header_first(resp.headers, "x-owa-correlationid")
  if type(corr) == "string" and trim(corr) ~= "" then
    signals[#signals + 1] = "header_x_owa_correlationid"
  end

  local body_ver = nil
  local mt = media_type(resp.headers)
  if type(resp.body) == "string" and #resp.body > 0 and is_html_media(mt) then
    local body = resp.body:sub(1, MAX_SCAN_BYTES)
    local lower_body = body:lower()
    if tag_contains(lower_body, "<title", "outlook")
      or find_plain(lower_body, "outlook web app", 1)
      or find_plain(lower_body, "microsoft exchange", 1)
      or find_plain(lower_body, "logon.aspx", 1) then
      signals[#signals + 1] = "html_exchange_owa_branding"
    end

    local pos = 1
    for _ = 1, 32 do
      local s = find_plain(lower_body, "/owa/auth/", pos)
      if not s then break end
      local after = body:sub(s + 10, s + 64)
      local seg = after:match("^([0-9][^/\"'%s<>]+)/")
      if seg then
        if body_ver and body_ver ~= seg then
          return nil, "conflicting_version_signals"
        end
        body_ver = seg
      end
      pos = s + 10
    end
  end

  if #signals == 0 then
    return nil, "uncorroborated_exchange_identity"
  end

  if hdr_ver and body_ver and hdr_ver ~= body_ver then
    return nil, "conflicting_version_signals"
  end

  local raw_ver = hdr_ver or body_ver
  if not raw_ver then
    return nil, "missing_version_evidence"
  end

  local parts, err = parse_strict_exchange_build(raw_ver)
  if not parts then
    return nil, err
  end

  if hdr_ver then
    signals[#signals + 1] = "header_x_owa_version"
  end
  if body_ver then
    signals[#signals + 1] = "html_owa_auth_path_version"
  end

  local source_kind = hdr_ver and "exchange_x_owa_version" or "exchange_owa_asset_path"
  return {
    product_name = "Microsoft Exchange Server",
    observed_release = raw_ver,
    normalized_release = raw_ver,
    part_count = parts,
    source_kind = source_kind,
    corroboration = signals,
    rules = EXCHANGE_RULES,
    advisories = EXCHANGE_BY_ID,
  }, nil
end

-- =========================================================================
-- Product 5: Webmin / Usermin
-- =========================================================================

local function parse_strict_webmin_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil, "non_upstream_or_malformed_version"
  end
  local lower_raw = raw:lower()
  if contains_any_token(lower_raw, PRERELEASE_TOKENS) then
    return nil, "prerelease_version"
  end
  if contains_any_token(lower_raw, DOWNSTREAM_TOKENS) then
    return nil, "backport_risk"
  end
  local a, b, c = raw:match("^(%d+)%.(%d+)%.(%d+)$")
  local parts
  if a and b and c then
    parts = { a, b, c }
  else
    a, b = raw:match("^(%d+)%.(%d+)$")
    if not a or not b then
      return nil, "non_upstream_or_malformed_version"
    end
    parts = { a, b }
  end
  if not valid_numeric_parts(parts) then
    return nil, "non_upstream_or_malformed_version"
  end
  local major = tonumber(parts[1])
  if not major or major < 1 then
    return nil, "non_upstream_or_malformed_version"
  end
  return #parts, nil
end

local function extract_webmin(resp)
  local server_vals = header_values(resp.headers, "server")
  if type(server_vals) ~= "table" or #server_vals == 0 then
    return nil, "missing_miniserv_header"
  end

  local raw_ver = nil
  for _, val in ipairs(server_vals) do
    if type(val) == "string" then
      local trimmed = trim(val)
      local lv = trimmed:lower()
      if find_plain(lv, "miniserv/", 1) then
        if contains_any_token(lv, DOWNSTREAM_TOKENS) then
          return nil, "backport_risk"
        end
        if contains_any_token(lv, PRERELEASE_TOKENS) then
          return nil, "prerelease_version"
        end
        local pos = find_plain(lv, "miniserv/", 1)
        local ver = trimmed:sub(pos + 9):match("^([^%s;]+)")
        if not ver or ver == "" then
          return nil, "missing_version_evidence"
        end
        if raw_ver and raw_ver ~= ver then
          return nil, "conflicting_version_signals"
        end
        raw_ver = ver
      end
    end
  end

  if not raw_ver then
    return nil, "missing_miniserv_header"
  end

  local mt = media_type(resp.headers)
  if not is_html_media(mt) then
    return nil, "unsupported_content_type"
  end
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return nil, "ambiguous_miniserv_product"
  end

  local body = resp.body:sub(1, MAX_SCAN_BYTES)
  local lower_body = body:lower()

  local has_webmin = tag_contains(lower_body, "<title", "webmin")
    or find_plain(lower_body, "login to webmin", 1) ~= nil
    or find_plain(lower_body, "webmin", 1) ~= nil
  local has_usermin = tag_contains(lower_body, "<title", "usermin")
    or find_plain(lower_body, "login to usermin", 1) ~= nil
    or find_plain(lower_body, "usermin", 1) ~= nil

  if has_webmin == has_usermin then
    return nil, "ambiguous_miniserv_product"
  end

  local parts, err = parse_strict_webmin_version(raw_ver)
  if not parts then
    return nil, err
  end

  if has_webmin then
    return {
      product_name = "Webmin",
      observed_release = raw_ver,
      normalized_release = raw_ver,
      part_count = parts,
      source_kind = "miniserv_header_webmin_html",
      corroboration = { "header_miniserv", "html_brand_webmin" },
      rules = WEBMIN_RULES,
      advisories = WEBMIN_BY_ID,
    }, nil
  end

  return {
    product_name = "Usermin",
    observed_release = raw_ver,
    normalized_release = raw_ver,
    part_count = parts,
    source_kind = "miniserv_header_usermin_html",
    corroboration = { "header_miniserv", "html_brand_usermin" },
    rules = USERMIN_RULES,
    advisories = USERMIN_BY_ID,
  }, nil
end

local EXTRACTORS = {
  nagios_xi = extract_nagios_xi,
  weblogic = extract_weblogic,
  teamcity = extract_teamcity,
  exchange = extract_exchange,
  webmin = extract_webmin,
}

local function collect_matched_rules(batch, advisories_by_id)
  if type(batch) ~= "table" or type(batch.results) ~= "table" then
    return {}
  end
  local matched = {}
  local seen = {}
  for _, r in ipairs(batch.results) do
    if type(r) == "table"
      and type(r.id) == "string"
      and advisories_by_id[r.id] ~= nil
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
  local ok = validate_invocation(target, args)
  return ok == true
end

local function action(target, args)
  local ok, req_path = validate_invocation(target, args)
  if not ok then
    return { verdict = "unknown" }
  end

  if not release_ok
    or type(release) ~= "table"
    or type(release.parse) ~= "function"
    or type(release.match_rules) ~= "function" then
    return unknown_result("unavailable", "release_module_unavailable")
  end

  local call_ok, resp = pcall(sirius.call, "http.get", req_path)
  if not call_ok or type(resp) ~= "table" then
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

  local extractor = EXTRACTORS[args.product]
  local ext, ext_err = extractor(resp)
  if not ext then
    if ext_err == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    return unknown_result("inconclusive", ext_err)
  end

  local parse_ok, parsed = pcall(release.parse, ext.normalized_release, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed")
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end
  if #parsed.components ~= ext.part_count then
    return unknown_result("inconclusive", "release_component_mismatch")
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version")
  end
  local canonical_norm = (type(parsed.canonical) == "string" and parsed.canonical ~= "")
    and parsed.canonical or ext.normalized_release

  local match_ok, batch, match_err = pcall(release.match_rules, canonical_norm, ext.rules, {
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
    if type(batch.release.components) == "table" and #batch.release.components ~= ext.part_count then
      return unknown_result("inconclusive", "release_component_mismatch")
    end
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical_norm = batch.release.canonical
    end
  end

  local matched = collect_matched_rules(batch, ext.advisories)
  if #matched == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        product = ext.product_name,
        product_key = args.product,
        observed_release = ext.observed_release,
        normalized_release = canonical_norm,
        source_kind = ext.source_kind,
        matched_count = 0,
        corroboration = ext.corroboration,
        backport_risk = false,
      },
    }
  end

  local findings = {}
  for _, r in ipairs(matched) do
    local entry = ext.advisories[r.id]
    local cve = entry.cve
    local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "matched"
    local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or "prerequisites_unverified"
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed corroborated %s release %s (%s) matching affected-release review range (%s) for %s; patch/CPU state, deployment configuration, and exploitability were not verified.",
        ext.product_name, ext.observed_release, ext.source_kind, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = ext.product_name,
        product_key = args.product,
        observed_release = ext.observed_release,
        normalized_release = canonical_norm,
        source_kind = ext.source_kind,
        match_outcome = match_outcome,
        match_reason = match_reason,
        prerequisites_verified = false,
        exploitation_verified = false,
        backport_risk = false,
      },
    }
  end

  return {
    verdict = "unknown",
    data = {
      outcome = "review",
      product = ext.product_name,
      product_key = args.product,
      observed_release = ext.observed_release,
      normalized_release = canonical_norm,
      source_kind = ext.source_kind,
      matched_count = #findings,
      corroboration = ext.corroboration,
      backport_risk = false,
    },
    findings = findings,
  }
end

return { api_version = 1, rule = rule, action = action }
