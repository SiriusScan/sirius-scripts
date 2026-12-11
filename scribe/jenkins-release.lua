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
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
  [401] = true,
  [403] = true,
}

local PRERELEASE_TOKENS = {
  "-rc",
  ".rc",
  "snapshot",
  "alpha",
  "beta",
  "milestone",
  "preview",
}

local DOWNSTREAM_TOKENS = {
  "cloudbees",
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
  "enterprise",
  "custom",
}

local MAX_HTML_SCAN_BYTES = 65536

-- Audited 32 Wave 4 Jenkins core catalog advisories (sorted by catalog rank).
-- Weekly releases have 2 numeric components (2.X); LTS releases have 3 numeric
-- components (2.X.Y). Keeping separate weekly and lts range tables prevents
-- 3-part LTS builds (e.g. patched 2.440.3) from falsely matching Weekly < X.Y
-- upper bounds (e.g. < 2.442).
local CATALOG_ADVISORIES = {
  {
    rank = 227,
    cve = "CVE-2026-117618",
    title = "Jenkins core release review: HTTP race condition (CVE-2026-117618)",
    threshold = "< 2.580.2 OR < 2.588",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-117618",
      "https://www.jenkins.io/security/advisory/2026-10-28/#SECURITY-4122",
    },
    weekly = { { max = "2.588", max_exclusive = true } },
    lts = { { max = "2.580.2", max_exclusive = true } },
  },
  {
    rank = 236,
    cve = "CVE-2025-67635",
    title = "Jenkins core release review: HTTP denial of service (CVE-2025-67635)",
    threshold = "< 2.528.3 OR < 2.541",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-67635",
      "https://www.jenkins.io/security/advisory/2025-12-10/#SECURITY-3630",
    },
    weekly = { { max = "2.541", max_exclusive = true } },
    lts = { { max = "2.528.3", max_exclusive = true } },
  },
  {
    rank = 244,
    cve = "CVE-2024-23897",
    title = "Jenkins core release review: CLI path traversal / arbitrary file read (CVE-2024-23897)",
    threshold = "< 2.426.3 OR < 2.442",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-23897",
      "https://www.jenkins.io/security/advisory/2024-01-24/#SECURITY-3314",
    },
    weekly = { { max = "2.442", max_exclusive = true } },
    lts = { { max = "2.426.3", max_exclusive = true } },
  },
  {
    rank = 279,
    cve = "CVE-2017-1000353",
    title = "Jenkins core release review: HTTP unsafe deserialization (CVE-2017-1000353)",
    threshold = "<= 2.46.1 OR <= 2.56",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-1000353",
      "https://jenkins.io/security/advisory/2017-04-26/",
    },
    weekly = { { max = "2.56" } },
    lts = { { max = "2.46.1" } },
  },
  {
    rank = 287,
    cve = "CVE-2025-59474",
    title = "Jenkins core release review: missing authorization (CVE-2025-59474)",
    threshold = "< 2.516.3 OR < 2.528",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-59474",
      "https://www.jenkins.io/security/advisory/2025-09-17/#SECURITY-3594",
    },
    weekly = { { max = "2.528", max_exclusive = true } },
    lts = { { max = "2.516.3", max_exclusive = true } },
  },
  {
    rank = 291,
    cve = "CVE-2025-59476",
    title = "Jenkins core release review: log injection neutralization failure (CVE-2025-59476)",
    threshold = "< 2.516.3 OR < 2.528",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-59476",
      "https://www.jenkins.io/security/advisory/2025-09-17/#SECURITY-3424",
    },
    weekly = { { max = "2.528", max_exclusive = true } },
    lts = { { max = "2.516.3", max_exclusive = true } },
  },
  {
    rank = 310,
    cve = "CVE-2023-27900",
    title = "Jenkins core release review: denial of service (CVE-2023-27900)",
    threshold = "< 2.375.4 OR < 2.394",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-27900",
      "https://www.jenkins.io/security/advisory/2023-03-08/#SECURITY-3030",
    },
    weekly = { { max = "2.394", max_exclusive = true } },
    lts = { { max = "2.375.4", max_exclusive = true } },
  },
  {
    rank = 319,
    cve = "CVE-2023-27901",
    title = "Jenkins core release review: denial of service (CVE-2023-27901)",
    threshold = "< 2.375.4 OR < 2.394",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-27901",
      "https://www.jenkins.io/security/advisory/2023-03-08/#SECURITY-3030",
    },
    weekly = { { max = "2.394", max_exclusive = true } },
    lts = { { max = "2.375.4", max_exclusive = true } },
  },
  {
    rank = 326,
    cve = "CVE-2023-27904",
    title = "Jenkins core release review: agent connection stack trace exposure (CVE-2023-27904)",
    threshold = "< 2.375.4 OR < 2.394",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-27904",
      "https://www.jenkins.io/security/advisory/2023-03-08/#SECURITY-2120",
    },
    weekly = { { max = "2.394", max_exclusive = true } },
    lts = { { max = "2.375.4", max_exclusive = true } },
  },
  {
    rank = 339,
    cve = "CVE-2022-0538",
    title = "Jenkins core release review: unsafe deserialization (CVE-2022-0538)",
    threshold = "< 2.319.3 OR < 2.334",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-0538",
      "https://www.jenkins.io/security/advisory/2022-02-09/#SECURITY-2602",
    },
    weekly = { { max = "2.334", max_exclusive = true } },
    lts = { { max = "2.319.3", max_exclusive = true } },
  },
  {
    rank = 347,
    cve = "CVE-2022-34174",
    title = "Jenkins core release review: user enumeration (CVE-2022-34174)",
    threshold = "<= 2.332.3 OR <= 2.355",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-34174",
      "https://www.jenkins.io/security/advisory/2022-06-22/#SECURITY-2566",
    },
    weekly = { { max = "2.355" } },
    lts = { { max = "2.332.3" } },
  },
  {
    rank = 354,
    cve = "CVE-2022-34175",
    title = "Jenkins core release review: information disclosure (CVE-2022-34175)",
    threshold = ">= 2.335 and <= 2.355 (weekly only)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-34175",
      "https://www.jenkins.io/security/advisory/2022-06-22/#SECURITY-2777",
    },
    weekly = { { min = "2.335", max = "2.355" } },
    lts = nil,
  },
  {
    rank = 372,
    cve = "CVE-2021-21609",
    title = "Jenkins core release review: incorrect authorization (CVE-2021-21609)",
    threshold = "<= 2.263.1 OR <= 2.274",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21609",
      "https://www.jenkins.io/security/advisory/2021-01-13/#SECURITY-2047",
    },
    weekly = { { max = "2.274" } },
    lts = { { max = "2.263.1" } },
  },
  {
    rank = 379,
    cve = "CVE-2021-21685",
    title = "Jenkins core release review: FilePath missing authorization (CVE-2021-21685)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21685",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 389,
    cve = "CVE-2021-21687",
    title = "Jenkins core release review: FilePath missing authorization (CVE-2021-21687)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21687",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 396,
    cve = "CVE-2021-21688",
    title = "Jenkins core release review: FilePath missing authorization (CVE-2021-21688)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21688",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 408,
    cve = "CVE-2021-21689",
    title = "Jenkins core release review: FilePath access-control weakness (CVE-2021-21689)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21689",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 421,
    cve = "CVE-2021-21690",
    title = "Jenkins core release review: FilePath access-control weakness (CVE-2021-21690)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21690",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 435,
    cve = "CVE-2021-21691",
    title = "Jenkins core release review: FilePath access-control weakness (CVE-2021-21691)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21691",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 446,
    cve = "CVE-2021-21692",
    title = "Jenkins core release review: FilePath path traversal (CVE-2021-21692)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21692",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 458,
    cve = "CVE-2021-21693",
    title = "Jenkins core release review: FilePath incorrect authorization (CVE-2021-21693)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21693",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 469,
    cve = "CVE-2021-21694",
    title = "Jenkins core release review: FilePath missing authorization (CVE-2021-21694)",
    threshold = "< 2.303.3 OR < 2.319",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-21694",
      "https://www.jenkins.io/security/advisory/2021-11-04/#SECURITY-2455",
    },
    weekly = { { max = "2.319", max_exclusive = true } },
    lts = { { max = "2.303.3", max_exclusive = true } },
  },
  {
    rank = 490,
    cve = "CVE-2020-2100",
    title = "Jenkins core release review: denial of service (CVE-2020-2100)",
    threshold = "<= 2.204.1 OR <= 2.218",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-2100",
      "https://jenkins.io/security/advisory/2020-01-29/#SECURITY-1641",
    },
    weekly = { { max = "2.218" } },
    lts = { { max = "2.204.1" } },
  },
  {
    rank = 514,
    cve = "CVE-2018-1000408",
    title = "Jenkins core release review: denial of service (CVE-2018-1000408)",
    threshold = "<= 2.138.1 OR <= 2.145",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1000408",
      "https://jenkins.io/security/advisory/2018-10-10/#SECURITY-1128",
    },
    weekly = { { max = "2.145" } },
    lts = { { max = "2.138.1" } },
  },
  {
    rank = 542,
    cve = "CVE-2017-1000503",
    title = "Jenkins core release review: race condition (CVE-2017-1000503)",
    threshold = "exactly 2.89.1 OR >= 2.81 and <= 2.94",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-1000503",
      "https://jenkins.io/security/advisory/2017-12-14/",
    },
    weekly = { { min = "2.81", max = "2.94" } },
    lts = { { exact = "2.89.1" } },
  },
  {
    rank = 559,
    cve = "CVE-2018-1000068",
    title = "Jenkins core release review: information exposure (CVE-2018-1000068)",
    threshold = "<= 2.89.3 OR <= 2.106",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1000068",
      "https://jenkins.io/security/advisory/2018-02-14/#SECURITY-717",
    },
    weekly = { { max = "2.106" } },
    lts = { { max = "2.89.3" } },
  },
  {
    rank = 573,
    cve = "CVE-2018-1000169",
    title = "Jenkins core release review: information disclosure (CVE-2018-1000169)",
    threshold = "<= 2.105 OR <= 2.107.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1000169",
      "https://jenkins.io/security/advisory/2018-04-11/#SECURITY-754",
    },
    weekly = { { max = "2.105" } },
    lts = { { max = "2.107.1" } },
  },
  {
    rank = 586,
    cve = "CVE-2018-1000861",
    title = "Jenkins core release review: unsafe deserialization (CVE-2018-1000861)",
    threshold = "<= 2.138.3 OR <= 2.153",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1000861",
      "https://jenkins.io/security/advisory/2018-12-05/#SECURITY-595",
    },
    weekly = { { max = "2.153" } },
    lts = { { max = "2.138.3" } },
  },
  {
    rank = 603,
    cve = "CVE-2018-1000863",
    title = "Jenkins core release review: path traversal (CVE-2018-1000863)",
    threshold = "<= 2.138.3 OR <= 2.153",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1000863",
      "https://jenkins.io/security/advisory/2018-12-05/#SECURITY-1072",
    },
    weekly = { { max = "2.153" } },
    lts = { { max = "2.138.3" } },
  },
  {
    rank = 619,
    cve = "CVE-2018-1999002",
    title = "Jenkins core release review: Stapler arbitrary file read (CVE-2018-1999002)",
    threshold = "<= 2.121.1 OR <= 2.132",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1999002",
      "https://jenkins.io/security/advisory/2018-07-18/#SECURITY-914",
    },
    weekly = { { max = "2.132" } },
    lts = { { max = "2.121.1" } },
  },
  {
    rank = 634,
    cve = "CVE-2018-1999042",
    title = "Jenkins core release review: unsafe deserialization (CVE-2018-1999042)",
    threshold = "<= 2.121.2 OR <= 2.137",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1999042",
      "https://jenkins.io/security/advisory/2018-08-15/#SECURITY-637",
    },
    weekly = { { max = "2.137" } },
    lts = { { max = "2.121.2" } },
  },
  {
    rank = 654,
    cve = "CVE-2018-1999043",
    title = "Jenkins core release review: denial of service (CVE-2018-1999043)",
    threshold = "<= 2.121.2 OR <= 2.137",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-1999043",
      "https://jenkins.io/security/advisory/2018-08-15/#SECURITY-672",
    },
    weekly = { { max = "2.137" } },
    lts = { { max = "2.121.2" } },
  },
}

local ADVISORIES_BY_ID = {}
local WEEKLY_RULES = {}
local LTS_RULES = {}

for _, entry in ipairs(CATALOG_ADVISORIES) do
  ADVISORIES_BY_ID[entry.cve] = entry
  if entry.weekly then
    WEEKLY_RULES[#WEEKLY_RULES + 1] = {
      id = entry.cve,
      ranges = entry.weekly,
      has_unverified_prerequisites = true,
    }
  end
  if entry.lts then
    LTS_RULES[#LTS_RULES + 1] = {
      id = entry.cve,
      ranges = entry.lts,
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

local function parse_strict_jenkins_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil
  end
  local a, b, c = raw:match("^(%d+)%.(%d+)%.(%d+)$")
  local parts
  if a and b and c then
    parts = { a, b, c }
  else
    a, b = raw:match("^(%d+)%.(%d+)$")
    if not a or not b then
      return nil
    end
    parts = { a, b }
  end
  for _, p in ipairs(parts) do
    if #p > 1 and p:sub(1, 1) == "0" then
      return nil
    end
    if #p > 6 then
      return nil
    end
  end
  local major = tonumber(parts[1])
  if not major or major < 1 then
    return nil
  end
  return #parts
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

local function has_downstream_header_indicator(headers)
  for k, vals in pairs(headers) do
    if type(k) == "string" and type(vals) == "table" then
      local lk = k:lower()
      local inspect = (lk == "x-jenkins" or lk == "x-hudson" or lk == "x-jenkins-vendor"
        or lk == "x-jenkins-edition" or lk == "x-jenkins-build" or lk == "x-powered-by"
        or lk:sub(1, 12) == "x-cloudbees-")
      for _, val in ipairs(vals) do
        if type(val) == "string" then
          local lv = val:lower()
          if lk == "server" and (find_plain(lv, "jenkins", 1)
            or find_plain(lv, "hudson", 1)
            or find_plain(lv, "winstone", 1)
            or find_plain(lv, "cloudbees", 1)
            or find_plain(lv, "backport", 1)) then
            if contains_any_token(lv, DOWNSTREAM_TOKENS) then
              return true
            end
          elseif inspect and contains_any_token(lv, DOWNSTREAM_TOKENS) then
            return true
          end
        end
      end
    end
  end
  return false
end

local function inspect_corroboration(resp, raw_jenkins)
  local signals = {}
  local headers = resp.headers

  local x_hudson = header_first(headers, "x-hudson")
  if type(x_hudson) == "string" and trim(x_hudson) ~= "" then
    local lower_hudson = trim(x_hudson):lower()
    if contains_any_token(lower_hudson, PRERELEASE_TOKENS) then
      return nil, "prerelease_version"
    end
    if contains_any_token(lower_hudson, DOWNSTREAM_TOKENS) then
      return nil, "backport_risk"
    end
    signals[#signals + 1] = "x-hudson"
  end

  local x_session = header_first(headers, "x-jenkins-session")
  if type(x_session) == "string" and trim(x_session) ~= "" then
    signals[#signals + 1] = "x-jenkins-session"
  end

  local x_cli = header_first(headers, "x-jenkins-cli-port") or header_first(headers, "x-jenkins-cli2-port")
  if type(x_cli) == "string" and trim(x_cli):match("^%d+$") then
    signals[#signals + 1] = "x-jenkins-cli-port"
  end

  local x_ident = header_first(headers, "x-instance-identity")
  if type(x_ident) == "string" and trim(x_ident) ~= "" then
    signals[#signals + 1] = "x-instance-identity"
  end

  if type(resp.body) == "string" and #resp.body > 0 and is_html_media(media_type(headers)) then
    local lower_body = resp.body:sub(1, MAX_HTML_SCAN_BYTES):lower()

    if find_plain(lower_body, "cloudbees", 1)
      or find_plain(lower_body, "jenkins enterprise", 1) then
      return nil, "backport_risk"
    end

    local footer_pos = find_plain(lower_body, "jenkins ver.", 1)
    if footer_pos then
      local after = lower_body:sub(footer_pos + 12, footer_pos + 96)
      local footer_line = trim(after:match("^([^<\r\n]+)") or "")
      if contains_any_token(footer_line, DOWNSTREAM_TOKENS) then
        return nil, "backport_risk"
      end
      if contains_any_token(footer_line, PRERELEASE_TOKENS) then
        return nil, "prerelease_version"
      end
      local footer_ver = footer_line:match("^([0-9][^%s<\"']*)")
      if footer_ver and footer_ver ~= raw_jenkins then
        return nil, "conflicting_version_signals"
      end
      signals[#signals + 1] = "html_jenkins_ver"
    end

    if tag_contains(lower_body, "<title", "[jenkins]") then
      signals[#signals + 1] = "html_title_jenkins"
    end
    if find_plain(lower_body, "https://www.jenkins.io/", 1)
      or find_plain(lower_body, "http://jenkins-ci.org/", 1) then
      signals[#signals + 1] = "html_jenkins_link"
    end
    if find_plain(lower_body, 'id="jenkins"', 1)
      or find_plain(lower_body, "data-resurl=", 1)
      or find_plain(lower_body, "data-rooturl=", 1) then
      signals[#signals + 1] = "html_jenkins_dom"
    end
  end

  if #signals == 0 then
    return nil, "uncorroborated_jenkins_identity"
  end
  return signals, nil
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
    or math.type(args.endpoint_port) ~= "integer"
    or args.endpoint_port < 1 or args.endpoint_port > 65535
    or target.port ~= args.endpoint_port then
    return { verdict = "unknown" }
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return { verdict = "unknown" }
  end

  local req_path = "/"
  if args.path ~= nil then
    if not valid_path(args.path) then
      return { verdict = "unknown" }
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
  if not ALLOWED_HTTP_STATUS[resp.status] then
    return unknown_result("inconclusive", "unexpected_http_status", { http_status = resp.status })
  end

  local xj_vals = header_values(resp.headers, "x-jenkins")
  if type(xj_vals) ~= "table" or #xj_vals == 0 or type(xj_vals[1]) ~= "string" then
    return unknown_result("inconclusive", "missing_x_jenkins_header")
  end
  local raw_jenkins = trim(xj_vals[1])
  if raw_jenkins == "" or #raw_jenkins > 64 then
    return unknown_result("inconclusive", "invalid_x_jenkins_header")
  end
  for i = 2, #xj_vals do
    if type(xj_vals[i]) ~= "string" or trim(xj_vals[i]) ~= raw_jenkins then
      return unknown_result("inconclusive", "conflicting_x_jenkins_headers")
    end
  end

  local lower_raw = raw_jenkins:lower()
  if contains_any_token(lower_raw, PRERELEASE_TOKENS) then
    return unknown_result("inconclusive", "prerelease_version")
  end
  if has_downstream_header_indicator(resp.headers) or contains_any_token(lower_raw, DOWNSTREAM_TOKENS) then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end

  local strict_part_count = parse_strict_jenkins_version(raw_jenkins)
  if not strict_part_count then
    return unknown_result("inconclusive", "non_upstream_or_malformed_version")
  end

  local parse_ok, parsed = pcall(release.parse, raw_jenkins, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed")
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end
  if #parsed.components ~= strict_part_count then
    return unknown_result("inconclusive", "release_component_mismatch")
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version")
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or raw_jenkins

  local corroboration, corr_err = inspect_corroboration(resp, raw_jenkins)
  if not corroboration then
    if corr_err == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    return unknown_result("inconclusive", corr_err)
  end

  local track = (#parsed.components == 2) and "weekly" or "lts"
  local rules = (track == "weekly") and WEEKLY_RULES or LTS_RULES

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
    if type(batch.release.components) == "table" and #batch.release.components ~= #parsed.components then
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
        product = "Jenkins",
        release_track = track,
        observed_release = canonical,
        matched_count = 0,
        corroboration = corroboration,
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
        "Observed corroborated upstream Jenkins %s release %s matching affected-release review range (%s) for %s; backport status, deployment configuration, and exploitability were not verified.",
        track, canonical, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "Jenkins",
        release_track = track,
        observed_release = canonical,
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
      product = "Jenkins",
      release_track = track,
      observed_release = canonical,
      matched_count = #findings,
      corroboration = corroboration,
      backport_risk = false,
    },
    findings = findings,
  }
end

return { api_version = 1, action = action }
