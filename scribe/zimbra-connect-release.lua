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
  zimbra = true,
  adobe_connect = true,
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
  " rc",
  "snapshot",
  "alpha",
  "beta",
  "milestone",
  "preview",
  "nightly",
  "-dev",
  ".dev",
  "_dev",
  "-pre",
  ".pre",
  "_pre",
}

local DOWNSTREAM_TOKENS = {
  "carbonio",
  "zextras",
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
  "~deb",
  "-custom",
  ".custom",
  "_custom",
  " custom",
  "hotfix",
  "-patched",
  "+patched",
}

local MAX_SCAN_BYTES = 65536

-- Zimbra branches where at least one catalog rule depends on the patch number (pN).
-- A bare branch label without an explicit _P* / Patch * suffix on any of these
-- branches MUST fail closed with patch_level_unobserved rather than assuming .0
-- (unpatched) or guessing patched.
local ZIMBRA_PATCH_DEPENDENT_BRANCHES = {
  ["8.6.0"] = true,
  ["8.7.11"] = true,
  ["8.8.9"] = true,
  ["8.8.10"] = true,
  ["8.8.11"] = true,
  ["8.8.15"] = true,
  ["9.0.0"] = true,
}

-- Audited 14 Wave 4 Zimbra Collaboration catalog advisories (sorted by catalog rank).
-- Versions are encoded as 4-part X.Y.Z.P (or 5-part X.Y.Z.P.S for sub-patches such as
-- 8.8.15_P31.1 -> 8.8.15.31.1 and 9.0.0_P24.1 -> 9.0.0.24.1).
local ZIMBRA_ADVISORIES = {
  {
    rank = 441,
    cve = "CVE-2024-45519",
    title = "Zimbra Collaboration release review: command injection (CVE-2024-45519)",
    threshold = "<= 8.8.15 P45 OR 9.0.0 P0..P40 OR >= 10.0.0 and < 10.0.9 OR 10.1.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-45519",
      "https://www.cve.org/CVERecord?id=CVE-2024-45519",
    },
    ranges = {
      { max = "8.8.15.45" },
      { min = "9.0.0.0", max = "9.0.0.40" },
      { min = "10.0.0.0", max = "10.0.9.0", max_exclusive = true },
      { min = "10.1.0.0", max = "10.1.1.0", max_exclusive = true },
    },
  },
  {
    rank = 474,
    cve = "CVE-2022-27924",
    title = "Zimbra Collaboration release review: injection (CVE-2022-27924)",
    threshold = "8.8.15 P0..P31 OR 9.0.0 P0..P23",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-27924",
      "https://wiki.zimbra.com/wiki/Security_Center",
    },
    ranges = {
      { min = "8.8.15.0", max = "8.8.15.31" },
      { min = "9.0.0.0", max = "9.0.0.23" },
    },
  },
  {
    rank = 541,
    cve = "CVE-2025-25065",
    title = "Zimbra Collaboration release review: server-side request forgery (CVE-2025-25065)",
    threshold = "<= 9.0.0 P42 OR >= 10.0.0 and < 10.0.12 OR >= 10.1.0 and < 10.1.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-25065",
      "https://wiki.zimbra.com/wiki/Zimbra_Security_Advisories",
    },
    ranges = {
      { max = "9.0.0.42" },
      { min = "10.0.0.0", max = "10.0.12.0", max_exclusive = true },
      { min = "10.1.0.0", max = "10.1.4.0", max_exclusive = true },
    },
  },
  {
    rank = 567,
    cve = "CVE-2026-73570",
    title = "Zimbra Collaboration release review: code execution in SMTP (CVE-2026-73570)",
    threshold = "< 10.1.20",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-73570",
      "https://wiki.zimbra.com/wiki/Zimbra_Security_Advisories",
    },
    ranges = {
      { max = "10.1.20.0", max_exclusive = true },
    },
  },
  {
    rank = 598,
    cve = "CVE-2023-29381",
    title = "Zimbra Collaboration release review: information disclosure (CVE-2023-29381)",
    threshold = "8.8.15 P0..P37 OR 9.0.0 P0..P27",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-29381",
      "https://wiki.zimbra.com/wiki/Security_Center",
    },
    ranges = {
      { min = "8.8.15.0", max = "8.8.15.37" },
      { min = "9.0.0.0", max = "9.0.0.27" },
    },
  },
  {
    rank = 616,
    cve = "CVE-2023-29382",
    title = "Zimbra Collaboration release review: code execution (CVE-2023-29382)",
    threshold = "8.8.15 P0..P37 OR 9.0.0 P0..P27",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-29382",
      "https://wiki.zimbra.com/wiki/Security_Center",
    },
    ranges = {
      { min = "8.8.15.0", max = "8.8.15.37" },
      { min = "9.0.0.0", max = "9.0.0.27" },
    },
  },
  {
    rank = 632,
    cve = "CVE-2023-38750",
    title = "Zimbra Collaboration release review: internal JSP/XML exposure (CVE-2023-38750)",
    threshold = ">= 8.8.0 and <= 8.8.15 P40 OR 9.0.0 P0..P33 OR >= 10.0.0 and < 10.0.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2023-38750",
      "https://wiki.zimbra.com/wiki/Security_Center",
    },
    ranges = {
      { min = "8.8.0.0", max = "8.8.15.40" },
      { min = "9.0.0.0", max = "9.0.0.33" },
      { min = "10.0.0.0", max = "10.0.2.0", max_exclusive = true },
    },
  },
  {
    rank = 661,
    cve = "CVE-2022-37041",
    title = "Zimbra Collaboration release review: server-side request forgery in proxy (CVE-2022-37041)",
    threshold = "8.8.15 P0 OR 9.0.0 P0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-37041",
      "https://wiki.zimbra.com/wiki/Security_Center",
    },
    ranges = {
      { exact = "8.8.15.0" },
      { exact = "9.0.0.0" },
    },
  },
  {
    rank = 673,
    cve = "CVE-2022-37042",
    title = "Zimbra Collaboration release review: path traversal (CVE-2022-37042)",
    threshold = "8.8.15 P0..P32 OR 9.0.0 P0..P25",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-37042",
      "https://wiki.zimbra.com/wiki/Security_Center",
    },
    ranges = {
      { min = "8.8.15.0", max = "8.8.15.32" },
      { min = "9.0.0.0", max = "9.0.0.25" },
    },
  },
  {
    rank = 686,
    cve = "CVE-2022-41352",
    title = "Zimbra Collaboration release review: path traversal (CVE-2022-41352)",
    threshold = "8.8.15 P0..P33 OR 9.0.0 P0..P26",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-41352",
      "https://forums.zimbra.org/viewtopic.php?t=71153&p=306532",
    },
    ranges = {
      { min = "8.8.15.0", max = "8.8.15.33" },
      { min = "9.0.0.0", max = "9.0.0.26" },
    },
  },
  {
    rank = 717,
    cve = "CVE-2021-35209",
    title = "Zimbra Collaboration release review: server-side request forgery in proxy (CVE-2021-35209)",
    threshold = ">= 8.8.0 and <= 8.8.15 P19 OR 9.0.0 P0..P12",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-35209",
      "https://wiki.zimbra.com/wiki/Security_Center",
    },
    ranges = {
      { min = "8.8.0.0", max = "8.8.15.19" },
      { min = "9.0.0.0", max = "9.0.0.12" },
    },
  },
  {
    rank = 759,
    cve = "CVE-2019-6980",
    title = "Zimbra Collaboration release review: unsafe deserialization in IMAP (CVE-2019-6980)",
    threshold = "8.7.0..8.7.11 P8 OR 8.8.0..8.8.9 P8 OR 8.8.10 P0..P6 OR 8.8.11 P0..P2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2019-6980",
      "https://wiki.zimbra.com/wiki/Zimbra_Security_Advisories",
    },
    ranges = {
      { min = "8.7.0.0", max = "8.7.11.8" },
      { min = "8.8.0.0", max = "8.8.9.8" },
      { min = "8.8.10.0", max = "8.8.10.6" },
      { min = "8.8.11.0", max = "8.8.11.2" },
    },
  },
  {
    rank = 775,
    cve = "CVE-2019-9621",
    title = "Zimbra Collaboration release review: server-side request forgery (CVE-2019-9621)",
    threshold = "<= 8.6.0 P12 OR 8.7.0..8.7.11 P10 OR 8.8.0..8.8.9 P9 OR 8.8.10 P0..P7 OR 8.8.11 P0..P3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2019-9621",
      "https://blog.zimbra.com/2019/03/9826/",
    },
    ranges = {
      { max = "8.6.0.12" },
      { min = "8.7.0.0", max = "8.7.11.10" },
      { min = "8.8.0.0", max = "8.8.9.9" },
      { min = "8.8.10.0", max = "8.8.10.7" },
      { min = "8.8.11.0", max = "8.8.11.3" },
    },
  },
  {
    rank = 827,
    cve = "CVE-2020-7796",
    title = "Zimbra Collaboration release review: server-side request forgery (CVE-2020-7796)",
    threshold = "<= 8.8.15 P6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2020-7796",
      "https://wiki.zimbra.com/wiki/Zimbra_Releases/8.8.15/P7",
    },
    ranges = {
      { max = "8.8.15.6" },
    },
  },
}

-- Audited 6 Wave 4 Adobe Connect catalog advisories (sorted by catalog rank).
local ADOBE_CONNECT_ADVISORIES = {
  {
    rank = 700,
    cve = "CVE-2021-40719",
    title = "Adobe Connect release review: deserialization of untrusted data RCE (CVE-2021-40719)",
    threshold = "<= 11.2.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-40719",
      "https://helpx.adobe.com/security/products/connect/apsb21-91.html",
    },
    ranges = {
      { max = "11.2.3" },
    },
  },
  {
    rank = 797,
    cve = "CVE-2018-19718",
    title = "Adobe Connect release review: information exposure (CVE-2018-19718)",
    threshold = "<= 9.8.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-19718",
      "https://helpx.adobe.com/security/products/connect/apsb19-05.html",
    },
    ranges = {
      { max = "9.8.1" },
    },
  },
  {
    rank = 825,
    cve = "CVE-2018-12804",
    title = "Adobe Connect release review: authentication bypass (CVE-2018-12804)",
    threshold = "<= 9.7.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-12804",
      "https://helpx.adobe.com/security/products/connect/apsb18-22.html",
    },
    ranges = {
      { max = "9.7.5" },
    },
  },
  {
    rank = 835,
    cve = "CVE-2018-4923",
    title = "Adobe Connect release review: command injection (CVE-2018-4923)",
    threshold = "<= 9.7.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-4923",
      "https://helpx.adobe.com/security/products/connect/apsb18-06.html",
    },
    ranges = {
      { max = "9.7.0" },
    },
  },
  {
    rank = 851,
    cve = "CVE-2018-4994",
    title = "Adobe Connect release review: authentication bypass (CVE-2018-4994)",
    threshold = "<= 9.7.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-4994",
      "https://helpx.adobe.com/security/products/connect/apsb18-18.html",
    },
    ranges = {
      { max = "9.7.5" },
    },
  },
  {
    rank = 874,
    cve = "CVE-2017-11291",
    title = "Adobe Connect release review: server-side request forgery (CVE-2017-11291)",
    threshold = "<= 9.6.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-11291",
      "https://helpx.adobe.com/security/products/connect/apsb17-35.html",
    },
    ranges = {
      { max = "9.6.2" },
    },
  },
}

local ZIMBRA_BY_ID = {}
local ZIMBRA_RULES = {}
for _, entry in ipairs(ZIMBRA_ADVISORIES) do
  ZIMBRA_BY_ID[entry.cve] = entry
  ZIMBRA_RULES[#ZIMBRA_RULES + 1] = {
    id = entry.cve,
    ranges = entry.ranges,
    has_unverified_prerequisites = true,
  }
end

local ADOBE_BY_ID = {}
local ADOBE_RULES = {}
for _, entry in ipairs(ADOBE_CONNECT_ADVISORIES) do
  ADOBE_BY_ID[entry.cve] = entry
  ADOBE_RULES[#ADOBE_RULES + 1] = {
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

local function is_valid_port(value)
  return type(value) == "number"
    and value == value
    and value >= 1
    and value <= 65535
    and math.floor(value) == value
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
  if type(args.product) ~= "string" or not VALID_PRODUCTS[args.product] then
    return false
  end
  if args.path ~= nil and not valid_path(args.path) then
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

local function valid_numeric_part(part)
  if type(part) ~= "string" or #part == 0 or #part > 6 then
    return false
  end
  if #part > 1 and part:sub(1, 1) == "0" then
    return false
  end
  return part:match("^%d+$") ~= nil
end

local function is_clean_version_boundary(tail)
  if tail == "" then
    return true
  end
  local ch = tail:sub(1, 1)
  if ch == " " or ch == "\t" or ch == "\r" or ch == "\n"
    or ch == "<" or ch == "\"" or ch == "'" or ch == ")"
    or ch == "," or ch == ";" or ch == "]" or ch == "}" or ch == "/" then
    return true
  end
  if ch == "." then
    local nxt = tail:sub(2, 2)
    if nxt == "" or nxt == " " or nxt == "\t" or nxt == "\r" or nxt == "\n"
      or nxt == "<" or nxt == "\"" or nxt == "'" or nxt == ")" then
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

local function check_http_response(resp)
  if type(resp) ~= "table" then
    return "http_request_failed", nil
  end
  if resp.truncated == true then
    return "truncated_response", nil
  end
  if type(resp.status) ~= "number" or type(resp.headers) ~= "table" then
    return "invalid_http_response", nil
  end
  if resp.status == 401 or resp.status == 403 then
    return "authentication_required", { http_status = resp.status }
  end
  if resp.status >= 300 and resp.status < 400 then
    return "redirect_response", { http_status = resp.status }
  end
  if resp.status ~= 200 then
    return "unexpected_http_status", { http_status = resp.status }
  end
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return "empty_response_body", nil
  end
  return nil, nil
end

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

-- =========================================================================
-- Zimbra Collaboration extraction & evaluation
-- =========================================================================

local ZIMBRA_ALLOWED_MEDIA = {
  [""] = true,
  ["text/html"] = true,
  ["application/xhtml+xml"] = true,
  ["text/plain"] = true,
  ["text/javascript"] = true,
  ["application/javascript"] = true,
  ["application/x-javascript"] = true,
  ["application/json"] = true,
  ["text/xml"] = true,
  ["application/xml"] = true,
}

local function has_zimbra_downstream_header(headers)
  for k, vals in pairs(headers) do
    if type(k) == "string" and type(vals) == "table" then
      local lk = k:lower()
      local inspect = (lk == "x-zimbra-version" or lk == "x-zimbra-release"
        or lk == "x-zimbra-edition" or lk == "x-powered-by")
      for _, val in ipairs(vals) do
        if type(val) == "string" then
          local lv = val:lower()
          if lk == "server" and (find_plain(lv, "zimbra", 1)
            or find_plain(lv, "carbonio", 1)
            or find_plain(lv, "zextras", 1)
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

local function parse_zimbra_version_fragment(raw_fragment, strict_value)
  local frag = trim(raw_fragment)
  if frag == "" then
    return nil, nil
  end
  local lower_frag = frag:lower()

  -- For prose contexts (strict_value == false), only treat fragments that begin
  -- with a numeric version prefix as candidate version values.
  if not strict_value and not frag:match("^%d+%.%d+") then
    return nil, nil
  end

  if contains_any_token(lower_frag, PRERELEASE_TOKENS) then
    return nil, "prerelease_version"
  end
  if contains_any_token(lower_frag, DOWNSTREAM_TOKENS) then
    return nil, "backport_risk"
  end

  local a, b, c, rest = frag:match("^(%d+)%.(%d+)%.(%d+)(.*)$")
  if not a then
    return nil, "non_upstream_or_malformed_version"
  end
  if not valid_numeric_part(a) or not valid_numeric_part(b) or not valid_numeric_part(c) then
    return nil, "non_upstream_or_malformed_version"
  end
  local major = tonumber(a)
  if not major or major < 1 then
    return nil, "non_upstream_or_malformed_version"
  end
  -- Reject 4-dotted IPv4-like strings (e.g. 10.0.1.5)
  if rest:sub(1, 1) == "." and rest:sub(2, 2):match("%d") then
    if strict_value then
      return nil, "non_upstream_or_malformed_version"
    end
    return nil, nil
  end

  local base_ver = a .. "." .. b .. "." .. c
  local tail = rest

  -- Optional upstream GA build tag (_GA_4581) and edition suffix (.FOSS / .NETWORK)
  local after_ga = tail:match("^[_%- ]?[Gg][Aa]_%d+(.*)$")
  if after_ga then
    tail = after_ga
  end
  local after_ed = tail:match("^%.[Ff][Oo][Ss][Ss](.*)$")
    or tail:match("^%.[Nn][Ee][Tt][Ww][Oo][Rr][Kk](.*)$")
  if after_ed then
    tail = after_ed
  end

  -- Optional explicit patch suffix (_P40, Patch 40, p31.1, Patch 24.1)
  local patch_num, sub_patch, after_patch
  patch_num, sub_patch, after_patch = tail:match("^[_%- ]+[Pp][Aa][Tt][Cc][Hh][_%- ]*(%d+)%.(%d+)(.*)$")
  if not patch_num then
    patch_num, sub_patch, after_patch = tail:match("^[_%- ]+[Pp](%d+)%.(%d+)(.*)$")
  end
  if not patch_num then
    patch_num, after_patch = tail:match("^[_%- ]+[Pp][Aa][Tt][Cc][Hh][_%- ]*(%d+)(.*)$")
  end
  if not patch_num then
    patch_num, after_patch = tail:match("^[_%- ]+[Pp](%d+)(.*)$")
  end

  if patch_num then
    if not valid_numeric_part(patch_num) then
      return nil, "non_upstream_or_malformed_version"
    end
    if sub_patch and not valid_numeric_part(sub_patch) then
      return nil, "non_upstream_or_malformed_version"
    end
    if not is_clean_version_boundary(after_patch) then
      local lower_after = after_patch:lower()
      if lower_after:match("^[a-z0-9_%-%+~]*rc%d")
        or lower_after:match("^%-?[ab]%d")
        or contains_any_token(lower_after, PRERELEASE_TOKENS) then
        return nil, "prerelease_version"
      end
      if contains_any_token(lower_after, DOWNSTREAM_TOKENS) then
        return nil, "backport_risk"
      end
      return nil, "non_upstream_or_malformed_version"
    end
    local canonical = base_ver .. "." .. patch_num
    if sub_patch then
      canonical = canonical .. "." .. sub_patch
    end
    return {
      base = base_ver,
      canonical = canonical,
      patch_observed = true,
      parts = sub_patch and 5 or 4,
    }, nil
  end

  if not is_clean_version_boundary(tail) then
    local lower_tail = tail:lower()
    if lower_tail:match("^[a-z0-9_%-%+~]*rc%d")
      or lower_tail:match("^%-?[ab]%d")
      or contains_any_token(lower_tail, PRERELEASE_TOKENS) then
      return nil, "prerelease_version"
    end
    if contains_any_token(lower_tail, DOWNSTREAM_TOKENS) then
      return nil, "backport_risk"
    end
    return nil, "non_upstream_or_malformed_version"
  end

  return {
    base = base_ver,
    canonical = base_ver .. ".0",
    patch_observed = false,
    parts = 4,
  }, nil
end

local function strip_zimbra_label_prefix(snippet)
  local s = snippet
  -- Handle <meta name="Zimbra_Release" content="8.8.15_P40" />
  local meta_val = s:match("^[\"']?[ \t]*content[ \t]*=[ \t]*[\"']([^\"'<>]+)")
  if meta_val then
    return meta_val
  end
  -- Strip leading delimiter characters without relying on gsub ^ anchoring
  s = s:match("^[ \t:=,\"'/%(]*(.*)$") or s
  -- Strip optional descriptor words between product label and version
  for _ = 1, 3 do
    local lower_s = s:lower()
    if lower_s:sub(1, 5) == "suite" and lower_s:sub(6, 6):match("^[ \t:=(]") then
      s = s:sub(6):match("^[ \t:=(]*(.*)$") or s:sub(6)
    elseif lower_s:sub(1, 5) == "(zcs)" then
      s = s:sub(6):match("^[ \t:=]*(.*)$") or s:sub(6)
    elseif lower_s:sub(1, 7) == "version" and lower_s:sub(8, 8):match("^[ \t:=]") then
      s = s:sub(8):match("^[ \t:=,\"']*(.*)$") or s:sub(8)
    elseif lower_s:sub(1, 7) == "release" and lower_s:sub(8, 8):match("^[ \t:=]") then
      s = s:sub(8):match("^[ \t:=,\"']*(.*)$") or s:sub(8)
    elseif lower_s:sub(1, 6) == "server" and lower_s:sub(7, 7):match("^[ \t:=]") then
      s = s:sub(7):match("^[ \t:=,\"']*(.*)$") or s:sub(7)
    elseif lower_s:sub(1, 4) == "ver." then
      s = s:sub(5):match("^[ \t:=,\"']*(.*)$") or s:sub(5)
    elseif lower_s:sub(1, 1) == "v" and lower_s:sub(2, 2):match("^%d") then
      s = s:sub(2)
    else
      break
    end
  end
  -- Bound the fragment at markup, newline, quote, or statement boundary
  local bounded = s:match("^([^<>\"'\r\n;]+)") or s
  return bounded
end

local function merge_zimbra_candidate(current, cand)
  if not current then
    return cand, nil
  end
  if current.base ~= cand.base then
    return nil, "conflicting_version_signals"
  end
  if current.patch_observed and cand.patch_observed then
    if current.canonical ~= cand.canonical then
      return nil, "conflicting_version_signals"
    end
    return current, nil
  end
  if cand.patch_observed and not current.patch_observed then
    return cand, nil
  end
  return current, nil
end

local ZIMBRA_BODY_LABELS = {
  { token = "zimbra_release", strict = false },
  { token = "zimbra-release", strict = false },
  { token = "zimbraversion", strict = false },
  { token = "zimbrarelease", strict = false },
  { token = "zimbra-version", strict = false },
  { token = "zimbra version", strict = false },
  { token = "zimbra release", strict = false },
  { token = "zimbra collaboration", strict = false },
  { token = "zimbra web client", strict = false },
  { token = "client_version", strict = false },
  { token = "client_release", strict = false },
  { token = "zcs_version", strict = false },
}

local function evaluate_zimbra(resp)
  local mt = media_type(resp.headers)
  if mt ~= nil and not ZIMBRA_ALLOWED_MEDIA[mt] then
    return unknown_result("inconclusive", "unsupported_content_type", { product = "Zimbra Collaboration" })
  end

  if has_zimbra_downstream_header(resp.headers) then
    return unknown_result("inconclusive", "backport_risk", {
      product = "Zimbra Collaboration",
      backport_risk = true,
    })
  end

  local body = resp.body:sub(1, MAX_SCAN_BYTES)
  local lower_body = body:lower()

  if find_plain(lower_body, "carbonio", 1) or find_plain(lower_body, "zextras", 1) then
    return unknown_result("inconclusive", "backport_risk", {
      product = "Zimbra Collaboration",
      backport_risk = true,
    })
  end

  local signals = {}
  if find_plain(lower_body, "zimbra collaboration", 1) then
    signals[#signals + 1] = "body_zimbra_collaboration"
  end
  if find_plain(lower_body, "zimbra web client", 1) then
    signals[#signals + 1] = "body_zimbra_web_client"
  end
  if find_plain(lower_body, "zmsettings", 1) then
    signals[#signals + 1] = "body_zmsettings"
  end
  if find_plain(lower_body, "zimbra_release", 1) then
    signals[#signals + 1] = "body_zimbra_release"
  end

  local set_cookies = header_values(resp.headers, "set-cookie")
  if type(set_cookies) == "table" then
    for _, cval in ipairs(set_cookies) do
      if type(cval) == "string" then
        local lc = cval:lower()
        if find_plain(lc, "zm_login_csrf=", 1) or find_plain(lc, "zm_test=", 1) then
          signals[#signals + 1] = "cookie_zm_session"
          break
        end
      end
    end
  end

  if #signals == 0 then
    return unknown_result("inconclusive", "missing_zimbra_attribution", {
      product = "Zimbra Collaboration",
    })
  end

  local best = nil

  -- Inspect dedicated Zimbra version headers if present
  for _, hname in ipairs({ "x-zimbra-version", "x-zimbra-release" }) do
    local vals = header_values(resp.headers, hname)
    if type(vals) == "table" then
      for _, v in ipairs(vals) do
        if type(v) == "string" and trim(v) ~= "" then
          local cand, err_reason = parse_zimbra_version_fragment(v, true)
          if err_reason then
            if err_reason == "backport_risk" then
              return unknown_result("inconclusive", "backport_risk", {
                product = "Zimbra Collaboration",
                backport_risk = true,
              })
            end
            return unknown_result("inconclusive", err_reason, { product = "Zimbra Collaboration" })
          end
          if cand then
            local merged, merge_err = merge_zimbra_candidate(best, cand)
            if merge_err then
              return unknown_result("inconclusive", merge_err, { product = "Zimbra Collaboration" })
            end
            best = merged
          end
        end
      end
    end
  end

  -- Scan anchored Zimbra version labels in the bounded body
  for _, spec in ipairs(ZIMBRA_BODY_LABELS) do
    local pos = 1
    for _ = 1, 8 do
      local s, e = find_plain(lower_body, spec.token, pos)
      if not s then break end
      local raw_window = body:sub(e + 1, e + 96)
      local cleaned = strip_zimbra_label_prefix(raw_window)
      local cand, err_reason = parse_zimbra_version_fragment(cleaned, spec.strict)
      if err_reason then
        if err_reason == "backport_risk" then
          return unknown_result("inconclusive", "backport_risk", {
            product = "Zimbra Collaboration",
            backport_risk = true,
          })
        end
        return unknown_result("inconclusive", err_reason, { product = "Zimbra Collaboration" })
      end
      if cand then
        local merged, merge_err = merge_zimbra_candidate(best, cand)
        if merge_err then
          return unknown_result("inconclusive", merge_err, { product = "Zimbra Collaboration" })
        end
        best = merged
      end
      pos = e + 1
    end
  end

  if not best then
    return unknown_result("inconclusive", "missing_zimbra_version", {
      product = "Zimbra Collaboration",
      corroboration = signals,
    })
  end

  -- CRITICAL HONESTY RULE: never assume .0 (unpatched) or guess patched on a
  -- branch whose rules depend on an explicit patch suffix (pN).
  if not best.patch_observed and ZIMBRA_PATCH_DEPENDENT_BRANCHES[best.base] then
    return unknown_result("inconclusive", "patch_level_unobserved", {
      product = "Zimbra Collaboration",
      observed_branch = best.base,
      patch_observed = false,
      corroboration = signals,
    })
  end

  local parse_ok, parsed = pcall(release.parse, best.canonical, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed", { product = "Zimbra Collaboration" })
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", {
      product = "Zimbra Collaboration",
      backport_risk = true,
    })
  end
  if #parsed.components ~= best.parts then
    return unknown_result("inconclusive", "release_component_mismatch", { product = "Zimbra Collaboration" })
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version", { product = "Zimbra Collaboration" })
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or best.canonical

  local match_ok, batch, match_err = pcall(release.match_rules, canonical, ZIMBRA_RULES, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not match_ok or type(batch) ~= "table" or type(batch.results) ~= "table" then
    return unknown_result("inconclusive", "release_match_failed", { product = "Zimbra Collaboration" })
  end
  if type(match_err) == "string" and match_err ~= "" then
    return unknown_result("inconclusive", "release_match_error", { product = "Zimbra Collaboration" })
  end
  if type(batch.release) == "table" then
    if batch.release.backport_risk == true then
      return unknown_result("inconclusive", "backport_risk", {
        product = "Zimbra Collaboration",
        backport_risk = true,
      })
    end
    if type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "" then
      return unknown_result("inconclusive", "prerelease_version", { product = "Zimbra Collaboration" })
    end
    if type(batch.release.components) == "table" and #batch.release.components ~= best.parts then
      return unknown_result("inconclusive", "release_component_mismatch", { product = "Zimbra Collaboration" })
    end
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
  end

  local matched = collect_matched_rules(batch, ZIMBRA_BY_ID)
  if #matched == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        product = "Zimbra Collaboration",
        observed_branch = best.base,
        observed_release = canonical,
        patch_observed = best.patch_observed,
        matched_count = 0,
        corroboration = signals,
        backport_risk = false,
      },
    }
  end

  local findings = {}
  for _, r in ipairs(matched) do
    local entry = ZIMBRA_BY_ID[r.id]
    local cve = entry.cve
    local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "matched"
    local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or "version_in_affected_range"
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed corroborated Zimbra Collaboration release %s matching affected-release review range (%s) for %s; backport status, deployment configuration, and exploitability were not verified.",
        canonical, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "Zimbra Collaboration",
        observed_release = canonical,
        patch_observed = best.patch_observed,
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
      product = "Zimbra Collaboration",
      observed_branch = best.base,
      observed_release = canonical,
      patch_observed = best.patch_observed,
      matched_count = #findings,
      corroboration = signals,
      backport_risk = false,
    },
    findings = findings,
  }
end

-- =========================================================================
-- Adobe Connect XML common-info extraction & evaluation
-- =========================================================================

local function has_adobe_downstream_header(headers)
  for k, vals in pairs(headers) do
    if type(k) == "string" and type(vals) == "table" then
      local lk = k:lower()
      local inspect = (lk == "x-powered-by" or lk == "x-adobe-connect" or lk == "x-connect-version")
      for _, val in ipairs(vals) do
        if type(val) == "string" then
          local lv = val:lower()
          if lk == "server" and (find_plain(lv, "adobe", 1)
            or find_plain(lv, "connect", 1)
            or find_plain(lv, "breeze", 1)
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

local function parse_strict_adobe_version(raw)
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
  if not a or not b or not c then
    if lower_raw:match("^%d+%.%d+%.%d+[a-z_%-%+~]*rc%d")
      or lower_raw:match("^%d+%.%d+%.%d+%-?[ab]%d") then
      return nil, "prerelease_version"
    end
    return nil, "non_upstream_or_malformed_version"
  end
  if not valid_numeric_part(a) or not valid_numeric_part(b) or not valid_numeric_part(c) then
    return nil, "non_upstream_or_malformed_version"
  end
  local major = tonumber(a)
  if not major or major < 1 then
    return nil, "non_upstream_or_malformed_version"
  end
  return a .. "." .. b .. "." .. c, nil
end

local function extract_xml_tag_values(body, lower_body, tag_name)
  local open_prefix = "<" .. tag_name
  local end_tag = "</" .. tag_name .. ">"
  local values = {}
  local pos = 1
  for _ = 1, 8 do
    local s = find_plain(lower_body, open_prefix, pos)
    if not s then break end
    local after_char = lower_body:sub(s + #open_prefix, s + #open_prefix)
    if after_char == ">" or after_char == " " or after_char == "\t" or after_char == "\r" or after_char == "\n" then
      local close_open = find_plain(lower_body, ">", s + #open_prefix)
      if not close_open then break end
      if lower_body:sub(close_open - 1, close_open - 1) ~= "/" then
        local e = find_plain(lower_body, end_tag, close_open + 1)
        if not e then break end
        values[#values + 1] = trim(body:sub(close_open + 1, e - 1))
        pos = e + #end_tag
      else
        pos = close_open + 1
      end
    else
      pos = s + #open_prefix
    end
  end
  return values
end

local function has_xml_status_ok(lower_body)
  local pos = 1
  local found_status = false
  for _ = 1, 8 do
    local s = find_plain(lower_body, "<status", pos)
    if not s then break end
    local after_char = lower_body:sub(s + 7, s + 7)
    if after_char == " " or after_char == "\t" or after_char == "\r" or after_char == "\n" or after_char == ">" or after_char == "/" then
      local close = find_plain(lower_body, ">", s + 7)
      if not close then break end
      found_status = true
      local tag = lower_body:sub(s, close)
      if tag:match("code%s*=%s*\"ok\"") or tag:match("code%s*=%s*'ok'") then
        return true, true
      end
      pos = close + 1
    else
      pos = s + 7
    end
  end
  return found_status, false
end

local function evaluate_adobe_connect(resp)
  local mt = media_type(resp.headers)
  if mt == "text/html" or mt == "application/xhtml+xml" then
    return unknown_result("inconclusive", "html_response_not_xml", { product = "Adobe Connect" })
  end
  if mt ~= nil and mt ~= "" and mt ~= "text/xml" and mt ~= "application/xml" then
    return unknown_result("inconclusive", "non_xml_content_type", { product = "Adobe Connect" })
  end

  if has_adobe_downstream_header(resp.headers) then
    return unknown_result("inconclusive", "backport_risk", {
      product = "Adobe Connect",
      backport_risk = true,
    })
  end

  local body = resp.body:sub(1, MAX_SCAN_BYTES)
  local lower_body = body:lower()

  if find_plain(lower_body, "<html", 1) or find_plain(lower_body, "<!doctype html", 1) then
    return unknown_result("inconclusive", "html_response_not_xml", { product = "Adobe Connect" })
  end

  local res_start = find_plain(lower_body, "<results", 1)
  local res_end = find_plain(lower_body, "</results>", 1)
  if not res_start or not res_end or res_end <= res_start then
    return unknown_result("inconclusive", "invalid_adobe_connect_xml", { product = "Adobe Connect" })
  end

  local inner_body = body:sub(res_start, res_end + 9)
  local inner_lower = lower_body:sub(res_start, res_end + 9)

  local has_status, status_ok = has_xml_status_ok(inner_lower)
  if not has_status then
    return unknown_result("inconclusive", "missing_xml_status", { product = "Adobe Connect" })
  end
  if not status_ok then
    return unknown_result("inconclusive", "adobe_connect_status_not_ok", { product = "Adobe Connect" })
  end

  local signals = { "xml_status_ok" }
  local has_common_info = false
  local has_common = false
  local has_connect_field = false

  if find_plain(inner_lower, "<common-info>", 1) or find_plain(inner_lower, "<common-info ", 1) then
    has_common_info = true
    signals[#signals + 1] = "xml_common_info"
  end
  if (find_plain(inner_lower, "<common>", 1) or find_plain(inner_lower, "<common ", 1))
    and find_plain(inner_lower, "</common>", 1) then
    has_common = true
    signals[#signals + 1] = "xml_common"
  end
  if find_plain(inner_lower, "<cookie>", 1) and find_plain(inner_lower, "</cookie>", 1) then
    has_connect_field = true
    signals[#signals + 1] = "xml_cookie"
  end
  if find_plain(inner_lower, "time-zone-id=", 1)
    or find_plain(inner_lower, "<admin-host>", 1)
    or find_plain(inner_lower, "<local-host>", 1)
    or find_plain(inner_lower, "<account ", 1) then
    has_connect_field = true
    signals[#signals + 1] = "xml_connect_fields"
  end
  if find_plain(inner_lower, "adobe connect", 1) or find_plain(inner_lower, "breezesession", 1) then
    has_connect_field = true
    signals[#signals + 1] = "adobe_connect_branding"
  end

  local set_cookies = header_values(resp.headers, "set-cookie")
  if type(set_cookies) == "table" then
    for _, cval in ipairs(set_cookies) do
      if type(cval) == "string" and find_plain(cval:lower(), "breezesession=", 1) then
        has_connect_field = true
        signals[#signals + 1] = "cookie_breezesession"
        break
      end
    end
  end

  if not has_common_info and not (has_common and has_connect_field) then
    return unknown_result("inconclusive", "missing_adobe_connect_attribution", {
      product = "Adobe Connect",
    })
  end

  local versions = extract_xml_tag_values(inner_body, inner_lower, "version")
  if #versions == 0 then
    return unknown_result("inconclusive", "missing_version_element", {
      product = "Adobe Connect",
      corroboration = signals,
    })
  end

  local observed_raw = nil
  for _, v in ipairs(versions) do
    local clean_ver, ver_err = parse_strict_adobe_version(v)
    if ver_err then
      if ver_err == "backport_risk" then
        return unknown_result("inconclusive", "backport_risk", {
          product = "Adobe Connect",
          backport_risk = true,
        })
      end
      return unknown_result("inconclusive", ver_err, { product = "Adobe Connect" })
    end
    if observed_raw and observed_raw ~= clean_ver then
      return unknown_result("inconclusive", "conflicting_version_signals", { product = "Adobe Connect" })
    end
    observed_raw = clean_ver
  end

  local parse_ok, parsed = pcall(release.parse, observed_raw, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed", { product = "Adobe Connect" })
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", {
      product = "Adobe Connect",
      backport_risk = true,
    })
  end
  if #parsed.components ~= 3 then
    return unknown_result("inconclusive", "release_component_mismatch", { product = "Adobe Connect" })
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version", { product = "Adobe Connect" })
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or observed_raw

  local match_ok, batch, match_err = pcall(release.match_rules, canonical, ADOBE_RULES, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not match_ok or type(batch) ~= "table" or type(batch.results) ~= "table" then
    return unknown_result("inconclusive", "release_match_failed", { product = "Adobe Connect" })
  end
  if type(match_err) == "string" and match_err ~= "" then
    return unknown_result("inconclusive", "release_match_error", { product = "Adobe Connect" })
  end
  if type(batch.release) == "table" then
    if batch.release.backport_risk == true then
      return unknown_result("inconclusive", "backport_risk", {
        product = "Adobe Connect",
        backport_risk = true,
      })
    end
    if type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "" then
      return unknown_result("inconclusive", "prerelease_version", { product = "Adobe Connect" })
    end
    if type(batch.release.components) == "table" and #batch.release.components ~= 3 then
      return unknown_result("inconclusive", "release_component_mismatch", { product = "Adobe Connect" })
    end
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
  end

  local matched = collect_matched_rules(batch, ADOBE_BY_ID)
  if #matched == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        product = "Adobe Connect",
        observed_release = canonical,
        matched_count = 0,
        corroboration = signals,
        backport_risk = false,
      },
    }
  end

  local findings = {}
  for _, r in ipairs(matched) do
    local entry = ADOBE_BY_ID[r.id]
    local cve = entry.cve
    local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "matched"
    local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or "version_in_affected_range"
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed corroborated Adobe Connect release %s via XML common-info matching affected-release review range (%s) for %s; backport status, deployment configuration, and exploitability were not verified.",
        canonical, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "Adobe Connect",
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
      product = "Adobe Connect",
      observed_release = canonical,
      matched_count = #findings,
      corroboration = signals,
      backport_risk = false,
    },
    findings = findings,
  }
end

-- =========================================================================
-- Entrypoints
-- =========================================================================

local function rule(target, args)
  return validate_invocation(target, args)
end

local function action(target, args)
  if not validate_invocation(target, args) then
    return unknown_result("inconclusive", "invalid_arguments")
  end

  if not release_ok
    or type(release) ~= "table"
    or type(release.parse) ~= "function"
    or type(release.match_rules) ~= "function" then
    return unknown_result("unavailable", "release_module_unavailable")
  end

  local req_path
  if args.product == "zimbra" then
    req_path = args.path or "/"
  else
    local base_path = args.path or "/api/xml"
    req_path = base_path .. "?action=common-info"
  end

  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok then
    return unknown_result("inconclusive", "http_request_failed")
  end

  local http_err, http_extra = check_http_response(resp)
  if http_err then
    return unknown_result("inconclusive", http_err, http_extra)
  end

  if args.product == "zimbra" then
    return evaluate_zimbra(resp)
  end
  return evaluate_adobe_connect(resp)
end

return { api_version = 1, rule = rule, action = action }
