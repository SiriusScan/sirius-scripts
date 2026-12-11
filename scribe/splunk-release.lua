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

local DEFAULT_PATH = "/en-US/account/login"
local MAX_SCAN_BYTES = 131072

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

local NON_ENTERPRISE_TOKENS = {
  "splunk universal forwarder",
  "universal forwarder",
  "splunkforwarder",
  "splunk light",
  "splunk cloud",
}

-- Audited 18 Wave 4 Splunk Enterprise catalog advisories (sorted by catalog rank).
-- Only Splunk Enterprise CPE ranges are encoded; Splunk Light ranges on
-- CVE-2018-7429 (< 6.5.0) and CVE-2018-7432 (< 6.6.0) are deliberately excluded
-- so patched Enterprise 6.2.14 / 6.3.11 / 6.4.8 / 6.5.3 do not false-positive.
local CATALOG_ADVISORIES = {
  {
    rank = 380,
    cve = "CVE-2026-76268",
    title = "Splunk Enterprise release review: Patroni REST API missing authentication (CVE-2026-76268)",
    threshold = ">= 10.2.0 and < 10.2.7 OR >= 10.4.0 and < 10.4.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-76268",
      "https://advisory.splunk.com/advisories/SVD-2026-1001",
    },
    ranges = {
      { min = "10.2.0", max = "10.2.7", max_exclusive = true },
      { min = "10.4.0", max = "10.4.3", max_exclusive = true },
    },
  },
  {
    rank = 431,
    cve = "CVE-2026-20253",
    title = "Splunk Enterprise release review: PostgreSQL sidecar arbitrary file creation/truncation (CVE-2026-20253)",
    threshold = ">= 10.0.0 and < 10.0.7 OR >= 10.2.0 and < 10.2.4",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-20253",
      "https://advisory.splunk.com/advisories/SVD-2026-0603",
    },
    ranges = {
      { min = "10.0.0", max = "10.0.7", max_exclusive = true },
      { min = "10.2.0", max = "10.2.4", max_exclusive = true },
    },
  },
  {
    rank = 454,
    cve = "CVE-2025-20384",
    title = "Splunk Enterprise release review: unauthenticated log injection (CVE-2025-20384)",
    threshold = "exactly 10.0.0 OR >= 9.2.0 and < 9.2.10 OR >= 9.3.0 and < 9.3.8 OR >= 9.4.0 and < 9.4.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-20384",
      "https://advisory.splunk.com/advisories/SVD-2025-1203",
    },
    ranges = {
      { min = "9.2.0", max = "9.2.10", max_exclusive = true },
      { min = "9.3.0", max = "9.3.8", max_exclusive = true },
      { min = "9.4.0", max = "9.4.6", max_exclusive = true },
      { exact = "10.0.0" },
    },
  },
  {
    rank = 497,
    cve = "CVE-2022-32157",
    title = "Splunk Enterprise release review: unauthenticated forwarder bundle download (CVE-2022-32157)",
    threshold = "< 9.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-32157",
      "https://docs.splunk.com/Documentation/Splunk/9.0.0/Security/ConfigDSDCAuthEnhancements#Configure_authentication_for_deployment_servers_and_clients",
    },
    ranges = {
      { max = "9.0.0", max_exclusive = true },
    },
  },
  {
    rank = 532,
    cve = "CVE-2024-36982",
    title = "Splunk Enterprise release review: cluster/config null pointer DoS (CVE-2024-36982)",
    threshold = ">= 9.0.0 and < 9.0.10 OR >= 9.1.0 and < 9.1.5 OR >= 9.2.0 and < 9.2.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-36982",
      "https://advisory.splunk.com/advisories/SVD-2024-0702",
    },
    ranges = {
      { min = "9.0.0", max = "9.0.10", max_exclusive = true },
      { min = "9.1.0", max = "9.1.5", max_exclusive = true },
      { min = "9.2.0", max = "9.2.2", max_exclusive = true },
    },
  },
  {
    rank = 547,
    cve = "CVE-2024-36996",
    title = "Splunk Enterprise release review: username information disclosure (CVE-2024-36996)",
    threshold = ">= 9.0.0 and <= 9.0.10 OR >= 9.1.0 and < 9.1.5 OR >= 9.2.0 and < 9.2.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-36996",
      "https://advisory.splunk.com/advisories/SVD-2024-0716",
    },
    ranges = {
      { min = "9.0.0", max = "9.0.10" },
      { min = "9.1.0", max = "9.1.5", max_exclusive = true },
      { min = "9.2.0", max = "9.2.2", max_exclusive = true },
    },
  },
  {
    rank = 588,
    cve = "CVE-2021-26253",
    title = "Splunk Enterprise release review: DUO MFA bypass (CVE-2021-26253)",
    threshold = ">= 8.1.0 and < 8.1.6",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-26253",
      "https://www.splunk.com/en_us/product-security/announcements/svd-2022-0504.html",
    },
    ranges = {
      { min = "8.1.0", max = "8.1.6", max_exclusive = true },
    },
  },
  {
    rank = 605,
    cve = "CVE-2021-31559",
    title = "Splunk Enterprise release review: S2S TcpToken authentication bypass (CVE-2021-31559)",
    threshold = "exactly 8.2.0 OR >= 8.1.0 and < 8.1.5",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-31559",
      "https://www.splunk.com/en_us/product-security/announcements/svd-2022-0503.html",
    },
    ranges = {
      { min = "8.1.0", max = "8.1.5", max_exclusive = true },
      { exact = "8.2.0" },
    },
  },
  {
    rank = 624,
    cve = "CVE-2022-32151",
    title = "Splunk Enterprise release review: Python 3 TLS validation disabled by default (CVE-2022-32151)",
    threshold = "< 9.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-32151",
      "https://docs.splunk.com/Documentation/Splunk/9.0.0/Security/EnableTLSCertHostnameValidation",
    },
    ranges = {
      { max = "9.0.0", max_exclusive = true },
    },
  },
  {
    rank = 640,
    cve = "CVE-2022-32153",
    title = "Splunk Enterprise release review: missing TLS hostname validation (CVE-2022-32153)",
    threshold = "< 9.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-32153",
      "https://docs.splunk.com/Documentation/Splunk/9.0.0/Security/EnableTLSCertHostnameValidation",
    },
    ranges = {
      { max = "9.0.0", max_exclusive = true },
    },
  },
  {
    rank = 657,
    cve = "CVE-2022-32156",
    title = "Splunk Enterprise release review: CLI connections lacked TLS certificate validation (CVE-2022-32156)",
    threshold = "< 9.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-32156",
      "https://docs.splunk.com/Documentation/Splunk/9.0.0/Security/EnableTLSCertHostnameValidation#Configure_TLS_host_name_validation_for_the_Splunk_CLI",
    },
    ranges = {
      { max = "9.0.0", max_exclusive = true },
    },
  },
  {
    rank = 688,
    cve = "CVE-2024-36991",
    title = "Splunk Enterprise release review: Windows /modules/messaging/ path traversal (CVE-2024-36991)",
    threshold = ">= 9.0.0 and < 9.0.10 OR >= 9.1.0 and < 9.1.5 OR >= 9.2.0 and < 9.2.2",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-36991",
      "https://advisory.splunk.com/advisories/SVD-2024-0711",
    },
    ranges = {
      { min = "9.0.0", max = "9.0.10", max_exclusive = true },
      { min = "9.1.0", max = "9.1.5", max_exclusive = true },
      { min = "9.2.0", max = "9.2.2", max_exclusive = true },
    },
  },
  {
    rank = 734,
    cve = "CVE-2021-33845",
    title = "Splunk Enterprise release review: REST API username enumeration (CVE-2021-33845)",
    threshold = ">= 8.1.0 and < 8.1.7",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-33845",
      "https://research.splunk.com/application/splunk_user_enumeration_attempt/",
    },
    ranges = {
      { min = "8.1.0", max = "8.1.7", max_exclusive = true },
    },
  },
  {
    rank = 746,
    cve = "CVE-2022-32158",
    title = "Splunk Enterprise release review: deployment server client bundle publishing (CVE-2022-32158)",
    threshold = "< 9.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-32158",
      "https://docs.splunk.com/Documentation/Splunk/9.0.0/Security/Updates",
    },
    ranges = {
      { max = "9.0.0", max_exclusive = true },
    },
  },
  {
    rank = 762,
    cve = "CVE-2022-37437",
    title = "Splunk Enterprise release review: Ingest Actions UI TLS validation disabled (CVE-2022-37437)",
    threshold = "exactly 9.0.0",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2022-37437",
      "https://www.splunk.com/en_us/product-security/announcements/svd-2022-0801.html",
    },
    ranges = {
      { exact = "9.0.0" },
    },
  },
  {
    rank = 830,
    cve = "CVE-2018-7429",
    title = "Splunk Enterprise release review: HTTP denial of service (CVE-2018-7429)",
    threshold = ">= 6.2.0 and < 6.2.14 OR >= 6.3.0 and < 6.3.11 OR >= 6.4.0 and < 6.4.8",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-7429",
      "https://www.splunk.com/view/SP-CAAAP5T",
    },
    ranges = {
      { min = "6.2.0", max = "6.2.14", max_exclusive = true },
      { min = "6.3.0", max = "6.3.11", max_exclusive = true },
      { min = "6.4.0", max = "6.4.8", max_exclusive = true },
    },
  },
  {
    rank = 843,
    cve = "CVE-2018-7432",
    title = "Splunk Enterprise release review: HTTP denial of service (CVE-2018-7432)",
    threshold = ">= 6.2.0 and < 6.2.14 OR >= 6.3.0 and < 6.3.10 OR >= 6.4.0 and < 6.4.7 OR >= 6.5.0 and < 6.5.3",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-7432",
      "https://www.splunk.com/view/SP-CAAAP5T",
    },
    ranges = {
      { min = "6.2.0", max = "6.2.14", max_exclusive = true },
      { min = "6.3.0", max = "6.3.10", max_exclusive = true },
      { min = "6.4.0", max = "6.4.7", max_exclusive = true },
      { min = "6.5.0", max = "6.5.3", max_exclusive = true },
    },
  },
  {
    rank = 907,
    cve = "CVE-2017-17067",
    title = "Splunk Enterprise release review: SAML access-control weakness (CVE-2017-17067)",
    threshold = ">= 6.3.0 and < 6.3.12 OR >= 6.4.0 and < 6.4.9 OR >= 6.5.0 and < 6.5.6 OR >= 6.6.0 and < 6.6.3.2 OR >= 7.0.0 and < 7.0.0.1",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2017-17067",
      "https://www.splunk.com/view/SP-CAAAP3K",
    },
    ranges = {
      { min = "6.3.0", max = "6.3.12", max_exclusive = true },
      { min = "6.4.0", max = "6.4.9", max_exclusive = true },
      { min = "6.5.0", max = "6.5.6", max_exclusive = true },
      { min = "6.6.0", max = "6.6.3.2", max_exclusive = true },
      { min = "7.0.0", max = "7.0.0.1", max_exclusive = true },
    },
  },
}

local ADVISORIES_BY_ID = {}
local SPLUNK_RULES = {}

for _, entry in ipairs(CATALOG_ADVISORIES) do
  ADVISORIES_BY_ID[entry.cve] = entry
  SPLUNK_RULES[#SPLUNK_RULES + 1] = {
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
    or target.port ~= args.endpoint_port then
    return false, nil
  end
  if target.state ~= nil and not ALLOWED_STATES[target.state] then
    return false, nil
  end
  local req_path = DEFAULT_PATH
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

local function is_xml_media(mt)
  return mt == "text/xml" or mt == "application/xml" or mt == "application/atom+xml"
end

local function is_html_or_json_media(mt)
  return mt == nil or mt == "" or mt == "text/html" or mt == "application/xhtml+xml"
    or mt == "application/json" or mt == "text/plain"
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

local function inspect_headers(headers)
  local has_splunkd = false
  for k, vals in pairs(headers) do
    if type(k) == "string" and type(vals) == "table" then
      local lk = k:lower()
      for _, val in ipairs(vals) do
        if type(val) == "string" then
          local lv = val:lower()
          if lk == "server" and find_plain(lv, "splunk", 1) then
            if contains_any_token(lv, NON_ENTERPRISE_TOKENS) then
              return false, "non_enterprise_edition"
            end
            if contains_any_token(lv, DOWNSTREAM_TOKENS) then
              return false, "backport_risk"
            end
            if contains_any_token(lv, PRERELEASE_TOKENS) then
              return false, "prerelease_version"
            end
            has_splunkd = true
          elseif lk:sub(1, 9) == "x-splunk-" then
            if contains_any_token(lv, NON_ENTERPRISE_TOKENS) then
              return false, "non_enterprise_edition"
            end
            if contains_any_token(lv, DOWNSTREAM_TOKENS) then
              return false, "backport_risk"
            end
          end
        end
      end
    end
  end
  return has_splunkd, nil
end

local function extract_xml_skey(body, lower_body, key_name)
  local needle_dq = 'name="' .. key_name .. '"'
  local needle_sq = "name='" .. key_name .. "'"
  local pos = 1
  for _ = 1, 64 do
    local s = find_plain(lower_body, "<s:key", pos)
    if not s then return nil end
    local close_open = find_plain(lower_body, ">", s + 6)
    if not close_open then return nil end
    local tag_lower = lower_body:sub(s, close_open)
    if find_plain(tag_lower, needle_dq, 1) or find_plain(tag_lower, needle_sq, 1) then
      local e = find_plain(lower_body, "</s:key>", close_open + 1)
      if not e then return nil end
      return trim(body:sub(close_open + 1, e - 1))
    end
    pos = close_open + 1
  end
  return nil
end

local function extract_json_string_field(body, lower_body, key_lower)
  local needle = '"' .. key_lower .. '"'
  local pos = 1
  local found = nil
  for _ = 1, 32 do
    local s = find_plain(lower_body, needle, pos)
    if not s then break end
    local prev = (s > 1) and lower_body:sub(s - 1, s - 1) or " "
    if prev == "{" or prev == "," or prev == " " or prev == "\t" or prev == "\r" or prev == "\n" then
      local after_key = s + #needle
      local rest = body:sub(after_key, after_key + 160)
      local val = rest:match('^%s*:%s*"([^"\r\n]+)"')
      if val then
        local tval = trim(val)
        if tval ~= "" then
          if found ~= nil and found ~= tval then
            return nil, "conflicting_version_signals"
          end
          found = tval
        end
      end
    end
    pos = s + #needle
  end
  return found, nil
end

local function parse_strict_splunk_version(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 32 then
    return nil
  end
  local a, b, c, d = raw:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  local parts
  if a and b and c and d then
    parts = { a, b, c, d }
  else
    a, b, c = raw:match("^(%d+)%.(%d+)%.(%d+)$")
    if not a or not b or not c then
      return nil
    end
    parts = { a, b, c }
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

local function extract_splunk_evidence(resp)
  local has_splunkd, hdr_err = inspect_headers(resp.headers)
  if hdr_err then
    return nil, hdr_err
  end

  local body = resp.body:sub(1, MAX_SCAN_BYTES)
  local lower_body = body:lower()
  local mt = media_type(resp.headers)

  if contains_any_token(lower_body, NON_ENTERPRISE_TOKENS) then
    return nil, "non_enterprise_edition"
  end

  local signals = {}
  if has_splunkd then
    signals[#signals + 1] = "header_splunkd"
  end

  -- Path A: Splunkd XML /services/server/info
  if is_xml_media(mt) or find_plain(lower_body, "<s:key", 1) then
    local has_xml_attr = has_splunkd
      or find_plain(lower_body, "dev.splunk.com", 1) ~= nil
      or find_plain(lower_body, "splunk", 1) ~= nil
    if not has_xml_attr then
      return nil, "uncorroborated_splunk_identity"
    end
    signals[#signals + 1] = "xml_splunk_rest"

    local prod_type = extract_xml_skey(body, lower_body, "product_type")
    if prod_type and prod_type ~= "" then
      local lpt = prod_type:lower()
      if lpt ~= "enterprise" and lpt ~= "splunk" then
        return nil, "non_enterprise_edition"
      end
      signals[#signals + 1] = "xml_product_type_enterprise"
    end

    local is_fwd = extract_xml_skey(body, lower_body, "isforwarder")
    if is_fwd and (is_fwd == "1" or is_fwd:lower() == "true") then
      return nil, "non_enterprise_edition"
    end

    local prod_name = extract_xml_skey(body, lower_body, "product_name")
    if prod_name and contains_any_token(prod_name:lower(), NON_ENTERPRISE_TOKENS) then
      return nil, "non_enterprise_edition"
    end

    local raw_ver = extract_xml_skey(body, lower_body, "version")
    if not raw_ver or raw_ver == "" then
      return nil, "missing_version_evidence"
    end
    return {
      raw_version = raw_ver,
      source_kind = "splunkd_server_info_xml",
      corroboration = signals,
    }, nil
  end

  -- Path B: Splunk Web login HTML / embedded JSON
  if not is_html_or_json_media(mt) then
    return nil, "unsupported_content_type"
  end

  local prod_type_json, pt_err = extract_json_string_field(body, lower_body, "product_type")
  if pt_err then
    return nil, pt_err
  end
  if prod_type_json and prod_type_json ~= "" then
    local lpt = prod_type_json:lower()
    if lpt ~= "enterprise" and lpt ~= "splunk" then
      return nil, "non_enterprise_edition"
    end
    signals[#signals + 1] = "json_product_type_enterprise"
  end

  if find_plain(lower_body, '"is_forwarder":true', 1)
    or find_plain(lower_body, '"is_forwarder": true', 1)
    or find_plain(lower_body, '"isforwarder":true', 1)
    or find_plain(lower_body, '"isforwarder": true', 1) then
    return nil, "non_enterprise_edition"
  end

  if tag_contains(lower_body, "<title", "splunk") then
    signals[#signals + 1] = "html_title_splunk"
  end
  if find_plain(lower_body, "__splunkd_partials__", 1)
    or find_plain(lower_body, "splunk_app", 1)
    or find_plain(lower_body, "splunkweb", 1)
    or find_plain(lower_body, "splunk enterprise", 1)
    or find_plain(lower_body, "splunk-enterprise", 1)
    or find_plain(lower_body, "splunk_static", 1)
    or find_plain(lower_body, "splunkd_", 1) then
    signals[#signals + 1] = "html_splunk_attribution"
  end

  local ver_label, lbl_err = extract_json_string_field(body, lower_body, "version_label")
  if lbl_err then
    return nil, lbl_err
  end
  if ver_label then
    signals[#signals + 1] = "json_version_label"
  end

  local ver_json, ver_err = extract_json_string_field(body, lower_body, "version")
  if ver_err then
    return nil, ver_err
  end

  if #signals == 0 then
    return nil, "uncorroborated_splunk_identity"
  end

  if ver_label and ver_json and ver_label ~= ver_json then
    return nil, "conflicting_version_signals"
  end

  local raw_ver = ver_label or ver_json
  if not raw_ver or raw_ver == "" then
    return nil, "missing_version_evidence"
  end

  return {
    raw_version = raw_ver,
    source_kind = "splunk_web_login",
    corroboration = signals,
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
  if type(resp.body) ~= "string" or #resp.body == 0 then
    return unknown_result("inconclusive", "empty_http_body")
  end

  local ext, ext_err = extract_splunk_evidence(resp)
  if not ext then
    if ext_err == "backport_risk" then
      return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
    end
    return unknown_result("inconclusive", ext_err)
  end

  local raw_ver = ext.raw_version
  local lower_ver = raw_ver:lower()
  if contains_any_token(lower_ver, PRERELEASE_TOKENS) then
    return unknown_result("inconclusive", "prerelease_version")
  end
  if contains_any_token(lower_ver, DOWNSTREAM_TOKENS) then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end

  local strict_parts = parse_strict_splunk_version(raw_ver)
  if not strict_parts then
    return unknown_result("inconclusive", "non_upstream_or_malformed_version")
  end

  local parse_ok, parsed = pcall(release.parse, raw_ver, "numeric")
  if not parse_ok or type(parsed) ~= "table" or type(parsed.components) ~= "table" then
    return unknown_result("inconclusive", "release_parse_failed")
  end
  if parsed.backport_risk == true then
    return unknown_result("inconclusive", "backport_risk", { backport_risk = true })
  end
  if #parsed.components ~= strict_parts then
    return unknown_result("inconclusive", "release_component_mismatch")
  end
  if type(parsed.prerelease) == "string" and parsed.prerelease ~= "" then
    return unknown_result("inconclusive", "prerelease_version")
  end
  local canonical = (type(parsed.canonical) == "string" and parsed.canonical ~= "") and parsed.canonical or raw_ver

  local match_ok, batch, match_err = pcall(release.match_rules, canonical, SPLUNK_RULES, {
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
    if type(batch.release.components) == "table" and #batch.release.components ~= strict_parts then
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
        product = "Splunk Enterprise",
        observed_release = canonical,
        source_kind = ext.source_kind,
        matched_count = 0,
        corroboration = ext.corroboration,
        backport_risk = false,
      },
    }
  end

  local findings = {}
  for _, r in ipairs(matched) do
    local entry = ADVISORIES_BY_ID[r.id]
    local cve = entry.cve
    local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "matched"
    local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or "prerequisites_unverified"
    findings[#findings + 1] = {
      id = "review-" .. string.lower(cve),
      title = entry.title,
      severity = "info",
      evidence = string.format(
        "Observed corroborated Splunk Enterprise release %s (%s) matching affected-release review range (%s) for %s; component configuration, deployment role, backport status, and exploitability were not verified.",
        canonical, ext.source_kind, entry.threshold, cve
      ),
      references = entry.references,
      metadata = {
        evidence_class = "affected_release",
        review = true,
        related_cve = cve,
        advisory_id = cve,
        product = "Splunk Enterprise",
        observed_release = canonical,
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
      product = "Splunk Enterprise",
      observed_release = canonical,
      source_kind = ext.source_kind,
      matched_count = #findings,
      corroboration = ext.corroboration,
      backport_risk = false,
    },
    findings = findings,
  }
end

return { api_version = 1, rule = rule, action = action }
