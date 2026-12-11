-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  path = true,
  platform = true,
}

local valid_platforms = {
  windows = true,
  linux = true,
  unknown = true,
}

local DISTRO_SUBSTRINGS = {
  "ubuntu",
  "debian",
  "+deb",
  "~deb",
  "~bpo",
  "dfsg",
  "red hat",
  "redhat",
  "rhel",
  "centos",
  "fedora",
  "rocky",
  "almalinux",
  "oracle linux",
  "alpine",
  "amzn",
  "opensuse",
  "suse",
  "sles",
}

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function valid_port(value)
  return type(value) == "number"
    and value >= 1
    and value <= 65535
    and value == math.floor(value)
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

local function header_values_ci(headers, target_name)
  local out = {}
  if type(headers) ~= "table" then return out end
  local want = target_name:lower()
  for k, v in pairs(headers) do
    if type(k) == "string" and k:lower() == want then
      if type(v) == "table" then
        for i = 1, #v do
          if type(v[i]) == "string" and v[i] ~= "" then
            out[#out + 1] = v[i]
          end
        end
      elseif type(v) == "string" and v ~= "" then
        out[#out + 1] = v
      end
    end
  end
  return out
end

local function is_ident_byte(b)
  return (b >= 97 and b <= 122) or (b >= 48 and b <= 57) or b == 95
end

local function has_distro_marker(lower_text, token_only)
  if type(lower_text) ~= "string" or lower_text == "" then
    return false
  end
  for i = 1, #DISTRO_SUBSTRINGS do
    if find_plain(lower_text, DISTRO_SUBSTRINGS[i], 1) then
      return true
    end
  end
  if lower_text:match("[%.%-_+~%(%s]el%d+") or lower_text:match("^el%d+") then
    return true
  end
  if lower_text:match("[%.%-_+~%(%s]fc%d+") or lower_text:match("^fc%d+") then
    return true
  end
  if lower_text:match("[%.%-_+~%(%s]lp%d+") then
    return true
  end
  if token_only and lower_text:match("^%d+%.%d+%.%d+%-r%d+$") then
    return true
  end
  return false
end

local function is_prerelease_token(lower_tok)
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]?m%d+$") then return true end
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]?rc%d*$") then return true end
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]alpha") then return true end
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]beta") then return true end
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]dev") then return true end
  if find_plain(lower_tok, "snapshot", 1) then return true end
  if find_plain(lower_tok, "milestone", 1) then return true end
  return false
end

local function valid_component(part)
  if type(part) ~= "string" or #part == 0 or #part > 4 then
    return false
  end
  if #part > 1 and part:sub(1, 1) == "0" then
    return false
  end
  return part:match("^%d+$") ~= nil
end

local function strict_upstream_triplet(tok)
  local maj, min_p, pat = tok:match("^(%d+)%.(%d+)%.(%d+)$")
  if not maj then return nil end
  if not (valid_component(maj) and valid_component(min_p) and valid_component(pat)) then
    return nil
  end
  return maj .. "." .. min_p .. "." .. pat
end

local function extract_context_line(lower_s, start_pos)
  local stop = math.min(#lower_s, start_pos + 96)
  local slice = lower_s:sub(start_pos, stop)
  local cut = slice:find("[\r\n<]")
  if cut then
    slice = slice:sub(1, cut - 1)
  end
  return slice
end

local function scan_tomcat_mentions(text, state)
  if type(text) ~= "string" or text == "" then return end
  local lower_s = text:lower()
  if find_plain(lower_s, "apache-coyote", 1) then
    state.saw_coyote = true
  end

  local prefix = "apache tomcat/"
  local cursor = 1
  local seen = 0
  while seen < 64 do
    local pos, end_pos = find_plain(lower_s, prefix, cursor)
    if not pos then break end
    cursor = end_pos + 1

    local boundary_ok = (pos == 1) or (not is_ident_byte(lower_s:byte(pos - 1)))
    if boundary_ok then
      seen = seen + 1
      local rest = lower_s:sub(end_pos + 1, math.min(#lower_s, end_pos + 96))
      local tok = rest:match("^([a-z0-9%.%-%+_~]+)") or ""
      local ctx = extract_context_line(lower_s, pos)

      if has_distro_marker(tok, true) or has_distro_marker(ctx, false) then
        state.backport_risk = true
        return
      end

      if tok == "" then
        state.ambiguous = true
      elseif is_prerelease_token(tok) then
        state.prerelease = true
      else
        local ver = strict_upstream_triplet(tok)
        if not ver then
          state.ambiguous = true
        else
          state.versions[ver] = true
          state.sources[#state.sources + 1] = ver
        end
      end
    end
  end
end

local function parse_tomcat_response(resp)
  if resp.truncated == true then
    return { ok = false, reason = "response_truncated", summary = "HTTP response body was truncated before version verification." }
  end

  local server_vals = header_values_ci(resp.headers, "server")
  local powered_vals = header_values_ci(resp.headers, "x-powered-by")

  local header_state = { backport_risk = false, prerelease = false, ambiguous = false, saw_coyote = false, versions = {}, sources = {} }
  for i = 1, #server_vals do
    local lv = server_vals[i]:lower()
    if has_distro_marker(lv, false) then
      header_state.backport_risk = true
    end
    scan_tomcat_mentions(server_vals[i], header_state)
  end
  for i = 1, #powered_vals do
    if has_distro_marker(powered_vals[i]:lower(), false) then
      header_state.backport_risk = true
    end
  end

  local body_state = { backport_risk = false, prerelease = false, ambiguous = false, saw_coyote = false, versions = {}, sources = {} }
  if type(resp.body) == "string" and resp.body ~= "" then
    scan_tomcat_mentions(resp.body, body_state)
  end

  if header_state.backport_risk or body_state.backport_risk then
    return {
      ok = false,
      backport_risk = true,
      reason = "distro_backport_risk",
      summary = "Distro-packaged Apache Tomcat build detected; vendor backports cannot be ruled out from banner alone.",
    }
  end

  local all_versions = {}
  local distinct = {}
  for v in pairs(header_state.versions) do
    if not all_versions[v] then
      all_versions[v] = true
      distinct[#distinct + 1] = v
    end
  end
  for v in pairs(body_state.versions) do
    if not all_versions[v] then
      all_versions[v] = true
      distinct[#distinct + 1] = v
    end
  end

  if #distinct > 1 then
    return {
      ok = false,
      reason = "conflicting_versions",
      summary = "Multiple distinct Apache Tomcat version tokens were observed in the HTTP response.",
    }
  end
  if header_state.prerelease or body_state.prerelease then
    return {
      ok = false,
      reason = "prerelease_version",
      summary = "Prerelease or milestone Apache Tomcat build observed; milestone builds are not evaluated as GA releases.",
    }
  end
  if header_state.ambiguous or body_state.ambiguous then
    return {
      ok = false,
      reason = "ambiguous_version",
      summary = "Malformed or incomplete Apache Tomcat version token observed in the HTTP response.",
    }
  end
  if #distinct == 0 then
    if header_state.saw_coyote or body_state.saw_coyote then
      return {
        ok = false,
        reason = "ambiguous_coyote_banner",
        summary = "Apache-Coyote connector banner alone does not identify an Apache Tomcat release.",
      }
    end
    return {
      ok = false,
      reason = "tomcat_version_not_observed",
      summary = "No explicit upstream Apache Tomcat release token was observed in the HTTP response.",
    }
  end

  local source_kind = "http_body"
  local in_header = #header_state.sources > 0
  local in_body = #body_state.sources > 0
  if in_header and in_body then
    source_kind = "http_header_and_body"
  elseif in_header then
    source_kind = "http_server_header"
  end

  return {
    ok = true,
    version = distinct[1],
    source_kind = source_kind,
  }
end

-- Complete 73-rule Wave 3 catalog for (http-container-release, Apache Tomcat),
-- ordered strictly by catalog rank. Every optional-component or config-gated
-- advisory sets has_unverified_prerequisites = true; Windows-only advisories
-- additionally set require_platform = "windows".
-- Range exclusion flags (min_exclusive / max_exclusive) are booleans paired
-- with string min / max bounds as required by release.match_rules.
local CATALOG_ENTRIES = {
  {
    rank = 182,
    cve = "CVE-2020-1938",
    title = "Tomcat AJP request handling affected release (Ghostcat)",
    range_summary = "7.0.0..<7.0.100, 8.5.0..<8.5.51, 9.0.0..<9.0.31",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.100", max_exclusive = true },
      { min = "8.5.0", max = "8.5.51", max_exclusive = true },
      { min = "9.0.0", max = "9.0.31", max_exclusive = true },
    },
    source_url = "https://tomcat.apache.org/security-9.html",
    additional_source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-1938",
  },
  {
    rank = 213,
    cve = "CVE-2026-24733",
    title = "Apache Tomcat: Security constraint bypass with HTTP/0.9",
    range_summary = "9.0.0..<9.0.113, 10.1.0..<10.1.50, 11.0.0..<11.0.15",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.113", max_exclusive = true },
      { min = "10.1.0", max = "10.1.50", max_exclusive = true },
      { min = "11.0.0", max = "11.0.15", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-24733",
    additional_source_url = "https://lists.apache.org/thread/6xk3t65qpn1myp618krtfotbjn1qt90f",
  },
  {
    rank = 216,
    cve = "CVE-2026-24734",
    title = "Apache Tomcat Native, Apache Tomcat: OCSP revocation bypass",
    range_summary = "9.0.83..<9.0.115, 10.1.0..<10.1.52, 11.0.0..<11.0.18",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.83", max = "9.0.115", max_exclusive = true },
      { min = "10.1.0", max = "10.1.52", max_exclusive = true },
      { min = "11.0.0", max = "11.0.18", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-24734",
    additional_source_url = "https://lists.apache.org/thread/292dlmx3fz1888v6v16221kpozq56gml",
  },
  {
    rank = 220,
    cve = "CVE-2026-24880",
    title = "Apache Tomcat: Request smuggling via invalid chunk extension",
    range_summary = "9.0.0..<9.0.116, 10.1.0..<10.1.53, 11.0.0..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.116", max_exclusive = true },
      { min = "10.1.0", max = "10.1.53", max_exclusive = true },
      { min = "11.0.0", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-24880",
    additional_source_url = "https://lists.apache.org/thread/2c682qnlg2tv4o5knlggqbl9yc2gb5sn",
  },
  {
    rank = 224,
    cve = "CVE-2026-29129",
    title = "Apache Tomcat: TLS cipher order is not preserved",
    range_summary = "9.0.114..<9.0.116, 10.1.51..<10.1.53, 11.0.16..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.114", max = "9.0.116", max_exclusive = true },
      { min = "10.1.51", max = "10.1.53", max_exclusive = true },
      { min = "11.0.16", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-29129",
    additional_source_url = "https://lists.apache.org/thread/r4h1t6f8xhxsxfm6c2z5cprolsosho3f",
  },
  {
    rank = 229,
    cve = "CVE-2026-29145",
    title = "Apache Tomcat, Apache Tomcat Native: OCSP checks sometimes soft-fail even when soft-fail is disabled",
    range_summary = "9.0.83..<9.0.116, 10.1.0..<10.1.53, 11.0.0..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.83", max = "9.0.116", max_exclusive = true },
      { min = "10.1.0", max = "10.1.53", max_exclusive = true },
      { min = "11.0.0", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-29145",
    additional_source_url = "https://lists.apache.org/thread/yz5fxmhd2j43wgqykssdo7kltws57jfz",
  },
  {
    rank = 232,
    cve = "CVE-2026-29146",
    title = "Apache Tomcat: EncryptInterceptor vulnerable to padding oracle attack by default",
    range_summary = "7.0.100..7.0.109, 8.5.38..8.5.100, 9.0.13..<9.0.116, 10.0.0..<10.1.53, 11.0.0..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.100", max = "7.0.109" },
      { min = "8.5.38", max = "8.5.100" },
      { min = "9.0.13", max = "9.0.116", max_exclusive = true },
      { min = "10.0.0", max = "10.1.53", max_exclusive = true },
      { min = "11.0.0", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-29146",
    additional_source_url = "https://lists.apache.org/thread/lzt04z2pb3dc5tk85obn80xygw3z1p0w",
  },
  {
    rank = 237,
    cve = "CVE-2026-32990",
    title = "Apache Tomcat: Fix for CVE-2025-66614 is incomplete",
    range_summary = "9.0.113..<9.0.116, 10.1.50..<10.1.53, 11.0.15..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.113", max = "9.0.116", max_exclusive = true },
      { min = "10.1.50", max = "10.1.53", max_exclusive = true },
      { min = "11.0.15", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-32990",
    additional_source_url = "https://lists.apache.org/thread/1nl9zqft0ksqlhlkd3j4obyjz1ghoyn7",
  },
  {
    rank = 241,
    cve = "CVE-2026-34483",
    title = "Apache Tomcat: Incomplete escaping of JSON access logs",
    range_summary = "9.0.40..<9.0.117, 10.1.0..<10.1.54, 11.0.0..<11.0.21",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.40", max = "9.0.117", max_exclusive = true },
      { min = "10.1.0", max = "10.1.54", max_exclusive = true },
      { min = "11.0.0", max = "11.0.21", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-34483",
    additional_source_url = "https://lists.apache.org/thread/j1w7304yonlr8vo1tkb5nfs7od1y228b",
  },
  {
    rank = 246,
    cve = "CVE-2026-34486",
    title = "Apache Tomcat: Fix for CVE-2026-29146 allowed bypass of EncryptInterceptor",
    range_summary = "9.0.116, 10.1.53, 11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { exact = "9.0.116" },
      { exact = "10.1.53" },
      { exact = "11.0.20" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-34486",
    additional_source_url = "https://lists.apache.org/thread/9510k5p5zdvt9pkkgtyp85mvwxo2qrly",
  },
  {
    rank = 251,
    cve = "CVE-2026-34487",
    title = "Apache Tomcat: Cloud membership for clustering component exposed the Kubernetes bearer token",
    range_summary = "9.0.13..<9.0.117, 10.1.0..<10.1.54, 11.0.0..<11.0.21",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.13", max = "9.0.117", max_exclusive = true },
      { min = "10.1.0", max = "10.1.54", max_exclusive = true },
      { min = "11.0.0", max = "11.0.21", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-34487",
    additional_source_url = "https://lists.apache.org/thread/4xpkwolpkrj8v5xzp5nyovtlqp3y850h",
  },
  {
    rank = 255,
    cve = "CVE-2026-34500",
    title = "Apache Tomcat: OCSP checks sometimes soft-fail with FFM even when soft-fail is disabled",
    range_summary = "9.0.92..<9.0.117, 10.1.22..<10.1.54, 11.0.0..<11.0.21",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.92", max = "9.0.117", max_exclusive = true },
      { min = "10.1.22", max = "10.1.54", max_exclusive = true },
      { min = "11.0.0", max = "11.0.21", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-34500",
    additional_source_url = "https://lists.apache.org/thread/7rcl4zdxryc8hy3htyfyxkbqpxjtfdl2",
  },
  {
    rank = 259,
    cve = "CVE-2026-41284",
    title = "Apache Tomcat: Unbounded read in WebDAV LOCK and PROPFIND handling",
    range_summary = "4.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.0.0..10.0.27, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "4.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.0.0", max = "10.0.27" },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-41284",
    additional_source_url = "https://lists.apache.org/thread/2nvqjr7ovjmvx2vbhb7s61ycd5msc8qc",
  },
  {
    rank = 264,
    cve = "CVE-2026-41293",
    title = "Apache Tomcat: HTTP/2 request headers not validated",
    range_summary = "8.5.0..8.5.100, 9.0.0..<9.0.118, 10.0.0..10.0.27, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.0.0", max = "10.0.27" },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-41293",
    additional_source_url = "https://lists.apache.org/thread/qwg0q16z7xkb2qrr853wdll5531mvl1r",
  },
  {
    rank = 271,
    cve = "CVE-2026-42498",
    title = "Apache Tomcat: WebSocket authentication header exposure",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-42498",
    additional_source_url = "https://lists.apache.org/thread/n61zwf75jrv09rz90j4jssncm244bwdb",
  },
  {
    rank = 277,
    cve = "CVE-2026-43512",
    title = "Apache Tomcat: Digest authenticator will authenticate any unknown user",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-43512",
    additional_source_url = "https://lists.apache.org/thread/7x09x7o12solvclslw3sz0288xc8wx73",
  },
  {
    rank = 283,
    cve = "CVE-2026-43513",
    title = "Apache Tomcat: LockOutRealm treats user names as case-sensitive",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-43513",
    additional_source_url = "https://lists.apache.org/thread/ytjcgldshj73lcnd1sh95od5hrghwogp",
  },
  {
    rank = 288,
    cve = "CVE-2026-43514",
    title = "Apache Tomcat: AJP secret compared in non-constant time",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-43514",
    additional_source_url = "https://lists.apache.org/thread/2k654v5cq123npfsd1b2kk1y30owqb1m",
  },
  {
    rank = 292,
    cve = "CVE-2026-43515",
    title = "Apache Tomcat: Security constraints not correctly applied",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-43515",
    additional_source_url = "https://lists.apache.org/thread/746nxfxod0wsocxtmv8pb8nkgmwpc6bb",
  },
  {
    rank = 300,
    cve = "CVE-2026-53404",
    title = "Apache Tomcat: Bad ornext processing in RewriteValve",
    range_summary = "8.5.0..8.5.100, 9.0.0..<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-53404",
    additional_source_url = "https://lists.apache.org/thread/rdhpghgfskrdmw9hqzjgjrtw538smpmz",
  },
  {
    rank = 306,
    cve = "CVE-2026-53434",
    title = "Apache Tomcat: Invalid CRL configuration doesn't trigger failure for FFM Connector",
    range_summary = "9.0.83..<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.83", max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-53434",
    additional_source_url = "https://lists.apache.org/thread/x510lbq0sfrd1qyo7q3r1mpllgpdcosk",
  },
  {
    rank = 313,
    cve = "CVE-2026-55276",
    title = "Apache Tomcat: Logged effective web.xml is incomplete",
    range_summary = "<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-55276",
    additional_source_url = "https://lists.apache.org/thread/jy09xjlzn6r2qwvqoph8vcmf959yq68v",
  },
  {
    rank = 320,
    cve = "CVE-2026-55955",
    title = "Apache Tomcat: EncryptInterceptor not protected against replay attacks",
    range_summary = "<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-55955",
    additional_source_url = "https://lists.apache.org/thread/g4p5sf45p3f9r011pwqs9r54yd64s106",
  },
  {
    rank = 328,
    cve = "CVE-2026-55956",
    title = "Apache Tomcat: Security constraints for default servlet ignored method",
    range_summary = "<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-55956",
    additional_source_url = "https://lists.apache.org/thread/dcjdcnnnww9hhdm016hr0l7hpw1bzjfp",
  },
  {
    rank = 336,
    cve = "CVE-2026-55957",
    title = "Apache Tomcat: Authentication bypass with JNDIRealm and GSSAPI authenticated bind",
    range_summary = "<9.0.101, 10.1.0..<10.1.37, 11.0.0..<11.0.5",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.101", max_exclusive = true },
      { min = "10.1.0", max = "10.1.37", max_exclusive = true },
      { min = "11.0.0", max = "11.0.5", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-55957",
    additional_source_url = "https://lists.apache.org/thread/7fk339o5jvd4mcgsf0chbrn4o525ccjh",
  },
  {
    rank = 341,
    cve = "CVE-2026-59083",
    title = "Apache Tomcat: Incorrect URL decoding in RewriteValve may allow security control bypass",
    range_summary = "<=8.0.0, 8.5.0..8.5.100, 9.0.0..9.0.119, 10.1.0..10.1.56, 11.0.0..11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "8.0.0" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.119" },
      { min = "10.1.0", max = "10.1.56" },
      { min = "11.0.0", max = "11.0.23" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-59083",
    additional_source_url = "https://lists.apache.org/thread/3g63zos2gkjo5vgnrk8kxmosv47w6wbq",
  },
  {
    rank = 350,
    cve = "CVE-2026-59084",
    title = "Apache Tomcat: EncryptInterceptor requirements not clearly documented",
    range_summary = "7.0.100..7.0.109, 8.5.38..8.5.100, 9.0.13..9.0.119, 10.1.0..10.1.56, 11.0.0..11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.100", max = "7.0.109" },
      { min = "8.5.38", max = "8.5.100" },
      { min = "9.0.13", max = "9.0.119" },
      { min = "10.1.0", max = "10.1.56" },
      { min = "11.0.0", max = "11.0.23" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-59084",
    additional_source_url = "https://lists.apache.org/thread/7w9746ootcxo0gvx26xjpw80l31f1qw7",
  },
  {
    rank = 359,
    cve = "CVE-2026-65182",
    title = "Apache Tomcat: Bypass longest prefix security constraint",
    range_summary = "7.0.0..7.0.109, 8.5.0..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-65182",
    additional_source_url = "https://lists.apache.org/thread/joosxvzc9b49ttj8lj0jw9mqt0ml767m",
  },
  {
    rank = 369,
    cve = "CVE-2026-65637",
    title = "Apache Tomcat: HTTP/2 no-authority bypass of strict SNI validation - CVE-2026-32990 fix incomplete",
    range_summary = "9.0.115..<9.0.121, 10.1.53..<10.1.58, 11.0.20..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.115", max = "9.0.121", max_exclusive = true },
      { min = "10.1.53", max = "10.1.58", max_exclusive = true },
      { min = "11.0.20", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-65637",
    additional_source_url = "https://lists.apache.org/thread/djog953z1ohsyt25bdvhfzbmsy22vgcj",
  },
  {
    rank = 375,
    cve = "CVE-2026-65905",
    title = "Apache Tomcat: Limited replay attack possible with DIGEST authentication",
    range_summary = "7.0.30..7.0.109, 8.5.0..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.30", max = "7.0.109" },
      { min = "8.5.0", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-65905",
    additional_source_url = "https://lists.apache.org/thread/9v114xlpgbzrrbzz5vf9f6r2q4wnxwwj",
  },
  {
    rank = 385,
    cve = "CVE-2026-65927",
    title = "Apache Tomcat: RewriteValve [N] restarts at the second rule and may bypass access control",
    range_summary = "8.5.0..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-65927",
    additional_source_url = "https://lists.apache.org/thread/st1dx1zyn5y7ny2s0sscmh6lrv3worr4",
  },
  {
    rank = 393,
    cve = "CVE-2026-66299",
    title = "Apache Tomcat: DoS via WebSocket chat example",
    range_summary = "9.0.89..<9.0.121, 10.1.24..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.89", max = "9.0.121", max_exclusive = true },
      { min = "10.1.24", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-66299",
    additional_source_url = "https://lists.apache.org/thread/8owczcc1o8qw1rxmg9gvfk4w2jnh4l5k",
  },
  {
    rank = 401,
    cve = "CVE-2026-68525",
    title = "Apache Tomcat: Redirect after FORM auth may bypass method specific constraints",
    range_summary = "7.0.0..7.0.109, 8.5.0..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-68525",
    additional_source_url = "https://lists.apache.org/thread/x1y2lfsgzxwzc456f8954vbvgn03zhd7",
  },
  {
    rank = 411,
    cve = "CVE-2026-68763",
    title = "Apache Tomcat: DoS via allocation leak in HTTP/2 backlog tracking when a stream is reset",
    range_summary = "8.5.59..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.59", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-68763",
    additional_source_url = "https://lists.apache.org/thread/tv51ty39ppv41v04hdtkp9dp7tg02nzl",
  },
  {
    rank = 439,
    cve = "CVE-2025-24813",
    title = "Apache Tomcat: Potential RCE and/or information disclosure and/or information corruption with partial PUT",
    range_summary = "<9.0.99, 10.1.0..<10.1.35, 11.0.0..<11.0.3",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.99", max_exclusive = true },
      { min = "10.1.0", max = "10.1.35", max_exclusive = true },
      { min = "11.0.0", max = "11.0.3", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-24813",
    additional_source_url = "https://lists.apache.org/thread/j5fkjv2k477os90nczf2v9l61fb0kkgq",
  },
  {
    rank = 452,
    cve = "CVE-2025-31650",
    title = "Apache Tomcat: DoS via malformed HTTP/2 PRIORITY_UPDATE frame",
    range_summary = "9.0.76..<9.0.104, 10.1.10..<10.1.40, 11.0.0..<11.0.6",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.76", max = "9.0.104", max_exclusive = true },
      { min = "10.1.10", max = "10.1.40", max_exclusive = true },
      { min = "11.0.0", max = "11.0.6", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-31650",
    additional_source_url = "https://lists.apache.org/thread/j6zzk0y3yym9pzfzkq5vcyxzz0yzh826",
  },
  {
    rank = 464,
    cve = "CVE-2025-31651",
    title = "Apache Tomcat: Bypass of rules in Rewrite Valve",
    range_summary = "9.0.0..<9.0.104, 10.1.0..<10.1.40, 11.0.0..<11.0.6",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.104", max_exclusive = true },
      { min = "10.1.0", max = "10.1.40", max_exclusive = true },
      { min = "11.0.0", max = "11.0.6", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-31651",
    additional_source_url = "https://lists.apache.org/list.html?announce@tomcat.apache.org",
  },
  {
    rank = 475,
    cve = "CVE-2025-46701",
    title = "Apache Tomcat: Security constraint bypass for CGI scripts",
    range_summary = "9.0.0..<9.0.105, 10.1.0..<10.1.41, 11.0.0..<11.0.7",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.105", max_exclusive = true },
      { min = "10.1.0", max = "10.1.41", max_exclusive = true },
      { min = "11.0.0", max = "11.0.7", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-46701",
    additional_source_url = "https://lists.apache.org/thread/xhqqk9w5q45srcdqhogdk04lhdscv30j",
  },
  {
    rank = 486,
    cve = "CVE-2025-48988",
    title = "Apache Tomcat: FileUpload large number of parts with headers DoS",
    range_summary = "9.0.0..<9.0.106, 10.1.0..<10.1.42, 11.0.0..<11.0.8",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.106", max_exclusive = true },
      { min = "10.1.0", max = "10.1.42", max_exclusive = true },
      { min = "11.0.0", max = "11.0.8", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-48988",
    additional_source_url = "https://lists.apache.org/thread/nzkqsok8t42qofgqfmck536mtyzygp18",
  },
  {
    rank = 498,
    cve = "CVE-2025-48989",
    title = "Apache Tomcat: h2 DoS - Made You Reset",
    range_summary = "9.0.0..<9.0.108, 10.0.0..<10.1.44, 11.0.0..<11.0.10",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.108", max_exclusive = true },
      { min = "10.0.0", max = "10.1.44", max_exclusive = true },
      { min = "11.0.0", max = "11.0.10", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-48989",
    additional_source_url = "https://lists.apache.org/thread/9ydfg0xr0tchmglcprhxgwhj0hfwxlyf",
  },
  {
    rank = 509,
    cve = "CVE-2025-49125",
    title = "Apache Tomcat: Security constraint bypass for pre/post-resources",
    range_summary = "9.0.0..<9.0.106, 10.1.0..<10.1.42, 11.0.0..<11.0.8",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.106", max_exclusive = true },
      { min = "10.1.0", max = "10.1.42", max_exclusive = true },
      { min = "11.0.0", max = "11.0.8", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-49125",
    additional_source_url = "https://lists.apache.org/thread/m66cytbfrty9k7dc4cg6tl1czhsnbywk",
  },
  {
    rank = 523,
    cve = "CVE-2025-52434",
    title = "Apache Tomcat: APR/Native Connector crash leading to DoS",
    range_summary = "9.0.0..<9.0.107",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.107", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-52434",
    additional_source_url = "https://lists.apache.org/thread/gxgh65004f25y8519coth6w7vchww030",
  },
  {
    rank = 536,
    cve = "CVE-2025-52520",
    title = "Apache Tomcat: DoS via integer overflow in multipart file upload",
    range_summary = "9.0.0..<9.0.107, 10.1.0..<10.1.43, 11.0.0..<11.0.9",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.107", max_exclusive = true },
      { min = "10.1.0", max = "10.1.43", max_exclusive = true },
      { min = "11.0.0", max = "11.0.9", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-52520",
    additional_source_url = "https://lists.apache.org/thread/trqq01bbxw6c92zx69kx2mw2qgmfy0o5",
  },
  {
    rank = 551,
    cve = "CVE-2025-53506",
    title = "Apache Tomcat: DoS via excessive h2 streams at connection start",
    range_summary = "9.0.0..9.0.106, 10.1.0..10.1.42, 11.0.0..11.0.8",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.106" },
      { min = "10.1.0", max = "10.1.42" },
      { min = "11.0.0", max = "11.0.8" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-53506",
    additional_source_url = "https://lists.apache.org/thread/p09775q0rd185m6zz98krg0fp45j8kr0",
  },
  {
    rank = 577,
    cve = "CVE-2024-21733",
    title = "Apache Tomcat: Leaking of unrelated request bodies in default error page",
    range_summary = "8.5.7..<8.5.64, 9.0.0..<9.0.44",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "8.5.7", max = "8.5.64", max_exclusive = true },
      { min = "9.0.0", max = "9.0.44", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-21733",
    additional_source_url = "https://lists.apache.org/thread/h9bjqdd0odj6lhs2o96qgowcc6hb0cfz",
  },
  {
    rank = 592,
    cve = "CVE-2024-24549",
    title = "Apache Tomcat: HTTP/2 header handling DoS",
    range_summary = "8.5.0..<8.5.99, 9.0.0..<9.0.86, 10.1.0..<10.1.19",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.99", max_exclusive = true },
      { min = "9.0.0", max = "9.0.86", max_exclusive = true },
      { min = "10.1.0", max = "10.1.19", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-24549",
    additional_source_url = "https://lists.apache.org/thread/4c50rmomhbbsdgfjsgwlb51xdwfjdcvg",
  },
  {
    rank = 612,
    cve = "CVE-2024-34750",
    title = "Apache Tomcat: HTTP/2 excess header handling DoS",
    range_summary = "9.0.0..<9.0.90, 10.1.0..<10.1.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.90", max_exclusive = true },
      { min = "10.1.0", max = "10.1.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-34750",
    additional_source_url = "https://lists.apache.org/thread/4kqf0bc9gxymjc2x7v3p7dvplnl77y8l",
  },
  {
    rank = 628,
    cve = "CVE-2024-38286",
    title = "Apache Tomcat: Denial of Service",
    range_summary = "9.0.13..<9.0.90, 10.1.0..<10.1.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.13", max = "9.0.90", max_exclusive = true },
      { min = "10.1.0", max = "10.1.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-38286",
    additional_source_url = "https://www.cve.org/CVERecord?id=CVE-2024-38286",
  },
  {
    rank = 647,
    cve = "CVE-2024-50379",
    title = "Apache Tomcat: RCE due to TOCTOU issue in JSP compilation",
    range_summary = "9.0.0..<9.0.98, 10.1.0..<10.1.34, 11.0.0..<11.0.2",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.98", max_exclusive = true },
      { min = "10.1.0", max = "10.1.34", max_exclusive = true },
      { min = "11.0.0", max = "11.0.2", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-50379",
    additional_source_url = "https://lists.apache.org/thread/y6lj6q1xnp822g6ro70tn19sgtjmr80r",
  },
  {
    rank = 660,
    cve = "CVE-2024-52316",
    title = "Apache Tomcat: Authentication bypass when using Jakarta Authentication API",
    range_summary = "9.0.0..<9.0.96, 10.1.0..<10.1.31",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.96", max_exclusive = true },
      { min = "10.1.0", max = "10.1.31", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-52316",
    additional_source_url = "https://lists.apache.org/thread/lopzlqh91jj9n334g02om08sbysdb928",
  },
  {
    rank = 670,
    cve = "CVE-2024-52317",
    title = "Apache Tomcat: Request/response mix-up with HTTP/2",
    range_summary = "9.0.92..<9.0.96, 10.1.27..<10.1.31",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.92", max = "9.0.96", max_exclusive = true },
      { min = "10.1.27", max = "10.1.31", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-52317",
    additional_source_url = "https://lists.apache.org/thread/ty376mrxy1mmxtw3ogo53nc9l3co3dfs",
  },
  {
    rank = 683,
    cve = "CVE-2024-54677",
    title = "Apache Tomcat: DoS in examples web application",
    range_summary = "9.0.0..<9.0.98, 10.1.0..<10.1.34, 11.0.0..<11.0.2",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.98", max_exclusive = true },
      { min = "10.1.0", max = "10.1.34", max_exclusive = true },
      { min = "11.0.0", max = "11.0.2", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-54677",
    additional_source_url = "https://lists.apache.org/thread/tdtbbxpg5trdwc2wnopcth9ccvdftq2n",
  },
  {
    rank = 698,
    cve = "CVE-2024-56337",
    title = "Apache Tomcat: RCE due to TOCTOU issue in JSP compilation - CVE-2024-50379 mitigation was incomplete",
    range_summary = "9.0.0..<9.0.98, 10.1.0..<10.1.34, 11.0.0..<11.0.2",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.98", max_exclusive = true },
      { min = "10.1.0", max = "10.1.34", max_exclusive = true },
      { min = "11.0.0", max = "11.0.2", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-56337",
    additional_source_url = "https://lists.apache.org/thread/b2b9qrgjrz1kvo4ym8y2wkfdvwoq6qbp",
  },
  {
    rank = 729,
    cve = "CVE-2022-45143",
    title = "Apache Tomcat: JsonErrorReportValve escaping",
    range_summary = "8.5.83, 9.0.40..<9.0.69, 10.1.0..10.1.1",
    has_unverified_prerequisites = true,
    ranges = {
      { exact = "8.5.83" },
      { min = "9.0.40", max = "9.0.69", max_exclusive = true },
      { min = "10.1.0", max = "10.1.1" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-45143",
    additional_source_url = "https://lists.apache.org/thread/yqkd183xrw3wqvnpcg3osbcryq85fkzj",
  },
  {
    rank = 741,
    cve = "CVE-2023-28709",
    title = "Apache Tomcat: Fix for CVE-2023-24998 is incomplete",
    range_summary = "8.5.85..8.5.87, 9.0.71..9.0.73, 10.1.5..10.1.7",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.85", max = "8.5.87" },
      { min = "9.0.71", max = "9.0.73" },
      { min = "10.1.5", max = "10.1.7" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-28709",
    additional_source_url = "https://lists.apache.org/thread/7wvxonzwb7k9hx9jt3q33cmy7j97jo3j",
  },
  {
    rank = 758,
    cve = "CVE-2023-34981",
    title = "Apache Tomcat: AJP response header mix-up",
    range_summary = "8.5.88, 9.0.74, 10.1.8",
    has_unverified_prerequisites = true,
    ranges = {
      { exact = "8.5.88" },
      { exact = "9.0.74" },
      { exact = "10.1.8" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-34981",
    additional_source_url = "https://lists.apache.org/thread/j1ksjh9m9gx1q60rtk1sbzmxhvj5h5qz",
  },
  {
    rank = 773,
    cve = "CVE-2023-42794",
    title = "Apache Tomcat: FileUpload: DoS due to accumulation of temporary files on Windows",
    range_summary = "8.5.85..<8.5.94, 9.0.70..<9.0.81",
    require_platform = "windows",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.85", max = "8.5.94", max_exclusive = true },
      { min = "9.0.70", max = "9.0.81", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-42794",
    additional_source_url = "https://lists.apache.org/thread/vvbr2ms7lockj1hlhz5q3wmxb2mwcw82",
  },
  {
    rank = 789,
    cve = "CVE-2023-42795",
    title = "Apache Tomcat: Failure during request clean-up leads to sensitive data leaking to subsequent requests",
    range_summary = "8.5.0..<8.5.94, 9.0.0..<9.0.81, 10.1.0..<10.1.14",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "8.5.0", max = "8.5.94", max_exclusive = true },
      { min = "9.0.0", max = "9.0.81", max_exclusive = true },
      { min = "10.1.0", max = "10.1.14", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-42795",
    additional_source_url = "https://lists.apache.org/thread/065jfyo583490r9j2v73nhpyxdob56lw",
  },
  {
    rank = 804,
    cve = "CVE-2023-45648",
    title = "Apache Tomcat: Trailer header parsing too lenient",
    range_summary = "8.5.0..<8.5.94, 9.0.0..<9.0.81, 10.1.0..<10.1.14",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.94", max_exclusive = true },
      { min = "9.0.0", max = "9.0.81", max_exclusive = true },
      { min = "10.1.0", max = "10.1.14", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-45648",
    additional_source_url = "https://lists.apache.org/thread/2pv8yz1pyp088tsxfb7ogltk9msk0jdp",
  },
  {
    rank = 817,
    cve = "CVE-2023-46589",
    title = "Apache Tomcat: HTTP request smuggling via malformed trailer headers",
    range_summary = "8.5.0..<8.5.96, 9.0.0..<9.0.83, 10.1.0..<10.1.16",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.96", max_exclusive = true },
      { min = "9.0.0", max = "9.0.83", max_exclusive = true },
      { min = "10.1.0", max = "10.1.16", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-46589",
    additional_source_url = "https://lists.apache.org/thread/0rqq6ktozqc42ro8hhxdmmdjm1k1tpxr",
  },
  {
    rank = 842,
    cve = "CVE-2021-43980",
    title = "Apache Tomcat: Information disclosure",
    range_summary = "8.5.0..8.5.77, 9.0.0..9.0.60, 10.0.0..10.0.18",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.77" },
      { min = "9.0.0", max = "9.0.60" },
      { min = "10.0.0", max = "10.0.18" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-43980",
    additional_source_url = "https://lists.apache.org/thread/3jjqbsp6j88b198x5rmg99b1qr8ht3g3",
  },
  {
    rank = 857,
    cve = "CVE-2022-25762",
    title = "Apache Tomcat — Response mix-up with WebSocket concurrent send and close",
    range_summary = "8.5.0..<8.5.76, 9.0.0..<9.0.21",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.76", max_exclusive = true },
      { min = "9.0.0", max = "9.0.21", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-25762",
    additional_source_url = "https://lists.apache.org/thread/6ckmjfb1k61dyzkto9vm2k5jvt4o7w7c",
  },
  {
    rank = 867,
    cve = "CVE-2022-29885",
    title = "Apache Tomcat — EncryptInterceptor does not provide complete protection on insecure networks",
    range_summary = "8.5.38..8.5.78, 9.0.13..9.0.62, 10.0.0..10.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.38", max = "8.5.78" },
      { min = "9.0.13", max = "9.0.62" },
      { min = "10.0.0", max = "10.0.20" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-29885",
    additional_source_url = "https://lists.apache.org/thread/2b4qmhbcyqvc7dyfpjyx54c03x65vhcv",
  },
  {
    rank = 878,
    cve = "CVE-2022-42252",
    title = "Apache Tomcat request smuggling via malformed content-length",
    range_summary = "8.5.0..<8.5.83, 9.0.0..<9.0.68, 10.0.0..<10.0.27, 10.1.0..<10.1.1",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.83", max_exclusive = true },
      { min = "9.0.0", max = "9.0.68", max_exclusive = true },
      { min = "10.0.0", max = "10.0.27", max_exclusive = true },
      { min = "10.1.0", max = "10.1.1", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-42252",
    additional_source_url = "https://lists.apache.org/thread/zzcxzvqfdqn515zfs3dxb7n8gty589sq",
  },
  {
    rank = 897,
    cve = "CVE-2021-24122",
    title = "Apache Tomcat information disclosure",
    range_summary = "7.0.0..7.0.106, 8.5.0..8.5.59, 9.0.0..9.0.39",
    require_platform = "windows",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.106" },
      { min = "8.5.0", max = "8.5.59" },
      { min = "9.0.0", max = "9.0.39" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-24122",
    additional_source_url = "https://lists.apache.org/thread.html/r1595889b083e05986f42b944dc43060d6b083022260b6ea64d2cec52%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 909,
    cve = "CVE-2021-25122",
    title = "Apache Tomcat h2c request mix-up",
    range_summary = "8.5.0..8.5.61, 9.0.0..9.0.41, 10.0.0",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.61" },
      { min = "9.0.0", max = "9.0.41" },
      { exact = "10.0.0" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-25122",
    additional_source_url = "https://lists.apache.org/thread.html/r7b95bc248603360501f18c8eb03bb6001ec0ee3296205b34b07105b7%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 920,
    cve = "CVE-2021-30639",
    title = "Apache Tomcat — DoS after non-blocking IO error",
    range_summary = "8.5.64, 9.0.44, 10.0.3, 10.0.4",
    has_unverified_prerequisites = true,
    ranges = {
      { exact = "8.5.64" },
      { exact = "9.0.44" },
      { exact = "10.0.3" },
      { exact = "10.0.4" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-30639",
    additional_source_url = "https://lists.apache.org/thread.html/rd84fae1f474597bdf358f5bdc0a5c453c507bd527b83e8be6b5ea3f4%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 928,
    cve = "CVE-2021-30640",
    title = "Apache Tomcat — Auth weakness in JNDIRealm",
    range_summary = "7.0.0..<7.0.109, 8.5.0..<8.5.66, 9.0.0..<9.0.46, 10.0.0..<10.0.6",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109", max_exclusive = true },
      { min = "8.5.0", max = "8.5.66", max_exclusive = true },
      { min = "9.0.0", max = "9.0.46", max_exclusive = true },
      { min = "10.0.0", max = "10.0.6", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-30640",
    additional_source_url = "https://lists.apache.org/thread.html/r59f9ef03929d32120f91f4ea7e6e79edd5688d75d0a9b65fd26d1fe8%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 938,
    cve = "CVE-2021-33037",
    title = "Apache Tomcat — Incorrect Transfer-Encoding handling with HTTP/1.0",
    range_summary = "8.5.0..8.5.66, >9.0.0..9.0.46, >10.0.0..10.0.6",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.66" },
      { min = "9.0.0", min_exclusive = true, max = "9.0.46" },
      { min = "10.0.0", min_exclusive = true, max = "10.0.6" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-33037",
    additional_source_url = "https://lists.apache.org/thread.html/r612a79269b0d5e5780c62dfd34286a8037232fec0bc6f1a7e60c9381%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 948,
    cve = "CVE-2021-41079",
    title = "Apache Tomcat DoS with unexpected TLS packet",
    range_summary = "8.5.0..<8.5.64, 9.0.0..<9.0.44, 10.0.0..10.0.2",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.64", max_exclusive = true },
      { min = "9.0.0", max = "9.0.44", max_exclusive = true },
      { min = "10.0.0", max = "10.0.2" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-41079",
    additional_source_url = "https://lists.apache.org/thread.html/rccdef0349fdf4fb73a4e4403095446d7fe6264e0a58e2df5c6799434%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 955,
    cve = "CVE-2021-42340",
    title = "Apache Tomcat — DoS via memory leak with WebSocket connections",
    range_summary = "8.5.60..<8.5.72, 9.0.40..<9.0.54, 10.0.1..<10.0.12",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.60", max = "8.5.72", max_exclusive = true },
      { min = "9.0.40", max = "9.0.54", max_exclusive = true },
      { min = "10.0.1", max = "10.0.12", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-42340",
    additional_source_url = "https://lists.apache.org/thread.html/r83a35be60f06aca2065f188ee542b9099695d57ced2e70e0885f905c%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 967,
    cve = "CVE-2020-17527",
    title = "Apache Tomcat: Request header mix-up between HTTP/2 streams",
    range_summary = "8.5.0..8.5.59, 9.0.0..9.0.39",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.59" },
      { min = "9.0.0", max = "9.0.39" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-17527",
    additional_source_url = "https://lists.apache.org/thread.html/rce5ac9a40173651d540babce59f6f3825f12c6d4e886ba00823b11e5%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 997,
    cve = "CVE-2019-17569",
    title = "Apache Tomcat — HTTP request smuggling in HTTP (CVE-2019-17569)",
    range_summary = "7.0.98..7.0.99, 8.5.48..8.5.50, 9.0.28..9.0.30",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.98", max = "7.0.99" },
      { min = "8.5.48", max = "8.5.50" },
      { min = "9.0.28", max = "9.0.30" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2019-17569",
    additional_source_url = "https://lists.apache.org/thread.html/r88def002c5c78534674ca67472e035099fbe088813d50062094a1390%40%3Cannounce.tomcat.apache.org%3E",
  },
}

local RULE_SPECS = {}
local RULE_META = {}
for i = 1, #CATALOG_ENTRIES do
  local entry = CATALOG_ENTRIES[i]
  local spec = {
    id = entry.cve,
    ranges = entry.ranges,
    has_unverified_prerequisites = entry.has_unverified_prerequisites,
  }
  if entry.require_platform ~= nil then
    spec.require_platform = entry.require_platform
  end
  RULE_SPECS[i] = spec
  RULE_META[entry.cve] = entry
end

local function build_references(meta)
  local refs = {}
  if type(meta.source_url) == "string" and meta.source_url ~= "" then
    refs[#refs + 1] = meta.source_url
  end
  if type(meta.additional_source_url) == "string" and meta.additional_source_url ~= "" and meta.additional_source_url ~= meta.source_url then
    refs[#refs + 1] = meta.additional_source_url
  end
  return refs
end

local function action(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return {}
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return {}
    end
  end

  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or not valid_port(args.endpoint_port)
    or target.port ~= args.endpoint_port then
    return {}
  end

  if args.path ~= nil and not valid_path(args.path) then
    return {}
  end
  if args.platform ~= nil and not valid_platforms[args.platform] then
    return {}
  end

  local ok_rel, release = pcall(require, "release")
  if not ok_rel or type(release) ~= "table" or type(release.match_rules) ~= "function" then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_helper_unavailable",
        product = "Apache Tomcat",
        backport_risk = false,
        summary = "Scribe release matching helper is unavailable; failing closed with zero findings.",
      },
    }
  end

  local req_path = args.path or "/"
  local plat = args.platform or "unknown"

  local ok_http, resp = pcall(sirius.call, "http.get", req_path)
  if not ok_http or type(resp) ~= "table" then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "http_request_failed",
        product = "Apache Tomcat",
        backport_risk = false,
        summary = "HTTP GET request failed before an Apache Tomcat version could be observed.",
      },
    }
  end

  local parsed = parse_tomcat_response(resp)
  if not parsed.ok then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = parsed.reason,
        product = "Apache Tomcat",
        backport_risk = parsed.backport_risk == true,
        summary = parsed.summary,
      },
    }
  end

  local batch, match_err = release.match_rules(parsed.version, RULE_SPECS, {
    scheme = "numeric",
    platform = plat,
    backport_risk = false,
  })
  if type(batch) ~= "table" or type(batch.results) ~= "table" or match_err ~= nil then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "release_match_failed",
        product = "Apache Tomcat",
        observed_release = parsed.version,
        backport_risk = false,
        summary = "Release matching failed closed with zero findings.",
      },
    }
  end

  if type(batch.release) == "table" and type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "" then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "prerelease_version",
        product = "Apache Tomcat",
        backport_risk = false,
        summary = "Prerelease version detected by release helper; failing closed with zero findings.",
      },
    }
  end

  local canonical = parsed.version
  if type(batch.release) == "table" and type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
    canonical = batch.release.canonical
  end

  local findings = {}
  local matched_count = 0
  for i = 1, #batch.results do
    local r = batch.results[i]
    if type(r) == "table"
      and r.in_range == true
      and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
      local meta = RULE_META[r.id]
      if meta then
        matched_count = matched_count + 1
        if #findings < 256 then
          local prereq_verified = not (meta.has_unverified_prerequisites == true or r.reason == "prerequisites_unverified")
          findings[#findings + 1] = {
            id = "review-" .. meta.cve:lower(),
            title = meta.title,
            severity = "info",
            evidence = string.format(
              "HTTP GET %s observed Apache Tomcat/%s via %s; release %s matches advisory affected range (%s; outcome=%s, reason=%s). Optional configuration prerequisites and exploitation remain unverified.",
              req_path,
              canonical,
              parsed.source_kind,
              canonical,
              meta.range_summary,
              tostring(r.outcome),
              tostring(r.reason)
            ),
            references = build_references(meta),
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = meta.cve,
              advisory_id = meta.cve,
              product = "Apache Tomcat",
              observed_release = canonical,
              match_outcome = r.outcome,
              match_reason = r.reason,
              release_in_range = true,
              prerequisites_verified = prereq_verified,
              exploitation_verified = false,
              backport_risk = false,
              source_kind = parsed.source_kind,
              catalog_rank = meta.rank,
            },
          }
        end
      end
    end
  end

  if #findings == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        reason = "no_affected_release_matched",
        product = "Apache Tomcat",
        observed_release = canonical,
        source = parsed.source_kind,
        platform = plat,
        backport_risk = false,
        total_rules = #RULE_SPECS,
        matched_count = 0,
        summary = string.format("Apache Tomcat/%s matched 0 of %d release-review rules.", canonical, #RULE_SPECS),
      },
    }
  end

  return {
    verdict = "unknown",
    data = {
      outcome = "review",
      reason = "affected_release_matched",
      product = "Apache Tomcat",
      observed_release = canonical,
      source = parsed.source_kind,
      platform = plat,
      backport_risk = false,
      total_rules = #RULE_SPECS,
      matched_count = matched_count,
      summary = string.format("Apache Tomcat/%s matched %d release-review rule(s); patch review required.", canonical, matched_count),
    },
    findings = findings,
  }
end

return { api_version = 1, action = action }
