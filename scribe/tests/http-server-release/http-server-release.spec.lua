-- Read-only native Sirius observation spec for HTTP server release advisory
-- and upstream lifecycle evaluation, starting with the Apache HTTP Server
-- product family.
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Makes exactly ONE ordinary bounded HTTP HEAD (or GET by explicit policy)
-- request to the single selected service on EVERY assessment, derives live
-- identity and release exclusively from that response, and evaluates vendor-
-- sourced Apache HTTP Server rules locally (via Scribe's pure Go release
-- helper when present, with an identical pure numeric fallback for older
-- runtimes).
--
-- Never uses target.product, target.version, inventory, saved scan data, or
-- caller-supplied version args as evidence. Never claims exploitation or
-- verified runtime impact. Missing, redacted, ambiguous, prerelease, dev-
-- branch, vendor-backported, or prerequisite-gated releases yield unknown
-- with zero affirmative CVE findings.

local DEFAULT_PATH = "/"
local MAX_PATH_BYTES = 256
local APACHE_SEC_24_URL = "https://httpd.apache.org/security/vulnerabilities_24.html"
local APACHE_RELEASE_URL = "https://httpd.apache.org/dev/release.html"
local APACHE_EOL_REF_URL = "https://endoflife.date/apache-http-server"

local ALLOWED_ARG_KEYS = {
  path = true,
  method = true,
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  enabled = true,
  disabled = true,
  skip = true,
}

-- Upstream EOL branches verified against httpd.apache.org/dev/release.html
-- and endoflife.date/apache-http-server.
local APACHE_EOL_DATES = {
  ["2.2"] = "2017-07-11",
  ["2.0"] = "2013-07-10",
  ["1.3"] = "2010-02-03",
}

-- Vendor-verified Apache HTTP Server release rules (from conditions.csv rows
-- reconciled against https://httpd.apache.org/security/vulnerabilities_24.html
-- and https://httpd.apache.org/dev/release.html).
--
-- Rules with has_unverified_prerequisites = true require optional modules or
-- directives that cannot be verified from one ordinary HTTP HEAD/GET; they are
-- evaluated locally for truthful unknown/inconclusive accounting and NEVER emit
-- affirmative CVE findings.
local APACHE_RULES = {
  -- Lifecycle rule (conditions.csv rank 159)
  {
    id = "apache-http-server-eol",
    kind = "lifecycle",
    catalog_condition_id = "SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL",
    title = "Apache HTTP Server release has reached upstream end of security support",
    severity = "medium",
    vendor_severity = "eol",
    ranges = {
      { min = "2.2.0", max = "2.3.0", max_exclusive = true },
      { min = "2.0.0", max = "2.1.0", max_exclusive = true },
      { min = "1.3.0", max = "1.4.0", max_exclusive = true },
    },
    range_label = "2.2.x | 2.0.x | 1.3.x",
    fixed_in = "2.4.x",
    impact_note = "upstream_lifecycle_only_downstream_support_unverified",
    cisa_kev = false,
  },
  -- Core Apache HTTP Server 2.4.x affected-release rules (affirmative-capable
  -- when exact upstream 2.4.x release is observed with no vendor backport)
  {
    id = "CVE-2021-41773",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server 2.4.49 affected release (CVE-2021-41773 path normalization)",
    severity = "critical",
    vendor_severity = "critical",
    ranges = { { exact = "2.4.49" } },
    range_label = "== 2.4.49",
    fixed_in = "2.4.50",
    impact_note = "alias_directory_and_cgi_config_unverified",
    cisa_kev = true,
  },
  {
    id = "CVE-2021-42013",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server 2.4.49-2.4.50 affected release (CVE-2021-42013 path normalization)",
    severity = "critical",
    vendor_severity = "critical",
    ranges = { { exact = "2.4.49" }, { exact = "2.4.50" } },
    range_label = "2.4.49 | 2.4.50",
    fixed_in = "2.4.51",
    impact_note = "alias_directory_and_cgi_config_unverified",
    cisa_kev = true,
  },
  {
    id = "CVE-2022-22720",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.52 affected release (CVE-2022-22720 HTTP request smuggling)",
    severity = "high",
    vendor_severity = "important",
    ranges = { { min = "2.4.0", max = "2.4.53", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.53",
    fixed_in = "2.4.53",
    impact_note = "core_connection_handling_exploitation_unverified",
    cisa_kev = false,
  },
  {
    id = "CVE-2023-38709",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.58 affected release (CVE-2023-38709 HTTP response splitting)",
    severity = "medium",
    vendor_severity = "moderate",
    ranges = { { min = "2.4.0", max = "2.4.59", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.59",
    fixed_in = "2.4.59",
    impact_note = "backend_content_type_control_unverified",
    cisa_kev = false,
  },
  {
    id = "CVE-2024-38476",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.59 affected release (CVE-2024-38476 internal redirect handler)",
    severity = "high",
    vendor_severity = "important",
    ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.60",
    fixed_in = "2.4.60",
    impact_note = "backend_application_header_output_unverified",
    cisa_kev = false,
  },
  {
    id = "CVE-2024-40725",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server 2.4.60-2.4.61 affected release (CVE-2024-40725 AddType handler disclosure)",
    severity = "high",
    vendor_severity = "important",
    ranges = { { min = "2.4.60", max = "2.4.61" } },
    range_label = "2.4.60 | 2.4.61",
    fixed_in = "2.4.62",
    impact_note = "legacy_addtype_handler_config_unverified",
    cisa_kev = false,
  },
  {
    id = "CVE-2024-42516",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.63 affected release (CVE-2024-42516 HTTP response splitting)",
    severity = "medium",
    vendor_severity = "moderate",
    ranges = { { min = "2.4.0", max = "2.4.64", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.64",
    fixed_in = "2.4.64",
    impact_note = "backend_content_type_control_unverified",
    cisa_kev = false,
  },
  -- Windows-OS-token-gated core rule (requires live Windows OS token in Server)
  {
    id = "CVE-2026-59685",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.68 on Windows affected release (CVE-2026-59685 ap_directory_walk)",
    severity = "medium",
    vendor_severity = "moderate",
    ranges = { { min = "2.4.0", max = "2.4.69", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.69 (Windows)",
    fixed_in = "2.4.69",
    require_platform = "windows",
    impact_note = "windows_8_3_path_expansion_unverified",
    cisa_kev = false,
  },
  -- Prerequisite-gated rules reconciled with vendor advisories: evaluated
  -- locally as unknown_prerequisites (NEVER emit affirmative CVE findings).
  {
    id = "CVE-2024-38475",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_rewrite_server_context",
  },
  {
    id = "CVE-2026-119618",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.55", max = "2.4.71", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_http2",
  },
  {
    id = "CVE-2024-38477",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_proxy",
  },
  {
    id = "CVE-2023-25690",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.56", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_rewrite_and_mod_proxy",
  },
  {
    id = "CVE-2025-23048",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.35", max = "2.4.64", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_ssl_multi_vhost_mtls",
  },
  {
    id = "CVE-2025-53020",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.17", max = "2.4.64", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_http2",
  },
  {
    id = "CVE-2026-42356",
    kind = "cve",
    branch = "2.4",
    -- Reconciled against vendor advisory: 2.4.60 through 2.4.68 (not >= 2.4.0).
    ranges = { { min = "2.4.60", max = "2.4.69", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_cgi_directory_internal_redirect",
  },
  {
    id = "CVE-2026-56449",
    kind = "cve",
    branch = "2.4",
    -- Reconciled against vendor advisory: affects 2.4.68 only.
    ranges = { { exact = "2.4.68" } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_proxy_html",
  },
  {
    id = "CVE-2026-57941",
    kind = "cve",
    branch = "2.4",
    -- Reconciled against vendor advisory: 2.4.17 through 2.4.68.
    ranges = { { min = "2.4.17", max = "2.4.69", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_http2",
  },
  {
    id = "CVE-2026-47360",
    kind = "cve",
    branch = "2.4",
    -- Reconciled against vendor advisory: 2.4.0 through 2.4.68.
    ranges = { { min = "2.4.0", max = "2.4.69", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_session_cookie",
  },
  {
    id = "CVE-2024-38472",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } },
    require_platform = "windows",
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_windows_unc_rewrite_config",
  },
  {
    id = "CVE-2024-40898",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.62", max_exclusive = true } },
    require_platform = "windows",
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_windows_mod_rewrite_vhost_context",
  },
}

local APACHE_RULE_BY_ID = {}
local ENGINE_MATCH_RULES = {}
for i = 1, #APACHE_RULES do
  local r = APACHE_RULES[i]
  APACHE_RULE_BY_ID[r.id] = r
  local spec = {
    id = r.id,
    ranges = r.ranges,
  }
  if r.branch then
    spec.branch = r.branch
  end
  if r.require_platform then
    spec.require_platform = r.require_platform
  end
  if r.has_unverified_prerequisites then
    spec.has_unverified_prerequisites = true
  end
  ENGINE_MATCH_RULES[i] = spec
end

local UPSTREAM_OS_TOKENS = {
  unix = "unix",
  win64 = "windows",
  win32 = "windows",
}

local KNOWN_DOWNSTREAM_LABELS = {
  { pattern = "ubuntu", label = "Ubuntu" },
  { pattern = "debian", label = "Debian" },
  { pattern = "red%s*hat", label = "Red Hat" },
  { pattern = "rhel", label = "RHEL" },
  { pattern = "centos", label = "CentOS" },
  { pattern = "almalinux", label = "AlmaLinux" },
  { pattern = "alma", label = "AlmaLinux" },
  { pattern = "rocky", label = "Rocky Linux" },
  { pattern = "fedora", label = "Fedora" },
  { pattern = "opensuse", label = "openSUSE" },
  { pattern = "sles", label = "SLES" },
  { pattern = "suse", label = "SUSE" },
  { pattern = "amazon", label = "Amazon Linux" },
  { pattern = "amzn", label = "Amazon Linux" },
  { pattern = "oracle", label = "Oracle Linux" },
  { pattern = "alpine", label = "Alpine" },
  { pattern = "freebsd", label = "FreeBSD" },
  { pattern = "openbsd", label = "OpenBSD" },
  { pattern = "netbsd", label = "NetBSD" },
  { pattern = "gentoo", label = "Gentoo" },
  { pattern = "arch", label = "Arch Linux" },
  { pattern = "raspbian", label = "Raspbian" },
  { pattern = "cloudlinux", label = "CloudLinux" },
  { pattern = "cpanel", label = "cPanel" },
  { pattern = "plesk", label = "Plesk" },
  { pattern = "bitnami", label = "Bitnami" },
  { pattern = "pkgsrc", label = "pkgsrc" },
  { pattern = "slackware", label = "Slackware" },
  { pattern = "mageia", label = "Mageia" },
  { pattern = "kali", label = "Kali" },
  { pattern = "euleros", label = "EulerOS" },
  { pattern = "photon", label = "Photon OS" },
}

local DOWNSTREAM_TOKEN_PATTERNS = {
  "%-deb%d",
  "%.el%d",
  "%-el%d",
  "ubuntu",
  "debian",
  "redhat",
  "rhel",
  "centos",
  "fedora",
  "almalinux",
  "rocky",
  "suse",
  "sles",
  "amzn",
  "alpine",
  "cpanel",
  "plesk",
  "bitnami",
  "backport",
  "patched",
  "custom",
  "ibm_http_server",
  "oracle%-http%-server",
}

local CONFLICTING_SERVER_TOKENS = {
  "nginx",
  "microsoft%-iis",
  "envoy",
  "haproxy",
  "varnish",
  "caddy",
  "openresty",
  "litespeed",
  "traefik",
  "cloudflare",
  "akamai",
  "tomcat",
  "coyote",
  "trafficserver",
  "traffic%s+server",
  "ibm_http_server",
  "oracle%-http%-server",
}

local function trim_ws(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

local function is_valid_origin_path(path)
  if type(path) ~= "string" or #path == 0 or #path > MAX_PATH_BYTES then
    return false
  end
  if path:sub(1, 1) ~= "/" or path:sub(1, 2) == "//" then
    return false
  end
  if path:find("#", 1, true) or path:find("\\", 1, true) then
    return false
  end
  for i = 1, #path do
    local b = path:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function detect_known_distro_label(text)
  local lower = text:lower()
  for i = 1, #KNOWN_DOWNSTREAM_LABELS do
    if lower:find(KNOWN_DOWNSTREAM_LABELS[i].pattern) then
      return KNOWN_DOWNSTREAM_LABELS[i].label
    end
  end
  return nil
end

local function has_conflicting_server(lower_text)
  for i = 1, #CONFLICTING_SERVER_TOKENS do
    if lower_text:find(CONFLICTING_SERVER_TOKENS[i]) then
      return true
    end
  end
  return false
end

local function has_downstream_token(lower_text)
  for i = 1, #DOWNSTREAM_TOKEN_PATTERNS do
    if lower_text:find(DOWNSTREAM_TOKEN_PATTERNS[i]) then
      return true
    end
  end
  return false
end

-- Pure numeric Apache HTTP Server 3-component parser & matcher fallback for
-- older Scribe runtimes that do not yet expose the shared pure Go `release`
-- library. Uses integer component tuples only (never lexical ordering).
local function parse_apache_tuple(raw)
  if type(raw) ~= "string" or #raw == 0 or #raw > 64 then
    return nil, "invalid_release"
  end
  local a, b, c = raw:match("^(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return nil, "invalid_release"
  end
  if (#a > 1 and a:sub(1, 1) == "0") or (#b > 1 and b:sub(1, 1) == "0") or (#c > 1 and c:sub(1, 1) == "0") then
    return nil, "leading_zero"
  end
  local na, nb, nc = tonumber(a), tonumber(b), tonumber(c)
  if not na or not nb or not nc then
    return nil, "invalid_release"
  end
  local branch_class = "unknown"
  if na == 2 then
    branch_class = (nb % 2 == 0) and "ga" or "development"
  elseif na == 1 then
    branch_class = (nb == 3) and "ga" or "legacy"
  end
  return {
    canonical = raw,
    branch = a .. "." .. b,
    branch_class = branch_class,
    components = { na, nb, nc },
  }, nil
end

local function compare_tuples(t1, t2)
  for i = 1, 3 do
    if t1[i] < t2[i] then
      return -1
    elseif t1[i] > t2[i] then
      return 1
    end
  end
  return 0
end

local function range_matches_tuple(comps, rng)
  if rng.exact then
    local ex = parse_apache_tuple(rng.exact)
    return ex ~= nil and compare_tuples(comps, ex.components) == 0
  end
  if rng.min then
    local mn = parse_apache_tuple(rng.min)
    if not mn then
      return false
    end
    local c = compare_tuples(comps, mn.components)
    if c < 0 or (c == 0 and rng.min_exclusive) then
      return false
    end
  end
  if rng.max then
    local mx = parse_apache_tuple(rng.max)
    if not mx then
      return false
    end
    local c = compare_tuples(comps, mx.components)
    if c > 0 or (c == 0 and rng.max_exclusive) then
      return false
    end
  end
  return true
end

local function fallback_match_rules(ver_token, rules, opts)
  local parsed, perr = parse_apache_tuple(ver_token)
  if not parsed then
    return nil, perr
  end
  local platform = (opts.platform or "unknown"):lower()
  local backport_risk = opts.backport_risk == true
  local out = {
    release = parsed,
    matched_count = 0,
    not_matched_count = 0,
    unknown_count = 0,
    in_range_count = 0,
    results = {},
  }
  for i = 1, #rules do
    local rule = rules[i]
    local rm
    if rule.branch and parsed.branch ~= rule.branch then
      rm = { id = rule.id, outcome = "not_matched", in_range = false, reason = "branch_mismatch" }
    elseif parsed.branch_class == "development" then
      rm = { id = rule.id, outcome = "unknown", in_range = false, reason = "development_branch" }
    else
      local matched_range = 0
      for j = 1, #rule.ranges do
        if range_matches_tuple(parsed.components, rule.ranges[j]) then
          matched_range = j
          break
        end
      end
      if matched_range == 0 then
        rm = { id = rule.id, outcome = "not_matched", in_range = false, reason = "release_outside_range" }
      elseif rule.require_platform and platform ~= "" and platform ~= "unknown" and platform ~= rule.require_platform then
        rm = { id = rule.id, outcome = "not_matched", in_range = true, matched_range = matched_range, reason = "platform_mismatch" }
      elseif backport_risk then
        rm = { id = rule.id, outcome = "unknown", in_range = true, matched_range = matched_range, reason = "vendor_backport_unverified" }
      elseif rule.require_platform and (platform == "" or platform == "unknown") then
        rm = { id = rule.id, outcome = "unknown", in_range = true, matched_range = matched_range, reason = "platform_unknown" }
      elseif rule.has_unverified_prerequisites then
        rm = { id = rule.id, outcome = "unknown", in_range = true, matched_range = matched_range, reason = "prerequisites_unverified" }
      else
        rm = { id = rule.id, outcome = "matched", in_range = true, matched_range = matched_range, reason = "release_in_range" }
      end
    end
    out.results[i] = rm
    if rm.in_range then
      out.in_range_count = out.in_range_count + 1
    end
    if rm.outcome == "matched" then
      out.matched_count = out.matched_count + 1
    elseif rm.outcome == "not_matched" then
      out.not_matched_count = out.not_matched_count + 1
    else
      out.unknown_count = out.unknown_count + 1
    end
  end
  return out, nil
end

-- Parse a live HTTP Server header into an explicit Apache HTTP Server
-- observation. Never trusts target facts or inventory.
local function parse_live_apache_server_header(values)
  if #values == 0 then
    return { status = "missing_server_header" }
  end
  local canonical_raw = nil
  for i = 1, #values do
    local v = trim_ws(values[i])
    if v ~= "" then
      if canonical_raw == nil then
        canonical_raw = v
      elseif v ~= canonical_raw then
        return { status = "ambiguous_server_header", detail = "Multiple conflicting Server headers were returned." }
      end
    end
  end
  if not canonical_raw then
    return { status = "missing_server_header" }
  end

  local lower = canonical_raw:lower()

  -- Exclude non-Apache-HTTP-Server products, including other Apache projects
  -- and commercial derivatives (Tomcat, Coyote, Traffic Server, IBM IHS, OHS).
  if lower:match("^apache%-coyote")
    or lower:match("^apache%s+tomcat")
    or lower:match("^apache%s+traffic%s+server")
    or lower:match("^apachetrafficserver")
    or lower:match("^ibm_http_server")
    or lower:match("^oracle%-http%-server") then
    return { status = "non_apache_httpd" }
  end

  local first_token, rest = canonical_raw:match("^(%S+)(.*)$")
  if not first_token then
    return { status = "missing_server_header" }
  end
  local first_lower = first_token:lower()
  rest = trim_ws(rest or "")
  local rest_lower = rest:lower()

  if first_lower == "apache" then
    if has_conflicting_server(rest_lower) then
      return { status = "ambiguous_server_header", detail = "Server header lists Apache alongside another HTTP server product." }
    end
    return { status = "release_redacted", product = "Apache HTTP Server" }
  end

  local ver_token = first_token:match("^[Aa][Pp][Aa][Cc][Hh][Ee]/(%S+)$")
  if not ver_token then
    return { status = "non_apache_httpd" }
  end

  if has_conflicting_server(rest_lower) then
    return { status = "ambiguous_server_header", detail = "Server header lists Apache alongside another HTTP server product." }
  end

  -- Truncated release tokens (ServerTokens Major / Minor) cannot be matched.
  if ver_token:match("^%d+$") or ver_token:match("^%d+%.%d+$") then
    return { status = "release_incomplete", product = "Apache HTTP Server" }
  end

  -- Prerelease / dev / custom build qualifiers on the version token itself.
  if ver_token:match("^%d+%.%d+%.%d+[%-%+]") then
    return { status = "prerelease_or_custom_build", product = "Apache HTTP Server" }
  end

  if not ver_token:match("^%d+%.%d+%.%d+$") then
    return { status = "malformed_release", product = "Apache HTTP Server" }
  end

  -- Validate leading zeros early and inspect branch class.
  local major_s, minor_s, patch_s = ver_token:match("^(%d+)%.(%d+)%.(%d+)$")
  if (#major_s > 1 and major_s:sub(1, 1) == "0")
    or (#minor_s > 1 and minor_s:sub(1, 1) == "0")
    or (#patch_s > 1 and patch_s:sub(1, 1) == "0") then
    return { status = "malformed_release", product = "Apache HTTP Server" }
  end

  -- Inspect parenthetical OS / distribution comment(s) and trailing tokens.
  -- Fail closed: only exact allowlisted upstream OS tokens (Unix, Win32, Win64)
  -- clear vendor-backport risk; any other parenthetical comment or downstream
  -- token marks backport_risk = true so no affirmative CVE is emitted.
  local platform = "unknown"
  local backport_risk = false
  local vendor_qualifier = nil

  local open_count = 0
  local close_count = 0
  for _ in rest:gmatch("%(") do open_count = open_count + 1 end
  for _ in rest:gmatch("%)") do close_count = close_count + 1 end
  if open_count ~= close_count or open_count > 1 then
    return { status = "ambiguous_server_header", detail = "Server header contains malformed or multiple parenthetical qualifiers." }
  end

  local comment = rest:match("%(([^%)]*)%)")
  local outside_comment = rest:gsub("%([^%)]*%)", " ")
  if comment ~= nil then
    local c_clean = trim_ws(comment)
    local c_lower = c_clean:lower()
    if c_clean == "" then
      return { status = "ambiguous_server_header", detail = "Server header contains an empty parenthetical qualifier." }
    end
    local upstream_plat = UPSTREAM_OS_TOKENS[c_lower]
    if upstream_plat then
      platform = upstream_plat
    else
      backport_risk = true
      vendor_qualifier = detect_known_distro_label(c_clean) or "downstream_qualifier"
    end
  end

  if not backport_risk and has_downstream_token(outside_comment:lower()) then
    backport_risk = true
    vendor_qualifier = detect_known_distro_label(outside_comment) or "downstream_token"
  end

  return {
    status = "parsed",
    product = "Apache HTTP Server",
    release = ver_token,
    branch = major_s .. "." .. minor_s,
    platform = platform,
    backport_risk = backport_risk,
    vendor_qualifier = vendor_qualifier,
  }
end

local function evaluate_apache_rules(ver_token, opts)
  if type(release) == "table" and type(release.match_rules) == "function" then
    local res, err = release.match_rules(ver_token, ENGINE_MATCH_RULES, {
      scheme = "apache-httpd",
      platform = opts.platform,
      backport_risk = opts.backport_risk,
    })
    return res, err, "scribe.release"
  end
  local res, err = fallback_match_rules(ver_token, ENGINE_MATCH_RULES, opts)
  return res, err, "lua_numeric_fallback"
end

local MODULE_SPEC = {
  id = "http-server-release",
  name = "HTTP Server Release Advisory and Lifecycle Observer",
  transport = "tcp",
  capabilities = { "http.head", "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http",
      "https",
      "http-alt",
      "https-alt",
      "ssl/http",
      "ssl/https",
      "http-proxy",
      "https-proxy",
      "www",
    },
    products = {
      "apache",
      "apache httpd",
      "apache http server",
    },
    advisory_ports = { 80, 443, 8080, 8443 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 1024,
    max_string_bytes = 512,
    max_list_items = 32,
    max_signals = 16,
    max_findings = 24,
    max_references = 4,
    max_output_nodes = 512,
    max_output_bytes = 16384,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if not ALLOWED_ARG_KEYS[k] then
        return false, "unsupported argument '" .. tostring(k) .. "': only routing and dispatch policy args are permitted"
      end
    end
    if args.path ~= nil and not is_valid_origin_path(args.path) then
      return false, "args.path must be a bounded origin-form HTTP path"
    end
    if args.method ~= nil then
      if type(args.method) ~= "string" then
        return false, "args.method must be 'HEAD' or 'GET'"
      end
      local m = trim_ws(args.method):upper()
      if m ~= "HEAD" and m ~= "GET" then
        return false, "args.method must be 'HEAD' or 'GET'"
      end
    end
    if args.enabled ~= nil and type(args.enabled) ~= "boolean" then
      return false, "args.enabled must be a boolean"
    end
    if args.disabled ~= nil and type(args.disabled) ~= "boolean" then
      return false, "args.disabled must be a boolean"
    end
    if args.skip ~= nil and type(args.skip) ~= "boolean" then
      return false, "args.skip must be a boolean"
    end
    return true
  end,
  guard = function(_target, args, _mode)
    if args.enabled == false then
      return false, "disabled_by_arg", "Module disabled by args.enabled=false."
    end
    if args.disabled == true then
      return false, "disabled_by_arg", "Module disabled by args.disabled=true."
    end
    if args.skip == true then
      return false, "skipped_by_arg", "Module skipped by args.skip=true."
    end
    return true
  end,
  observe = function(ctx)
    local path = (type(ctx.args.path) == "string" and ctx.args.path ~= "") and ctx.args.path or DEFAULT_PATH
    local method = (type(ctx.args.method) == "string" and trim_ws(ctx.args.method) ~= "")
      and trim_ws(ctx.args.method):upper() or "HEAD"

    local res
    if method == "GET" then
      res = ctx.http_get(path)
    else
      res = ctx.http_head(path)
    end

    if not res.ok then
      return {
        identity = {
          confidence = "none",
          basis = "No valid HTTP response was received.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = "Single bounded HTTP " .. method .. " to " .. path .. " did not return a valid HTTP response.",
          observations = {
            checked_path = path,
            http_method = method,
            classification = "request_failed",
            error_code = res.error_code or "transport_error",
          },
        },
        reason = {
          code = res.error_code or "request_failed",
          detail = res.error or "HTTP request failed before a response was received.",
        },
      }
    end

    local service_name = ctx.target.tls and "https" or "http"
    local base_signals = { "http_status_" .. tostring(res.status) }

    if res.header_truncated("server") then
      return {
        identity = {
          service = service_name,
          confidence = "low",
          signals = base_signals,
          basis = "Observed an HTTP response, but the Server header was truncated.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP Server header was truncated; live release identity could not be verified.",
          observations = {
            checked_path = path,
            http_method = method,
            http_status = res.status,
            classification = "server_header_truncated",
            source_kind = "http_server_header",
          },
        },
        reason = {
          code = "server_header_truncated",
          detail = "Truncated Server header prevents reliable product/release attribution.",
        },
      }
    end

    local parsed = parse_live_apache_server_header(res.header_values("server"))

    if parsed.status == "missing_server_header" then
      return {
        identity = {
          service = service_name,
          confidence = "low",
          signals = base_signals,
          basis = "Observed an HTTP response with no Server header.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Live HTTP response omitted the Server header; release rules cannot be evaluated.",
          observations = {
            checked_path = path,
            http_method = method,
            http_status = res.status,
            classification = "missing_server_header",
            source_kind = "http_server_header",
          },
        },
        reason = {
          code = "missing_server_header",
          detail = "Server header absent from live HTTP response; target inventory is never used as evidence.",
        },
      }
    end

    if parsed.status == "non_apache_httpd" then
      return {
        identity = {
          service = service_name,
          confidence = "low",
          signals = base_signals,
          basis = "Observed a live HTTP Server header that does not identify Apache HTTP Server.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "Live HTTP Server header did not identify Apache HTTP Server; Apache HTTP Server release rules do not apply.",
          observations = {
            checked_path = path,
            http_method = method,
            http_status = res.status,
            classification = "non_apache_httpd",
            product_family = "other",
            source_kind = "http_server_header",
          },
        },
        reason = {
          code = "unsupported_or_non_apache_product",
          detail = "Live Server header does not match Apache HTTP Server.",
        },
      }
    end

    if parsed.status == "ambiguous_server_header" then
      return {
        identity = {
          service = service_name,
          confidence = "low",
          signals = base_signals,
          basis = "Observed an ambiguous or multi-server HTTP Server header.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Live HTTP Server header was ambiguous; release rules were not applied.",
          observations = {
            checked_path = path,
            http_method = method,
            http_status = res.status,
            classification = "ambiguous_server_header",
            source_kind = "http_server_header",
          },
        },
        reason = {
          code = "ambiguous_server_header",
          detail = parsed.detail or "Server header could not be unambiguously attributed to one Apache HTTP Server release.",
        },
      }
    end

    if parsed.status == "release_redacted" or parsed.status == "release_incomplete"
      or parsed.status == "prerelease_or_custom_build" or parsed.status == "malformed_release" then
      return {
        identity = {
          service = service_name,
          product = parsed.product,
          confidence = "medium",
          signals = { "http_status_" .. tostring(res.status), "server_header_apache_product" },
          basis = "Observed Apache HTTP Server product token without a complete upstream GA major.minor.patch release.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Apache HTTP Server identified on live response, but release version is redacted, incomplete, prerelease, or malformed (" .. parsed.status .. ").",
          observations = {
            checked_path = path,
            http_method = method,
            http_status = res.status,
            classification = parsed.status,
            product = "Apache HTTP Server",
            source_kind = "http_server_header",
          },
        },
        reason = {
          code = parsed.status,
          detail = "Complete upstream major.minor.patch Apache HTTP Server release was not published in the live Server header.",
        },
      }
    end

    -- Evaluate ONE observed release against ALL Apache HTTP Server rules locally.
    local batch, merr, engine_used = evaluate_apache_rules(parsed.release, {
      platform = parsed.platform,
      backport_risk = parsed.backport_risk,
    })
    if not batch then
      return {
        identity = {
          service = service_name,
          product = "Apache HTTP Server",
          version = parsed.release,
          confidence = "medium",
          signals = { "http_status_" .. tostring(res.status), "server_header_apache_release" },
          basis = "Observed Apache HTTP Server release token that failed numeric release parsing.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Observed Apache HTTP Server release could not be parsed under explicit Apache HTTP Server semantics.",
          observations = {
            checked_path = path,
            http_method = method,
            http_status = res.status,
            classification = "release_parse_failed",
            product = "Apache HTTP Server",
            release = parsed.release,
            matcher_engine = engine_used,
          },
        },
        reason = {
          code = "release_parse_failed",
          detail = tostring(merr or "release parsing failed"),
        },
      }
    end

    local observed_identity = {
      service = service_name,
      product = "Apache HTTP Server",
      version = parsed.release,
      confidence = parsed.backport_risk and "medium" or "high",
      signals = {
        "http_status_" .. tostring(res.status),
        "server_header_apache_release",
        parsed.backport_risk and "downstream_vendor_qualifier" or ("platform_" .. parsed.platform),
      },
      basis = "Observed Apache HTTP Server " .. parsed.release .. " in live HTTP Server header.",
    }

    local obs = {
      checked_path = path,
      http_method = method,
      http_status = res.status,
      product = "Apache HTTP Server",
      release = parsed.release,
      branch = batch.release.branch or parsed.branch,
      branch_class = batch.release.branch_class or "unknown",
      platform = parsed.platform,
      source_kind = "http_server_header",
      matcher_engine = engine_used,
      rules_evaluated = #batch.results,
      in_range_count = batch.in_range_count,
      matched_count = batch.matched_count,
      unknown_count = batch.unknown_count,
      backport_risk = parsed.backport_risk,
    }
    if parsed.vendor_qualifier then
      obs.vendor_qualifier = parsed.vendor_qualifier
    end

    -- Downstream distribution/vendor qualifier: backports cannot be ruled out.
    if parsed.backport_risk then
      obs.classification = "vendor_backport_unverified"
      obs.patch_state = "vendor_backport_unverified"
      return {
        identity = observed_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Live HTTP Server header reported Apache HTTP Server " .. parsed.release .. " with a downstream distribution/vendor qualifier (" .. tostring(parsed.vendor_qualifier) .. "); vendor backports and extended support cannot be determined from the banner.",
          observations = obs,
        },
        reason = {
          code = "vendor_backport_unverified",
          detail = "Downstream distribution packages routinely backport security fixes without changing the upstream base version; no affirmative CVE or EOL finding is emitted.",
        },
      }
    end

    -- Odd development branch (e.g. 2.1.x, 2.3.x).
    if batch.release.branch_class == "development" then
      obs.classification = "development_branch"
      obs.patch_state = "development_branch"
      return {
        identity = observed_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Live HTTP Server header reported an Apache HTTP Server odd-minor development branch (" .. parsed.release .. "); GA advisory and EOL rules are not applied.",
          observations = obs,
        },
        reason = {
          code = "development_branch",
          detail = "Apache HTTP Server odd-minor branches are alpha/beta development trees outside the GA release matrix.",
        },
      }
    end

    local findings = {}
    local prereq_gated_ids = {}
    for i = 1, #batch.results do
      local rm = batch.results[i]
      local rule = APACHE_RULE_BY_ID[rm.id]
      if rm.outcome == "matched" and rule then
        if rule.kind == "lifecycle" then
          local eol_date = APACHE_EOL_DATES[obs.branch] or "unknown"
          findings[#findings + 1] = {
            id = rule.id,
            title = rule.title,
            severity = rule.severity,
            evidence = "Live HTTP " .. method .. " " .. path .. " reported upstream Apache HTTP Server " .. parsed.release .. " (branch " .. obs.branch .. "), which reached upstream end of security support on " .. eol_date .. ". Downstream support is not evaluated.",
            references = { APACHE_RELEASE_URL, APACHE_EOL_REF_URL },
            metadata = {
              schema_version = 1,
              catalog_condition_id = rule.catalog_condition_id,
              evidence_class = "lifecycle",
              decision_scope = "upstream_lifecycle_observation",
              product = "Apache HTTP Server",
              release = parsed.release,
              branch = obs.branch,
              platform = parsed.platform,
              source_kind = "http_server_header",
              patch_state = "upstream_eol_branch",
              prerequisites_verified = true,
              release_in_range = true,
              applicability_state = "upstream_eol_observed",
              support_tier = "upstream_eol",
              end_of_support_date = eol_date,
              exploitation_verified = false,
              impact_verified = false,
            },
          }
        else
          findings[#findings + 1] = {
            id = rule.id,
            title = rule.title,
            severity = rule.severity,
            evidence = "Live HTTP " .. method .. " " .. path .. " reported upstream Apache HTTP Server " .. parsed.release .. ", within vendor-affected range " .. rule.range_label .. " (fixed in " .. rule.fixed_in .. "). Affected-release observation only; runtime impact and exploitation were not verified.",
            references = { APACHE_SEC_24_URL, "https://nvd.nist.gov/vuln/detail/" .. rule.id },
            metadata = {
              schema_version = 1,
              evidence_class = "affected_release",
              decision_scope = "affected_release_observation",
              product = "Apache HTTP Server",
              release = parsed.release,
              branch = obs.branch,
              platform = parsed.platform,
              source_kind = "http_server_header",
              advisory_id = rule.id,
              vendor_severity = rule.vendor_severity,
              fixed_in = rule.fixed_in,
              affected_range = rule.range_label,
              patch_state = "upstream_release_observed",
              prerequisites_verified = true,
              release_in_range = true,
              applicability_state = "affected_release_observed",
              exploitation_verified = false,
              impact_verified = false,
              impact_note = rule.impact_note,
              cisa_kev = rule.cisa_kev,
            },
          }
        end
      elseif rm.outcome == "unknown" and rm.in_range then
        prereq_gated_ids[#prereq_gated_ids + 1] = rm.id
      end
    end

    obs.prerequisite_gated_in_range = #prereq_gated_ids

    if #findings > 0 then
      obs.classification = "affected_release_observed"
      obs.patch_state = "upstream_release_observed"
      -- Keep verdict = "unknown" to distinguish affected-release / lifecycle
      -- observation from verified runtime impact or active exploitation.
      return {
        identity = observed_identity,
        assessment = {
          verdict = "unknown",
          outcome = "matched",
          confidence = "medium",
          summary = "Live HTTP Server header reported upstream Apache HTTP Server " .. parsed.release .. ", matching " .. tostring(#findings) .. " applicable release rule(s) (" .. tostring(#prereq_gated_ids) .. " conditional rule(s) left unknown). Affected-release observation only; exploitation not verified.",
          observations = obs,
        },
        reason = {
          code = "affected_release_observed",
          detail = "Affected upstream release or EOL branch observed on live HTTP response; runtime configuration and exploitation were not verified.",
        },
        findings = findings,
      }
    end

    if #prereq_gated_ids > 0 then
      obs.classification = "prerequisites_unverified"
      obs.patch_state = "upstream_release_observed"
      return {
        identity = observed_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Live HTTP Server header reported upstream Apache HTTP Server " .. parsed.release .. "; " .. tostring(#prereq_gated_ids) .. " conditional advisory rule(s) are in range but require unverified module, platform, or configuration prerequisites.",
          observations = obs,
        },
        reason = {
          code = "prerequisites_unverified",
          detail = "No unconditional core advisory or EOL rule matched; conditional module/platform/configuration prerequisites cannot be verified from one ordinary HTTP response.",
        },
      }
    end

    obs.classification = "no_applicable_match"
    obs.patch_state = "upstream_release_observed"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "Live HTTP Server header reported upstream Apache HTTP Server " .. parsed.release .. "; no applicable Apache HTTP Server advisory or EOL rule in this catalog slice matched.",
        observations = obs,
      },
      reason = {
        code = "no_applicable_release_rule_matched",
        detail = "Observed upstream Apache HTTP Server release is outside all applicable advisory and EOL ranges in this catalog slice.",
      },
    }
  end,
}

return ObservationCore.compose(MODULE_SPEC)
