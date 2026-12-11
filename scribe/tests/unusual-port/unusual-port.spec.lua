-- Native Sirius-dialect facts-only service-to-port comparison observer (unusual-port).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Facts-only native observation for retained/nse/unusual-port.nse:
--   * Zero network activity: transport = "any", capabilities = {}, limits.max_requests = 0,
--     static match protocols ["tcp", "udp"]. Performs no sockets, probes, DNS, or discovery.
--   * Inputs: compares only caller-supplied endpoint facts (protocol, port, service,
--     confidence). Separates identity.supplied from identity.observed (none observed).
--   * Explicit bounded mapping (sirius-common-ports-v1): small documented set of commonly
--     assigned TCP and UDP ports plus known equivalent service aliases. Unmapped ports,
--     missing/unknown services, and unrecognized service labels are inconclusive; raw
--     unrecognized service labels are omitted from observations, summary, and reason.
--   * Confidence policy (MIN_MEASUREMENT_CONFIDENCE = 0.7 on Scribe's [0, 1] scale):
--       - Confidence-aware CLI (exposes target.confidence): scores >= 0.7 on a mapped port
--         with a recognized service report comparison = "differs" (outcome = "observed") or
--         "matches" (outcome = "not_matched"). Scores == 0 (missing) or < 0.7 (weak) return
--         inconclusive so port-table guesses never trigger false differences.
--       - Baseline CLI (lacks target.confidence; nil in Lua): degrades cleanly to
--         inconclusive (reason.code = "confidence_unavailable") on mapped, recognized rows
--         without claiming a match or mismatch.
--   * Inventory only: always returns verdict = "unknown" with zero vulnerability findings.
--   * Differences vs NSE: uses a small versioned built-in map instead of nmap-services,
--     omits hostrule cross-port/cross-host -sV warning aggregation, omits wildcard
--     msrpc/ncacn_http rules, and omits raw unknown service names from observations.
--   * Shared controls: permissive default; dispatch_mode = "disabled" or "identity-filtered"
--     and optional skip_conflicting_product_at remain usable with zero requests in all cases.
--
-- scribe: {"match":{"protocols":["tcp","udp"]}}

local MAPPING_VERSION = "sirius-common-ports-v1"
local MIN_MEASUREMENT_CONFIDENCE = 0.7
local HIGH_CONFIDENCE_CUTOFF = 0.9

-- Small explicit set of commonly assigned TCP and UDP ports mapped to canonical services.
local PORT_MAP = {
  tcp = {
    [21]   = { "ftp" },
    [22]   = { "ssh" },
    [23]   = { "telnet" },
    [25]   = { "smtp" },
    [53]   = { "dns" },
    [80]   = { "http" },
    [110]  = { "pop3" },
    [113]  = { "ident" },
    [139]  = { "smb" },
    [143]  = { "imap" },
    [389]  = { "ldap" },
    [443]  = { "https", "http" },
    [445]  = { "smb" },
    [465]  = { "smtps", "smtp" },
    [587]  = { "smtp" },
    [636]  = { "ldaps", "ldap" },
    [993]  = { "imaps", "imap" },
    [995]  = { "pop3s", "pop3" },
    [1433] = { "mssql" },
    [3268] = { "ldap" },
    [3306] = { "mysql" },
    [3389] = { "rdp" },
    [5432] = { "postgresql" },
    [5900] = { "vnc" },
    [6379] = { "redis" },
    [8000] = { "http" },
    [8008] = { "http" },
    [8080] = { "http" },
    [8443] = { "https", "http" },
  },
  udp = {
    [53]   = { "dns" },
    [67]   = { "dhcp", "dhcp-server" },
    [68]   = { "dhcp", "dhcp-client" },
    [69]   = { "tftp" },
    [123]  = { "ntp" },
    [161]  = { "snmp" },
    [500]  = { "isakmp" },
    [514]  = { "syslog" },
    [1900] = { "ssdp" },
    [5353] = { "mdns" },
  },
}

-- Known equivalent service labels mapped to canonical names above.
local SERVICE_ALIASES = {
  ["domain"]        = "dns",
  ["www"]           = "http",
  ["www-http"]      = "http",
  ["http-alt"]      = "http",
  ["http-proxy"]    = "http",
  ["ssl/http"]      = "https",
  ["ssl/https"]     = "https",
  ["https-alt"]     = "https",
  ["submission"]    = "smtp",
  ["submissions"]   = "smtps",
  ["ssl/smtp"]      = "smtps",
  ["auth"]          = "ident",
  ["imap2"]         = "imap",
  ["ssl/imap"]      = "imaps",
  ["ssl/pop3"]      = "pop3s",
  ["ldapssl"]       = "ldaps",
  ["ssl/ldap"]      = "ldaps",
  ["globalcatldap"] = "ldap",
  ["microsoft-ds"]  = "smb",
  ["netbios-ssn"]   = "smb",
  ["cifs"]          = "smb",
  ["ms-sql-s"]      = "mssql",
  ["mariadb"]       = "mysql",
  ["ms-wbt-server"] = "rdp",
  ["postgres"]      = "postgresql",
  ["rfb"]           = "vnc",
  ["dhcps"]         = "dhcp-server",
  ["bootps"]        = "dhcp-server",
  ["dhcpc"]         = "dhcp-client",
  ["bootpc"]        = "dhcp-client",
  ["ike"]           = "isakmp",
  ["zeroconf"]      = "mdns",
}

local CANONICAL_SERVICES = {}
local KNOWN_SERVICE_LIST = {}
do
  local seen = {}
  for _, proto_map in pairs(PORT_MAP) do
    for _, expected in pairs(proto_map) do
      for _, svc in ipairs(expected) do
        CANONICAL_SERVICES[svc] = true
        if not seen[svc] then
          seen[svc] = true
          KNOWN_SERVICE_LIST[#KNOWN_SERVICE_LIST + 1] = svc
        end
      end
    end
  end
  for alias, target in pairs(SERVICE_ALIASES) do
    if not CANONICAL_SERVICES[target] then
      error("alias '" .. alias .. "' targets unknown canonical service '" .. tostring(target) .. "'")
    end
    if not seen[alias] then
      seen[alias] = true
      KNOWN_SERVICE_LIST[#KNOWN_SERVICE_LIST + 1] = alias
    end
  end
  table.sort(KNOWN_SERVICE_LIST)
end

local function trim_ws(text)
  if type(text) ~= "string" then
    return ""
  end
  return text:match("^%s*(.-)%s*$") or ""
end

local function copy_list(list)
  local out = {}
  for i = 1, #list do
    out[i] = list[i]
  end
  return out
end

local function list_contains(list, needle)
  for i = 1, #list do
    if list[i] == needle then
      return true
    end
  end
  return false
end

local function classify_service(raw_service)
  local lowered = trim_ws(raw_service):lower()
  if lowered == "" then
    return "missing", nil, false
  end
  if lowered == "unknown" then
    return "unknown", nil, false
  end
  if CANONICAL_SERVICES[lowered] then
    return "canonical", lowered, false
  end
  local alias_target = SERVICE_ALIASES[lowered]
  if alias_target then
    return "alias", alias_target, true
  end
  return "unrecognized", nil, false
end

local function classify_confidence(raw_conf)
  if raw_conf == nil then
    return "unavailable", nil
  end
  if type(raw_conf) ~= "number" or raw_conf ~= raw_conf or raw_conf <= 0 or raw_conf > 1 then
    return "missing", nil
  end
  if raw_conf < MIN_MEASUREMENT_CONFIDENCE then
    return "weak", raw_conf
  end
  return "strong", raw_conf
end

local function observe_unusual_port(ctx)
  local protocol = trim_ws(ctx.target.protocol):lower()
  local port = ctx.target.port
  local proto_map = PORT_MAP[protocol]
  local expected = proto_map and proto_map[port] or nil

  local service_status, canonical, alias_applied = classify_service(ctx.target.service)
  local confidence_status, supplied_conf = classify_confidence(ctx.target.confidence)

  local comparison = "inconclusive"
  local outcome = "inconclusive"
  local assess_conf = "none"
  local reason_code, reason_detail, summary

  if service_status == "missing" then
    reason_code = "service_missing"
    reason_detail = "Caller supplied no service label; cannot compare endpoint against mapped port expectations."
    summary = string.format("Inconclusive on %s/%d: no supplied service label.", protocol, port)
  elseif service_status == "unknown" then
    reason_code = "service_unknown"
    reason_detail = "Caller supplied an 'unknown' service label; cannot compare endpoint against mapped port expectations."
    summary = string.format("Inconclusive on %s/%d: supplied service is unknown.", protocol, port)
  elseif expected == nil then
    reason_code = "port_unmapped"
    reason_detail = "Endpoint transport and port have no entry in the documented common-port mapping."
    summary = string.format("Inconclusive on %s/%d: port is outside the documented common-port mapping.", protocol, port)
  elseif service_status == "unrecognized" then
    reason_code = "service_unrecognized"
    reason_detail = "Supplied service label is outside the documented service/alias set; raw label omitted and comparison stays inconclusive."
    summary = string.format("Inconclusive on %s/%d: supplied service label is outside the documented mapping (raw label omitted).", protocol, port)
  elseif confidence_status == "unavailable" then
    reason_code = "confidence_unavailable"
    reason_detail = "Runtime did not expose target.confidence; comparison degrades to inconclusive without measurement confidence."
    summary = string.format("Inconclusive on %s/%d: measurement confidence is unavailable from this runtime.", protocol, port)
  elseif confidence_status == "missing" then
    reason_code = "confidence_missing"
    reason_detail = "Caller did not supply positive measurement confidence; unverified service labels remain inconclusive."
    summary = string.format("Inconclusive on %s/%d: measurement confidence is missing or zero.", protocol, port)
  elseif confidence_status == "weak" then
    reason_code = "confidence_weak"
    reason_detail = "Supplied measurement confidence is below the minimum threshold required to assert a port/service comparison."
    summary = string.format("Inconclusive on %s/%d: measurement confidence is below threshold %.2f.", protocol, port, MIN_MEASUREMENT_CONFIDENCE)
  elseif list_contains(expected, canonical) then
    comparison = "matches"
    outcome = "not_matched"
    assess_conf = (supplied_conf >= HIGH_CONFIDENCE_CUTOFF) and "high" or "medium"
    reason_code = "service_matches_mapping"
    reason_detail = "Supplied service matches the documented common-port mapping for this transport and port."
    summary = string.format("Supplied service '%s' matches mapped expectation on %s/%d.", canonical, protocol, port)
  else
    comparison = "differs"
    outcome = "observed"
    assess_conf = (supplied_conf >= HIGH_CONFIDENCE_CUTOFF) and "high" or "medium"
    reason_code = "service_differs_from_mapping"
    reason_detail = "Supplied service differs from the documented common-port mapping for this transport and port."
    summary = string.format(
      "Supplied service '%s' differs from mapped expectation (%s) on %s/%d.",
      canonical,
      table.concat(expected, ", "),
      protocol,
      port
    )
  end

  local obs = {
    evidence_kind = "facts_only_service_port_comparison",
    mapping_version = MAPPING_VERSION,
    network_requests_sent = 0,
    protocol = protocol,
    port = port,
    port_mapped = (expected ~= nil),
    service_status = service_status,
    alias_applied = alias_applied,
    confidence_status = confidence_status,
    min_confidence_required = MIN_MEASUREMENT_CONFIDENCE,
    comparison = comparison,
  }
  if expected ~= nil then
    obs.expected_services = copy_list(expected)
  end
  if canonical ~= nil then
    obs.canonical_service = canonical
  end
  if supplied_conf ~= nil then
    obs.supplied_confidence = supplied_conf
  end

  return {
    identity = {
      confidence = "none",
      basis = "Facts-only comparison; no network requests or independent service observation performed.",
    },
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = assess_conf,
      summary = summary,
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = reason_detail,
    },
  }
end

local MODULE_SPEC = {
  id = "unusual-port",
  name = "Unusual Service-to-Port Mapping Observer",
  transport = "any",
  capabilities = {},
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = KNOWN_SERVICE_LIST,
    products = {},
    require_service = true,
  },
  limits = {
    max_requests = 0,
    max_string_bytes = 256,
    max_list_items = 24,
    max_signals = 8,
    max_findings = 1,
    max_references = 4,
    max_output_nodes = 128,
    max_output_bytes = 4096,
    max_output_depth = 5,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument (facts-only observer; only shared dispatch_mode and skip_conflicting_product_at controls are accepted)"
      end
    end
    return true
  end,
  observe = observe_unusual_port,
}
