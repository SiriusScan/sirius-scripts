-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- === BEGIN SCRIBE OBSERVATION CORE ===
local ObservationCore = {}

local ENDPOINT_TRANSPORTS = {
  tcp = true,
  udp = true,
}

local VALID_DISPATCH_MODES = {
  disabled = true,
  permissive = true,
  ["identity-filtered"] = true,
}

local VALID_TLS_POLICIES = {
  any = true,
  required = true,
  forbidden = true,
}

-- Hooks never receive a raw tcp.exchange. The core reaches it only through
-- ctx.http_trace, which sends one fixed, credential-free TRACE request.
local READ_ONLY_CAPABILITIES = {
  ["http.get"] = "tcp",
  ["http.head"] = "tcp",
  ["tcp.exchange"] = "tcp",
  ["tls.certificate_chain"] = "tcp",
}

local TRACE_PROBE_HEADER = "X-Sirius-Trace-Check"
local TRACE_PROBE_VALUE = "sirius-trace-probe"

local VALID_VERDICTS = {
  unknown = true,
  vulnerable = true,
  not_vulnerable = true,
}

local VALID_CONFIDENCE = {
  none = true,
  low = true,
  medium = true,
  high = true,
}

local VALID_OUTCOMES = {
  observed = true,
  matched = true,
  not_matched = true,
  inconclusive = true,
  unavailable = true,
}

local VALID_SEVERITIES = {
  unknown = true,
  info = true,
  low = true,
  medium = true,
  high = true,
  critical = true,
}

local ALLOWED_STATES = {
  [""] = "allow",
  open = "allow",
  unfiltered = "allow",
  ["open|filtered"] = "allow",
  closed = "endpoint_closed",
  filtered = "endpoint_filtered",
  ["closed|filtered"] = "endpoint_closed_or_filtered",
}

local FORBIDDEN_REQUEST_HEADERS = {
  authorization = true,
  ["proxy-authorization"] = true,
  cookie = true,
  ["x-api-key"] = true,
  ["api-key"] = true,
  ["x-auth-token"] = true,
  ["x-access-token"] = true,
  ["x-session-token"] = true,
  host = true,
  ["content-length"] = true,
  ["transfer-encoding"] = true,
  connection = true,
  trailer = true,
  upgrade = true,
  ["proxy-connection"] = true,
}

local FORBIDDEN_OUTPUT_KEYS = {
  raw_body = true,
  raw_headers = true,
  raw_response = true,
  raw_payload = true,
  raw_banner = true,
  raw_reply = true,
  headers = true,
  response_headers = true,
  request_headers = true,
  body = true,
  response_body = true,
  authorization = true,
  proxy_authorization = true,
  cookie = true,
  cookies = true,
  set_cookie = true,
  password = true,
  passwd = true,
  secret = true,
  secrets = true,
  api_key = true,
  apikey = true,
  access_token = true,
  refresh_token = true,
  auth_token = true,
  session_id = true,
  session_token = true,
  private_key = true,
  credential = true,
  credentials = true,
}

local DEFAULT_LIMITS = {
  max_requests = 2,
  max_path_bytes = 256,
  max_request_headers = 8,
  max_request_header_bytes = 1024,
  max_read_bytes = 4096,
  max_string_bytes = 256,
  max_list_items = 24,
  max_signals = 16,
  max_findings = 8,
  max_references = 8,
  max_output_nodes = 200,
  max_output_bytes = 8192,
  max_output_depth = 6,
}

local HARD_LIMITS = {
  max_requests = 4,
  max_path_bytes = 1024,
  max_request_headers = 16,
  max_request_header_bytes = 2048,
  -- 512 KiB scan cap; the host HTTP client still bounds bytes read from the network.
  max_read_bytes = 524288,
  max_string_bytes = 512,
  max_list_items = 64,
  max_signals = 32,
  -- A category module may report one finding per unique supported condition.
  -- 256 equals the native bridge's MaxFindings; the bridge's 1 MiB and
  -- 10,000-node conversion limits remain the final atomic gate.
  max_findings = 256,
  max_references = 16,
  max_output_nodes = 4096,
  max_output_bytes = 131072,
  max_output_depth = 8,
}

local function is_integer(value)
  return type(value) == "number" and math.type(value) == "integer"
end

local function is_finite_number(value)
  return type(value) == "number" and value == value and value ~= math.huge and value ~= -math.huge
end

local function trim(text)
  return text:match("^%s*(.-)%s*$") or ""
end

local function non_empty_string(value)
  if type(value) ~= "string" then
    return nil
  end
  local cleaned = trim(value)
  if cleaned == "" then
    return nil
  end
  return cleaned
end

local function trim_utf8_tail(s)
  local n = #s
  if n == 0 or utf8.len(s) then
    return s
  end
  local cut = n
  local steps = 0
  while cut > 0 and steps < 4 do
    local b = s:byte(cut)
    if b < 128 or b >= 192 then
      local candidate = s:sub(1, cut - 1)
      if utf8.len(candidate) then
        return candidate
      end
      break
    end
    cut = cut - 1
    steps = steps + 1
  end
  return s
end

local function truncate_utf8(s, max_bytes)
  if #s <= max_bytes then
    return s
  end
  if max_bytes <= 3 then
    return s:sub(1, max_bytes)
  end
  local limit = max_bytes - 3
  local cut = limit
  while cut > 0 do
    local b = s:byte(cut)
    if b < 128 or b >= 192 then
      break
    end
    cut = cut - 1
  end
  local prefix = s:sub(1, cut)
  if not utf8.len(prefix) and cut > 0 then
    prefix = s:sub(1, cut - 1)
  end
  return prefix .. "..."
end

local function redact_pattern_ci(text, pattern, replacement)
  local out = {}
  local pos = 1
  local lower = text:lower()
  local guard_iter = 0
  while pos <= #text and guard_iter < 64 do
    guard_iter = guard_iter + 1
    local s_idx, e_idx = lower:find(pattern, pos)
    if not s_idx then
      out[#out + 1] = text:sub(pos)
      break
    end
    if s_idx > pos then
      out[#out + 1] = text:sub(pos, s_idx - 1)
    end
    out[#out + 1] = replacement
    if e_idx < s_idx then
      pos = s_idx + 1
    else
      pos = e_idx + 1
    end
  end
  if guard_iter >= 64 and pos <= #text then
    out[#out + 1] = text:sub(pos)
  end
  return table.concat(out)
end

local function redact_inline_credentials(text)
  local s = text
  s = redact_pattern_ci(s, "%-%-%-%-%-begin[^%-]*private key%-%-%-%-%-.-%-%-%-%-%-end[^%-]*private key%-%-%-%-%-", "[REDACTED]")
  s = redact_pattern_ci(s, "%-%-%-%-%-begin[^%-]*private key%-%-%-%-%-.*", "[REDACTED]")
  s = redact_pattern_ci(s, "authorization%s*:%s*[^;,%c]+", "authorization: [REDACTED]")
  s = redact_pattern_ci(s, "proxy%-authorization%s*:%s*[^;,%c]+", "proxy-authorization: [REDACTED]")
  s = redact_pattern_ci(s, "set%-cookie%s*:%s*[^%c]+", "set-cookie: [REDACTED]")
  s = redact_pattern_ci(s, "cookie%s*:%s*[^%c]+", "cookie: [REDACTED]")
  s = redact_pattern_ci(s, "x%-api%-key%s*:%s*[^;,%c]+", "x-api-key: [REDACTED]")
  s = redact_pattern_ci(s, "x%-auth%-token%s*:%s*[^;,%c]+", "x-auth-token: [REDACTED]")
  s = redact_pattern_ci(s, "bearer%s+[a-z0-9%._~%+/=-]+", "Bearer [REDACTED]")
  s = redact_pattern_ci(s, "basic%s+[a-z0-9%+/=-]+", "Basic [REDACTED]")
  s = redact_pattern_ci(s, "password%s*=%s*[^%s;&,]+", "password=[REDACTED]")
  s = redact_pattern_ci(s, "passwd%s*=%s*[^%s;&,]+", "passwd=[REDACTED]")
  s = redact_pattern_ci(s, "secret%s*=%s*[^%s;&,]+", "secret=[REDACTED]")
  s = redact_pattern_ci(s, "api_key%s*=%s*[^%s;&,]+", "api_key=[REDACTED]")
  s = redact_pattern_ci(s, "apikey%s*=%s*[^%s;&,]+", "apikey=[REDACTED]")
  s = redact_pattern_ci(s, "access_token%s*=%s*[^%s;&,]+", "access_token=[REDACTED]")
  s = redact_pattern_ci(s, "refresh_token%s*=%s*[^%s;&,]+", "refresh_token=[REDACTED]")
  s = redact_pattern_ci(s, "token%s*=%s*[^%s;&,]+", "token=[REDACTED]")
  return s
end

local function sanitize_text(raw, max_bytes)
  local cap = max_bytes or DEFAULT_LIMITS.max_string_bytes
  if not is_integer(cap) or cap < 1 then
    cap = DEFAULT_LIMITS.max_string_bytes
  elseif cap > HARD_LIMITS.max_string_bytes then
    cap = HARD_LIMITS.max_string_bytes
  end
  if type(raw) ~= "string" then
    raw = tostring(raw or "")
  end
  local scan_cap = math.max(cap * 4, 2048)
  local clipped = raw
  if #clipped > scan_cap then
    clipped = trim_utf8_tail(clipped:sub(1, scan_cap))
  end
  local cleaned
  if utf8.len(clipped) then
    cleaned = clipped:gsub("[\r\n\t]+", " ")
    cleaned = cleaned:gsub("[\0-\31\127]", " ")
    cleaned = cleaned:gsub("  +", " ")
    cleaned = trim(cleaned)
  else
    local buf = {}
    for i = 1, #clipped do
      local b = clipped:byte(i)
      if b >= 32 and b <= 126 then
        buf[#buf + 1] = string.char(b)
      elseif b == 9 or b == 10 or b == 13 then
        buf[#buf + 1] = " "
      end
    end
    cleaned = trim(table.concat(buf):gsub("  +", " "))
  end
  cleaned = redact_inline_credentials(cleaned)
  return truncate_utf8(cleaned, cap)
end

local function header_tokens(values)
  local tokens = {}
  if type(values) ~= "table" then
    return tokens
  end
  for _, raw in ipairs(values) do
    if type(raw) == "string" then
      for token in raw:gmatch("[^,]+") do
        local cleaned = trim(token)
        if cleaned ~= "" then
          tokens[#tokens + 1] = cleaned
          if #tokens >= 64 then
            return tokens
          end
        end
      end
    end
  end
  return tokens
end

local function normalize_string_set(list, field_name)
  local set = {}
  local ordered = {}
  if list == nil then
    return set, ordered
  end
  if type(list) ~= "table" then
    error(field_name .. " must be an array of strings")
  end
  local count = 0
  for k, v in pairs(list) do
    if not is_integer(k) or k < 1 then
      error(field_name .. " must be a contiguous array")
    end
    count = count + 1
  end
  if count > 64 then
    error(field_name .. " exceeds maximum 64 entries")
  end
  for i = 1, count do
    local v = list[i]
    if type(v) ~= "string" then
      error(field_name .. " entries must be strings")
    end
    local lowered = trim(v):lower()
    if lowered == "" then
      error(field_name .. " entries must be nonempty")
    end
    if not set[lowered] then
      set[lowered] = true
      ordered[#ordered + 1] = lowered
    end
  end
  return set, ordered
end

local function validate_spec(spec)
  if type(spec) ~= "table" then
    error("observation spec must be a table")
  end
  if type(spec.id) ~= "string" or #spec.id < 1 or #spec.id > 96 or not spec.id:match("^[a-z0-9][a-z0-9%-_%.]*$") then
    error("observation spec.id must be a lowercase slug (1..96 chars)")
  end
  if type(spec.name) ~= "string" or trim(spec.name) == "" or #spec.name > 120 then
    error("observation spec.name must be a nonempty string (1..120 chars)")
  end
  if spec.transport ~= "any" and not ENDPOINT_TRANSPORTS[spec.transport] then
    error("unsupported transport: " .. tostring(spec.transport) .. " (expected 'tcp', 'udp' or 'any')")
  end
  if type(spec.observe) ~= "function" then
    error("observation spec.observe must be a function")
  end
  if spec.validate_args ~= nil and type(spec.validate_args) ~= "function" then
    error("observation spec.validate_args must be a function")
  end
  if spec.guard ~= nil and type(spec.guard) ~= "function" then
    error("observation spec.guard must be a function")
  end
  if spec.request_budget ~= nil and type(spec.request_budget) ~= "function" then
    error("observation spec.request_budget must be a function")
  end

  local tls_policy = spec.tls_policy
  if tls_policy == nil then
    tls_policy = spec.transport == "udp" and "forbidden" or "any"
  end
  if type(tls_policy) ~= "string" or not VALID_TLS_POLICIES[tls_policy] then
    error("unsupported tls_policy: " .. tostring(tls_policy) .. " (expected 'any', 'required', or 'forbidden')")
  end
  if spec.transport == "udp" and tls_policy ~= "forbidden" then
    error("unsupported tls_policy '" .. tls_policy .. "' for udp transport (must be 'forbidden')")
  end

  local json_query = spec.read_only_json_query
  if json_query ~= nil and (type(json_query) ~= "string" or #json_query == 0 or #json_query > 4096) then
    error("observation spec.read_only_json_query must be a fixed JSON string of 1..4096 bytes")
  end
  local cap_set = {}
  local cap_list = {}
  if spec.capabilities ~= nil then
    if type(spec.capabilities) ~= "table" then
      error("observation spec.capabilities must be an array of read-only capability names")
    end
    local count = 0
    for k, _ in pairs(spec.capabilities) do
      if not is_integer(k) or k < 1 then
        error("observation spec.capabilities must be a contiguous array")
      end
      count = count + 1
    end
    for i = 1, count do
      local cap = spec.capabilities[i]
      local transport = READ_ONLY_CAPABILITIES[cap]
      if cap == "http.post" and json_query then transport = "tcp" end
      if not transport then
        error("unsupported or non-read-only capability: " .. tostring(cap))
      end
      if transport ~= spec.transport then
        error("capability '" .. cap .. "' is incompatible with transport '" .. spec.transport .. "'")
      end
      if not cap_set[cap] then
        cap_set[cap] = true
        cap_list[#cap_list + 1] = cap
      end
    end
  end

  local dispatch_cfg = spec.dispatch or {}
  if type(dispatch_cfg) ~= "table" then
    error("observation spec.dispatch must be a table")
  end
  local default_mode = dispatch_cfg.default_mode
  if default_mode == nil then
    default_mode = "permissive"
  end
  if type(default_mode) ~= "string" or not VALID_DISPATCH_MODES[default_mode] then
    error("unsupported default dispatch mode: " .. tostring(default_mode))
  end
  local allowed_modes = {}
  if dispatch_cfg.allowed_modes == nil then
    allowed_modes.disabled = true
    allowed_modes.permissive = true
    allowed_modes["identity-filtered"] = true
  else
    if type(dispatch_cfg.allowed_modes) ~= "table" then
      error("observation spec.dispatch.allowed_modes must be an array of mode names")
    end
    local count = 0
    for k, _ in pairs(dispatch_cfg.allowed_modes) do
      if not is_integer(k) or k < 1 then
        error("observation spec.dispatch.allowed_modes must be a contiguous array")
      end
      count = count + 1
    end
    if count == 0 then
      error("observation spec.dispatch.allowed_modes must not be empty")
    end
    for i = 1, count do
      local m = dispatch_cfg.allowed_modes[i]
      if type(m) ~= "string" or not VALID_DISPATCH_MODES[m] then
        error("unsupported mode in dispatch.allowed_modes: " .. tostring(m))
      end
      allowed_modes[m] = true
    end
  end
  if not allowed_modes[default_mode] then
    error("dispatch.default_mode '" .. default_mode .. "' is not permitted by dispatch.allowed_modes")
  end

  local identity_cfg = spec.identity or {}
  if type(identity_cfg) ~= "table" then
    error("observation spec.identity must be a table")
  end
  local service_set, service_list = normalize_string_set(identity_cfg.services, "identity.services")
  local product_set, product_list = normalize_string_set(identity_cfg.products, "identity.products")
  if identity_cfg.require_service ~= nil and type(identity_cfg.require_service) ~= "boolean" then
    error("identity.require_service must be a boolean")
  end
  if identity_cfg.require_product ~= nil and type(identity_cfg.require_product) ~= "boolean" then
    error("identity.require_product must be a boolean")
  end
  if identity_cfg.advisory_ports ~= nil then
    if type(identity_cfg.advisory_ports) ~= "table" then
      error("identity.advisory_ports must be an array of port numbers")
    end
    local pcount = 0
    for k, _ in pairs(identity_cfg.advisory_ports) do
      if not is_integer(k) or k < 1 then
        error("identity.advisory_ports must be a contiguous array")
      end
      pcount = pcount + 1
    end
    for i = 1, pcount do
      local p = identity_cfg.advisory_ports[i]
      if not is_integer(p) or p < 1 or p > 65535 then
        error("identity.advisory_ports entries must be integers in 1..65535")
      end
    end
  end

  local limits = {}
  for k, v in pairs(DEFAULT_LIMITS) do
    limits[k] = v
  end
  if spec.transport == "any" then limits.max_requests = 0 end
  if spec.limits ~= nil then
    if type(spec.limits) ~= "table" then
      error("observation spec.limits must be a table")
    end
    for k, v in pairs(spec.limits) do
      local ceiling = HARD_LIMITS[k]
      if ceiling == nil then
        error("unknown observation limit: " .. tostring(k))
      end
      local minimum = 1
      if k == "max_requests" and #cap_list == 0 then
        minimum = 0
        if spec.transport == "any" then ceiling = 0 end
      end
      if not is_integer(v) or v < minimum or v > ceiling then
        error("limit '" .. k .. "' must be an integer in " .. minimum .. ".." .. ceiling)
      end
      limits[k] = v
    end
  end

  return {
    id = spec.id,
    name = trim(spec.name),
    transport = spec.transport,
    tls_policy = tls_policy,
    capabilities = cap_set,
    capability_list = cap_list,
    read_only_json_query = json_query,
    default_mode = default_mode,
    allowed_modes = allowed_modes,
    identity = {
      services = service_set,
      service_list = service_list,
      products = product_set,
      product_list = product_list,
      require_service = identity_cfg.require_service == true,
      require_product = identity_cfg.require_product == true,
    },
    limits = limits,
    validate_args = spec.validate_args,
    guard = spec.guard,
    request_budget = spec.request_budget,
    observe = spec.observe,
  }
end

-- An optional pure request_budget(args) hook lowers the per-invocation budget
-- below limits.max_requests, so an opt-in check can raise the ceiling without
-- changing the budget of invocations that do not select it.
local function effective_request_budget(cfg, args)
  local ceiling = cfg.limits.max_requests
  if not cfg.request_budget then
    return ceiling
  end
  local budget = cfg.request_budget(type(args) == "table" and args or {})
  if not is_integer(budget) or budget < 0 or budget > ceiling then
    error("request_budget hook must return an integer in 0.." .. tostring(ceiling))
  end
  return budget
end

local function is_valid_host(host)
  if type(host) ~= "string" then
    return false
  end
  local trimmed = trim(host)
  if trimmed == "" or trimmed ~= host then
    return false
  end
  if host:find("[/%?#@\\%[%]%%]") then
    return false
  end
  for i = 1, #host do
    local b = host:byte(i)
    if b <= 32 or b == 127 then
      return false
    end
  end
  return true
end

local function is_valid_optional_ip(ip)
  if ip == nil or ip == "" then
    return true
  end
  if type(ip) ~= "string" then
    return false
  end
  for i = 1, #ip do
    local b = ip:byte(i)
    if b <= 32 or b == 127 then
      return false
    end
  end
  return true
end

local function resolve_dispatch_mode(cfg, args)
  if args ~= nil and type(args) ~= "table" then
    error("script args must be a table")
  end
  local mode = cfg.default_mode
  if args and args.dispatch_mode ~= nil then
    if type(args.dispatch_mode) ~= "string" or not VALID_DISPATCH_MODES[args.dispatch_mode] then
      error("unsupported dispatch_mode: " .. tostring(args.dispatch_mode) .. " (expected 'disabled', 'permissive', or 'identity-filtered')")
    end
    mode = args.dispatch_mode
  end
  if not cfg.allowed_modes[mode] then
    error("dispatch_mode '" .. mode .. "' is not supported by module '" .. cfg.id .. "'")
  end
  if mode == "identity-filtered" then
    local has_services = #cfg.identity.service_list > 0
    local has_products = #cfg.identity.product_list > 0
    if not has_services and not has_products then
      error("dispatch_mode 'identity-filtered' requires declared identity.services or identity.products")
    end
    if cfg.identity.require_service and not has_services then
      error("identity.require_service requires non-empty identity.services")
    end
    if cfg.identity.require_product and not has_products then
      error("identity.require_product requires non-empty identity.products")
    end
  end
  return mode
end

local function evaluate_dispatch(cfg, target, args)
  local mode = resolve_dispatch_mode(cfg, args)
  if cfg.validate_args then
    local ok_args, err_msg = cfg.validate_args(args or {})
    if ok_args == false then
      error("invalid args: " .. tostring(err_msg or "validation failed"))
    end
  end

  if mode == "disabled" then
    return {
      allow = false,
      mode = mode,
      code = "dispatch_disabled",
      detail = "Module dispatch mode is explicitly disabled.",
    }
  end

  if type(target) ~= "table" then
    return {
      allow = false,
      mode = mode,
      code = "invalid_target",
      detail = "Target descriptor must be a table.",
    }
  end
  if not is_valid_host(target.host) then
    return {
      allow = false,
      mode = mode,
      code = "invalid_host",
      detail = "Target host is missing or malformed.",
    }
  end
  if not is_valid_optional_ip(target.ip) then
    return {
      allow = false,
      mode = mode,
      code = "invalid_ip",
      detail = "Target IP is malformed.",
    }
  end

  local raw_state = type(target.state) == "string" and trim(target.state):lower() or ""
  local state_action = ALLOWED_STATES[raw_state]
  if not state_action then
    return {
      allow = false,
      mode = mode,
      code = "invalid_endpoint_state",
      detail = "Unrecognized endpoint state.",
    }
  end
  if state_action ~= "allow" then
    return {
      allow = false,
      mode = mode,
      code = state_action,
      detail = "Endpoint state '" .. raw_state .. "' is not runnable.",
    }
  end

  if not is_integer(target.port) or target.port < 1 or target.port > 65535 then
    return {
      allow = false,
      mode = mode,
      code = "invalid_port",
      detail = "Transport observation requires an explicit port in 1..65535.",
    }
  end

  local proto = type(target.protocol) == "string" and trim(target.protocol):lower() or ""
  if proto == "" then
    return {
      allow = false,
      mode = mode,
      code = "protocol_missing",
      detail = "Endpoint transport protocol is missing.",
    }
  end
  if not ENDPOINT_TRANSPORTS[proto] or (cfg.transport ~= "any" and proto ~= cfg.transport) then
    return {
      allow = false,
      mode = mode,
      code = "protocol_mismatch",
      detail = "Endpoint protocol '" .. proto .. "' does not match module transport '" .. cfg.transport .. "'.",
    }
  end

  local tls_enabled = target.tls == true
  if proto == "udp" and tls_enabled then
    return {
      allow = false,
      mode = mode,
      code = "tls_unsupported_for_udp",
      detail = "UDP observations do not support TLS targets.",
    }
  end
  if cfg.tls_policy == "required" and not tls_enabled then
    return {
      allow = false,
      mode = mode,
      code = "tls_required",
      detail = "Module requires a TLS-enabled endpoint.",
    }
  end
  if cfg.tls_policy == "forbidden" and tls_enabled then
    return {
      allow = false,
      mode = mode,
      code = "tls_forbidden",
      detail = "Module requires a plaintext (non-TLS) endpoint.",
    }
  end

  -- Opt-in negative filtering. Missing or weak product evidence keeps the probe eligible.
  local cutoff = args and args.skip_conflicting_product_at
  if cutoff ~= nil then
    if not is_finite_number(cutoff) or cutoff <= 0 or cutoff > 1 then
      error("skip_conflicting_product_at must be a number greater than zero and at most one")
    end
    local product = type(target.product) == "string" and trim(target.product):lower() or ""
    if #cfg.identity.product_list > 0 and (target.confidence or 0) >= cutoff
      and product ~= "" and product ~= "unknown" and not cfg.identity.products[product] then
      return { allow = false, mode = mode, code = "conflicting_product",
        detail = "Supplied product conflicts with this module at the configured identity confidence." }
    end
  end

  if mode == "identity-filtered" then
    local service = type(target.service) == "string" and trim(target.service):lower() or ""
    local product = type(target.product) == "string" and trim(target.product):lower() or ""
    local known_service = service ~= "" and service ~= "unknown"
    local known_product = product ~= "" and product ~= "unknown"

    local has_services = #cfg.identity.service_list > 0
    local has_products = #cfg.identity.product_list > 0
    local service_matched = known_service and has_services and cfg.identity.services[service] == true
    local product_matched = known_product and has_products and cfg.identity.products[product] == true

    if has_services and known_service and not service_matched then
      return {
        allow = false,
        mode = mode,
        code = "identity_mismatch",
        detail = "Supplied service does not match the declared identity filter.",
      }
    end
    if has_products and known_product and not product_matched then
      return {
        allow = false,
        mode = mode,
        code = "identity_mismatch",
        detail = "Supplied product does not match the declared identity filter.",
      }
    end
    if cfg.identity.require_service and not service_matched then
      return {
        allow = false,
        mode = mode,
        code = "identity_missing",
        detail = "Identity-filtered dispatch requires a matching supplied service.",
      }
    end
    if cfg.identity.require_product and not product_matched then
      return {
        allow = false,
        mode = mode,
        code = "identity_missing",
        detail = "Identity-filtered dispatch requires a matching supplied product.",
      }
    end
    if not service_matched and not product_matched then
      return {
        allow = false,
        mode = mode,
        code = "identity_missing",
        detail = "Identity-filtered dispatch requires matching supplied service or product facts.",
      }
    end
  end

  if cfg.guard then
    local g_allow, g_code, g_detail = cfg.guard(target, args or {}, mode)
    if type(g_allow) ~= "boolean" then
      error("guard hook must return a boolean")
    end
    if not g_allow then
      return {
        allow = false,
        mode = mode,
        code = sanitize_text(non_empty_string(g_code) or "guard_rejected", 64),
        detail = sanitize_text(non_empty_string(g_detail) or "Module guard declined target.", 160),
      }
    end
  end

  return {
    allow = true,
    mode = mode,
    code = "allowed",
    detail = "Target satisfied endpoint and dispatch guards.",
  }
end

local function validate_origin_path(path, max_path_bytes)
  if type(path) ~= "string" or path == "" then
    error("HTTP path must be a nonempty origin-form string")
  end
  if #path > max_path_bytes then
    error("HTTP path exceeds limit of " .. tostring(max_path_bytes) .. " bytes")
  end
  if path:sub(1, 1) ~= "/" or path:sub(1, 2) == "//" or path:find("[#\\]") then
    error("HTTP path must be an origin-form path without authority or fragment")
  end
  for i = 1, #path do
    local b = path:byte(i)
    if b <= 32 or b == 127 then
      error("HTTP path contains whitespace or control characters")
    end
  end
end

local function validate_request_headers(headers, limits)
  if headers == nil then
    return nil
  end
  if type(headers) ~= "table" then
    error("HTTP request headers must be a map of strings")
  end
  local clean = {}
  local seen = {}
  local count = 0
  local total_bytes = 0
  for name, val in pairs(headers) do
    if type(name) ~= "string" or type(val) ~= "string" or name == "" then
      error("HTTP request header names and values must be strings")
    end
    count = count + 1
    if count > limits.max_request_headers then
      error("HTTP request headers exceed limit of " .. tostring(limits.max_request_headers) .. " entries")
    end
    local lowered = name:lower()
    if FORBIDDEN_REQUEST_HEADERS[lowered] then
      error("forbidden request header '" .. lowered .. "': zero-auth observation modules must not send credentials or reserved framing headers")
    end
    if seen[lowered] then
      error("duplicate HTTP request header '" .. lowered .. "'")
    end
    seen[lowered] = true
    total_bytes = total_bytes + #name + #val
    if total_bytes > limits.max_request_header_bytes then
      error("HTTP request headers exceed limit of " .. tostring(limits.max_request_header_bytes) .. " bytes")
    end
    clean[name] = val
  end
  if count == 0 then
    return nil
  end
  return clean
end

local function build_http_view(response, limits)
  local origin = type(response.origin) == "table" and response.origin or {}
  local mixed = type(response.mixed_active) == "table" and response.mixed_active or {}
  local raw_headers = type(response.headers) == "table" and response.headers or {}
  local raw_body = type(response.body) == "string" and response.body or ""
  local body_bytes = #raw_body
  local body_truncated = response.truncated == true or body_bytes > limits.max_read_bytes
  local body_slice = body_truncated and raw_body:sub(1, limits.max_read_bytes) or raw_body

  -- The HTTP capability already canonicalizes keys to lowercase. Most hooks read
  -- one header or none; materialize bounded values only on demand.
  local function values(name)
    if type(name) == "string" then return raw_headers[name:lower()] end
  end

  return {
    ok = true,
    status = response.status,
    origin_scheme = origin.scheme == "http" and "http" or origin.scheme == "https" and "https" or nil,
    origin_class = origin.host_class == "dns" and "dns" or origin.host_class == "ip" and "ip" or nil,
    headers_complete = type(response.headers) == "table" and origin.headers_complete == true,
    mixed_active = function()
      if mixed.state == "absent" or mixed.state == "upgraded" then return mixed.state end
      if mixed.state ~= "declared" or type(mixed.counts) ~= "table" then return "unknown" end
      local counts = {}
      for _, category in ipairs({ "script", "stylesheet", "frame" }) do
        local count = mixed.counts[category]
        if count ~= nil then
          if not is_integer(count) or count < 1 or count > 16384 then return "unknown" end
          counts[category] = count
        end
      end
      if next(counts) == nil then return "unknown" end
      return "declared", counts
    end,
    observed_at = type(response.observed_at) == "string" and response.observed_at
      or (type(origin.observed_at) == "string" and origin.observed_at or nil),
    body_bytes = body_bytes,
    password_form_action = response.password_form_action == "http" and "http"
      or response.password_form_action == "absent" and "absent" or nil,
    body_available = type(response.body) == "string",
    body_truncated = body_truncated,
    body_slice = body_slice,
    certificate_name = function(field)
      if field ~= "subject" and field ~= "issuer" then return nil, "unavailable" end
      local tls = response.tls
      if type(tls) ~= "table" or type(tls[field]) ~= "string" then
        return nil, "unavailable"
      end
      local name = tls[field]
      if #name > 2048 then return nil, "oversized" end
      return name, "complete"
    end,
    has_header = function(name)
      local entries = values(name)
      return entries ~= nil and #entries > 0
    end,
    header_first = function(name)
      local entries = values(name)
      return entries and entries[1] and entries[1]:sub(1, 512)
    end,
    header_values = function(name)
      local entries = values(name) or {}
      local selected = {}
      for i = 1, math.min(#entries, 16) do selected[i] = entries[i]:sub(1, 512) end
      return selected
    end,
    header_truncated = function(name)
      local entries = values(name) or {}
      if #entries > 16 then return true end
      for _, value in ipairs(entries) do
        if #value > 512 then return true end
      end
      return false
    end,
    header_names = function()
      local names = {}
      for name in pairs(raw_headers) do names[#names + 1] = name end
      table.sort(names)
      for i = #names, 65, -1 do names[i] = nil end
      return names
    end,
  }
end

local MAX_RAW_HEADER_LINES = 128
local MAX_RAW_CHUNKS = 128
local HTTP_TOKEN = "[!#$%%&'*+%-.%^_`|~0-9A-Za-z]+"

local function parse_raw_header_line(line)
  if line:find("[%z\1-\8\10-\31\127]") then return nil end
  return line:match("^(" .. HTTP_TOKEN .. "):(.*)$")
end

-- Decode a complete chunked body. Any framing error or missing terminal chunk
-- returns nil so the caller can treat the body as incomplete.
local function decode_chunked_body(raw)
  local out = {}
  local pos = 1
  for _ = 1, MAX_RAW_CHUNKS do
    -- Scribe's Lua runtime returns a plain find with an init offset relative
    -- to that offset. A pattern find of the same literal reports the absolute index.
    local line_end = raw:find("\r\n", pos)
    if not line_end then return nil end
    local size_text = trim((raw:sub(pos, line_end - 1):gsub(";.*$", "")))
    if not size_text:match("^[0-9A-Fa-f]+$") or #size_text > 8 then return nil end
    local size = tonumber(size_text, 16)
    pos = line_end + 2
    if size == 0 then
      for lines = 0, MAX_RAW_HEADER_LINES do
        local trailer_end = raw:find("\r\n", pos)
        if not trailer_end then return nil end
        if trailer_end == pos then
          return pos + 1 == #raw and table.concat(out) or nil
        end
        if lines == MAX_RAW_HEADER_LINES or not parse_raw_header_line(raw:sub(pos, trailer_end - 1)) then
          return nil
        end
        pos = trailer_end + 2
      end
      return nil
    end
    if pos + size - 1 > #raw or raw:sub(pos + size, pos + size + 1) ~= "\r\n" then return nil end
    out[#out + 1] = raw:sub(pos, pos + size - 1)
    pos = pos + size + 2
  end
  return nil
end

local function final_transfer_coding(values)
  local final
  for _, value in ipairs(values) do
    for part in (value .. ","):gmatch("([^,]*),") do
      local token = part:match("^[ \t]*(" .. HTTP_TOKEN .. ")[ \t]*$")
      if not token then return nil end
      final = token:lower()
    end
  end
  return final
end

-- Parse one raw HTTP/1.0 or HTTP/1.1 response into the table build_http_view
-- accepts. Returns nil and a reason code when the status line or header block
-- is absent or malformed.
local function parse_raw_http_response(raw, complete)
  if type(raw) ~= "string" or raw == "" then return nil, "empty_response" end
  local head_end, body_start = raw:find("\r\n\r\n", 1, true)
  if not head_end then return nil, "incomplete_headers" end
  local head = raw:sub(1, head_end - 1)
  local body = raw:sub(body_start + 1)
  local status_line, rest = head:match("^([^\r\n]*)\r?\n?(.*)$")
  local version, status, after = status_line:match("^HTTP/(1%.[01]) (%d%d%d)(.?)")
  if not version or (after ~= "" and after ~= " ") then return nil, "non_http_status_line" end

  local headers = {}
  local lines = 0
  for line in (rest .. "\r\n"):gmatch("(.-)\r\n") do
    if line ~= "" then
      lines = lines + 1
      if lines > MAX_RAW_HEADER_LINES then return nil, "too_many_header_lines" end
      local name, value = parse_raw_header_line(line)
      if not name then return nil, "malformed_header_line" end
      name = name:lower()
      headers[name] = headers[name] or {}
      headers[name][#headers[name] + 1] = trim(value)
    end
  end

  local incomplete = not complete
  local encodings = headers["transfer-encoding"]
  if encodings then
    -- Transfer-Encoding takes precedence over Content-Length. Only the final
    -- chunked coding supplies framing this observer can validate.
    local decoded = final_transfer_coding(encodings) == "chunked" and decode_chunked_body(body) or nil
    if decoded then
      body = decoded
    else
      -- Failed transfer decoding leaves no usable message body.
      body = ""
      incomplete = true
    end
  elseif headers["content-length"] then
    local declared = #headers["content-length"] == 1 and headers["content-length"][1]:match("^%d+$")
    local length = declared and #declared <= 9 and tonumber(declared)
    if not length or #body < length then
      incomplete = true
    else
      body = body:sub(1, length)
    end
  elseif not complete then
    -- A close-delimited body has no usable framing until EOF.
    body = ""
  end
  return {
    status = tonumber(status),
    http_version = version,
    headers = headers,
    body = body,
    truncated = incomplete,
  }
end

local function trace_host_header(target)
  local host = target.host
  if host:find(":", 1, true) then host = "[" .. host .. "]" end
  local default_port = target.tls == true and 443 or 80
  if target.port ~= default_port then host = host .. ":" .. tostring(target.port) end
  return host
end

local function validate_tls_chain_options(options)
  if options == nil then
    return nil
  end
  if type(options) ~= "table" then
    error("tls.certificate_chain options must be a table")
  end
  local clean = {}
  local count = 0
  for k, v in pairs(options) do
    count = count + 1
    if k == "sni" or k == "expected_name" then
      if type(v) ~= "string" or #v < 1 or #v > 253 or v:find("[%c%s/%?#@\\%[%]%%]") then
        error("invalid tls.certificate_chain option '" .. k .. "'")
      end
      clean[k] = v
    elseif k == "trust_store_id" or k == "known_shared_key_record_id" then
      if type(v) ~= "string" or #v < 1 or #v > 64 or not v:match("^[A-Za-z0-9%._:%-%/]+$") then
        error("invalid tls.certificate_chain option '" .. k .. "'")
      end
      clean[k] = v
    elseif k == "trust_store_mode" then
      if v ~= "system" and v ~= "custom" and v ~= "none" then
        error("tls.certificate_chain trust_store_mode must be 'system', 'custom', or 'none'")
      end
      clean[k] = v
    elseif k == "trust_anchors_pem" then
      if type(v) ~= "string" or #v < 1 or #v > 65536 then
        error("tls.certificate_chain trust_anchors_pem must be a nonempty string up to 65536 bytes")
      end
      clean[k] = v
    else
      error("unsupported tls.certificate_chain option '" .. tostring(k) .. "'")
    end
  end
  if clean.trust_anchors_pem and clean.trust_store_mode and clean.trust_store_mode ~= "custom" then
    error("trust_anchors_pem requires trust_store_mode 'custom'")
  end
  if clean.trust_store_mode == "custom" and not clean.trust_anchors_pem then
    error("trust_store_mode 'custom' requires trust_anchors_pem")
  end
  if count == 0 then
    return nil
  end
  return clean
end

local function is_hex64(value)
  return type(value) == "string" and #value == 64 and value:match("^[0-9a-f]+$") ~= nil
end

local function normalize_cert_entry(raw, expected_pos)
  if type(raw) ~= "table" then return nil end
  if not is_integer(raw.chain_position) or raw.chain_position ~= expected_pos then return nil end
  if not is_hex64(raw.sha256) or not is_hex64(raw.spki_sha256) then return nil end
  if not is_integer(raw.not_before_unix) or not is_integer(raw.not_after_unix) then return nil end
  if type(raw.subject_dn) ~= "string" or type(raw.issuer_dn) ~= "string" then return nil end
  local key_bits = is_integer(raw.key_bits) and raw.key_bits or 0
  local dns_sans = is_integer(raw.dns_san_count) and raw.dns_san_count or 0
  local ip_sans = is_integer(raw.ip_san_count) and raw.ip_san_count or 0
  return {
    chain_position = raw.chain_position,
    subject_dn = sanitize_text(raw.subject_dn, 256),
    issuer_dn = sanitize_text(raw.issuer_dn, 256),
    sha256 = raw.sha256,
    spki_sha256 = raw.spki_sha256,
    serial_hex = type(raw.serial_hex) == "string" and sanitize_text(raw.serial_hex, 64) or "",
    not_before_unix = raw.not_before_unix,
    not_after_unix = raw.not_after_unix,
    key_algorithm = type(raw.key_algorithm) == "string" and sanitize_text(raw.key_algorithm, 32) or "unknown",
    key_bits = key_bits,
    signature_algorithm = type(raw.signature_algorithm) == "string" and sanitize_text(raw.signature_algorithm, 64) or "unknown",
    weak_signature_hash = type(raw.weak_signature_hash) == "string" and sanitize_text(raw.weak_signature_hash, 16) or "",
    is_ca = raw.is_ca == true,
    basic_constraints_valid = raw.basic_constraints_valid == true,
    self_issued = raw.self_issued == true,
    self_signed = raw.self_signed == true,
    is_trust_anchor = raw.is_trust_anchor == true,
    has_eku = raw.has_eku == true,
    eku_allows_server_auth = raw.eku_allows_server_auth == true,
    dns_san_count = dns_sans,
    ip_san_count = ip_sans,
    embedded_nul_in_cn = raw.embedded_nul_in_cn == true,
    roca_vulnerable = raw.roca_vulnerable == true,
  }
end

local function build_certificate_chain_view(response)
  local certs = {}
  local raw_certs = type(response.certificates) == "table" and response.certificates or {}
  local valid_certs = true
  local raw_count = 0
  for k in pairs(raw_certs) do
    if not is_integer(k) or k < 1 then
      valid_certs = false
      break
    end
    raw_count = raw_count + 1
  end
  if valid_certs and raw_count > 0 then
    local cap = math.min(raw_count, 16)
    for i = 1, cap do
      local entry = normalize_cert_entry(raw_certs[i], i - 1)
      if not entry then
        valid_certs = false
        break
      end
      certs[i] = entry
    end
  else
    valid_certs = false
  end

  local observed_at = is_integer(response.observed_at_unix) and response.observed_at_unix > 0 and response.observed_at_unix or nil
  local chain_truncated = response.chain_truncated == true
  local complete = response.observation_complete == true and valid_certs and #certs > 0 and observed_at ~= nil and not chain_truncated

  local function normalize_issuer_list(raw_list, cap)
    local out = {}
    if type(raw_list) ~= "table" then return out end
    for i = 1, math.min(#raw_list, cap) do
      local item = raw_list[i]
      if type(item) == "table" and is_integer(item.chain_position) and is_hex64(item.sha256) and is_hex64(item.spki_sha256) then
        out[#out + 1] = {
          chain_position = item.chain_position,
          sha256 = item.sha256,
          spki_sha256 = item.spki_sha256,
        }
      end
    end
    return out
  end

  local raw_trust = type(response.trust) == "table" and response.trust or {}
  local verified_paths = {}
  if type(raw_trust.verified_paths) == "table" then
    for i = 1, math.min(#raw_trust.verified_paths, 8) do
      local p = raw_trust.verified_paths[i]
      if type(p) == "table" and is_hex64(p.anchor_sha256) and is_hex64(p.anchor_spki_sha256) then
        verified_paths[#verified_paths + 1] = {
          anchor_sha256 = p.anchor_sha256,
          anchor_spki_sha256 = p.anchor_spki_sha256,
          issuers = normalize_issuer_list(p.issuers, 16),
        }
      end
    end
  end
  local trust = {
    store_id = type(raw_trust.store_id) == "string" and sanitize_text(raw_trust.store_id, 64) or "",
    store_available = raw_trust.store_available == true,
    evaluated = raw_trust.evaluated == true,
    verified = raw_trust.verified == true,
    path_trusted = raw_trust.path_trusted == true,
    untrusted_reason = type(raw_trust.untrusted_reason) == "string" and sanitize_text(raw_trust.untrusted_reason, 64) or "",
    leaf_is_trust_anchor = raw_trust.leaf_is_trust_anchor == true,
    verified_anchor_sha256 = is_hex64(raw_trust.verified_anchor_sha256) and raw_trust.verified_anchor_sha256 or "",
    verified_anchor_spki_sha256 = is_hex64(raw_trust.verified_anchor_spki_sha256) and raw_trust.verified_anchor_spki_sha256 or "",
    verified_paths = verified_paths,
    presented_issuer_path = normalize_issuer_list(raw_trust.presented_issuer_path, 16),
    presented_path_ambiguous = raw_trust.presented_path_ambiguous == true,
  }

  local raw_ksk = type(response.known_shared_key) == "table" and response.known_shared_key or {}
  local known_shared_key = {
    evaluated = raw_ksk.evaluated == true,
    matched = raw_ksk.matched == true,
    status = type(raw_ksk.status) == "string" and sanitize_text(raw_ksk.status, 32) or "no_trusted_records",
    record_id = type(raw_ksk.record_id) == "string" and sanitize_text(raw_ksk.record_id, 64) or "",
    provenance_source = type(raw_ksk.provenance_source) == "string" and sanitize_text(raw_ksk.provenance_source, 128) or "",
    list_revision = type(raw_ksk.list_revision) == "string" and sanitize_text(raw_ksk.list_revision, 64) or "",
    matched_digest = is_hex64(raw_ksk.matched_digest) and raw_ksk.matched_digest or "",
    match_target = type(raw_ksk.match_target) == "string" and sanitize_text(raw_ksk.match_target, 32) or "",
  }

  local raw_name = type(response.name_check) == "table" and response.name_check or {}
  local name_check = {
    evaluated = raw_name.evaluated == true,
    matched = raw_name.matched == true,
    error = type(raw_name.error) == "string" and sanitize_text(raw_name.error, 64) or "",
  }

  local raw_order = type(response.chain_order) == "table" and response.chain_order or {}
  local chain_order = {
    ordered = raw_order.ordered == true,
    first_bad_position = is_integer(raw_order.first_bad_position) and raw_order.first_bad_position or -1,
  }

  local raw_extra = type(response.extra_certs) == "table" and response.extra_certs or {}
  local extra_certs = {
    evaluated = raw_extra.evaluated == true,
    has_extra = raw_extra.has_extra == true,
    first_extra_position = is_integer(raw_extra.first_extra_position) and raw_extra.first_extra_position or -1,
    extra_count = is_integer(raw_extra.extra_count) and raw_extra.extra_count or 0,
  }

  local raw_constraints = type(response.constraints) == "table" and response.constraints or {}
  local constraint_reasons = {}
  if type(raw_constraints.reasons) == "table" then
    for i = 1, math.min(#raw_constraints.reasons, 12) do
      if type(raw_constraints.reasons[i]) == "string" then
        constraint_reasons[#constraint_reasons + 1] = sanitize_text(raw_constraints.reasons[i], 64)
      end
    end
  end
  local constraints = {
    violated = raw_constraints.violated == true,
    first_position = is_integer(raw_constraints.first_position) and raw_constraints.first_position or -1,
    reasons = constraint_reasons,
  }

  local raw_ocsp = type(response.ocsp) == "table" and response.ocsp or {}
  local ocsp = {
    must_staple_required = raw_ocsp.must_staple_required == true,
    staple_present = raw_ocsp.staple_present == true,
    staple_verified = raw_ocsp.staple_verified == true,
    staple_fresh = raw_ocsp.staple_fresh == true,
    staple_status = type(raw_ocsp.staple_status) == "string" and sanitize_text(raw_ocsp.staple_status, 32) or "none",
    revocation_time_unix = is_integer(raw_ocsp.revocation_time_unix) and raw_ocsp.revocation_time_unix or 0,
  }

  local exp_type = response.expected_name_type
  if exp_type ~= "dns" and exp_type ~= "ip" then exp_type = "none" end

  return {
    ok = true,
    complete = complete,
    observed_at_unix = observed_at,
    tls_version = type(response.tls_version) == "string" and sanitize_text(response.tls_version, 32) or "",
    tls_version_code = is_integer(response.tls_version_code) and response.tls_version_code or nil,
    cipher_suite = type(response.cipher_suite) == "string" and sanitize_text(response.cipher_suite, 128) or "",
    sni = type(response.sni) == "string" and sanitize_text(response.sni, 253) or "",
    expected_name = type(response.expected_name) == "string" and sanitize_text(response.expected_name, 253) or "",
    expected_name_type = exp_type,
    chain_length = is_integer(response.chain_length) and response.chain_length or #certs,
    chain_truncated = chain_truncated,
    trust = trust,
    name_check = name_check,
    chain_order = chain_order,
    extra_certs = extra_certs,
    constraints = constraints,
    known_shared_key = known_shared_key,
    ocsp = ocsp,
    certificate_count = function() return #certs end,
    leaf = function() return certs[1] end,
    certificate = function(index)
      if not is_integer(index) or index < 1 or index > #certs then return nil end
      return certs[index]
    end,
  }
end

local function make_context(cfg, target, args, mode)
  local limits = cfg.limits
  local io_state = {
    requests_attempted = 0,
    requests_succeeded = 0,
    requests_failed = 0,
    bytes_received = 0,
    max_requests = effective_request_budget(cfg, args),
  }

  local function require_cap(name)
    if not cfg.capabilities[name] then
      error("capability '" .. name .. "' is not declared in MODULE_SPEC.capabilities")
    end
  end

  local function consume_budget()
    if io_state.requests_attempted >= io_state.max_requests then
      return false
    end
    io_state.requests_attempted = io_state.requests_attempted + 1
    return true
  end

  local function budget_exceeded()
    return {
      ok = false,
      error_code = "request_budget_exceeded",
      error = "Invocation exceeded max_requests (" .. tostring(io_state.max_requests) .. ").",
    }
  end

  -- One TRACE of an origin-form path on a fresh connection to the selected
  -- endpoint. The request line, Host and a fixed probe field are the only
  -- request data; hooks supply only the path and see a bounded response view.
  local function do_trace(path)
    require_cap("tcp.exchange")
    if target.protocol ~= "tcp" or not is_integer(target.port) or target.port < 1 then
      error("http_trace requires an explicit TCP endpoint")
    end
    validate_origin_path(path, limits.max_path_bytes)
    if path:find("?", 1, true) then
      error("HTTP TRACE path must not contain a query")
    end
    if not consume_budget() then
      return budget_exceeded()
    end
    local request = "TRACE " .. path .. " HTTP/1.1\r\n"
      .. "Host: " .. trace_host_header(target) .. "\r\n"
      .. TRACE_PROBE_HEADER .. ": " .. TRACE_PROBE_VALUE .. "\r\n"
      .. "Connection: close\r\n\r\n"
    local ok, reply = pcall(sirius.call, "tcp.exchange", request, -1)
    if not ok or type(reply) ~= "table" or type(reply.data) ~= "string" or reply.data == "" then
      io_state.requests_failed = io_state.requests_failed + 1
      local msg = (not ok and reply ~= nil) and tostring(reply) or "no TRACE response received"
      return { ok = false, error_code = "transport_error", error = sanitize_text(msg, 160) }
    end
    io_state.requests_succeeded = io_state.requests_succeeded + 1
    io_state.bytes_received = io_state.bytes_received + #reply.data
    local parsed, reason = parse_raw_http_response(reply.data, reply.eof == true and reply.truncated ~= true)
    if not parsed then
      return { ok = false, error_code = reason, error = "TRACE reply is not a complete HTTP/1.x header block." }
    end
    local view = build_http_view(parsed, limits)
    view.headers_complete = true
    view.http_version = parsed.http_version
    view.trace_probe = {
      request_line = "TRACE " .. path .. " HTTP/1.1",
      header = TRACE_PROBE_HEADER:lower(),
      value = TRACE_PROBE_VALUE,
    }
    return view
  end

  local function do_http(cap_name, path, headers, selected_origin, json_body)
    require_cap(cap_name)
    if target.protocol ~= "tcp" or not is_integer(target.port) or target.port < 1 then
      error(cap_name .. " requires an explicit TCP endpoint")
    end
    validate_origin_path(path, limits.max_path_bytes)
    local clean_headers = validate_request_headers(headers, limits)
    if not consume_budget() then
      return budget_exceeded()
    end
    local ok, response
    if json_body then
      ok, response = pcall(sirius.call, cap_name, path, json_body, "selected-origin-json")
    elseif selected_origin then
      ok, response = pcall(sirius.call, cap_name, path, selected_origin)
    elseif clean_headers then
      ok, response = pcall(sirius.call, cap_name, path, clean_headers)
    else
      ok, response = pcall(sirius.call, cap_name, path)
    end
    if not ok or type(response) ~= "table" or not is_integer(response.status) then
      io_state.requests_failed = io_state.requests_failed + 1
      local msg = (not ok and response ~= nil) and tostring(response) or "no HTTP response received"
      return {
        ok = false,
        error_code = "transport_error",
        error = sanitize_text(msg, 160),
      }
    end
    io_state.requests_succeeded = io_state.requests_succeeded + 1
    local raw_body = type(response.body) == "string" and response.body or ""
    io_state.bytes_received = io_state.bytes_received + #raw_body
    return build_http_view(response, limits)
  end

  local function do_tls_certificate_chain(options)
    require_cap("tls.certificate_chain")
    if target.protocol ~= "tcp" or not is_integer(target.port) or target.port < 1 then
      error("tls.certificate_chain requires an explicit TCP endpoint")
    end
    local clean_opts = validate_tls_chain_options(options)
    if not consume_budget() then
      return budget_exceeded()
    end
    local ok, response
    if clean_opts then
      ok, response = pcall(sirius.call, "tls.certificate_chain", clean_opts)
    else
      ok, response = pcall(sirius.call, "tls.certificate_chain")
    end
    if not ok or type(response) ~= "table" then
      io_state.requests_failed = io_state.requests_failed + 1
      local msg = (not ok and response ~= nil) and tostring(response) or "no TLS certificate-chain observation received"
      local lower = msg:lower()
      local code = "tls_handshake_failed"
      if lower:find("unregistered", 1, true) or lower:find("not registered", 1, true)
        or lower:find("not allowed", 1, true) or lower:find("unknown capability", 1, true)
        or lower:find("not granted", 1, true) then
        code = "capability_unavailable"
      end
      return {
        ok = false,
        error_code = code,
        error = sanitize_text(msg, 160),
      }
    end
    io_state.requests_succeeded = io_state.requests_succeeded + 1
    return build_certificate_chain_view(response)
  end

  local target_copy = {
    host = target.host,
    confidence = target.confidence,
    ip = target.ip or "",
    port = target.port,
    protocol = target.protocol or "",
    service = target.service or "",
    product = target.product or "",
    version = target.version or "",
    state = target.state or "",
    tls = target.tls == true,
  }

  local limits_copy = {}
  for k, v in pairs(limits) do
    limits_copy[k] = v
  end
  limits_copy.max_requests = io_state.max_requests

  local ctx = {
    target = target_copy,
    args = args or {},
    mode = mode,
    limits = limits_copy,
    http_get = function(path, headers)
      return do_http("http.get", path, headers)
    end,
    http_get_selected_origin = function(path, analysis)
      local mode_arg = analysis == "password-form" and "selected-origin-password-form" or "selected-origin"
      return do_http("http.get", path, nil, mode_arg)
    end,
    http_get_mixed_active = function(path)
      return do_http("http.get", path, nil, "selected-origin-mixed-content")
    end,
    http_post_selected_json = function(path)
      if not cfg.read_only_json_query then error("a fixed read-only JSON query is required") end
      return do_http("http.post", path, nil, nil, cfg.read_only_json_query)
    end,
    http_head = function(path, headers)
      return do_http("http.head", path, headers)
    end,
    http_trace = function(path)
      return do_trace(path)
    end,
    tls_certificate_chain = function(options)
      return do_tls_certificate_chain(options)
    end,
    sanitize_text = function(raw, max_len)
      local cap = max_len or limits.max_string_bytes
      if cap > limits.max_string_bytes then
        cap = limits.max_string_bytes
      end
      return sanitize_text(raw, cap)
    end,
    header_tokens = header_tokens,
    io_stats = function()
      return {
        requests_attempted = io_state.requests_attempted,
        requests_succeeded = io_state.requests_succeeded,
        requests_failed = io_state.requests_failed,
        bytes_received = io_state.bytes_received,
        max_requests = io_state.max_requests,
      }
    end,
  }

  return ctx, io_state
end

local function normalize_output_value(value, limits, state, depth, path)
  if depth > limits.max_output_depth then
    error("output exceeds maximum nesting depth (" .. tostring(limits.max_output_depth) .. ") at " .. path)
  end
  state.nodes = state.nodes + 1
  if state.nodes > limits.max_output_nodes then
    error("output exceeds maximum node count (" .. tostring(limits.max_output_nodes) .. ")")
  end

  local kind = type(value)
  if kind == "nil" or kind == "boolean" then
    state.bytes = state.bytes + 8
    if state.bytes > limits.max_output_bytes then
      error("output exceeds maximum byte budget (" .. tostring(limits.max_output_bytes) .. ")")
    end
    return value
  end
  if kind == "number" then
    if not is_finite_number(value) then
      error("nonfinite number in output at " .. path)
    end
    state.bytes = state.bytes + 16
    if state.bytes > limits.max_output_bytes then
      error("output exceeds maximum byte budget (" .. tostring(limits.max_output_bytes) .. ")")
    end
    return value
  end
  if kind == "string" then
    local cleaned = sanitize_text(value, limits.max_string_bytes)
    state.bytes = state.bytes + #cleaned + 2
    if state.bytes > limits.max_output_bytes then
      error("output exceeds maximum byte budget (" .. tostring(limits.max_output_bytes) .. ")")
    end
    return cleaned
  end
  if kind ~= "table" then
    error("unsupported Lua value type '" .. kind .. "' in output at " .. path)
  end

  if state.visiting[value] then
    error("cyclic table in output at " .. path)
  end
  state.visiting[value] = true

  local str_keys = 0
  local int_keys = 0
  local max_int = 0
  for k, _ in pairs(value) do
    if type(k) == "string" then
      str_keys = str_keys + 1
    elseif is_integer(k) and k >= 1 then
      int_keys = int_keys + 1
      if k > max_int then
        max_int = k
      end
    else
      state.visiting[value] = nil
      error("output table keys must be strings or positive integers at " .. path)
    end
  end

  if str_keys > 0 and int_keys > 0 then
    state.visiting[value] = nil
    error("mixed object and array keys in output at " .. path)
  end

  local result = {}
  if int_keys > 0 then
    if max_int ~= int_keys then
      state.visiting[value] = nil
      error("sparse array in output at " .. path)
    end
    if int_keys > limits.max_list_items then
      state.visiting[value] = nil
      error("array exceeds maximum length (" .. tostring(limits.max_list_items) .. ") at " .. path)
    end
    for i = 1, int_keys do
      result[i] = normalize_output_value(value[i], limits, state, depth + 1, path .. "[" .. tostring(i) .. "]")
    end
  else
    if str_keys > limits.max_list_items then
      state.visiting[value] = nil
      error("object exceeds maximum field count (" .. tostring(limits.max_list_items) .. ") at " .. path)
    end
    for k, v in pairs(value) do
      local lowered = k:lower()
      if FORBIDDEN_OUTPUT_KEYS[lowered] then
        state.visiting[value] = nil
        error("forbidden output key '" .. k .. "': do not copy credentials, raw headers, or bodies into returned data")
      end
      local clean_key = sanitize_text(k, 64)
      if clean_key == "" then
        state.visiting[value] = nil
        error("empty output key at " .. path)
      end
      state.bytes = state.bytes + #clean_key + 4
      if state.bytes > limits.max_output_bytes then
        state.visiting[value] = nil
        error("output exceeds maximum byte budget (" .. tostring(limits.max_output_bytes) .. ")")
      end
      result[clean_key] = normalize_output_value(v, limits, state, depth + 1, path .. "." .. clean_key)
    end
  end

  state.visiting[value] = nil
  return result
end

local function sanitize_string_array(raw, max_items, max_str, field_name)
  if raw == nil then
    return nil
  end
  if type(raw) ~= "table" then
    error(field_name .. " must be an array of strings")
  end
  local count = 0
  for k, _ in pairs(raw) do
    if not is_integer(k) or k < 1 then
      error(field_name .. " must be a contiguous array")
    end
    count = count + 1
  end
  if count == 0 then
    return nil
  end
  if count > max_items then
    error(field_name .. " exceeds maximum " .. tostring(max_items) .. " entries")
  end
  local out = {}
  for i = 1, count do
    local item = raw[i]
    if type(item) ~= "string" then
      error(field_name .. " entries must be strings")
    end
    local cleaned = sanitize_text(item, max_str)
    if cleaned ~= "" then
      out[#out + 1] = cleaned
    end
  end
  if #out == 0 then
    return nil
  end
  return out
end

local function normalize_findings(raw_findings, verdict, limits, state)
  if raw_findings == nil then
    return {}
  end
  if type(raw_findings) ~= "table" then
    error("findings must be an array")
  end
  local count = 0
  for k, _ in pairs(raw_findings) do
    if not is_integer(k) or k < 1 then
      error("findings must be a contiguous array")
    end
    count = count + 1
  end
  if count > limits.max_findings then
    -- Fail the whole result rather than publish a partial set that could be
    -- read as complete.
    error("findings exceed maximum " .. tostring(limits.max_findings) .. " entries (" .. tostring(count) .. " returned); result incomplete")
  end
  if verdict == "not_vulnerable" and count > 0 then
    error("verdict 'not_vulnerable' conflicts with findings")
  end
  local out = {}
  local seen_ids = {}
  for i = 1, count do
    local item = raw_findings[i]
    if type(item) ~= "table" then
      error("finding " .. tostring(i) .. " must be a table")
    end
    for k, _ in pairs(item) do
      if k ~= "id" and k ~= "title" and k ~= "severity" and k ~= "evidence" and k ~= "references" and k ~= "metadata" then
        error("unknown finding field '" .. tostring(k) .. "'")
      end
    end
    local fid = non_empty_string(item.id)
    if not fid then
      error("finding id must be a nonempty string")
    end
    fid = sanitize_text(fid, 96)
    if seen_ids[fid] then
      error("duplicate finding id '" .. fid .. "'")
    end
    seen_ids[fid] = true

    local title = non_empty_string(item.title)
    if not title then
      error("finding title must be a nonempty string")
    end
    if type(item.severity) ~= "string" or not VALID_SEVERITIES[item.severity] then
      error("invalid finding severity: " .. tostring(item.severity))
    end

    local entry = {
      id = fid,
      title = sanitize_text(title, limits.max_string_bytes),
      severity = item.severity,
    }
    if item.evidence ~= nil then
      if type(item.evidence) ~= "string" then
        error("finding evidence must be a string")
      end
      entry.evidence = sanitize_text(item.evidence, limits.max_string_bytes)
    end
    if item.references ~= nil then
      local refs = sanitize_string_array(item.references, limits.max_references, limits.max_string_bytes, "finding.references")
      if refs then
        entry.references = refs
      end
    end
    if item.metadata ~= nil then
      if type(item.metadata) ~= "table" then
        error("finding metadata must be an object")
      end
      local norm_meta = normalize_output_value(item.metadata, limits, state, 1, "finding.metadata")
      if next(norm_meta) ~= nil then
        entry.metadata = norm_meta
      end
    end
    out[i] = entry
  end
  return out
end

local function build_supplied_identity(target, limits)
  local supplied = {
    protocol = type(target.protocol) == "string" and trim(target.protocol):lower() or "",
    port = is_integer(target.port) and target.port or 0,
    tls = target.tls == true,
  }
  if target.confidence and target.confidence > 0 then
    supplied.confidence = target.confidence
  end
  local service = non_empty_string(target.service)
  if service then
    supplied.service = sanitize_text(service, 64)
  end
  local product = non_empty_string(target.product)
  if product then
    supplied.product = sanitize_text(product, 96)
  end
  local version = non_empty_string(target.version)
  if version then
    supplied.version = sanitize_text(version, 64)
  end
  local st = non_empty_string(target.state)
  if st then
    supplied.state = sanitize_text(st, 32)
  end
  return supplied
end

local function build_action_output(cfg, target, mode, raw_result, io_state)
  local limits = cfg.limits
  if type(raw_result) ~= "table" then
    error("observe hook must return a table")
  end
  for k, _ in pairs(raw_result) do
    if k ~= "identity" and k ~= "assessment" and k ~= "reason" and k ~= "findings" then
      error("unknown observe result field: " .. tostring(k))
    end
  end

  local raw_identity = raw_result.identity or {}
  if type(raw_identity) ~= "table" then
    error("observe result.identity must be a table")
  end
  for k, _ in pairs(raw_identity) do
    if k ~= "service" and k ~= "product" and k ~= "version" and k ~= "confidence" and k ~= "signals" and k ~= "basis" then
      error("unknown observe result.identity field: " .. tostring(k))
    end
  end

  local id_conf = raw_identity.confidence or "none"
  if type(id_conf) ~= "string" or not VALID_CONFIDENCE[id_conf] then
    error("invalid identity.confidence: " .. tostring(id_conf))
  end

  local observed_identity = {
    confidence = id_conf,
  }
  if raw_identity.service ~= nil then
    if type(raw_identity.service) ~= "string" then
      error("identity.service must be a string")
    end
    local s = non_empty_string(raw_identity.service)
    if s then
      observed_identity.service = sanitize_text(s, 64)
    end
  end
  if raw_identity.product ~= nil then
    if type(raw_identity.product) ~= "string" then
      error("identity.product must be a string")
    end
    local p = non_empty_string(raw_identity.product)
    if p then
      observed_identity.product = sanitize_text(p, 96)
    end
  end
  if raw_identity.version ~= nil then
    if type(raw_identity.version) ~= "string" then
      error("identity.version must be a string")
    end
    local v = non_empty_string(raw_identity.version)
    if v then
      observed_identity.version = sanitize_text(v, 64)
    end
  end
  if raw_identity.basis ~= nil then
    if type(raw_identity.basis) ~= "string" then
      error("identity.basis must be a string")
    end
    local b = non_empty_string(raw_identity.basis)
    if b then
      observed_identity.basis = sanitize_text(b, limits.max_string_bytes)
    end
  end
  local signals = sanitize_string_array(raw_identity.signals, limits.max_signals, limits.max_string_bytes, "identity.signals")
  if signals then
    observed_identity.signals = signals
  end

  local raw_assessment = raw_result.assessment or {}
  if type(raw_assessment) ~= "table" then
    error("observe result.assessment must be a table")
  end
  for k, _ in pairs(raw_assessment) do
    if k ~= "verdict" and k ~= "outcome" and k ~= "confidence" and k ~= "summary" and k ~= "observations" then
      error("unknown observe result.assessment field: " .. tostring(k))
    end
  end

  local verdict = raw_assessment.verdict or "unknown"
  if type(verdict) ~= "string" or not VALID_VERDICTS[verdict] then
    error("invalid assessment.verdict: " .. tostring(verdict))
  end

  local outcome = raw_assessment.outcome
  if outcome == nil then
    outcome = (verdict == "unknown") and "inconclusive" or "observed"
  end
  if type(outcome) ~= "string" or not VALID_OUTCOMES[outcome] then
    error("invalid assessment.outcome: " .. tostring(outcome))
  end

  local assess_conf = raw_assessment.confidence or "none"
  if type(assess_conf) ~= "string" or not VALID_CONFIDENCE[assess_conf] then
    error("invalid assessment.confidence: " .. tostring(assess_conf))
  end

  local summary = raw_assessment.summary
  if summary ~= nil and type(summary) ~= "string" then
    error("assessment.summary must be a string")
  end
  summary = sanitize_text(non_empty_string(summary) or "Observation completed.", limits.max_string_bytes)

  local walk_state = { nodes = 0, bytes = 0, visiting = {} }
  local observations = nil
  if raw_assessment.observations ~= nil then
    if type(raw_assessment.observations) ~= "table" then
      error("assessment.observations must be a table")
    end
    local normalized = normalize_output_value(raw_assessment.observations, limits, walk_state, 1, "assessment.observations")
    if next(normalized) ~= nil then
      observations = normalized
    end
  end

  local findings = normalize_findings(raw_result.findings, verdict, limits, walk_state)

  local raw_reason = raw_result.reason
  if raw_reason ~= nil and type(raw_reason) ~= "table" then
    error("observe result.reason must be a table")
  end
  if raw_reason then
    for k, _ in pairs(raw_reason) do
      if k ~= "code" and k ~= "detail" then
        error("unknown observe result.reason field: " .. tostring(k))
      end
    end
  end

  local reason
  if verdict == "unknown" then
    local default_code = outcome == "observed" and "observation_only" or "insufficient_evidence"
    local code = (raw_reason and non_empty_string(raw_reason.code)) or default_code
    local detail = (raw_reason and non_empty_string(raw_reason.detail)) or "No vulnerability verdict was established."
    reason = {
      status = "unknown",
      code = sanitize_text(code, 64),
      detail = sanitize_text(detail, limits.max_string_bytes),
    }
  else
    local code = (raw_reason and non_empty_string(raw_reason.code)) or "assessed"
    local detail = (raw_reason and non_empty_string(raw_reason.detail)) or "Explicit verdict established from bounded observation."
    reason = {
      status = "none",
      code = sanitize_text(code, 64),
      detail = sanitize_text(detail, limits.max_string_bytes),
    }
  end

  local assessment = {
    verdict = verdict,
    outcome = outcome,
    confidence = assess_conf,
    summary = summary,
  }
  if observations then
    assessment.observations = observations
  end

  local data = {
    schema_version = 1,
    module = {
      id = cfg.id,
      name = cfg.name,
      transport = cfg.transport,
      dispatch_mode = mode,
    },
    identity = {
      supplied = build_supplied_identity(target, limits),
      observed = observed_identity,
    },
    assessment = assessment,
    reason = reason,
    io = {
      requests_attempted = io_state.requests_attempted,
      requests_succeeded = io_state.requests_succeeded,
      requests_failed = io_state.requests_failed,
      bytes_received = io_state.bytes_received,
      max_requests = io_state.max_requests,
    },
  }

  local output = {
    verdict = verdict,
    data = data,
  }
  if #findings > 0 then
    output.findings = findings
  end
  return output
end

local function build_skipped_action_output(cfg, target, decision, args)
  local limits = cfg.limits
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      module = {
        id = cfg.id,
        name = cfg.name,
        transport = cfg.transport,
        dispatch_mode = decision.mode,
      },
      identity = {
        supplied = build_supplied_identity(type(target) == "table" and target or {}, limits),
        observed = {
          confidence = "none",
        },
      },
      assessment = {
        verdict = "unknown",
        outcome = "skipped",
        confidence = "none",
        summary = "Observation skipped before any network request.",
      },
      reason = {
        status = "skipped",
        code = sanitize_text(decision.code, 64),
        detail = sanitize_text(decision.detail, limits.max_string_bytes),
      },
      io = {
        requests_attempted = 0,
        requests_succeeded = 0,
        requests_failed = 0,
        bytes_received = 0,
        max_requests = effective_request_budget(cfg, args),
      },
    },
  }
end

function ObservationCore.compose(spec)
  local cfg = validate_spec(spec)
  local admitted_mode
  return {
    api_version = 1,
    rule = function(target, args)
      local decision = evaluate_dispatch(cfg, target, args)
      if not decision.allow then
        log("dispatch_skip module=" .. cfg.id .. " mode=" .. decision.mode .. " code=" .. decision.code .. " detail=" .. sanitize_text(decision.detail, 160))
        return false
      end
      admitted_mode = decision.mode
      return true
    end,
    action = function(target, args)
      local mode = admitted_mode
      admitted_mode = nil
      if not mode then
        local decision = evaluate_dispatch(cfg, target, args)
        if not decision.allow then return build_skipped_action_output(cfg, target, decision, args) end
        mode = decision.mode
      end
      local ctx, io_state = make_context(cfg, target, args, mode)
      local raw_result = cfg.observe(ctx)
      return build_action_output(cfg, target, mode, raw_result, io_state)
    end,
  }
end
-- === END SCRIBE OBSERVATION CORE ===

-- === BEGIN MODULE HOOK SPEC ===
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Evaluates certificate-chain catalog conditions locally from ONE ordinary
-- live TLS handshake to the selected TCP endpoint via tls.certificate_chain.
-- Zero inventory input or fallback: args accept only dispatch and explicit
-- policy/trust configuration; missing wire, clock, name, trust, revocation, or
-- policy evidence yields unknown rather than a finding.

local ALLOWED_VANTAGES = {
  external = true,
  internal = true,
  scanner = true,
}

local ALLOWED_TRUST_MODES = {
  system = true,
  custom = true,
  none = true,
}

local WEAK_HASHES = {
  md2 = true,
  md4 = true,
  md5 = true,
  sha1 = true,
}

local ALLOWED_ARGS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  policy_id = true,
  vantage_class = true,
  sni = true,
  expected_name = true,
  trust_store_id = true,
  trust_store_mode = true,
  trust_anchors_pem = true,
  renewal_window_days = true,
  forbid_ca_leaf = true,
  max_validity_days = true,
  validity_rule_revision = true,
  require_ordered_chain = true,
  forbid_extra_certificates = true,
  require_dns_san = true,
  -- Community scalar profile args (bounded typed policy references/fingerprints)
  blocked_leaf_spki_sha256 = true,
  blocked_leaf_spki_revision = true,
  distrusted_anchor_sha256 = true,
  distrusted_anchor_revision = true,
  distrusted_anchor_effective_after_unix = true,
  known_shared_key_record_id = true,
  -- CLI/SDK-only multi-entry list args (mutually exclusive with scalar equivalents)
  distrusted_anchors = true,
  distrusted_anchors_revision = true,
  distrusted_spki_sha256 = true,
  distrusted_spki_revision = true,
}

local function is_valid_identifier(v)
  return type(v) == "string" and #v >= 1 and #v <= 253 and v:match("^[A-Za-z0-9][A-Za-z0-9%._%-]*$") ~= nil
end

local function is_valid_host_arg(v)
  if type(v) ~= "string" or #v < 1 or #v > 253 then return false end
  if v:find("[%c%s/%?#@\\%[%]%%]") then return false end
  return true
end

local function is_hex64_digest(v)
  return type(v) == "string" and #v == 64 and v:match("^[0-9a-f]+$") ~= nil
end

local function is_contiguous_array(t, max_len)
  if type(t) ~= "table" then return false, 0 end
  local count = 0
  for k in pairs(t) do
    if math.type(k) ~= "integer" or k < 1 then return false, 0 end
    count = count + 1
  end
  if count == 0 or count > max_len then return false, 0 end
  for i = 1, count do
    if t[i] == nil then return false, 0 end
  end
  return true, count
end

local function validate_digest_list(list, field_name)
  local ok, count = is_contiguous_array(list, 64)
  if not ok then return false, field_name .. " must be a nonempty array of up to 64 lowercase SHA-256 digests" end
  for i = 1, count do
    if not is_hex64_digest(list[i]) then
      return false, field_name .. " entries must be 64-character lowercase hex SHA-256 digests"
    end
  end
  return true
end

local function validate_distrusted_anchors(list)
  local ok, count = is_contiguous_array(list, 32)
  if not ok then return false, "distrusted_anchors must be a nonempty array of up to 32 rules" end
  for i = 1, count do
    local entry = list[i]
    if type(entry) ~= "table" then return false, "distrusted_anchors entry must be an object" end
    local has_digest = false
    for k, v in pairs(entry) do
      if k == "sha256" or k == "spki_sha256" then
        if not is_hex64_digest(v) then
          return false, "distrusted_anchors." .. k .. " must be a 64-character lowercase hex SHA-256 digest"
        end
        has_digest = true
      elseif k == "effective_after_unix" then
        if math.type(v) ~= "integer" or v < 0 or v > 253402300799 then
          return false, "distrusted_anchors.effective_after_unix must be a valid Unix timestamp integer"
        end
      elseif k == "rule_id" or k == "list_revision" then
        if not is_valid_identifier(v) then
          return false, "distrusted_anchors." .. k .. " must be a valid identifier"
        end
      else
        return false, "unsupported field in distrusted_anchors rule"
      end
    end
    if not has_digest then
      return false, "distrusted_anchors entry requires sha256 or spki_sha256"
    end
  end
  return true
end

local function validate_args(args)
  for k in pairs(args) do
    if not ALLOWED_ARGS[k] then
      return false, "unsupported argument '" .. tostring(k) .. "' (only policy and trust configuration is accepted)"
    end
  end
  if args.policy_id ~= nil and not is_valid_identifier(args.policy_id) then
    return false, "policy_id must be a valid identifier"
  end
  if args.vantage_class ~= nil and not ALLOWED_VANTAGES[args.vantage_class] then
    return false, "vantage_class must be 'external', 'internal', or 'scanner'"
  end
  if args.sni ~= nil and not is_valid_host_arg(args.sni) then
    return false, "sni must be a valid DNS hostname"
  end
  if args.expected_name ~= nil and not is_valid_host_arg(args.expected_name) then
    return false, "expected_name must be a valid DNS hostname or IP"
  end
  if args.trust_store_id ~= nil and not is_valid_identifier(args.trust_store_id) then
    return false, "trust_store_id must be a valid identifier"
  end
  if args.trust_store_mode ~= nil and not ALLOWED_TRUST_MODES[args.trust_store_mode] then
    return false, "trust_store_mode must be 'system', 'custom', or 'none'"
  end
  if args.trust_anchors_pem ~= nil then
    if type(args.trust_anchors_pem) ~= "string" or #args.trust_anchors_pem < 1 or #args.trust_anchors_pem > 65536 then
      return false, "trust_anchors_pem must be a nonempty PEM string up to 65536 bytes"
    end
    if args.trust_store_mode ~= nil and args.trust_store_mode ~= "custom" then
      return false, "trust_anchors_pem requires trust_store_mode 'custom'"
    end
  elseif args.trust_store_mode == "custom" then
    return false, "trust_store_mode 'custom' requires trust_anchors_pem"
  end
  if args.renewal_window_days ~= nil then
    if math.type(args.renewal_window_days) ~= "integer" or args.renewal_window_days < 1 or args.renewal_window_days > 3650 then
      return false, "renewal_window_days must be an integer in 1..3650"
    end
  end
  if args.forbid_ca_leaf ~= nil and type(args.forbid_ca_leaf) ~= "boolean" then
    return false, "forbid_ca_leaf must be a boolean"
  end
  if args.max_validity_days ~= nil then
    if math.type(args.max_validity_days) ~= "integer" or args.max_validity_days < 1 or args.max_validity_days > 36500 then
      return false, "max_validity_days must be an integer in 1..36500"
    end
  end
  if args.validity_rule_revision ~= nil and not is_valid_identifier(args.validity_rule_revision) then
    return false, "validity_rule_revision must be a valid identifier"
  end
  if args.require_ordered_chain ~= nil and type(args.require_ordered_chain) ~= "boolean" then
    return false, "require_ordered_chain must be a boolean"
  end
  if args.forbid_extra_certificates ~= nil and type(args.forbid_extra_certificates) ~= "boolean" then
    return false, "forbid_extra_certificates must be a boolean"
  end
  if args.require_dns_san ~= nil and type(args.require_dns_san) ~= "boolean" then
    return false, "require_dns_san must be a boolean"
  end
  if args.blocked_leaf_spki_sha256 ~= nil and not is_hex64_digest(args.blocked_leaf_spki_sha256) then
    return false, "blocked_leaf_spki_sha256 must be a 64-character lowercase hex SHA-256 digest"
  end
  if args.blocked_leaf_spki_revision ~= nil and not is_valid_identifier(args.blocked_leaf_spki_revision) then
    return false, "blocked_leaf_spki_revision must be a valid identifier"
  end
  if args.distrusted_anchor_sha256 ~= nil and not is_hex64_digest(args.distrusted_anchor_sha256) then
    return false, "distrusted_anchor_sha256 must be a 64-character lowercase hex SHA-256 digest"
  end
  if args.distrusted_anchor_revision ~= nil and not is_valid_identifier(args.distrusted_anchor_revision) then
    return false, "distrusted_anchor_revision must be a valid identifier"
  end
  if args.distrusted_anchor_effective_after_unix ~= nil then
    if math.type(args.distrusted_anchor_effective_after_unix) ~= "integer"
      or args.distrusted_anchor_effective_after_unix < 0
      or args.distrusted_anchor_effective_after_unix > 253402300799 then
      return false, "distrusted_anchor_effective_after_unix must be a valid Unix timestamp integer"
    end
  end
  if args.known_shared_key_record_id ~= nil and not is_valid_identifier(args.known_shared_key_record_id) then
    return false, "known_shared_key_record_id must be a valid identifier"
  end
  if args.distrusted_anchors ~= nil then
    local ok, err = validate_distrusted_anchors(args.distrusted_anchors)
    if not ok then return false, err end
  end
  if args.distrusted_anchors_revision ~= nil and not is_valid_identifier(args.distrusted_anchors_revision) then
    return false, "distrusted_anchors_revision must be a valid identifier"
  end
  if args.distrusted_spki_sha256 ~= nil then
    local ok, err = validate_digest_list(args.distrusted_spki_sha256, "distrusted_spki_sha256")
    if not ok then return false, err end
  end
  if args.distrusted_spki_revision ~= nil and not is_valid_identifier(args.distrusted_spki_revision) then
    return false, "distrusted_spki_revision must be a valid identifier"
  end
  -- Reject conflicting scalar and list policy inputs to prevent cross-attribution.
  if (args.distrusted_anchor_sha256 ~= nil or args.distrusted_anchor_revision ~= nil or args.distrusted_anchor_effective_after_unix ~= nil)
    and (args.distrusted_anchors ~= nil or args.distrusted_anchors_revision ~= nil) then
    return false, "cannot combine scalar distrusted_anchor_* args with distrusted_anchors list"
  end
  if (args.blocked_leaf_spki_sha256 ~= nil or args.blocked_leaf_spki_revision ~= nil)
    and (args.distrusted_spki_sha256 ~= nil or args.distrusted_spki_revision ~= nil) then
    return false, "cannot combine scalar blocked_leaf_spki_* args with distrusted_spki_* list"
  end
  return true
end

local function build_base_meta(view, leaf, chain_pos, evidence_class, policy_id, vantage_class)
  local meta = {
    schema_version = 1,
    evidence_class = evidence_class,
    chain_position = chain_pos,
    observed_at_unix = view.observed_at_unix,
    sni = view.sni,
    trust_store_id = view.trust.store_id,
    leaf = {
      issuer_dn = leaf.issuer_dn,
      sha256 = leaf.sha256,
      not_before_unix = leaf.not_before_unix,
      not_after_unix = leaf.not_after_unix,
    },
  }
  if evidence_class == "observed" then
    meta.observation_complete = view.complete
  elseif evidence_class == "prerequisite" then
    meta.prerequisite_met = true
    meta.impact_demonstrated = false
  elseif evidence_class == "policy" then
    meta.policy_id = policy_id
    meta.vantage_class = vantage_class
    meta.policy_match = true
  end
  return meta
end

local function observe(ctx)
  local args = ctx.args
  local cap_opts = {}
  local has_opts = false
  for _, key in ipairs({ "sni", "expected_name", "trust_store_id", "trust_store_mode", "trust_anchors_pem", "known_shared_key_record_id" }) do
    if args[key] ~= nil then
      cap_opts[key] = args[key]
      has_opts = true
    end
  end

  local view = ctx.tls_certificate_chain(has_opts and cap_opts or nil)
  if not view.ok then
    local code = view.error_code or "tls_handshake_failed"
    local detail = code == "capability_unavailable"
      and "Host runtime does not expose the tls.certificate_chain capability."
      or "Live TLS handshake failed before a peer certificate chain could be observed."
    return {
      identity = { confidence = "none", basis = "No live TLS certificate chain observed." },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = detail,
        observations = {
          observation_complete = false,
          error_code = code,
        },
      },
      reason = { code = code, detail = view.error or detail },
    }
  end

  local leaf = view.leaf()
  if not view.complete or not leaf or not view.observed_at_unix then
    return {
      identity = { service = "tls", confidence = "low", basis = "Incomplete TLS certificate-chain observation." },
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Peer certificate chain or observation clock was incomplete or truncated.",
        observations = {
          observation_complete = false,
          chain_length = view.chain_length,
          chain_truncated = view.chain_truncated,
        },
      },
      reason = { code = "incomplete_chain", detail = "Incomplete or truncated presented certificate chain yields unknown." },
    }
  end

  local now = view.observed_at_unix
  local policy_id = args.policy_id
  local vantage_class = args.vantage_class
  local has_policy_scope = policy_id ~= nil and vantage_class ~= nil
  local cert_count = view.certificate_count()

  local findings = {}
  local unknown_conditions = {}

  local function add_finding(id, title, severity, evidence, refs, meta)
    findings[#findings + 1] = {
      id = id,
      title = title,
      severity = severity,
      evidence = evidence,
      references = refs,
      metadata = meta,
    }
  end

  local function mark_unknown(name)
    unknown_conditions[#unknown_conditions + 1] = name
  end

  -- 1. SCRIBE-CERTIFICATE-CHAIN-EXPIRED
  if now > leaf.not_after_unix then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.expired = true
    add_finding(
      "expired",
      "Expired TLS leaf certificate",
      "medium",
      "The live observation clock exceeds the presented leaf certificate notAfter timestamp.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 2. SCRIBE-CERTIFICATE-CHAIN-NOT-YET-VALID
  if now < leaf.not_before_unix then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.not_yet_valid = true
    add_finding(
      "not-yet-valid",
      "TLS leaf certificate validity has not started",
      "medium",
      "The live observation clock precedes the presented leaf certificate notBefore timestamp.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 3. SCRIBE-CERTIFICATE-CHAIN-UNTRUSTED & 4. SCRIBE-CERTIFICATE-CHAIN-SELF-SIGNED
  if not view.trust.store_available or not view.trust.evaluated then
    mark_unknown("untrusted")
    mark_unknown("self-signed")
  else
    if not view.trust.path_trusted then
      local meta = build_base_meta(view, leaf, 0, "observed")
      meta.untrusted = true
      if view.trust.untrusted_reason ~= "" then
        meta.untrusted_reason = view.trust.untrusted_reason
      end
      add_finding(
        "untrusted",
        "Server certificate path fails the scanner trust policy",
        "medium",
        "Local path validation failed against trust store '" .. view.trust.store_id .. "'.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    end
    if leaf.self_signed and not leaf.is_trust_anchor and not view.trust.path_trusted then
      local meta = build_base_meta(view, leaf, 0, "observed")
      meta.self_signed = true
      add_finding(
        "self-signed",
        "Untrusted self-signed TLS leaf",
        "medium",
        "The presented leaf is self-issued, verifies its own signature, and is outside the applicable trust anchors.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    end
  end

  -- 5. SCRIBE-CERTIFICATE-CHAIN-NAME-MISMATCH
  if not view.name_check.evaluated then
    mark_unknown("name-mismatch")
  elseif not view.name_check.matched then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.name_mismatch = true
    meta.expected_name = view.expected_name
    meta.expected_name_type = view.expected_name_type
    if view.name_check.error ~= "" then
      meta.mismatch_reason = view.name_check.error
    end
    add_finding(
      "name-mismatch",
      "Certificate identity does not match the intended service name",
      "medium",
      "RFC 9525 SAN validation failed for the intended service name.",
      { "https://www.rfc-editor.org/rfc/rfc9525.html" },
      meta
    )
  end

  -- 6. SCRIBE-CERTIFICATE-CHAIN-SMALL-RSA
  for i = 1, cert_count do
    local cert = view.certificate(i)
    if cert and cert.key_algorithm == "RSA" and cert.key_bits > 0 and cert.key_bits < 2048 then
      local meta = build_base_meta(view, leaf, cert.chain_position, "observed")
      meta.rsa_bits = cert.key_bits
      add_finding(
        "small-rsa",
        "Presented certificate has an RSA key shorter than 2048 bits",
        "medium",
        "Presented certificate at chain position " .. tostring(cert.chain_position) .. " has a " .. tostring(cert.key_bits) .. "-bit RSA key.",
        { "https://www.rfc-editor.org/rfc/rfc9325.html" },
        meta
      )
      break
    end
  end

  -- 7. SCRIBE-CERTIFICATE-CHAIN-WEAK-SIGNATURE (non-anchor members only)
  for i = 1, cert_count do
    local cert = view.certificate(i)
    if cert then
      local is_anchor = cert.is_trust_anchor or (cert.chain_position > 0 and cert.self_signed)
      if not is_anchor and WEAK_HASHES[cert.weak_signature_hash] then
        local meta = build_base_meta(view, leaf, cert.chain_position, "observed")
        meta.weak_signature_hash = cert.weak_signature_hash
        meta.signature_algorithm = cert.signature_algorithm
        add_finding(
          "weak-signature",
          "Presented certificate uses a weak signature hash",
          "medium",
          "Non-anchor certificate at chain position " .. tostring(cert.chain_position) .. " uses " .. cert.signature_algorithm .. ".",
          { "https://www.rfc-editor.org/rfc/rfc5280.html" },
          meta
        )
        break
      end
    end
  end

  -- 8. SCRIBE-CERTIFICATE-CHAIN-SOON (policy)
  if not has_policy_scope or args.renewal_window_days == nil then
    mark_unknown("soon")
  else
    local remaining = leaf.not_after_unix - now
    if now >= leaf.not_before_unix and now <= leaf.not_after_unix and remaining <= args.renewal_window_days * 86400 then
      local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
      meta.renewal_window_days = args.renewal_window_days
      meta.seconds_remaining = remaining
      add_finding(
        "soon",
        "Certificate expires inside the renewal window",
        "low",
        "Leaf certificate expires within the configured " .. tostring(args.renewal_window_days) .. "-day renewal window.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    end
  end

  -- 9. SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR
  -- Require verified path(s) (withholding affirmative when an alternate valid
  -- non-distrusted path exists) or an unambiguously established cryptographic
  -- presented issuer path. Unrelated extra CAs appended to the chain never match.
  -- Each rule preserves its own revision and effective_after_unix timestamp.
  local anchor_rules = {}
  if args.distrusted_anchor_sha256 ~= nil and args.distrusted_anchor_revision ~= nil then
    anchor_rules[#anchor_rules + 1] = {
      sha256 = args.distrusted_anchor_sha256,
      spki_sha256 = args.distrusted_anchor_sha256,
      effective_after_unix = args.distrusted_anchor_effective_after_unix,
      list_revision = args.distrusted_anchor_revision,
    }
  elseif args.distrusted_anchors ~= nil then
    for _, rule in ipairs(args.distrusted_anchors) do
      local rev = rule.list_revision or args.distrusted_anchors_revision
      if rev ~= nil then
        anchor_rules[#anchor_rules + 1] = {
          sha256 = rule.sha256,
          spki_sha256 = rule.spki_sha256,
          effective_after_unix = rule.effective_after_unix,
          rule_id = rule.rule_id,
          list_revision = rev,
        }
      end
    end
  end

  local distrusted_anchor_status = "unconfigured"
  local function match_issuer_list(issuers)
    for _, rule in ipairs(anchor_rules) do
      local applicable = rule.effective_after_unix == nil or now >= rule.effective_after_unix
      if applicable then
        for _, member in ipairs(issuers) do
          if rule.sha256 ~= nil and member.sha256 == rule.sha256 then
            return { pos = member.chain_position, digest = rule.sha256, rule = rule }
          end
          if rule.spki_sha256 ~= nil and member.spki_sha256 == rule.spki_sha256 then
            return { pos = member.chain_position, digest = rule.spki_sha256, rule = rule }
          end
        end
      end
    end
    return nil
  end

  if #anchor_rules == 0 then
    mark_unknown("distrusted-anchor")
  elseif view.trust.path_trusted and #view.trust.verified_paths > 0 then
    -- Check EVERY verified path; if any alternate verified path avoids distrusted CAs,
    -- withhold affirmative attribution.
    local first_hit = nil
    local all_paths_distrusted = true
    local any_path_distrusted = false
    for _, vpath in ipairs(view.trust.verified_paths) do
      local hit = match_issuer_list(vpath.issuers)
      if hit then
        any_path_distrusted = true
        if not first_hit then first_hit = hit end
      else
        all_paths_distrusted = false
      end
    end
    if all_paths_distrusted and first_hit then
      distrusted_anchor_status = "matched"
      local meta = build_base_meta(view, leaf, first_hit.pos, "observed")
      meta.list_revision = first_hit.rule.list_revision
      meta.matched_digest = first_hit.digest
      meta.path_basis = "verified_path"
      if first_hit.rule.effective_after_unix ~= nil then
        meta.effective_after_unix = first_hit.rule.effective_after_unix
      end
      if first_hit.rule.rule_id ~= nil then
        meta.rule_id = first_hit.rule.rule_id
      end
      add_finding(
        "distrusted-anchor",
        "Certificate path terminates at an explicitly distrusted CA",
        "high",
        "Verified certification path terminates at or chains through an explicitly distrusted CA.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    elseif any_path_distrusted then
      distrusted_anchor_status = "alternate_valid_path"
      mark_unknown("distrusted-anchor")
    else
      distrusted_anchor_status = "not_matched"
    end
  elseif view.trust.presented_path_ambiguous then
    distrusted_anchor_status = "path_ambiguous"
    mark_unknown("distrusted-anchor")
  elseif #view.trust.presented_issuer_path == 0 then
    distrusted_anchor_status = "issuer_unestablished"
    mark_unknown("distrusted-anchor")
  else
    local hit = match_issuer_list(view.trust.presented_issuer_path)
    if hit then
      distrusted_anchor_status = "matched"
      local meta = build_base_meta(view, leaf, hit.pos, "observed")
      meta.list_revision = hit.rule.list_revision
      meta.matched_digest = hit.digest
      meta.path_basis = "presented_issuer_path"
      if hit.rule.effective_after_unix ~= nil then
        meta.effective_after_unix = hit.rule.effective_after_unix
      end
      if hit.rule.rule_id ~= nil then
        meta.rule_id = hit.rule.rule_id
      end
      add_finding(
        "distrusted-anchor",
        "Certificate path terminates at an explicitly distrusted CA",
        "high",
        "Cryptographically established presented issuer path matches an applicable dated distrust rule.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
    else
      distrusted_anchor_status = "not_matched"
    end
  end

  -- 10. SCRIBE-CERTIFICATE-CHAIN-CONSTRAINTS
  if view.constraints.violated then
    local pos = view.constraints.first_position >= 0 and view.constraints.first_position or 0
    local meta = build_base_meta(view, leaf, pos, "observed")
    if #view.constraints.reasons > 0 then
      meta.constraint_reasons = view.constraints.reasons
    end
    add_finding(
      "constraints",
      "Certificate chain violates basic constraints or key usage",
      "medium",
      "An applicable RFC 5280 basicConstraints, keyUsage, or path constraint failed on the presented chain.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 11. SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY (evidence-limited without curated host records)
  -- Evaluated strictly by the host tlscap library against host-owned trusted
  -- SharedKeyRecord entries and ONLY for the presented leaf (chain_position = 0).
  -- Callers cannot invent provenance labels or inject untrusted digests.
  local ksk = view.known_shared_key
  if not ksk.evaluated then
    mark_unknown("known-shared-key")
  elseif ksk.matched then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.record_id = ksk.record_id
    meta.provenance_source = ksk.provenance_source
    meta.list_revision = ksk.list_revision
    meta.matched_digest = ksk.matched_digest
    meta.match_target = ksk.match_target
    add_finding(
      "known-shared-key",
      "Vendor default TLS certificate has a publicly documented shared key",
      "high",
      "Presented leaf matched host-trusted vendor compromised-key record '" .. ksk.record_id .. "' (" .. ksk.provenance_source .. ").",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 13. SCRIBE-CERTIFICATE-CHAIN-EMBEDDED-NUL
  for i = 1, cert_count do
    local cert = view.certificate(i)
    if cert and cert.embedded_nul_in_cn then
      local meta = build_base_meta(view, leaf, cert.chain_position, "observed")
      meta.embedded_nul = true
      add_finding(
        "embedded-nul",
        "Certificate common name contains an embedded NUL",
        "high",
        "Length-aware ASN.1 parser detected U+0000 in a certificate common name.",
        { "https://www.rfc-editor.org/rfc/rfc5280.html" },
        meta
      )
      break
    end
  end

  -- 14. SCRIBE-CERTIFICATE-CHAIN-REVOKED (local verified fresh OCSP staple only)
  if not view.ocsp.staple_present or not view.ocsp.staple_verified or not view.ocsp.staple_fresh then
    mark_unknown("revoked")
  elseif view.ocsp.staple_status == "revoked" then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.revocation_source = "ocsp_staple"
    if view.ocsp.revocation_time_unix > 0 then
      meta.revocation_time_unix = view.ocsp.revocation_time_unix
    end
    add_finding(
      "revoked",
      "Fresh signed revocation evidence identifies a presented certificate as revoked",
      "high",
      "Verified fresh stapled OCSP response reports the presented leaf certificate as revoked.",
      { "https://www.rfc-editor.org/rfc/rfc6960.html" },
      meta
    )
  elseif view.ocsp.staple_status ~= "good" then
    mark_unknown("revoked")
  end

  -- 15. SCRIBE-CERTIFICATE-CHAIN-WRONG-EKU
  if leaf.has_eku and not leaf.eku_allows_server_auth then
    local meta = build_base_meta(view, leaf, 0, "observed")
    meta.eku_allows_server_auth = false
    add_finding(
      "wrong-eku",
      "Presented server certificate excludes server authentication",
      "medium",
      "Leaf Extended Key Usage extension omits id-kp-serverAuth and anyExtendedKeyUsage.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 16. SCRIBE-CERTIFICATE-CHAIN-CA-LEAF (policy)
  if not has_policy_scope or args.forbid_ca_leaf ~= true then
    mark_unknown("ca-leaf")
  elseif leaf.is_ca then
    local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
    meta.leaf_is_ca = true
    add_finding(
      "ca-leaf",
      "CA certificate deployed as a TLS server leaf against issuance policy",
      "medium",
      "The presented leaf certificate has basicConstraints CA=TRUE against deployment policy.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 17. SCRIBE-CERTIFICATE-CHAIN-VALIDITY-DURATION (policy)
  if not has_policy_scope or args.max_validity_days == nil or args.validity_rule_revision == nil then
    mark_unknown("validity-duration")
  else
    local span = leaf.not_after_unix - leaf.not_before_unix
    if span > args.max_validity_days * 86400 then
      local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
      meta.max_validity_days = args.max_validity_days
      meta.validity_seconds = span
      meta.rule_revision = args.validity_rule_revision
      add_finding(
        "validity-duration",
        "Public TLS certificate exceeds the applicable issuance lifetime limit",
        "low",
        "Leaf validity interval exceeds the configured " .. tostring(args.max_validity_days) .. "-day policy limit.",
        { "https://cabforum.org/working-groups/server/baseline-requirements/requirements/" },
        meta
      )
    end
  end

  -- 18. SCRIBE-CERTIFICATE-CHAIN-MUST-STAPLE
  if view.ocsp.must_staple_required then
    local status = view.ocsp.staple_status
    if not view.ocsp.staple_present then
      local meta = build_base_meta(view, leaf, 0, "observed")
      meta.staple_present = false
      meta.staple_status = status
      add_finding(
        "must-staple",
        "TLS leaf requires stapling but the expected fresh staple is missing",
        "medium",
        "Leaf TLS Feature extension requires status_request but the server sent no OCSP staple.",
        { "https://www.rfc-editor.org/rfc/rfc7633.html" },
        meta
      )
    elseif status == "issuer_unavailable" then
      mark_unknown("must-staple")
    elseif not (view.ocsp.staple_verified and view.ocsp.staple_fresh and (status == "good" or status == "revoked")) then
      local meta = build_base_meta(view, leaf, 0, "observed")
      meta.staple_present = true
      meta.staple_status = status
      add_finding(
        "must-staple",
        "TLS leaf requires stapling but the expected fresh staple is missing",
        "medium",
        "Leaf TLS Feature extension requires status_request but the received OCSP staple was " .. status .. ".",
        { "https://www.rfc-editor.org/rfc/rfc7633.html" },
        meta
      )
    end
  end

  -- 19. SCRIBE-CERTIFICATE-CHAIN-CHAIN-ORDER (policy)
  if not has_policy_scope or args.require_ordered_chain ~= true then
    mark_unknown("chain-order")
  elseif view.chain_length >= 2 and not view.chain_order.ordered then
    local pos = view.chain_order.first_bad_position >= 0 and view.chain_order.first_bad_position or 1
    local meta = build_base_meta(view, leaf, pos, "policy", policy_id, vantage_class)
    meta.tls_version = view.tls_version
    add_finding(
      "chain-order",
      "Presented TLS certificate chain is out of issuer order",
      "low",
      "Presented certificate at chain position " .. tostring(pos) .. " does not immediately certify its predecessor.",
      { "https://www.rfc-editor.org/rfc/rfc5246.html" },
      meta
    )
  end

  -- 20. SCRIBE-CERTIFICATE-CHAIN-EXTRA-CHAIN (policy)
  if not has_policy_scope or args.forbid_extra_certificates ~= true or not view.extra_certs.evaluated then
    mark_unknown("extra-chain")
  elseif view.extra_certs.has_extra then
    local pos = view.extra_certs.first_extra_position >= 0 and view.extra_certs.first_extra_position or 1
    local meta = build_base_meta(view, leaf, pos, "policy", policy_id, vantage_class)
    meta.extra_certificate_count = view.extra_certs.extra_count
    add_finding(
      "extra-chain",
      "Extraneous certificates are sent in the TLS chain",
      "low",
      "Presented certificate at chain position " .. tostring(pos) .. " belongs to no verified path under the assessed trust store.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 21. SCRIBE-CERTIFICATE-CHAIN-LEAF-DISTRUSTED-SPKI (policy)
  -- Scalar and list inputs are mutually exclusive (enforced in validate_args).
  local spki_set = {}
  local spki_revision = nil
  if args.blocked_leaf_spki_sha256 ~= nil and args.blocked_leaf_spki_revision ~= nil then
    spki_set[args.blocked_leaf_spki_sha256] = true
    spki_revision = args.blocked_leaf_spki_revision
  elseif args.distrusted_spki_sha256 ~= nil and args.distrusted_spki_revision ~= nil then
    for i = 1, #args.distrusted_spki_sha256 do
      spki_set[args.distrusted_spki_sha256[i]] = true
    end
    spki_revision = args.distrusted_spki_revision
  end
  if not has_policy_scope or next(spki_set) == nil or spki_revision == nil then
    mark_unknown("leaf-distrusted-spki")
  elseif spki_set[leaf.spki_sha256] then
    local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
    meta.list_revision = spki_revision
    meta.spki_sha256 = leaf.spki_sha256
    add_finding(
      "leaf-distrusted-spki",
      "TLS leaf public key is explicitly blocked by organizational policy",
      "high",
      "Presented leaf SPKI SHA-256 digest matched organizational blocklist revision '" .. spki_revision .. "'.",
      { "https://www.rfc-editor.org/rfc/rfc5280.html" },
      meta
    )
  end

  -- 22. SCRIBE-CERTIFICATE-CHAIN-SAN-REQUIRED (policy)
  if not has_policy_scope or args.require_dns_san ~= true or view.expected_name_type ~= "dns" then
    mark_unknown("san-required")
  elseif leaf.dns_san_count == 0 then
    local meta = build_base_meta(view, leaf, 0, "policy", policy_id, vantage_class)
    meta.expected_name = view.expected_name
    meta.dns_san_count = 0
    add_finding(
      "san-required",
      "DNS service certificate omits a DNS-ID required by SAN policy",
      "low",
      "Presented leaf certificate for DNS service omits any dNSName Subject Alternative Name.",
      { "https://www.rfc-editor.org/rfc/rfc9525.html" },
      meta
    )
  end

  local observations = {
    observation_complete = true,
    observed_at_unix = now,
    tls_version = view.tls_version,
    chain_length = view.chain_length,
    trust_store_id = view.trust.store_id,
    trust_evaluated = view.trust.evaluated,
    name_evaluated = view.name_check.evaluated,
    ocsp_staple_status = view.ocsp.staple_status,
    known_shared_key_status = ksk.status,
    distrusted_anchor_status = distrusted_anchor_status,
    unknown_condition_count = #unknown_conditions,
  }
  if #unknown_conditions > 0 then
    observations.unknown_conditions = unknown_conditions
  end

  local observed_identity = {
    service = "tls",
    confidence = "high",
    signals = { "tls_handshake_completed", "x509_chain_observed" },
    basis = "Completed one live TLS handshake and inspected the presented X.509 chain.",
  }

  if #findings > 0 then
    return {
      identity = observed_identity,
      assessment = {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = "One or more certificate-chain conditions matched on the live presented chain.",
        observations = observations,
      },
      findings = findings,
    }
  end

  return {
    identity = observed_identity,
    assessment = {
      verdict = "unknown",
      outcome = "not_matched",
      confidence = "high",
      summary = "No evaluated certificate-chain conditions matched; unconfigured policy or absent revocation evidence remains unknown.",
      observations = observations,
    },
    reason = {
      code = "no_conditions_matched",
      detail = "Zero evaluated certificate-chain conditions matched on the live presented chain.",
    },
  }
end

local MODULE_SPEC = {
  id = "certificate-chain",
  name = "TLS Certificate Chain Observer",
  transport = "tcp",
  tls_policy = "any",
  capabilities = { "tls.certificate_chain" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "https", "ssl/http", "ssl/https", "https-alt",
      "tls", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps",
    },
    advisory_ports = { 443, 465, 636, 993, 995, 8443 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_findings = 22,
    max_output_nodes = 512,
    max_output_bytes = 16384,
  },
  validate_args = validate_args,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
