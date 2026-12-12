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
-- Native Sirius-dialect HTTP Cross-Domain Policy Assessment (http-cross-domain).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py. The bounded XML/policy parser is shared with the
-- inventory collector scribe/http-cross-domain-policy.lua and is reused at
-- authoring time through scribe/authoring/fragments/http-cross-domain-parser.lua;
-- it is not duplicated in this spec.
--
-- Collection is identical to the inventory collector: at most two read-only GET
-- requests on the caller-supplied TCP endpoint (/crossdomain.xml and
-- /clientaccesspolicy.xml), no redirects, no credentials, no external DNS and
-- no other hosts. Both documents are fetched and parsed live in this run; no
-- earlier result or inventory record is consulted.
--
-- Assessment is policy-gated. Without an explicit applicable restrictive
-- policy this module retains the inventory-only behavior of
-- http-cross-domain-policy (verdict "unknown", no findings). When the caller
-- supplies policy_id, vantage_class and require_no_wildcard_origins = true,
-- a valid effective wildcard grant emits
-- one finding per document kind:
--   * id "flash-wildcard"       -> SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD
--   * id "silverlight-wildcard" -> SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD
-- under the Community scanner mapper (SCRIBE-<MODULE>-<FINDING>). The distinct
-- module ID "http-cross-domain" is deliberate so the mapped catalog IDs are
-- exact. Finding metadata carries only the typed minimal evidence:
-- schema_version, document_type, wildcard_origin, applicable_grant_count,
-- policy_id, vantage_class and policy_match.
--
-- Effective wildcard grant:
--   * Flash: an <allow-access-from> entry whose domain classifies as "any"
--     ("*", "*.*", scheme wildcards). <allow-http-request-headers-from>
--     wildcards do not count. Subdomain ("*.example.com") and TLD wildcards
--     do not count.
--   * Silverlight: a <domain> entry whose URI host classifies as "any" in a
--     <policy> block that also contains a <grant-to> with at least one
--     <resource> or <socket-resource>. Wildcard and grant in disjoint policy
--     blocks do not count.
-- Grant counts are uncapped validator counts, not preview-list lengths.
--
-- Supported arguments (args):
--   * args.dispatch_mode: "permissive" (default), "identity-filtered", or
--     "disabled" (zero-request skip), as in the inventory collector.
--   * policy_id, vantage_class, require_no_wildcard_origins: profile scalars. Malformed
--     values fail validate_args before any network I/O.
--   * Unsupported legacy/expansion arguments (truthy domain-lookup, custom
--     path/paths/url, truthy follow_redirects) fail validate_args.
--
--
local CROSSDOMAIN_PATH = "/crossdomain.xml"
local CLIENTACCESS_PATH = "/clientaccesspolicy.xml"

local MAX_XML_ELEMENTS = 512
local MAX_XML_DEPTH = 16
local MAX_XML_ATTRS = 16
local MAX_XML_STEPS = 8192

local MAX_RECORDED_ENTRIES_PER_DOC = 16
local MAX_RECORDED_DOMAINS = 24
local MAX_RECORDED_WILDCARDS = 16

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

local HTML_MEDIA_TYPES = {
  ["text/html"] = true,
  ["application/xhtml+xml"] = true,
}

local ALLOWED_POLICY_MEDIA_TYPES = {
  [""] = true,
  ["application/xml"] = true,
  ["text/xml"] = true,
  ["text/x-cross-domain-policy"] = true,
  ["application/x-cross-domain-policy"] = true,
  ["text/plain"] = true,
}

local HTML_ROOT_TAGS = {
  html = true,
  head = true,
  body = true,
  div = true,
  span = true,
  p = true,
  h1 = true,
  h2 = true,
  title = true,
  script = true,
  section = true,
  main = true,
}

local SOFT_404_XML_ROOTS = {
  error = true,
  errors = true,
  fault = true,
  notfound = true,
  not_found = true,
  errormessage = true,
}

local VALID_SITE_CONTROL_VALUES = {
  ["none"] = true,
  ["master-only"] = true,
  ["by-content-type"] = true,
  ["by-ftp-filename"] = true,
  ["all"] = true,
  ["all-by-content-type"] = true,
}

local function cdp_trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

-- Portable plain substring search from 1-based index `init`.
-- Avoids a quirk in Scribe's pinned golua VM where `s:find(needle, init, true)`
-- with `init > 1` returns indices relative to `init` rather than `s`.
local function find_plain_from(s, needle, init)
  local start = init or 1
  if start < 1 then
    start = 1
  end
  local nlen = #needle
  local slen = #s
  if nlen == 0 then
    return start <= slen + 1 and start or nil
  end
  local last = slen - nlen + 1
  if start > last then
    return nil
  end
  local first_byte = needle:byte(1)
  for i = start, last do
    if s:byte(i) == first_byte then
      if nlen == 1 then
        return i
      end
      local matched = true
      for j = 2, nlen do
        if s:byte(i + j - 1) ~= needle:byte(j) then
          matched = false
          break
        end
      end
      if matched then
        return i
      end
    end
  end
  return nil
end

local function is_xml_ws(b)
  return b == 32 or b == 9 or b == 10 or b == 13
end

local function is_name_start(b)
  if b == nil then
    return false
  end
  return (b >= 65 and b <= 90) or (b >= 97 and b <= 122) or b == 95 or b == 58
end

local function is_name_char(b)
  if b == nil then
    return false
  end
  return is_name_start(b) or (b >= 48 and b <= 57) or b == 45 or b == 46
end

local function add_unique_bounded(list, seen, value, max_items)
  if seen[value] then
    return false, false
  end
  seen[value] = true
  if #list < max_items then
    list[#list + 1] = value
    return true, false
  end
  return true, true
end

local function extract_media_type(resp)
  local raw = resp.header_first("content-type")
  if not raw then
    return ""
  end
  local semi = raw:find(";", 1, true)
  local media = semi and raw:sub(1, semi - 1) or raw
  return cdp_trim(media):lower()
end

local function has_auth_challenge_header(resp)
  return resp.has_header("www-authenticate") or resp.has_header("proxy-authenticate")
end

local function is_binary_body(body)
  local head = body:sub(1, 1024)
  if head:find("\0", 1, true) then
    return true
  end
  local control = 0
  for i = 1, #head do
    local b = head:byte(i)
    if b < 9 or (b > 13 and b < 32) or b == 127 then
      control = control + 1
    end
  end
  return #head > 0 and (control * 10 > #head)
end

local function looks_like_html_text(body)
  local sample = cdp_trim(body:sub(1, 2048)):lower()
  if sample:match("^<!doctype%s+html")
    or sample:match("^<html[%s/>]")
    or sample:match("^<head[%s/>]")
    or sample:match("^<body[%s/>]")
    or sample:match("^<title[%s/>]")
    or sample:match("^<meta[%s/>]")
    or sample:match("^<script[%s/>]") then
    return true
  end
  if sample:find("<!doctype html", 1, true) then
    return true
  end
  local has_html = sample:match("<html[%s>]") or sample:match("<body[%s>]") or sample:match("<head[%s>]")
  local has_close = sample:match("</html") or sample:match("</body") or sample:match("</head")
  return has_html ~= nil and has_close ~= nil
end

local function looks_like_soft_404_text(body)
  local sample = cdp_trim(body:sub(1, 1024)):lower()
  if sample == "" then
    return false
  end
  if sample:find("404", 1, true)
    or sample:find("not found", 1, true)
    or sample:find("no such file", 1, true)
    or sample:find("no such key", 1, true)
    or sample:find("page cannot be found", 1, true)
    or sample:find("cannot get ", 1, true)
    or sample:find("does not exist", 1, true) then
    return true
  end
  return false
end

local function decode_xml_entities(raw)
  if not raw:find("&", 1, true) then
    return raw, nil
  end
  local out = {}
  local pos = 1
  local len = #raw
  local steps = 0
  while pos <= len do
    steps = steps + 1
    if steps > MAX_XML_STEPS then
      return nil, "entity expansion step limit exceeded"
    end
    local amp = find_plain_from(raw, "&", pos)
    if not amp then
      out[#out + 1] = raw:sub(pos)
      break
    end
    if amp > pos then
      out[#out + 1] = raw:sub(pos, amp - 1)
    end
    local semi = find_plain_from(raw, ";", amp + 1)
    if not semi or semi == amp + 1 or (semi - amp) > 16 then
      return nil, "malformed XML entity reference"
    end
    local ent = raw:sub(amp + 1, semi - 1)
    if ent == "amp" then
      out[#out + 1] = "&"
    elseif ent == "lt" then
      out[#out + 1] = "<"
    elseif ent == "gt" then
      out[#out + 1] = ">"
    elseif ent == "quot" then
      out[#out + 1] = "\""
    elseif ent == "apos" then
      out[#out + 1] = "'"
    elseif ent:sub(1, 2) == "#x" or ent:sub(1, 2) == "#X" then
      local hex = ent:sub(3)
      if not hex:match("^[0-9A-Fa-f]+$") then
        return nil, "invalid hex character reference"
      end
      local cp = tonumber(hex, 16)
      if not cp or (cp ~= 9 and (cp < 32 or cp > 126)) then
        return nil, "disallowed character reference codepoint"
      end
      out[#out + 1] = string.char(cp)
    elseif ent:sub(1, 1) == "#" then
      local dec = ent:sub(2)
      if not dec:match("^[0-9]+$") then
        return nil, "invalid numeric character reference"
      end
      local cp = tonumber(dec, 10)
      if not cp or (cp ~= 9 and (cp < 32 or cp > 126)) then
        return nil, "disallowed character reference codepoint"
      end
      out[#out + 1] = string.char(cp)
    else
      return nil, "unsupported or undefined XML entity reference"
    end
    pos = semi + 1
  end
  return table.concat(out), nil
end

local function skip_ws(src, pos, len)
  while pos <= len and is_xml_ws(src:byte(pos)) do
    pos = pos + 1
  end
  return pos
end

local function scan_xml_name(src, pos, len)
  if pos > len or not is_name_start(src:byte(pos)) then
    return nil, pos
  end
  local start = pos
  pos = pos + 1
  while pos <= len and is_name_char(src:byte(pos)) do
    pos = pos + 1
  end
  return src:sub(start, pos - 1), pos
end

local function scan_comment(src, pos, len)
  -- pos points at "<!--"
  local close_idx = find_plain_from(src, "-->", pos + 4)
  if not close_idx then
    return nil, "incomplete_xml", "unterminated XML comment"
  end
  local body = src:sub(pos + 4, close_idx - 1)
  if body:find("--", 1, true) or body:sub(-1) == "-" then
    return nil, "malformed_xml", "invalid '--' sequence inside XML comment"
  end
  return close_idx + 3, nil, nil
end

local function scan_pi(src, pos, len, allow_xml_decl, saw_any_prolog)
  -- pos points at "<?"
  local close_idx = find_plain_from(src, "?>", pos + 2)
  if not close_idx then
    return nil, "incomplete_xml", "unterminated XML processing instruction"
  end
  local target, after_target = scan_xml_name(src, pos + 2, close_idx - 1)
  if not target then
    return nil, "malformed_xml", "invalid XML processing instruction target"
  end
  if after_target <= close_idx - 1 and not is_xml_ws(src:byte(after_target)) then
    return nil, "malformed_xml", "missing whitespace after XML processing instruction target"
  end
  if target:lower() == "xml" then
    if not allow_xml_decl or saw_any_prolog or target ~= "xml" then
      return nil, "malformed_xml", "misplaced, duplicate, or invalid XML declaration"
    end
  end
  return close_idx + 2, nil, nil
end

local function scan_doctype(src, pos, len)
  -- pos points at "<!DOCTYPE" (or case variant)
  local prefix = src:sub(pos, pos + 8)
  local p = pos + 9
  if p > len or not is_xml_ws(src:byte(p)) then
    return nil, nil, "malformed_xml", "invalid DOCTYPE declaration"
  end
  p = skip_ws(src, p, len)
  local name, after_name = scan_xml_name(src, p, len)
  if not name then
    return nil, nil, "malformed_xml", "missing DOCTYPE root name"
  end
  if name:lower() == "html" then
    return nil, name, "html_response", "HTML DOCTYPE declaration rejected"
  end
  if prefix ~= "<!DOCTYPE" then
    return nil, name, "malformed_xml", "non-XML lowercase DOCTYPE declaration"
  end
  p = after_name
  local quote = nil
  while p <= len do
    local b = src:byte(p)
    if quote then
      if b == quote then
        quote = nil
      end
    else
      if b == 34 or b == 39 then
        quote = b
      elseif b == 91 then -- '[' internal DTD subset
        return nil, name, "malformed_xml", "DOCTYPE internal subset is not permitted"
      elseif b == 60 then -- '<'
        return nil, name, "malformed_xml", "unexpected '<' inside DOCTYPE declaration"
      elseif b == 62 then -- '>'
        return p + 1, name, nil, nil
      end
    end
    p = p + 1
  end
  return nil, name, "incomplete_xml", "unterminated DOCTYPE declaration"
end

-- Strict, bounded, single-pass XML 1.0 subset parser for policy validation.
-- Returns: { ok = true, root = node, doctype = string|nil }
--      or: { ok = false, kind = "malformed_xml"|"incomplete_xml"|"html_response", detail = string }
local function parse_xml_strict(src)
  local len = #src
  local pos = 1
  local saw_any_prolog = false
  local saw_xml_decl = false
  local saw_doctype = false
  local doctype_name = nil
  local steps = 0

  -- 1. Prolog
  while pos <= len do
    steps = steps + 1
    if steps > MAX_XML_STEPS then
      return { ok = false, kind = "malformed_xml", detail = "XML parser step limit exceeded in prolog" }
    end
    local next_pos = skip_ws(src, pos, len)
    if next_pos > pos then
      if not saw_any_prolog and next_pos > 1 then
        -- Leading whitespace before <?xml is disallowed per XML 1.0, so mark prolog seen.
        saw_any_prolog = true
      end
      pos = next_pos
    end
    if pos > len then
      return { ok = false, kind = "incomplete_xml", detail = "XML document contains no root element" }
    end
    if src:byte(pos) ~= 60 then -- '<'
      return { ok = false, kind = "malformed_xml", detail = "non-whitespace content before XML root element" }
    end
    if src:sub(pos, pos + 3) == "<!--" then
      local after_c, err_kind, err_detail = scan_comment(src, pos, len)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      saw_any_prolog = true
      pos = after_c
    elseif src:sub(pos, pos + 1) == "<?" then
      local allow_decl = (not saw_xml_decl) and (not saw_any_prolog)
      local after_pi, err_kind, err_detail = scan_pi(src, pos, len, allow_decl, saw_any_prolog)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      if src:sub(pos + 2, pos + 4) == "xml" then
        saw_xml_decl = true
      end
      saw_any_prolog = true
      pos = after_pi
    elseif src:sub(pos, pos + 8):lower() == "<!doctype" then
      if saw_doctype then
        return { ok = false, kind = "malformed_xml", detail = "duplicate DOCTYPE declaration" }
      end
      local after_dt, dt_name, err_kind, err_detail = scan_doctype(src, pos, len)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      saw_doctype = true
      doctype_name = dt_name
      saw_any_prolog = true
      pos = after_dt
    elseif src:sub(pos, pos + 1) == "<!" then
      return { ok = false, kind = "malformed_xml", detail = "unexpected declaration in XML prolog" }
    elseif src:sub(pos, pos + 1) == "</" then
      return { ok = false, kind = "malformed_xml", detail = "unexpected closing tag before XML root element" }
    else
      break
    end
  end

  if pos > len then
    return { ok = false, kind = "incomplete_xml", detail = "XML document ended before root element" }
  end

  -- 2. Root element and descendants
  local stack = {}
  local root = nil
  local element_count = 0

  while pos <= len do
    steps = steps + 1
    if steps > MAX_XML_STEPS then
      return { ok = false, kind = "malformed_xml", detail = "XML parser step limit exceeded" }
    end
    if root ~= nil and #stack == 0 then
      break
    end

    if src:byte(pos) ~= 60 then -- character data inside open element
      local lt = find_plain_from(src, "<", pos)
      local chunk = lt and src:sub(pos, lt - 1) or src:sub(pos)
      if chunk:find("]]>", 1, true) then
        return { ok = false, kind = "malformed_xml", detail = "illegal ']]>' sequence in character data" }
      end
      local decoded, ent_err = decode_xml_entities(chunk)
      if ent_err then
        return { ok = false, kind = "malformed_xml", detail = ent_err }
      end
      if cdp_trim(decoded) ~= "" and #stack > 0 then
        stack[#stack].has_text = true
      end
      if not lt then
        pos = len + 1
        break
      end
      pos = lt
    else
      if src:sub(pos, pos + 3) == "<!--" then
        local after_c, err_kind, err_detail = scan_comment(src, pos, len)
        if err_kind then
          return { ok = false, kind = err_kind, detail = err_detail }
        end
        pos = after_c
      elseif src:sub(pos, pos + 1) == "<?" then
        local after_pi, err_kind, err_detail = scan_pi(src, pos, len, false, true)
        if err_kind then
          return { ok = false, kind = err_kind, detail = err_detail }
        end
        pos = after_pi
      elseif src:sub(pos, pos + 8) == "<![CDATA[" then
        local close_cd = find_plain_from(src, "]]>", pos + 9)
        if not close_cd then
          return { ok = false, kind = "incomplete_xml", detail = "unterminated CDATA section" }
        end
        if cdp_trim(src:sub(pos + 9, close_cd - 1)) ~= "" and #stack > 0 then
          stack[#stack].has_text = true
        end
        pos = close_cd + 3
      elseif src:sub(pos, pos + 1) == "<!" then
        return { ok = false, kind = "malformed_xml", detail = "unexpected declaration inside XML element" }
      elseif src:sub(pos, pos + 1) == "</" then
        local close_name, after_name = scan_xml_name(src, pos + 2, len)
        if not close_name then
          return { ok = false, kind = "malformed_xml", detail = "invalid closing XML tag name" }
        end
        local gt_pos = skip_ws(src, after_name, len)
        if gt_pos > len then
          return { ok = false, kind = "incomplete_xml", detail = "unterminated closing tag </" .. close_name .. ">" }
        end
        if src:byte(gt_pos) ~= 62 then -- '>'
          return { ok = false, kind = "malformed_xml", detail = "malformed closing tag </" .. close_name .. ">" }
        end
        if #stack == 0 then
          return { ok = false, kind = "malformed_xml", detail = "unexpected closing tag </" .. close_name .. ">" }
        end
        local top = stack[#stack]
        if top.name ~= close_name then
          return { ok = false, kind = "malformed_xml", detail = "mismatched closing tag </" .. close_name .. "> (expected </" .. top.name .. ">)" }
        end
        stack[#stack] = nil
        pos = gt_pos + 1
      else
        -- Opening or self-closing tag
        element_count = element_count + 1
        if element_count > MAX_XML_ELEMENTS then
          return { ok = false, kind = "malformed_xml", detail = "XML element count exceeded limit" }
        end
        local tag_name, p = scan_xml_name(src, pos + 1, len)
        if not tag_name then
          return { ok = false, kind = "malformed_xml", detail = "invalid opening XML tag name" }
        end

        local attrs = {}
        local attr_count = 0
        local self_closing = false

        while true do
          local after_ws = skip_ws(src, p, len)
          local had_ws = after_ws > p
          p = after_ws
          if p > len then
            return { ok = false, kind = "incomplete_xml", detail = "unterminated opening tag <" .. tag_name .. ">" }
          end
          local b = src:byte(p)
          if b == 62 then -- '>'
            p = p + 1
            break
          elseif b == 47 then -- '/'
            if p + 1 > len then
              return { ok = false, kind = "incomplete_xml", detail = "unterminated self-closing tag <" .. tag_name .. "/>" }
            end
            if src:byte(p + 1) ~= 62 then
              return { ok = false, kind = "malformed_xml", detail = "expected '>' after '/' in <" .. tag_name .. ">" }
            end
            self_closing = true
            p = p + 2
            break
          end

          if not had_ws then
            return { ok = false, kind = "malformed_xml", detail = "missing whitespace before attribute in <" .. tag_name .. ">" }
          end
          local attr_name, after_attr = scan_xml_name(src, p, len)
          if not attr_name then
            return { ok = false, kind = "malformed_xml", detail = "invalid attribute name in <" .. tag_name .. ">" }
          end
          attr_count = attr_count + 1
          if attr_count > MAX_XML_ATTRS then
            return { ok = false, kind = "malformed_xml", detail = "attribute count exceeded limit on <" .. tag_name .. ">" }
          end
          if attrs[attr_name] ~= nil then
            return { ok = false, kind = "malformed_xml", detail = "duplicate attribute '" .. attr_name .. "' on <" .. tag_name .. ">" }
          end

          p = skip_ws(src, after_attr, len)
          if p > len then
            return { ok = false, kind = "incomplete_xml", detail = "unterminated attribute '" .. attr_name .. "' on <" .. tag_name .. ">" }
          end
          if src:byte(p) ~= 61 then -- '='
            return { ok = false, kind = "malformed_xml", detail = "missing '=' after attribute '" .. attr_name .. "' on <" .. tag_name .. ">" }
          end
          p = skip_ws(src, p + 1, len)
          if p > len then
            return { ok = false, kind = "incomplete_xml", detail = "unterminated attribute value for '" .. attr_name .. "'" }
          end
          local quote = src:byte(p)
          if quote ~= 34 and quote ~= 39 then
            return { ok = false, kind = "malformed_xml", detail = "unquoted attribute value for '" .. attr_name .. "' on <" .. tag_name .. ">" }
          end
          local quote_char = string.char(quote)
          local val_start = p + 1
          local val_end = find_plain_from(src, quote_char, val_start)
          if not val_end then
            return { ok = false, kind = "incomplete_xml", detail = "unterminated quoted value for attribute '" .. attr_name .. "'" }
          end
          local raw_val = src:sub(val_start, val_end - 1)
          if raw_val:find("<", 1, true) then
            return { ok = false, kind = "malformed_xml", detail = "illegal '<' inside attribute value '" .. attr_name .. "'" }
          end
          local decoded_val, ent_err = decode_xml_entities(raw_val)
          if ent_err then
            return { ok = false, kind = "malformed_xml", detail = ent_err }
          end
          attrs[attr_name] = decoded_val
          p = val_end + 1
        end

        local node = {
          name = tag_name,
          attrs = attrs,
          children = {},
          has_text = false,
        }
        if root == nil then
          root = node
          if HTML_ROOT_TAGS[tag_name:lower()] then
            return { ok = false, kind = "html_response", detail = "HTML root element <" .. tag_name .. "> rejected" }
          end
        else
          local parent = stack[#stack]
          parent.children[#parent.children + 1] = node
        end
        if not self_closing then
          if #stack >= MAX_XML_DEPTH then
            return { ok = false, kind = "malformed_xml", detail = "XML nesting depth exceeded limit" }
          end
          stack[#stack + 1] = node
        end
        pos = p
      end
    end
  end

  if root == nil then
    return { ok = false, kind = "incomplete_xml", detail = "XML document contains no root element" }
  end
  if #stack > 0 then
    return { ok = false, kind = "incomplete_xml", detail = "unclosed XML element <" .. stack[#stack].name .. ">" }
  end

  -- 3. Epilog (only whitespace, comments, and non-xml processing instructions allowed)
  while pos <= len do
    steps = steps + 1
    if steps > MAX_XML_STEPS then
      return { ok = false, kind = "malformed_xml", detail = "XML parser step limit exceeded in epilog" }
    end
    pos = skip_ws(src, pos, len)
    if pos > len then
      break
    end
    if src:sub(pos, pos + 3) == "<!--" then
      local after_c, err_kind, err_detail = scan_comment(src, pos, len)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      pos = after_c
    elseif src:sub(pos, pos + 1) == "<?" then
      local after_pi, err_kind, err_detail = scan_pi(src, pos, len, false, true)
      if err_kind then
        return { ok = false, kind = err_kind, detail = err_detail }
      end
      pos = after_pi
    else
      return { ok = false, kind = "malformed_xml", detail = "unexpected trailing content after XML root element" }
    end
  end

  return {
    ok = true,
    root = root,
    doctype = doctype_name,
  }
end

-- Validate and classify a host/domain pattern (without scheme/port).
-- Returns: ok, normalized_host, wildcard_type ("any" | "tld" | "subdomain" | "none")
local function validate_ipv4(host)
  local a, b, c, d = host:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return false
  end
  local nums = { tonumber(a), tonumber(b), tonumber(c), tonumber(d) }
  for i = 1, 4 do
    if not nums[i] or nums[i] < 0 or nums[i] > 255 then
      return false
    end
  end
  return true
end

local function is_valid_dns_labels(host)
  if #host == 0 or #host > 253 then
    return false
  end
  if host:sub(1, 1) == "." or host:sub(-1) == "." or host:find("..", 1, true) then
    return false
  end
  local label_count = 0
  for label in host:gmatch("[^%.]+") do
    label_count = label_count + 1
    if #label == 0 or #label > 63 then
      return false
    end
    if not label:match("^[a-z0-9%-]+$") then
      return false
    end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return false
    end
  end
  return label_count > 0
end

local function classify_host_pattern(raw_host)
  local h = raw_host:lower()
  if h == "" or #h > 253 then
    return false, nil, nil
  end
  if h == "*" or h == "*.*" then
    return true, h, "any"
  end
  if h:sub(1, 2) == "*." then
    local rest = h:sub(3)
    if rest:find("*", 1, true) then
      if rest == "*" then
        return true, h, "any"
      end
      return false, nil, nil
    end
    if not is_valid_dns_labels(rest) then
      return false, nil, nil
    end
    if rest:find(".", 1, true) then
      return true, h, "subdomain"
    end
    return true, h, "tld"
  end
  if h:find("*", 1, true) then
    -- Permit IPv4 prefix wildcards such as 192.168.* or 10.*.*.* as scoped wildcards,
    -- rejecting arbitrary malformed wildcard characters.
    if h:match("^[0-9%.%*]+$") and h:find(".", 1, true) then
      if h:match("^[%*%.]+$") then
        return true, h, "any"
      end
      return true, h, "subdomain"
    end
    return false, nil, nil
  end
  if validate_ipv4(h) then
    return true, h, "none"
  end
  if h:sub(1, 1) == "[" and h:sub(-1) == "]" and h:sub(2, -2):match("^[0-9a-f:]+$") then
    return true, h, "none"
  end
  if is_valid_dns_labels(h) then
    return true, h, "none"
  end
  return false, nil, nil
end

local function classify_crossdomain_entry(raw_domain)
  local d = cdp_trim(raw_domain)
  if d == "" or #d > 256 then
    return false, nil, nil
  end
  for i = 1, #d do
    local b = d:byte(i)
    if b <= 32 or b == 127 then
      return false, nil, nil
    end
  end
  local lower = d:lower()
  if lower == "*" or lower == "*.*" or lower == "http://" or lower == "https://"
    or lower == "http://*" or lower == "https://*"
    or lower == "http://*/" or lower == "https://*/" then
    return true, lower, "any"
  end
  -- Reject URLs with userinfo, query, fragment, or paths in crossdomain.xml domain attribute
  if lower:find("[@%?#/\\]", 1) then
    return false, nil, nil
  end
  return classify_host_pattern(lower)
end

local function classify_clientaccess_uri(raw_uri)
  local u = cdp_trim(raw_uri)
  if u == "" or #u > 256 then
    return false, nil, nil
  end
  for i = 1, #u do
    local b = u:byte(i)
    if b <= 32 or b == 127 then
      return false, nil, nil
    end
  end
  local lower = u:lower()
  -- Never allow userinfo, query strings, or fragments in Silverlight domain URI rules
  if lower:find("[@%?#%%\\]", 1) then
    return false, nil, nil
  end
  if lower == "*" or lower == "*.*"
    or lower == "http://" or lower == "https://"
    or lower == "http://*" or lower == "https://*"
    or lower == "http://*/" or lower == "https://*/"
    or lower == "http://*.*" or lower == "https://*.*" then
    return true, lower, "any"
  end

  local scheme = ""
  local rest = lower
  local s_prefix, s_rest = lower:match("^(https?://)(.+)$")
  if s_prefix then
    scheme = s_prefix
    rest = s_rest
  elseif lower:find("://", 1, true) or lower:find(":", 1, true) then
    -- Disallow non-http(s) schemes such as javascript:, file:, ftp:, data:
    if not lower:match("^%[?[0-9a-f:]+%]?:%d+$") and not lower:match("^[a-z0-9%.%-_%*]+:%d+$") then
      return false, nil, nil
    end
  end

  -- Strip optional single trailing slash after authority
  if rest:sub(-1) == "/" then
    rest = rest:sub(1, -2)
  end
  -- No path segments permitted in Silverlight <domain uri="..."/>
  if rest == "" or rest:find("/", 1, true) then
    return false, nil, nil
  end

  local host_part = rest
  local port_suffix = ""
  if rest:sub(1, 1) == "[" then
    local bracket_end = find_plain_from(rest, "]", 2)
    if not bracket_end then
      return false, nil, nil
    end
    host_part = rest:sub(1, bracket_end)
    local tail = rest:sub(bracket_end + 1)
    if tail ~= "" then
      local port_str = tail:match("^:(%d+)$")
      local pnum = port_str and tonumber(port_str) or nil
      if not pnum or pnum < 1 or pnum > 65535 then
        return false, nil, nil
      end
      port_suffix = ":" .. port_str
    end
  else
    local h_only, port_str = rest:match("^([^:]+):(%d+)$")
    if h_only then
      local pnum = tonumber(port_str)
      if not pnum or pnum < 1 or pnum > 65535 then
        return false, nil, nil
      end
      host_part = h_only
      port_suffix = ":" .. port_str
    elseif rest:find(":", 1, true) then
      return false, nil, nil
    end
  end

  local ok_h, norm_host, wtype = classify_host_pattern(host_part)
  if not ok_h then
    return false, nil, nil
  end
  return true, scheme .. norm_host .. port_suffix, wtype
end

local function validate_to_ports(raw_ports)
  local p = cdp_trim(raw_ports)
  if p == "" or #p > 128 then
    return false, nil
  end
  if p == "*" then
    return true, "*"
  end
  local items = 0
  for seg in p:gmatch("[^,]+") do
    items = items + 1
    if items > 32 then
      return false, nil
    end
    local s = cdp_trim(seg)
    local lo, hi = s:match("^(%d+)%-(%d+)$")
    if lo then
      local n1, n2 = tonumber(lo), tonumber(hi)
      if not n1 or not n2 or n1 < 1 or n2 > 65535 or n1 > n2 then
        return false, nil
      end
    else
      local single = s:match("^(%d+)$")
      local n = single and tonumber(single) or nil
      if not n or n < 1 or n > 65535 then
        return false, nil
      end
    end
  end
  if items == 0 then
    return false, nil
  end
  return true, p
end

local function validate_header_pattern_attr(raw_val)
  local v = cdp_trim(raw_val)
  if v == "" or #v > 128 then
    return false, nil
  end
  for i = 1, #v do
    local b = v:byte(i)
    if b < 32 or b == 127 then
      return false, nil
    end
  end
  return true, v
end

local function validate_crossdomain_policy(parsed_xml)
  local root = parsed_xml.root
  if parsed_xml.doctype and parsed_xml.doctype ~= "cross-domain-policy" then
    return {
      ok = false,
      classification = "unexpected_xml_root",
      detail = "DOCTYPE root '" .. parsed_xml.doctype .. "' does not match cross-domain-policy.",
    }
  end
  if root.name ~= "cross-domain-policy" then
    local lower_root = root.name:lower()
    if HTML_ROOT_TAGS[lower_root] then
      return {
        ok = false,
        classification = "html_response",
        html_detected = true,
        detail = "XML root <" .. root.name .. "> is HTML rather than <cross-domain-policy>.",
      }
    end
    return {
      ok = false,
      classification = "unexpected_xml_root",
      soft_404_suspected = SOFT_404_XML_ROOTS[lower_root] == true,
      detail = "Unexpected XML root <" .. root.name .. "> (expected <cross-domain-policy>).",
    }
  end
  if root.has_text then
    return {
      ok = false,
      classification = "malformed_policy_entry",
      detail = "Unexpected non-whitespace text inside <cross-domain-policy>.",
    }
  end

  local entries = {}
  local all_domains, seen_doc_domains = {}, {}
  local all_wildcards, seen_doc_wildcards = {}, {}
  local all_sub_wildcards, seen_doc_sub_wildcards = {}, {}
  local entry_count = 0
  local entries_omitted = 0
  local wildcard_detected = false
  local subdomain_wildcard_detected = false
  local wildcard_header_detected = false
  local wildcard_port_detected = false
  local wildcard_grant_count = 0
  local site_control_all_detected = false
  local insecure_transport_allowed = false
  local site_control = nil
  local site_control_count = 0
  local identity_policy_count = 0

  for _, child in ipairs(root.children) do
    local cname = child.name
    if cname == "allow-access-from" then
      if #child.children > 0 or child.has_text then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-access-from> must be an empty element.",
        }
      end
      local ok_d, norm_domain, wtype = classify_crossdomain_entry(child.attrs.domain)
      if not ok_d then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-access-from> has missing or invalid domain attribute.",
        }
      end

      local entry = {
        element = "allow-access-from",
        domain = norm_domain,
        wildcard_type = wtype,
      }

      if child.attrs["to-ports"] ~= nil then
        local ok_p, norm_ports = validate_to_ports(child.attrs["to-ports"])
        if not ok_p then
          return {
            ok = false,
            classification = "malformed_policy_entry",
            detail = "<allow-access-from> has invalid to-ports attribute.",
          }
        end
        entry.to_ports = norm_ports
        if norm_ports == "*" then
          wildcard_port_detected = true
        end
      end

      if child.attrs.secure ~= nil then
        local sec = cdp_trim(child.attrs.secure):lower()
        if sec == "true" then
          entry.secure = true
        elseif sec == "false" then
          entry.secure = false
          insecure_transport_allowed = true
        else
          return {
            ok = false,
            classification = "malformed_policy_entry",
            detail = "<allow-access-from> has invalid secure attribute.",
          }
        end
      end

      if wtype == "any" then
        wildcard_detected = true
        add_unique_bounded(all_wildcards, seen_doc_wildcards, norm_domain, MAX_RECORDED_WILDCARDS)
      elseif wtype == "subdomain" or wtype == "tld" then
        subdomain_wildcard_detected = true
        add_unique_bounded(all_sub_wildcards, seen_doc_sub_wildcards, norm_domain, MAX_RECORDED_WILDCARDS)
      end
      if norm_domain == "*" and entry.to_ports == nil then
        wildcard_grant_count = wildcard_grant_count + 1
      end
      add_unique_bounded(all_domains, seen_doc_domains, norm_domain, MAX_XML_ELEMENTS)

      entry_count = entry_count + 1
      if #entries < MAX_RECORDED_ENTRIES_PER_DOC then
        entries[#entries + 1] = entry
      else
        entries_omitted = entries_omitted + 1
      end
    elseif cname == "allow-http-request-headers-from" then
      if #child.children > 0 or child.has_text then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-http-request-headers-from> must be an empty element.",
        }
      end
      local ok_d, norm_domain, wtype = classify_crossdomain_entry(child.attrs.domain)
      if not ok_d then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-http-request-headers-from> has missing or invalid domain attribute.",
        }
      end
      local ok_h, norm_hdrs = validate_header_pattern_attr(child.attrs.headers)
      if not ok_h then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<allow-http-request-headers-from> has missing or invalid headers attribute.",
        }
      end

      local entry = {
        element = "allow-http-request-headers-from",
        domain = norm_domain,
        wildcard_type = wtype,
        allowed_headers = norm_hdrs,
      }
      if norm_hdrs == "*" then
        wildcard_header_detected = true
      end

      if child.attrs.secure ~= nil then
        local sec = cdp_trim(child.attrs.secure):lower()
        if sec == "true" then
          entry.secure = true
        elseif sec == "false" then
          entry.secure = false
          insecure_transport_allowed = true
        else
          return {
            ok = false,
            classification = "malformed_policy_entry",
            detail = "<allow-http-request-headers-from> has invalid secure attribute.",
          }
        end
      end

      if wtype == "any" then
        wildcard_detected = true
        add_unique_bounded(all_wildcards, seen_doc_wildcards, norm_domain, MAX_RECORDED_WILDCARDS)
      elseif wtype == "subdomain" or wtype == "tld" then
        subdomain_wildcard_detected = true
        add_unique_bounded(all_sub_wildcards, seen_doc_sub_wildcards, norm_domain, MAX_RECORDED_WILDCARDS)
      end
      add_unique_bounded(all_domains, seen_doc_domains, norm_domain, MAX_XML_ELEMENTS)

      entry_count = entry_count + 1
      if #entries < MAX_RECORDED_ENTRIES_PER_DOC then
        entries[#entries + 1] = entry
      else
        entries_omitted = entries_omitted + 1
      end
    elseif cname == "site-control" then
      if #child.children > 0 or child.has_text then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<site-control> must be an empty element.",
        }
      end
      local perm = cdp_trim(child.attrs["permitted-cross-domain-policies"]):lower()
      if not VALID_SITE_CONTROL_VALUES[perm] then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "<site-control> has missing or unrecognized permitted-cross-domain-policies attribute.",
        }
      end
      site_control_count = site_control_count + 1
      site_control = perm
      if perm == "all" then
        site_control_all_detected = true
      end
    elseif cname == "allow-access-from-identity" then
      identity_policy_count = identity_policy_count + 1
    else
      return {
        ok = false,
        classification = "unexpected_policy_element",
        detail = "Unexpected child element <" .. cname .. "> inside <cross-domain-policy>.",
      }
    end
  end

  return {
    ok = true,
    entries = entries,
    all_domains = all_domains,
    all_wildcards = all_wildcards,
    all_sub_wildcards = all_sub_wildcards,
    entry_count = entry_count,
    entries_omitted = entries_omitted,
    wildcard_detected = wildcard_detected,
    subdomain_wildcard_detected = subdomain_wildcard_detected,
    wildcard_header_detected = wildcard_header_detected,
    wildcard_port_detected = wildcard_port_detected,
    wildcard_grant_count = (site_control ~= "none" and site_control_count <= 1) and wildcard_grant_count or 0,
    site_control_all_detected = site_control_all_detected,
    insecure_transport_allowed = insecure_transport_allowed,
    site_control = site_control,
    identity_policy_count = identity_policy_count,
  }
end

local function validate_clientaccess_policy(parsed_xml)
  local root = parsed_xml.root
  if parsed_xml.doctype and parsed_xml.doctype ~= "access-policy" then
    return {
      ok = false,
      classification = "unexpected_xml_root",
      detail = "DOCTYPE root '" .. parsed_xml.doctype .. "' does not match access-policy.",
    }
  end
  if root.name ~= "access-policy" then
    local lower_root = root.name:lower()
    if HTML_ROOT_TAGS[lower_root] then
      return {
        ok = false,
        classification = "html_response",
        html_detected = true,
        detail = "XML root <" .. root.name .. "> is HTML rather than <access-policy>.",
      }
    end
    return {
      ok = false,
      classification = "unexpected_xml_root",
      soft_404_suspected = SOFT_404_XML_ROOTS[lower_root] == true,
      detail = "Unexpected XML root <" .. root.name .. "> (expected <access-policy>).",
    }
  end
  if root.has_text then
    return {
      ok = false,
      classification = "malformed_policy_entry",
      detail = "Unexpected non-whitespace text inside <access-policy>.",
    }
  end
  if #root.children == 0 then
    return {
      ok = false,
      classification = "malformed_policy_entry",
      detail = "<access-policy> missing required <cross-domain-access> element.",
    }
  end

  local entries = {}
  local all_domains, seen_doc_domains = {}, {}
  local all_wildcards, seen_doc_wildcards = {}, {}
  local all_sub_wildcards, seen_doc_sub_wildcards = {}, {}
  local entry_count = 0
  local entries_omitted = 0
  local policy_count = 0
  local resource_count = 0
  local socket_resource_count = 0
  local wildcard_grant_count = 0
  local grants_root_subpaths = false
  local wildcard_detected = false
  local subdomain_wildcard_detected = false
  local wildcard_header_detected = false
  local saw_cda = false

  for _, cda in ipairs(root.children) do
    if cda.name ~= "cross-domain-access" then
      return {
        ok = false,
        classification = "unexpected_policy_element",
        detail = "Unexpected child element <" .. cda.name .. "> inside <access-policy> (expected <cross-domain-access>).",
      }
    end
    if cda.has_text then
      return {
        ok = false,
        classification = "malformed_policy_entry",
        detail = "Unexpected non-whitespace text inside <cross-domain-access>.",
      }
    end
    saw_cda = true

    for _, pol in ipairs(cda.children) do
      if pol.name ~= "policy" then
        return {
          ok = false,
          classification = "unexpected_policy_element",
          detail = "Unexpected child element <" .. pol.name .. "> inside <cross-domain-access> (expected <policy>).",
        }
      end
      if pol.has_text then
        return {
          ok = false,
          classification = "malformed_policy_entry",
          detail = "Unexpected non-whitespace text inside <policy>.",
        }
      end
      policy_count = policy_count + 1
      local policy_wildcard_domains = 0
      local policy_has_grant = false

      for _, pchild in ipairs(pol.children) do
        if pchild.name == "allow-from" then
          if pchild.has_text then
            return {
              ok = false,
              classification = "malformed_policy_entry",
              detail = "Unexpected non-whitespace text inside <allow-from>.",
            }
          end
          local allow_hdrs = nil
          if pchild.attrs["http-request-headers"] ~= nil then
            local ok_h, norm_h = validate_header_pattern_attr(pchild.attrs["http-request-headers"])
            if not ok_h then
              return {
                ok = false,
                classification = "malformed_policy_entry",
                detail = "<allow-from> has invalid http-request-headers attribute.",
              }
            end
            allow_hdrs = norm_h
            if norm_h == "*" then
              wildcard_header_detected = true
            end
          end
          local allow_methods = nil
          if pchild.attrs["http-methods"] ~= nil then
            local ok_m, norm_m = validate_header_pattern_attr(pchild.attrs["http-methods"])
            if not ok_m then
              return {
                ok = false,
                classification = "malformed_policy_entry",
                detail = "<allow-from> has invalid http-methods attribute.",
              }
            end
            allow_methods = norm_m
          end

          for _, dnode in ipairs(pchild.children) do
            if dnode.name ~= "domain" then
              return {
                ok = false,
                classification = "unexpected_policy_element",
                detail = "Unexpected child element <" .. dnode.name .. "> inside <allow-from> (expected <domain>).",
              }
            end
            if #dnode.children > 0 or dnode.has_text then
              return {
                ok = false,
                classification = "malformed_policy_entry",
                detail = "<domain> must be an empty element.",
              }
            end
            local ok_u, norm_uri, wtype = classify_clientaccess_uri(dnode.attrs.uri)
            if not ok_u then
              return {
                ok = false,
                classification = "malformed_policy_entry",
                detail = "<domain> has missing or invalid uri attribute.",
              }
            end

            local entry = {
              element = "domain",
              uri = norm_uri,
              wildcard_type = wtype,
            }
            if allow_hdrs then
              entry.allowed_headers = allow_hdrs
            end
            if allow_methods then
              entry.allowed_methods = allow_methods
            end

            if wtype == "any" then
              wildcard_detected = true
              policy_wildcard_domains = policy_wildcard_domains + 1
              add_unique_bounded(all_wildcards, seen_doc_wildcards, norm_uri, MAX_RECORDED_WILDCARDS)
            elseif wtype == "subdomain" or wtype == "tld" then
              subdomain_wildcard_detected = true
              add_unique_bounded(all_sub_wildcards, seen_doc_sub_wildcards, norm_uri, MAX_RECORDED_WILDCARDS)
            end
            add_unique_bounded(all_domains, seen_doc_domains, norm_uri, MAX_XML_ELEMENTS)

            entry_count = entry_count + 1
            if #entries < MAX_RECORDED_ENTRIES_PER_DOC then
              entries[#entries + 1] = entry
            else
              entries_omitted = entries_omitted + 1
            end
          end
        elseif pchild.name == "grant-to" then
          if pchild.has_text then
            return {
              ok = false,
              classification = "malformed_policy_entry",
              detail = "Unexpected non-whitespace text inside <grant-to>.",
            }
          end
          for _, gnode in ipairs(pchild.children) do
            if gnode.name == "resource" then
              if #gnode.children > 0 or gnode.has_text then
                return {
                  ok = false,
                  classification = "malformed_policy_entry",
                  detail = "<resource> must be an empty element.",
                }
              end
              local rpath = cdp_trim(gnode.attrs.path)
              if rpath == "" or rpath:sub(1, 1) ~= "/" then
                return {
                  ok = false,
                  classification = "malformed_policy_entry",
                  detail = "<resource> has missing or invalid path attribute.",
                }
              end
              local inc = gnode.attrs["include-subpaths"]
              if inc ~= nil then
                local il = cdp_trim(inc):lower()
                if il ~= "true" and il ~= "false" then
                  return {
                    ok = false,
                    classification = "malformed_policy_entry",
                    detail = "<resource> has invalid include-subpaths attribute.",
                  }
                end
                if rpath == "/" and il == "true" then
                  grants_root_subpaths = true
                end
              end
              resource_count = resource_count + 1
              policy_has_grant = true
            elseif gnode.name == "socket-resource" then
              if #gnode.children > 0 or gnode.has_text then
                return {
                  ok = false,
                  classification = "malformed_policy_entry",
                  detail = "<socket-resource> must be an empty element.",
                }
              end
              local sport = cdp_trim(gnode.attrs.port)
              local sproto = cdp_trim(gnode.attrs.protocol):lower()
              if sport == "" or sproto == "" then
                return {
                  ok = false,
                  classification = "malformed_policy_entry",
                  detail = "<socket-resource> requires port and protocol attributes.",
                }
              end
              socket_resource_count = socket_resource_count + 1
              policy_has_grant = true
            else
              return {
                ok = false,
                classification = "unexpected_policy_element",
                detail = "Unexpected child element <" .. gnode.name .. "> inside <grant-to>.",
              }
            end
          end
        else
          return {
            ok = false,
            classification = "unexpected_policy_element",
            detail = "Unexpected child element <" .. pchild.name .. "> inside <policy>.",
          }
        end
      end
      if policy_has_grant then
        wildcard_grant_count = wildcard_grant_count + policy_wildcard_domains
      end
    end
  end

  if not saw_cda then
    return {
      ok = false,
      classification = "malformed_policy_entry",
      detail = "<access-policy> missing <cross-domain-access>.",
    }
  end

  return {
    ok = true,
    entries = entries,
    all_domains = all_domains,
    all_wildcards = all_wildcards,
    all_sub_wildcards = all_sub_wildcards,
    entry_count = entry_count,
    entries_omitted = entries_omitted,
    policy_count = policy_count,
    resource_count = resource_count,
    socket_resource_count = socket_resource_count,
    grants_root_subpaths = grants_root_subpaths,
    wildcard_grant_count = wildcard_grant_count,
    wildcard_detected = wildcard_detected,
    subdomain_wildcard_detected = subdomain_wildcard_detected,
    wildcard_header_detected = wildcard_header_detected,
  }
end

local function is_fatal_dial_error(err_text)
  if type(err_text) ~= "string" then
    return false
  end
  local lower = err_text:lower()
  if lower:find("utf-8", 1, true) or lower:find("utf8", 1, true) or lower:find("body limit", 1, true) then
    return false
  end
  if lower:find("connection refused", 1, true)
    or lower:find("dial tcp", 1, true)
    or lower:find("i/o timeout", 1, true)
    or lower:find("deadline exceeded", 1, true)
    or lower:find("no such host", 1, true)
    or lower:find("network is unreachable", 1, true)
    or lower:find("tls:", 1, true)
    or lower:find("handshake", 1, true) then
    return true
  end
  return false
end

local function is_utf8_conversion_error(err_text)
  if type(err_text) ~= "string" then
    return false
  end
  local lower = err_text:lower()
  return lower:find("utf-8", 1, true) ~= nil or lower:find("utf8", 1, true) ~= nil
end

local function inspect_policy_document(ctx, path, kind)
  local resp = ctx.http_get(path)
  if not resp.ok then
    local err_msg = ctx.sanitize_text(resp.error or "transport error", 160)
    if is_utf8_conversion_error(resp.error) then
      return {
        path = path,
        fetched = true,
        classification = "binary_body",
        valid = false,
        ambiguous = true,
        entry_count = 0,
        wildcard_detected = false,
        subdomain_wildcard_detected = false,
        detail = "Response contained non-UTF-8/binary bytes rejected by runtime UTF-8 boundary.",
      }, false, false
    end
    return {
      path = path,
      fetched = true,
      classification = "request_failed",
      valid = false,
      ambiguous = false,
      transport_failed = true,
      entry_count = 0,
      wildcard_detected = false,
      subdomain_wildcard_detected = false,
      detail = err_msg,
    }, false, is_fatal_dial_error(resp.error)
  end

  local status = resp.status
  local media_type = extract_media_type(resp)
  local doc = {
    path = path,
    fetched = true,
    status = status,
    body_bytes = resp.body_bytes,
    body_truncated = resp.body_truncated == true,
    valid = false,
    ambiguous = false,
    entry_count = 0,
    wildcard_detected = false,
    subdomain_wildcard_detected = false,
  }
  if media_type ~= "" then
    doc.content_type = media_type
  end

  if status == 404 or status == 410 then
    doc.classification = "not_found"
    doc.detail = "HTTP " .. tostring(status) .. " returned; policy document absent."
    return doc, true, false
  end

  if status == 204 then
    doc.classification = "empty"
    doc.detail = "HTTP 204 No Content returned; policy document absent."
    return doc, true, false
  end

  if REDIRECT_STATUSES[status] then
    doc.classification = "redirect_not_followed"
    doc.ambiguous = true
    doc.location_present = resp.has_header("location")
    doc.detail = "HTTP " .. tostring(status) .. " redirect returned; redirects are not followed."
    return doc, true, false
  end

  if status == 401 or status == 407 then
    doc.classification = "auth_challenge"
    doc.ambiguous = true
    doc.detail = "HTTP " .. tostring(status) .. " authentication challenge returned; no credentials sent."
    return doc, true, false
  end

  if status == 403 then
    doc.classification = has_auth_challenge_header(resp) and "auth_challenge" or "access_denied"
    doc.ambiguous = true
    doc.detail = "HTTP 403 prevented reading public policy document."
    return doc, true, false
  end

  if status ~= 200 then
    doc.classification = "ambiguous_status"
    doc.ambiguous = true
    doc.detail = "Non-200 HTTP status " .. tostring(status) .. " is inconclusive."
    return doc, true, false
  end

  if has_auth_challenge_header(resp) then
    doc.classification = "auth_challenge"
    doc.ambiguous = true
    doc.detail = "HTTP 200 response included an authentication challenge header."
    return doc, true, false
  end

  if HTML_MEDIA_TYPES[media_type] then
    doc.classification = "html_response"
    doc.html_detected = true
    doc.soft_404_suspected = true
    doc.ambiguous = true
    doc.detail = "HTTP 200 returned " .. media_type .. " instead of XML policy content."
    return doc, true, false
  end

  if not ALLOWED_POLICY_MEDIA_TYPES[media_type] then
    doc.classification = "unsupported_content_type"
    doc.ambiguous = true
    doc.detail = "HTTP 200 returned unsupported media type '" .. media_type .. "'."
    return doc, true, false
  end

  local raw_body = resp.body_slice or ""
  if raw_body:sub(1, 3) == "\239\187\191" then
    raw_body = raw_body:sub(4)
  end

  if is_binary_body(raw_body) then
    doc.classification = "binary_body"
    doc.ambiguous = true
    doc.detail = "HTTP 200 body contained binary control bytes."
    return doc, true, false
  end

  if cdp_trim(raw_body) == "" then
    doc.classification = "empty_policy_body"
    doc.ambiguous = true
    doc.detail = "HTTP 200 body was empty; cannot validate XML policy."
    return doc, true, false
  end

  if looks_like_html_text(raw_body) then
    doc.classification = "html_response"
    doc.html_detected = true
    doc.soft_404_suspected = true
    doc.ambiguous = true
    doc.detail = "HTTP 200 body contained HTML document markup."
    return doc, true, false
  end

  if resp.body_truncated then
    doc.classification = "incomplete_xml"
    doc.ambiguous = true
    doc.detail = "HTTP 200 body exceeded max_read_bytes (" .. tostring(ctx.limits.max_read_bytes) .. ") and was truncated before full XML validation."
    return doc, true, false
  end

  local xml_res = parse_xml_strict(raw_body)
  if not xml_res.ok then
    if xml_res.kind == "html_response" then
      doc.classification = "html_response"
      doc.html_detected = true
      doc.soft_404_suspected = true
    elseif looks_like_soft_404_text(raw_body) and not cdp_trim(raw_body):match("^<") then
      doc.classification = "soft_404"
      doc.soft_404_suspected = true
    else
      doc.classification = xml_res.kind
    end
    doc.ambiguous = true
    doc.detail = xml_res.detail
    return doc, true, false
  end

  local validated
  if kind == "crossdomain" then
    validated = validate_crossdomain_policy(xml_res)
  else
    validated = validate_clientaccess_policy(xml_res)
  end

  if not validated.ok then
    doc.classification = validated.classification
    doc.ambiguous = true
    if validated.html_detected then
      doc.html_detected = true
    end
    if validated.soft_404_suspected then
      doc.soft_404_suspected = true
    end
    doc.detail = validated.detail
    return doc, true, false
  end

  doc.classification = "valid_policy"
  doc.valid = true
  doc.ambiguous = false
  doc.entry_count = validated.entry_count
  doc.wildcard_detected = validated.wildcard_detected
  doc.subdomain_wildcard_detected = validated.subdomain_wildcard_detected
  if validated.entries_omitted > 0 then
    doc.entries_omitted = validated.entries_omitted
  end
  if #validated.entries > 0 then
    doc.entries = validated.entries
  end

  if kind == "crossdomain" then
    if validated.site_control then
      doc.site_control = validated.site_control
    end
    if validated.identity_policy_count > 0 then
      doc.identity_policy_count = validated.identity_policy_count
    end
    doc.detail = "Validated /crossdomain.xml policy (" .. tostring(validated.entry_count) .. " entry/entries)."
  else
    doc.policy_count = validated.policy_count
    doc.resource_count = validated.resource_count
    doc.socket_resource_count = validated.socket_resource_count
    if validated.grants_root_subpaths then
      doc.grants_root_subpaths = true
    end
    doc.detail = "Validated /clientaccesspolicy.xml policy (" .. tostring(validated.entry_count) .. " domain entry/entries across " .. tostring(validated.policy_count) .. " policy block(s))."
  end

  -- A response-level Flash meta-policy can override the XML grant. Leave
  -- that grant unconfirmed when present or incomplete.
  if kind == "crossdomain" and (resp.has_header("x-permitted-cross-domain-policies")
      or resp.header_truncated("x-permitted-cross-domain-policies")) then
    validated.wildcard_grant_count = 0
  end
  return doc, true, false, validated
end

local function sanitize_doc_for_output(doc)
  local out = {}
  for k, v in pairs(doc) do
    if k ~= "transport_failed" then
      out[k] = v
    end
  end
  return out
end

local POLICY_VANTAGES = { internal = true, external = true, loopback = true }

local function observe_http_cross_domain(ctx)
  local policy = ctx.args
  local restrictive = policy.require_no_wildcard_origins == true
  local cd_doc, cd_http_ok, cd_fatal, cd_val = inspect_policy_document(ctx, CROSSDOMAIN_PATH, "crossdomain")
  local ca_doc, ca_http_ok, ca_val
  if cd_fatal then
    ca_doc = {
      path = CLIENTACCESS_PATH,
      fetched = false,
      classification = "skipped_after_transport_error",
      valid = false,
      ambiguous = false,
      transport_failed = true,
      entry_count = 0,
      wildcard_detected = false,
      subdomain_wildcard_detected = false,
      detail = "Skipped after transport-level connection failure on /crossdomain.xml.",
    }
    ca_http_ok = false
    ca_val = nil
  else
    ca_doc, ca_http_ok, _, ca_val = inspect_policy_document(ctx, CLIENTACCESS_PATH, "clientaccesspolicy")
  end

  local docs = { cd_doc, ca_doc }
  local valid_count, ambiguous_count, not_found_count, failed_count = 0, 0, 0, 0
  local total_entries = 0
  for _, d in ipairs(docs) do
    if d.valid then
      valid_count = valid_count + 1
      total_entries = total_entries + (d.entry_count or 0)
    elseif d.ambiguous then
      ambiguous_count = ambiguous_count + 1
    elseif d.transport_failed then
      failed_count = failed_count + 1
    else
      not_found_count = not_found_count + 1
    end
  end

  local flash_grants = (cd_val and cd_val.wildcard_grant_count) or 0
  local silverlight_grants = (ca_val and ca_val.wildcard_grant_count) or 0

  local findings = {}
  if restrictive then
    if flash_grants > 0 then
      findings[#findings + 1] = {
        id = "flash-wildcard",
        title = "Legacy Flash cross-domain policy grants wildcard domain access",
        severity = "low",
        evidence = "A valid Flash policy at /crossdomain.xml permits all domains in an effective allow-access-from rule.",
        references = { "https://nmap.org/nsedoc/scripts/http-cross-domain-policy.html" },
        metadata = {
          schema_version = 1,
          document_type = "crossdomain",
          wildcard_origin = true,
          applicable_grant_count = flash_grants,
          policy_id = policy.policy_id,
          vantage_class = policy.vantage_class,
          policy_match = true,
        },
      }
    end
    if silverlight_grants > 0 then
      findings[#findings + 1] = {
        id = "silverlight-wildcard",
        title = "Legacy Silverlight policy grants wildcard resource access",
        severity = "low",
        evidence = "A valid Silverlight policy at /clientaccesspolicy.xml grants a wildcard origin access to a defined application resource.",
        references = {
          "https://learn.microsoft.com/en-us/previous-versions/windows/silverlight/dotnet-windows-silverlight/cc645032(v=vs.95)",
        },
        metadata = {
          schema_version = 1,
          document_type = "clientaccesspolicy",
          wildcard_origin = true,
          applicable_grant_count = silverlight_grants,
          policy_id = policy.policy_id,
          vantage_class = policy.vantage_class,
          policy_match = true,
        },
      }
    end
  end

  local http_responses = (cd_http_ok and 1 or 0) + (ca_http_ok and 1 or 0)
  local id_signals, seen_sig = {}, {}
  if cd_http_ok and cd_doc.status then
    add_unique_bounded(id_signals, seen_sig, "http_status_" .. tostring(cd_doc.status), 8)
  end
  if ca_http_ok and ca_doc.status then
    add_unique_bounded(id_signals, seen_sig, "http_status_" .. tostring(ca_doc.status), 8)
  end
  if cd_doc.valid then
    add_unique_bounded(id_signals, seen_sig, "cross_domain_policy_xml", 8)
  end
  if ca_doc.valid then
    add_unique_bounded(id_signals, seen_sig, "client_access_policy_xml", 8)
  end

  local obs = {
    source_nse = "retained/nse/http-cross-domain-policy.nse",
    inventory_only = not restrictive,
    proves_vulnerability = #findings > 0,
    proves_cve = false,
    external_dns_performed = false,
    redirects_followed = false,
    credentials_sent = false,
    checked_paths = { CROSSDOMAIN_PATH, CLIENTACCESS_PATH },
    max_read_bytes = ctx.limits.max_read_bytes,
    policies_found = valid_count > 0,
    valid_document_count = valid_count,
    ambiguous_document_count = ambiguous_count,
    not_found_document_count = not_found_count,
    failed_document_count = failed_count,
    total_entry_count = total_entries,
    flash_wildcard_grant_count = flash_grants,
    silverlight_wildcard_grant_count = silverlight_grants,
    documents = {
      crossdomain = sanitize_doc_for_output(cd_doc),
      clientaccesspolicy = sanitize_doc_for_output(ca_doc),
    },
  }
  if restrictive then
    obs.policy_id = policy.policy_id
    obs.vantage_class = policy.vantage_class
  end

  if #findings > 0 then
    return {
      identity = {
        service = "http",
        confidence = "high",
        signals = id_signals,
        basis = "Endpoint returned HTTP 200 with validated XML cross-domain policy document(s).",
      },
      assessment = {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = "Validated legacy cross-domain policy document(s) contain effective wildcard grant(s) under the selected restrictive policy.",
        observations = obs,
      },
      reason = {
        code = "wildcard_grant_under_policy",
        detail = "A valid effective wildcard grant was observed in this run under the named deployment policy; scoped to clients honoring the legacy policy.",
      },
      findings = findings,
    }
  end

  -- No finding: retain inventory-only/unknown behavior.
  if valid_count > 0 then
    local assess_conf = (ambiguous_count == 0 and failed_count == 0) and "high" or "medium"
    return {
      identity = {
        service = "http",
        confidence = "high",
        signals = id_signals,
        basis = "Endpoint returned HTTP 200 with validated XML cross-domain policy document(s).",
      },
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = assess_conf,
        summary = "Validated cross-domain policy document(s) observed; no effective wildcard grant finding under the selected policy state.",
        observations = obs,
      },
      reason = {
        code = "inventory_only",
        detail = "Policy presence and entries are observational evidence; without an applicable restrictive policy and an effective wildcard grant no finding is emitted.",
      },
    }
  end

  if not_found_count == 2 then
    return {
      identity = {
        service = "http",
        confidence = "medium",
        signals = id_signals,
        basis = "Endpoint returned HTTP responses for /crossdomain.xml and /clientaccesspolicy.xml.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "Neither /crossdomain.xml nor /clientaccesspolicy.xml was present on the endpoint.",
        observations = obs,
      },
      reason = {
        code = "no_policy_documents",
        detail = "Both fixed policy paths returned absence statuses (404/410/204).",
      },
    }
  end

  if http_responses == 0 and failed_count > 0 then
    return {
      identity = {
        confidence = "none",
        basis = "Bounded HTTP requests failed before receiving an HTTP response.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "HTTP requests for /crossdomain.xml and /clientaccesspolicy.xml failed: " .. cd_doc.detail,
        observations = obs,
      },
      reason = {
        code = "request_failed",
        detail = "Endpoint did not yield a usable HTTP response for the fixed policy paths.",
      },
    }
  end

  local reason_code = "ambiguous_policy_response"
  if cd_doc.ambiguous and ca_doc.ambiguous then
    if cd_doc.classification == ca_doc.classification then
      reason_code = cd_doc.classification
    end
  elseif cd_doc.ambiguous then
    reason_code = cd_doc.classification
  elseif ca_doc.ambiguous then
    reason_code = ca_doc.classification
  elseif failed_count > 0 then
    reason_code = "partial_request_failure"
  end
  local identity_block
  if http_responses > 0 then
    identity_block = {
      service = "http",
      confidence = "medium",
      signals = id_signals,
      basis = "Endpoint returned HTTP response(s) that did not contain validated XML policy documents.",
    }
  else
    identity_block = {
      confidence = "none",
      basis = "Responses could not be validated as XML policy documents.",
    }
  end
  return {
    identity = identity_block,
    assessment = {
      verdict = "unknown",
      outcome = "inconclusive",
      confidence = "none",
      summary = "No validated cross-domain policy document observed (" .. cd_doc.path .. ": " .. cd_doc.classification .. "; " .. ca_doc.path .. ": " .. ca_doc.classification .. ").",
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = "One or both fixed policy paths returned an ambiguous, non-XML, malformed, incomplete, redirected, or restricted response.",
    },
  }
end

local function is_truthy_unsupported_flag(val)
  if val == nil or val == false then
    return false
  end
  if type(val) == "string" then
    local lower = cdp_trim(val):lower()
    if lower == "" or lower == "false" or lower == "0" or lower == "no" then
      return false
    end
  end
  return true
end

local MODULE_SPEC = {
  id = "http-cross-domain",
  name = "HTTP Cross-Domain Policy Assessment",
  transport = "tcp",
  capabilities = { "http.get" },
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
      "http-proxy",
      "https-proxy",
      "ssl/http",
      "ssl/https",
      "http-mgmt",
      "https-mgmt",
      "www",
      "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888 },
    require_service = true,
  },
  limits = {
    max_requests = 2,
    max_path_bytes = 256,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_list_items = 48,
    max_signals = 16,
    max_findings = 8,
    max_references = 8,
    max_output_nodes = 512,
    max_output_bytes = 16384,
    max_output_depth = 7,
  },
  validate_args = function(args)
    if is_truthy_unsupported_flag(args["http-cross-domain-policy.domain-lookup"])
      or is_truthy_unsupported_flag(args["domain-lookup"])
      or is_truthy_unsupported_flag(args["domain_lookup"]) then
      return false, "domain-lookup is unsupported: external DNS and third-party lookups are forbidden"
    end
    if args.path ~= nil or args.paths ~= nil or args.url ~= nil then
      return false, "custom path/url arguments are unsupported: only /crossdomain.xml and /clientaccesspolicy.xml are read"
    end
    if is_truthy_unsupported_flag(args.follow_redirects) then
      return false, "follow_redirects is unsupported: redirects are never followed"
    end
    if args.policy ~= nil then
      return false, "use the individual policy arguments"
    end
    if args.policy_id ~= nil or args.vantage_class ~= nil or args.require_no_wildcard_origins ~= nil then
      if type(args.policy_id) ~= "string" or #args.policy_id > 64
        or not args.policy_id:match("^[a-zA-Z0-9][a-zA-Z0-9_.%-]*$")
        or not POLICY_VANTAGES[args.vantage_class] then
        return false, "policy_id and a supported vantage_class are required together"
      end
      if args.require_no_wildcard_origins ~= nil and type(args.require_no_wildcard_origins) ~= "boolean" then
        return false, "require_no_wildcard_origins must be a boolean"
      end
    end
    return true
  end,
  observe = observe_http_cross_domain,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
