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
local TOKEN = "[!#$%%&'*+%-.%^_`|~%w]+"
local REFERENCES = {
  hsts = "https://www.rfc-editor.org/rfc/rfc6797.html",
  frame = "https://www.rfc-editor.org/rfc/rfc7034.html",
  nosniff = "https://fetch.spec.whatwg.org/#x-content-type-options-header",
  csp = "https://www.w3.org/TR/CSP3/",
  mixed = "https://www.w3.org/TR/mixed-content/",
  trace = "https://www.rfc-editor.org/rfc/rfc9110.html#name-trace",
  internal_ip = "https://www.rfc-editor.org/rfc/rfc1918.html",
}
local VANTAGES = { internal = true, external = true, loopback = true }

local function trim(value)
  return value:match("^[ \t]*(.-)[ \t]*$")
end

local function selected_policy(args)
  if type(args.policy_id) ~= "string" or #args.policy_id > 64
      or not args.policy_id:match("^[a-zA-Z0-9][a-zA-Z0-9_.%-]*$")
      or not VANTAGES[args.vantage_class] then
    return nil
  end
  return args
end

-- RFC 6797 permits quoted directive values and escaped characters. Read the
-- complete value before deciding whether the next semicolon is a separator.
local function directive_value(line, pos)
  if line:sub(pos, pos) ~= '"' then
    local value, next_pos = line:match("^(" .. TOKEN .. ")()", pos)
    return value, next_pos
  end
  local value = {}
  pos = pos + 1
  while pos <= #line do
    local ch = line:sub(pos, pos)
    if ch == '"' then return table.concat(value), pos + 1 end
    if ch == "\\" then
      pos = pos + 1
      ch = line:sub(pos, pos)
      if ch == "" or ch:byte() > 127 then return nil end
    end
    value[#value + 1] = ch
    pos = pos + 1
  end
end

local function hsts_state(resp)
  local header = "strict-transport-security"
  if resp.header_truncated(header) then return "unknown" end
  local values = resp.header_values(header)
  if #values == 0 then return "absent" end
  if #values ~= 1 then return "unknown" end

  local line = values[1]
  -- The HTTP host can replace invalid UTF-8, leaving the original field
  -- syntax uncertain. Classify ASCII fields only.
  if line:find("[^\t -~]") then return "unknown" end
  local seen, zero_age = {}, false
  local pos = 1
  while pos <= #line do
    pos = line:match("^[ \t]*()", pos)
    if pos > #line then break end
    if line:sub(pos, pos) ~= ";" then
      local name, after_name = line:match("^(" .. TOKEN .. ")[ \t]*()", pos)
      if not name then return "invalid" end
      name = name:lower()
      if seen[name] then return "invalid" end
      seen[name] = true
      pos = after_name
      local value
      if line:sub(pos, pos) == "=" then
        pos = line:match("^=[ \t]*()", pos)
        value, pos = directive_value(line, pos)
        if value == nil then return "invalid" end
        pos = line:match("^[ \t]*()", pos)
      end
      if name == "max-age" then
        if not value or not value:match("^[0-9]+$") then return "invalid" end
        zero_age = value:match("^0+$") ~= nil
      elseif name == "includesubdomains" and value ~= nil then
        return "invalid"
      end
    end
    if pos <= #line and line:sub(pos, pos) ~= ";" then return "invalid" end
    pos = pos + 1
  end
  if not seen["max-age"] then return "invalid" end
  return zero_age and "zero" or "positive"
end

local function read_tokens(resp, header)
  if resp.header_truncated(header) then return nil end
  local tokens = {}
  for _, value in ipairs(resp.header_values(header)) do
    if value:find("[^\t -~]") then return nil end
    for token in (value .. ","):gmatch("(.-),") do
      tokens[#tokens + 1] = trim(token):lower()
    end
  end
  return tokens
end

local function protection_state(resp, header, valid, legacy)
  local tokens = read_tokens(resp, header)
  if not tokens then return "unknown" end
  if #tokens == 0 then return "absent" end
  for _, token in ipairs(tokens) do
    if legacy and token:match("^allow%-from") then return "unknown" end
    if valid[token] then
      -- Multiple values may be interpreted differently by different browsers.
      return #tokens == 1 and "present" or "unknown"
    end
  end
  return "invalid"
end

local function csp_policies(resp, header)
  if resp.header_truncated(header) then return nil end
  local policies = {}
  for _, value in ipairs(resp.header_values(header)) do
    if value:find("[^\t -~]") then return nil end
    for policy in value:gmatch("[^,]+") do
      local directives = {}
      for raw_part in policy:gmatch("[^;]+") do
        local part = trim(raw_part)
        if part ~= "" then
          local name, tail = part:match("^([a-zA-Z0-9%-]+)(.*)$")
          if not name or (tail ~= "" and not tail:match("^[ \t]")) then return nil end
          name = name:lower()
          if directives[name] == nil then directives[name] = trim(tail) end
        end
      end
      policies[#policies + 1] = directives
    end
  end
  return policies
end

local function html_response(resp)
  if resp.status ~= 200 or resp.has_header("content-disposition") or resp.header_truncated("content-type") then
    return false
  end
  local types = resp.header_values("content-type")
  if #types ~= 1 then return false end
  local value = trim(types[1]):lower()
  return value == "text/html"
    or value:match("^text/html[ \t]*;[ \t]*charset[ \t]*=[ \t]*utf%-8$") ~= nil
    or value:match('^text/html[ \t]*;[ \t]*charset[ \t]*=[ \t]*"utf%-8"$') ~= nil
end

local RESTRICTED_SOURCE = { ["'self'"] = true, ["'none'"] = true }

local function frame_state(resp, enforcing)
  local xfo = protection_state(resp, "x-frame-options", { deny = true, sameorigin = true }, true)
  if xfo == "present" then return "present" end
  if not enforcing or xfo == "unknown" then return "unknown" end
  for _, directives in ipairs(enforcing) do
    local ancestors = directives["frame-ancestors"]
    if ancestors ~= nil then return RESTRICTED_SOURCE[ancestors] and "present" or "unknown" end
  end
  return xfo
end

local SCRIPT_DIRECTIVES = {
  "default-src", "script-src", "script-src-elem", "script-src-attr", "worker-src", "child-src",
  "sandbox", "require-trusted-types-for", "trusted-types",
}

local function report_only_state(resp, enforcing)
  local reporting = csp_policies(resp, "content-security-policy-report-only")
  if not reporting or not enforcing then return "unknown" end
  local script_report = false
  for _, directives in ipairs(reporting) do
    local fallback = directives["script-src"] or directives["default-src"]
    local elements = directives["script-src-elem"] or fallback
    local attributes = directives["script-src-attr"] or fallback
    -- Confirm a script policy in a conservative subset of the source grammar.
    if RESTRICTED_SOURCE[elements] or RESTRICTED_SOURCE[attributes] then script_report = true end
  end
  if not script_report then
    return #reporting == 0 and "absent" or "unknown"
  end
  for _, directives in ipairs(enforcing) do
    for _, name in ipairs(SCRIPT_DIRECTIVES) do
      if directives[name] ~= nil then return "unknown" end
    end
  end

  -- A document can enforce CSP via a meta element. Establish its absence only
  -- for complete, unencoded ASCII documents with no possible meta tag.
  if not resp.body_available or resp.body_truncated or resp.has_header("content-encoding")
      or resp.body_slice:find("[^\t\r\n\f -~]") or resp.body_slice:lower():find("<meta", 1, true) then
    return "unknown"
  end
  return "report-only"
end

-- Server-generated fields that name a redirect target, the serving software or
-- an intermediary. Arbitrary application fields are outside this check.
local ADDRESS_HEADERS = {
  "location", "content-location", "server", "x-backend-server", "x-server-ip", "x-upstream",
  "x-forwarded-server", "via",
}

local function octet(text)
  if #text > 3 or (#text > 1 and text:sub(1, 1) == "0") then return nil end
  local value = tonumber(text)
  return value and value <= 255 and value or nil
end

local function private_block(a, b)
  if a == 10 then return "10.0.0.0/8" end
  if a == 172 and b >= 16 and b <= 31 then return "172.16.0.0/12" end
  if a == 192 and b == 168 then return "192.168.0.0/16" end
end

-- Dotted-quad literals delimited by characters outside [%w.]. In Server, a
-- product version such as nginx/10.0.0.1 is not an address.
local function ipv4_literals(text, product_field)
  local found, pos = {}, 1
  for _ = 1, 64 do
    local s, e, a, b, c, d = text:find("(%d+)%.(%d+)%.(%d+)%.(%d+)", pos)
    if not s then break end
    local before, after = text:sub(s - 1, s - 1), text:sub(e + 1, e + 1)
    local delimited = not before:match("[%w%.]") and not after:match("[%w%.]")
    local version = product_field and before == "/" and text:sub(s - 2, s - 2) ~= "/"
    a, b, c, d = octet(a), octet(b), octet(c), octet(d)
    if delimited and not version and a and b and c and d then
      found[#found + 1] = { ip = text:sub(s, e), a = a, b = b }
    end
    pos = e + 1
  end
  return found
end

-- Literals in the endpoint, the logical host and the requested path are
-- authority or client input, not a disclosure.
local function internal_ip_state(resp, target, path)
  local excluded = {}
  for _, source in ipairs({ target.ip, target.host, path }) do
    if type(source) == "string" and source ~= "" then
      excluded[source] = true
      for _, literal in ipairs(ipv4_literals(source, false)) do excluded[literal.ip] = true end
    end
  end
  local match, named, uncertain = nil, {}, false
  for _, name in ipairs(ADDRESS_HEADERS) do
    -- A cut field value could split a literal, so a truncated field is unknown.
    if resp.header_truncated(name) then
      uncertain = true
    else
      local hit = false
      for _, value in ipairs(resp.header_values(name)) do
        for _, literal in ipairs(ipv4_literals(value, name == "server")) do
          local block = private_block(literal.a, literal.b)
          if block and not excluded[literal.ip] then
            hit = true
            match = match or { header = name, ip = literal.ip, block = block }
          end
        end
      end
      if hit then named[#named + 1] = name end
    end
  end
  if match then return "disclosed", match, named end
  return uncertain and "unknown" or "absent"
end

local function message_http(resp)
  if resp.header_truncated("content-type") then return false end
  local types = resp.header_values("content-type")
  if #types ~= 1 then return false end
  local value = trim(types[1]):lower()
  return value == "message/http" or value:match("^message/http[ \t]*;") ~= nil
end

-- The echoed message must start with this request's TRACE line for the
-- selected path and carry the probe field in its header section.
local function echoes_trace(resp)
  local probe = resp.trace_probe
  local prefix = probe.request_line:match("^(TRACE [^ ]+ )")
  local request_line, probe_seen = nil, false
  local lines = 0
  for raw_line in (resp.body_slice .. "\n"):gmatch("([^\n]*)\n") do
    lines = lines + 1
    if lines > 256 then break end
    local line = raw_line:gsub("\r$", "")
    if request_line == nil then
      if trim(line) ~= "" then
        request_line = line
        if request_line ~= prefix:sub(1, -2) and request_line:sub(1, #prefix) ~= prefix then return false end
      end
    elseif line == "" then
      break
    else
      local name, value = line:match("^([^:]+):(.*)$")
      if name and trim(name):lower() == probe.header and trim(value):lower() == probe.value then
        probe_seen = true
      end
    end
  end
  return request_line ~= nil and probe_seen
end

local function trace_state(trace)
  if not trace.ok or trace.body_truncated then return "unknown" end
  if (trace.http_version == "1.0" or trace.http_version == "1.1") and trace.status == 200
      and message_http(trace) and echoes_trace(trace) then
    return "echoed"
  end
  return "not-echoed"
end

local function observe(ctx)
  local policy = selected_policy(ctx.args)
  local path = policy and policy.path or "/"
  if type(path) ~= "string" or #path > 256 or path:sub(1, 1) ~= "/"
      or path:sub(1, 2) == "//" or path:find("[?#\\%z\1-\32\127]") then
    return {
      assessment = { verdict = "unknown", outcome = "unavailable",
        summary = "The selected response policy route is invalid." },
      reason = { code = "invalid_policy_path" },
    }
  end
  local check_mixed = policy and policy.require_no_mixed_active == true
  -- Explicit opt-in checks. INTERNAL-IP reads the same response; TRACE adds
  -- one request and is sent only after the GET established an HTTP origin.
  local check_internal_ip = ctx.args.check_internal_ip == true
  local check_trace = ctx.args.check_trace == true
  local resp = check_mixed and ctx.http_get_mixed_active(path) or ctx.http_get_selected_origin(path)
  local findings, states = {}, {}
  local scope_known = resp.ok and resp.headers_complete and resp.origin_scheme and resp.origin_class
    and resp.status >= 200 and resp.status <= 599 and resp.status ~= 421

  local function add(id, title, state, directive, reference, required_policy)
    local metadata = {
      response_status = resp.status,
      origin_class = resp.origin_class,
      header_state = state,
      directive = directive,
      observation_complete = true,
    }
    if required_policy then
      metadata.policy_id = policy.policy_id
      metadata.vantage_class = policy.vantage_class
      metadata.policy_match = true
    end
    if state == "zero" then metadata.max_age_seconds = 0 end
    findings[#findings + 1] = {
      id = id, title = title, severity = "low", metadata = metadata, references = { reference },
    }
  end

  states.hsts = "unknown"
  states.frame = "unknown"
  states.nosniff = "unknown"
  states.csp_report_only = "unknown"
  states.mixed_active = "unknown"

  if scope_known and resp.origin_scheme == "https" and resp.origin_class == "dns" then
    local state = hsts_state(resp)
    if state == "absent" then
      add("hsts-absent", "HTTPS response lacks HSTS", state, "strict-transport-security", REFERENCES.hsts)
    elseif policy and policy.require_hsts == true then
      if state == "zero" then
        add("hsts-zero", "HTTPS response declares HSTS max-age zero", state, "max-age", REFERENCES.hsts, true)
      elseif state == "invalid" then
        add("hsts-invalid", "HTTPS response declares malformed HSTS", state, "strict-transport-security",
          REFERENCES.hsts, true)
      end
    end
    if state == "absent" or state == "positive" or (policy and policy.require_hsts == true) then
      states.hsts = state
    end
  end

  if scope_known and policy and resp.status == 200 then
    if check_mixed and resp.origin_scheme == "https" then
      local counts
      states.mixed_active, counts = resp.mixed_active()
      if states.mixed_active == "declared" then
        add("mixed-active", "HTTPS document declares active HTTP references",
          "declared", "mixed-active", REFERENCES.mixed, true)
        findings[#findings].metadata.reference_counts = counts
      end
    end
    if policy.require_nosniff == true then
      states.nosniff = protection_state(resp, "x-content-type-options", { nosniff = true })
      if states.nosniff == "absent" or states.nosniff == "invalid" then
        add("nosniff", "Response lacks required MIME sniffing protection", states.nosniff,
          "x-content-type-options", REFERENCES.nosniff, true)
      end
    end
    if html_response(resp) and (policy.require_frame_restriction == true or policy.require_script_enforcement == true) then
      local enforcing = csp_policies(resp, "content-security-policy")
      if policy.require_frame_restriction == true then
        states.frame = frame_state(resp, enforcing)
        if states.frame == "absent" or states.frame == "invalid" then
          add("frame", "HTML response lacks required framing protection", states.frame, "frame-ancestors",
            REFERENCES.frame, true)
        end
      end
      if policy.require_script_enforcement == true then
        states.csp_report_only = report_only_state(resp, enforcing)
        if states.csp_report_only == "report-only" then
          add("csp-report-only", "HTML response declares script policy in report-only mode", states.csp_report_only,
            "content-security-policy-report-only", REFERENCES.csp, true)
        end
      end
    end
  end

  if check_internal_ip then
    states.internal_ip = "unknown"
    if scope_known then
      local state, match, named = internal_ip_state(resp, ctx.target, path)
      states.internal_ip = state
      if state == "disclosed" then
        add("internal-ip", "HTTP response header discloses a private backend address", state, match.header,
          REFERENCES.internal_ip)
        local metadata = findings[#findings].metadata
        metadata.address_scope = "rfc1918"
        metadata.cidr_block = match.block
        metadata.disclosed_ip = match.ip
        metadata.matched_headers = named
      end
    end
  end

  if check_trace then
    states.trace = "unknown"
    if scope_known then
      local trace = ctx.http_trace(path)
      states.trace = trace_state(trace)
      if states.trace == "echoed" then
        add("trace", "HTTP TRACE echoes the request", "echoed", "TRACE", REFERENCES.trace)
        local metadata = findings[#findings].metadata
        metadata.response_status = trace.status
        metadata.http_version = trace.http_version
        metadata.content_type = "message/http"
        metadata.probe_header_echoed = true
      end
    end
  end

  return {
    identity = { service = resp.origin_scheme, confidence = scope_known and "high" or "none" },
    assessment = {
      verdict = "unknown",
      outcome = #findings > 0 and "matched" or "inconclusive",
      confidence = #findings > 0 and "high" or "none",
      summary = check_trace and (#findings > 0 and "Matched policy conditions on the selected GET and TRACE responses."
          or "No policy finding established on the selected GET and TRACE responses.")
        or #findings > 0 and "Matched policy conditions on the selected GET response."
        or "No policy finding established on the selected GET response.",
      observations = { conditions = states, response_status = resp.status, origin_class = resp.origin_class,
        response_scheme = resp.origin_scheme },
    },
    findings = findings,
  }
end

local MODULE_SPEC = {
  id = "http-response-policy",
  name = "HTTP Response Policy",
  transport = "tcp",
  capabilities = { "http.get", "tcp.exchange" },
  limits = { max_requests = 2, max_read_bytes = 16384 },
  -- One selected GET unless TRACE is selected.
  request_budget = function(args)
    return args.check_trace == true and 2 or 1
  end,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
