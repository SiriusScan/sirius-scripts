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

local READ_ONLY_CAPABILITIES = {
  ["http.get"] = "tcp",
  ["http.head"] = "tcp",
  ["tcp.exchange"] = "tcp",
  ["udp.exchange"] = "udp",
}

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
  max_read_bytes = 16384,
  max_string_bytes = 512,
  max_list_items = 64,
  max_signals = 32,
  max_findings = 32,
  max_references = 16,
  max_output_nodes = 512,
  max_output_bytes = 16384,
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
      if type(cap) ~= "string" or not READ_ONLY_CAPABILITIES[cap] then
        error("unsupported or non-read-only capability: " .. tostring(cap))
      end
      if READ_ONLY_CAPABILITIES[cap] ~= spec.transport then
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
    observe = spec.observe,
  }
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
      error("unsupported dispatch_mode (expected 'disabled', 'permissive', or 'identity-filtered')")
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
    body_bytes = body_bytes,
    body_truncated = body_truncated,
    body_slice = body_slice,
    tls_parameters = function()
      local tls = response.tls
      if type(tls) ~= "table" then return nil, nil end
      local version, suite = tls.version, tls.cipher_suite
      if type(version) ~= "number" or version % 1 ~= 0 or version < 0 or version > 65535
          or type(suite) ~= "string" or #suite == 0 or #suite > 128 then
        return nil, nil
      end
      return version, suite
    end,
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

local function make_context(cfg, target, args, mode)
  local limits = cfg.limits
  local io_state = {
    requests_attempted = 0,
    requests_succeeded = 0,
    requests_failed = 0,
    bytes_received = 0,
    max_requests = limits.max_requests,
  }

  local function require_cap(name)
    if not cfg.capabilities[name] then
      error("capability '" .. name .. "' is not declared in MODULE_SPEC.capabilities")
    end
  end

  local function consume_budget()
    if io_state.requests_attempted >= limits.max_requests then
      return false
    end
    io_state.requests_attempted = io_state.requests_attempted + 1
    return true
  end

  local function do_http(cap_name, path, headers)
    require_cap(cap_name)
    if target.protocol ~= "tcp" or not is_integer(target.port) or target.port < 1 then
      error(cap_name .. " requires an explicit TCP endpoint")
    end
    validate_origin_path(path, limits.max_path_bytes)
    local clean_headers = validate_request_headers(headers, limits)
    if not consume_budget() then
      return {
        ok = false,
        error_code = "request_budget_exceeded",
        error = "Invocation exceeded max_requests (" .. tostring(limits.max_requests) .. ").",
      }
    end
    local ok, response
    if clean_headers then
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

  -- Each public accessor fixes both the request and its response framing.
  local function fixed_tcp_request(payload, framing)
    require_cap("tcp.exchange")
    if target.protocol ~= "tcp" or not is_integer(target.port) or target.port < 1 or target.tls == true then
      error("plaintext TCP observation requires an explicit plaintext TCP endpoint")
    end
    if not consume_budget() then
      return { ok = false, error_code = "request_budget_exceeded" }
    end
    local ok, response = pcall(sirius.call, "tcp.exchange", payload, framing)
    if not ok or type(response) ~= "table" or type(response.data) ~= "string" then
      io_state.requests_failed = io_state.requests_failed + 1
      return { ok = false, error_code = "transport_error" }
    end
    io_state.requests_succeeded = io_state.requests_succeeded + 1
    local data = response.data
    io_state.bytes_received = io_state.bytes_received + #data
    if response.truncated == true or #data > limits.max_read_bytes
      or (framing == -1 and response.eof ~= true)
      or (is_integer(framing) and framing > 0 and #data ~= framing)
      or (framing == "\n" and data:sub(-1) ~= "\n") then
      return { ok = false, error_code = "response_incomplete" }
    end
    return { ok = true, data = data }
  end

  local function fixed_udp_request(payload, max_cap, label)
    require_cap("udp.exchange")
    if target.protocol ~= "udp" or not is_integer(target.port) or target.port < 1 or target.tls == true then
      error(label .. " requires an explicit plaintext UDP endpoint")
    end
    if not consume_budget() then
      return { ok = false, error_code = "request_budget_exceeded" }
    end
    local read_cap = math.min(limits.max_read_bytes, max_cap)
    local ok, response = pcall(sirius.call, "udp.exchange", payload, read_cap)
    if not ok or type(response) ~= "table" or type(response.data) ~= "string" then
      io_state.requests_failed = io_state.requests_failed + 1
      return { ok = false, error_code = "transport_error" }
    end
    io_state.requests_succeeded = io_state.requests_succeeded + 1
    local data = response.data
    io_state.bytes_received = io_state.bytes_received + #data
    if response.truncated == true or #data > read_cap then
      return { ok = false, error_code = "response_incomplete" }
    end
    return { ok = true, data = data }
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

  local ctx = {
    target = target_copy,
    args = args or {},
    mode = mode,
    limits = limits_copy,
    http_get = function(path, headers)
      return do_http("http.get", path, headers)
    end,
    http_head = function(path, headers)
      return do_http("http.head", path, headers)
    end,
    gopher_root = function()
      return fixed_tcp_request("\r\n", -1)
    end,
    rsync_module_list = function()
      return fixed_tcp_request("@RSYNCD: 29\n\n", -1)
    end,
    uptime_agent_version = function()
      return fixed_tcp_request("ver\n", "\n")
    end,
    gpsd_greeting = function()
      return fixed_tcp_request("", "\n")
    end,
    sql_browser_default_instance = function(...)
      require_cap("udp.exchange")
      if select("#", ...) ~= 0 then
        error("SQL Browser default-instance observation takes no arguments")
      end
      if target.protocol ~= "udp" or not is_integer(target.port) or target.port < 1 or target.tls == true then
        error("SQL Browser observation requires an explicit plaintext UDP endpoint")
      end
      if not consume_budget() then
        return { ok = false, error_code = "request_budget_exceeded" }
      end
      -- [MC-SQLR] 2.2.3 and 2.2.5: CLNT_UCAST_INST and a 3-byte reply header.
      local ok, response = pcall(sirius.call, "udp.exchange", "\4MSSQLSERVER\0", math.min(limits.max_read_bytes, 1027))
      if not ok or type(response) ~= "table" or type(response.data) ~= "string" then
        io_state.requests_failed = io_state.requests_failed + 1
        return { ok = false, error_code = "transport_error" }
      end
      io_state.requests_succeeded = io_state.requests_succeeded + 1
      io_state.bytes_received = io_state.bytes_received + #response.data
      return { ok = true, data = response.data }
    end,
    nbd_greeting = function()
      return fixed_tcp_request("", 18)
    end,
    redis_server_info = function()
      -- A nonempty INFO Server section ends in CRLF before the bulk terminator.
      return fixed_tcp_request("*2\r\n$4\r\nINFO\r\n$6\r\nSERVER\r\n", "\r\n\r\n")
    end,
    weblogic_t3_handshake = function(...)
      if select("#", ...) ~= 0 then
        error("WebLogic T3 handshake observation takes no arguments")
      end
      return fixed_tcp_request("t3 12.1.2\nAS:2048\nHL:19\n\n", "\n")
    end,
    weblogic_t3_echo_check = function(...)
      if select("#", ...) ~= 0 then
        error("WebLogic T3 echo-check observation takes no arguments")
      end
      return fixed_tcp_request("t3 11.1.2\nAS:2048\nHL:19\n\n", "\n")
    end,
    wsdd_probe_devices = function(...)
      if select("#", ...) ~= 0 then
        error("WS-Discovery device probe takes no arguments")
      end
      return fixed_udp_request(
        [=[<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><env:Header><wsd:AppSequence InstanceId="1285624958737" MessageNumber="1" SequenceId="urn:uuid:00000000-0000-4000-8000-000000000001"/><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:00000000-0000-4000-8000-000000000001</wsa:MessageID></env:Header><env:Body><wsd:Probe/></env:Body></env:Envelope>]=],
        16384,
        "WS-Discovery observation"
      )
    end,
    wsdd_probe_wcf_services = function(...)
      if select("#", ...) ~= 0 then
        error("WS-Discovery WCF probe takes no arguments")
      end
      return fixed_udp_request(
        [=[<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing"><s:Header><a:Action s:mustUnderstand="1">http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01/Probe</a:Action><a:MessageID>urn:uuid:00000000-0000-4000-8000-000000000002</a:MessageID><a:To s:mustUnderstand="1">urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01</a:To></s:Header><s:Body><Probe xmlns="http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"><Duration xmlns="http://schemas.microsoft.com/ws/2008/06/discovery">PT20S</Duration></Probe></s:Body></s:Envelope>]=],
        16384,
        "WS-Discovery observation"
      )
    end,
    jenkins_udp_discovery = function(...)
      if select("#", ...) ~= 0 then
        error("Jenkins UDP discovery observation takes no arguments")
      end
      return fixed_udp_request("JENKINSUDP", 4096, "Jenkins UDP discovery observation")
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
    error("findings exceed maximum " .. tostring(limits.max_findings) .. " entries")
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

local function build_skipped_action_output(cfg, target, decision)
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
        max_requests = limits.max_requests,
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
        if not decision.allow then return build_skipped_action_output(cfg, target, decision) end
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
-- Native Sirius observation spec for Apache Hadoop Secondary NameNode HTTP
-- status page (zero-auth replacement for retained/nse/hadoop-secondary-namenode-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Makes one fixed-path, credential-free, read-only GET request to /status.jsp
-- on the caller-supplied endpoint. Reports only corroborated Secondary NameNode
-- role, optional version metadata, and aggregate checkpoint state without
-- following redirects/links, adding targets, or exposing host/node names,
-- file paths, backend NameNode addresses, user details, or raw response bodies.
-- Inventory observation only: always verdict = "unknown".

local FIXED_PATH = "/status.jsp"
local MAX_READ_BYTES = 16384
local MAX_TAG_SCAN_BYTES = 512
local MAX_INPUTS = 64
local MAX_FORMS = 16
local MAX_ANCHORS = 64
local MAX_ROWS = 64
local MAX_ROW_SLICE = 512
local MAX_PRE_BLOCKS = 8
local MAX_PRE_BYTES = 4096
local MAX_PRE_LINES = 64
local MAX_LINE_BYTES = 256

local REDIRECT_STATUSES = { [301] = true, [302] = true, [303] = true, [307] = true, [308] = true }

local VALID_SIZE_UNITS = {
  b = "B", kb = "KB", mb = "MB", gb = "GB", tb = "TB", pb = "PB", eb = "EB",
  kib = "KiB", mib = "MiB", gib = "GiB", tib = "TiB", pib = "PiB", eib = "EiB",
}

local function trim(s)
  return type(s) == "string" and (s:match("^%s*(.-)%s*$") or "") or ""
end

local function collapse_ws(s)
  return type(s) == "string" and trim(s:gsub("[%c%s]+", " ")) or ""
end

local function strip_tags(s)
  if type(s) ~= "string" then return "" end
  if #s > 512 then s = s:sub(1, 512) end
  return collapse_ws(s:gsub("<[^>]*>", " "))
end

-- Work around pinned golua string.find(..., init, true) returning init-relative
-- offsets when init > 1 while remaining identical under standard Lua 5.4.
local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local rel_s, rel_e = s:sub(init):find(needle, 1, true)
  if not rel_s then return nil end
  return init + rel_s - 1, init + rel_e - 1
end

local function is_tag_boundary(s, idx)
  local ch = s:sub(idx, idx)
  return ch ~= "" and ch:match("[%s/>]") ~= nil
end

local function find_next_tag(s, prefix, init)
  local pos, iters = init, 0
  while pos <= #s and iters < 64 do
    iters = iters + 1
    local idx = find_plain(s, prefix, pos)
    if not idx then return nil end
    if is_tag_boundary(s, idx + #prefix) then return idx end
    pos = idx + #prefix
  end
  return nil
end

local function min_present(...)
  local best = nil
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    if v and (best == nil or v < best) then best = v end
  end
  return best
end

local function extract_attr(tag, attr_name)
  local lower, pos, iters = tag:lower(), 1, 0
  while pos <= #lower and iters < 32 do
    iters = iters + 1
    local s, e = find_plain(lower, attr_name, pos)
    if not s then return nil end
    local prev = s > 1 and lower:sub(s - 1, s - 1) or " "
    if prev:match("[%s<]") then
      local eq = lower:match("^%s*=%s*()", e + 1)
      if eq then
        local q = tag:sub(eq, eq)
        if q == '"' or q == "'" then
          local close = find_plain(tag, q, eq + 1)
          return close and tag:sub(eq + 1, close - 1) or nil
        end
        return tag:match("^([^%s>\"']+)", eq)
      end
    end
    pos = e + 1
  end
  return nil
end

local public_media_types = {
  ["text/html"] = true, ["application/xhtml+xml"] = true, ["application/json"] = true,
  ["text/plain"] = true, ["application/octet-stream"] = true, ["application/xml"] = true,
}
local public_schemes = { basic = true, bearer = true, digest = true, negotiate = true, ntlm = true }

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then return nil end
  local before_semi = raw:match("^([^;]+)")
  local media = before_semi and trim(before_semi):lower() or ""
  return public_media_types[media] and media or "other"
end

local function auth_scheme_only(raw)
  if type(raw) ~= "string" or raw == "" then return nil end
  local scheme = trim(raw):lower():match("^([^%s,]+)")
  return public_schemes[scheme] and scheme or "other"
end

local function is_binary_body(body)
  local head = body:sub(1, 1024)
  if head:find("\0", 1, true) then return true end
  local control = 0
  for i = 1, #head do
    local b = head:byte(i)
    if b < 9 or (b > 13 and b < 32) or b == 127 then control = control + 1 end
  end
  return #head > 0 and (control * 10 > #head)
end

local function extract_tag_inners(flat_lower, tag_name, max_span, max_matches)
  local open_prefix, close_tag = "<" .. tag_name, "</" .. tag_name .. ">"
  local results, pos, attempts, iters = {}, 1, 0, 0
  local limit_attempts = math.max(max_matches * 4, 16)
  while iters < 256 and attempts < limit_attempts and #results < max_matches do
    iters = iters + 1
    local start_pos = find_plain(flat_lower, open_prefix, pos)
    if not start_pos then break end
    local after_idx = start_pos + #open_prefix
    if is_tag_boundary(flat_lower, after_idx) then
      attempts = attempts + 1
      local gt_pos = find_plain(flat_lower, ">", after_idx)
      if not gt_pos or (gt_pos - start_pos) > MAX_TAG_SCAN_BYTES then
        pos = after_idx
      else
        local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
        if close_pos and (close_pos - gt_pos) <= max_span then
          results[#results + 1] = flat_lower:sub(gt_pos + 1, close_pos - 1)
          pos = close_pos + #close_tag
        else
          pos = gt_pos + 1
        end
      end
    else
      pos = after_idx
    end
  end
  return results
end

local function looks_like_error_heading(text)
  return text ~= "" and (
    text:find("%f[%d]404%f[%D]") ~= nil
    or text:find("not%s+found") ~= nil
    or text:find("does%s+not%s+exist") ~= nil
    or text:find("error%s+404") ~= nil
  )
end

local function is_soft_404_html(flat_lower, titles, h1s)
  for _, list in ipairs({ titles, h1s }) do
    for _, raw in ipairs(list) do
      if looks_like_error_heading(strip_tags(raw)) then return true end
    end
  end
  return flat_lower:find("404%s+not%s+found") ~= nil
    or flat_lower:find("error%s+404%f[%D]") ~= nil
    or flat_lower:find("page%s+not%s+found") ~= nil
    or flat_lower:find("file%s+not%s+found") ~= nil
    or flat_lower:find("cannot%s+get%s+/") ~= nil
    or flat_lower:find("was%s+not%s+found%s+on%s+this%s+server") ~= nil
    or flat_lower:find("resource%s+not%s+found") ~= nil
    or flat_lower:find("does%s+not%s+exist") ~= nil
end

local function detect_login_wall(flat_lower, titles)
  local pos, input_count, iters = 1, 0, 0
  while pos <= #flat_lower and input_count < MAX_INPUTS and iters < 256 do
    iters = iters + 1
    local s = find_plain(flat_lower, "<input", pos)
    if not s then break end
    if is_tag_boundary(flat_lower, s + 6) then
      input_count = input_count + 1
      local gt = find_plain(flat_lower, ">", s + 6)
      if not gt then break end
      if gt - s <= MAX_TAG_SCAN_BYTES and (extract_attr(flat_lower:sub(s, gt), "type") or ""):lower() == "password" then
        return true, "html_login_form"
      end
      pos = gt + 1
    else
      pos = s + 6
    end
  end

  local title = titles[1] and strip_tags(titles[1]) or ""
  local login_title = title:find("sign%s*in") ~= nil
    or title:find("log%s*in") ~= nil
    or title:find("single%s+sign%-on") ~= nil
    or title:find("authentication%s+required") ~= nil

  local form_count
  pos, form_count, iters = 1, 0, 0
  while pos <= #flat_lower and form_count < MAX_FORMS and iters < 128 do
    iters = iters + 1
    local s = find_plain(flat_lower, "<form", pos)
    if not s then break end
    if is_tag_boundary(flat_lower, s + 5) then
      form_count = form_count + 1
      local gt = find_plain(flat_lower, ">", s + 5)
      if not gt then break end
      if gt - s <= MAX_TAG_SCAN_BYTES then
        local tag = flat_lower:sub(s, gt)
        if (tag:find("login") or tag:find("signin") or tag:find("sign%-in") or tag:find("auth") or tag:find("sso"))
          and (input_count > 0 or login_title) then
          return true, "html_login_form"
        end
      end
      pos = gt + 1
    else
      pos = s + 5
    end
  end

  if login_title and (
    form_count > 0
    or flat_lower:find("oauth", 1, true)
    or flat_lower:find("saml", 1, true)
    or flat_lower:find("openid", 1, true)
    or flat_lower:find("single sign-on", 1, true)
  ) then
    return true, "html_login_page"
  end
  return false, nil
end

local function parse_nonneg_int(raw)
  local digits = collapse_ws(raw):match("^(%d+)$")
  if not digits or #digits > 15 then return nil end
  local n = tonumber(digits)
  return (n and math.type(n) == "integer" and n >= 0) and n or nil
end

local function parse_timestamp_field(raw)
  local s = collapse_ws(raw)
  local weekday, month = s:match("^(%a%a%a) (%a%a%a) %d%d? %d%d:%d%d:%d%d %u%u%u?%u?%u? %d%d%d%d$")
  if weekday and (" Sun Mon Tue Wed Thu Fri Sat "):find(" " .. weekday .. " ", 1, true)
      and (" Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec "):find(" " .. month .. " ", 1, true) then
    return s
  end
  local clock = s:match("^%d%d%d%d%-%d%d%-%d%d[T ](.+)$")
  if clock then
    clock = clock:gsub("Z$", ""):gsub("[+-]%d%d:%d%d$", "")
    if clock:match("^%d%d:%d%d$") or clock:match("^%d%d:%d%d:%d%d$") or clock:match("^%d%d:%d%d:%d%d%.%d%d?%d?$") then
      return s
    end
  end
  return nil
end

local function parse_version_field(raw)
  if type(raw) ~= "string" or raw == "" then return nil, nil end
  local comma = raw:find(",", 1, true)
  local ver_raw = trim(comma and raw:sub(1, comma - 1) or raw)
  local rev_raw = comma and trim(raw:sub(comma + 1)) or ""
  local release, suffix = ver_raw:match("^(%d+%.%d+%.%d+)(.*)$")
  if not release then release, suffix = ver_raw:match("^(%d+%.%d+)(.*)$") end
  if not release or #ver_raw > 32 then
    return nil, nil
  end
  if suffix ~= "" then
    local tag = suffix:lower()
    if tag ~= "-snapshot" and not tag:match("^%-rc%-?%d+$") and not tag:match("^%-cdh%d+[u%.%d]*$")
        and not tag:match("^%-beta%-?%d*$") and not tag:match("^%-alpha%-?%d*$") then
      return nil, nil
    end
  end
  local revision = nil
  local hash = rev_raw:match("^r?(%x+)$")
  if (hash and #hash >= 7 and #hash <= 64) or (#rev_raw <= 16 and rev_raw:match("^r%d+$")) then
    revision = rev_raw
  end
  return ver_raw, revision
end

-- Extract only compile timestamp from Hadoop's Compiled field, omitting builder
-- usernames ("by <user>"), branch names ("from <branch>"), and build hosts ("on <host>").
local function parse_compiled_field(raw)
  if type(raw) ~= "string" or raw == "" then return nil, false end
  local lower, cut_idx = raw:lower(), nil
  for _, pat in ipairs({ "%s+by%s+", "%s+from%s+", "%s+on%s+" }) do
    local idx = lower:find(pat)
    if idx and (cut_idx == nil or idx < cut_idx) then cut_idx = idx end
  end
  local date_part = trim(cut_idx and raw:sub(1, cut_idx - 1) or raw)
  return parse_timestamp_field(date_part), cut_idx ~= nil
end

local function parse_capacity_size(raw)
  local s = collapse_ws(raw)
  if #s < 2 or #s > 32 then return nil end
  local num, unit = s:match("^([0-9]+%.?[0-9]*)%s*([A-Za-z]+)$")
  if not num or not unit or num:sub(-1) == "." then return nil end
  local canon = VALID_SIZE_UNITS[unit:lower()]
  local n = canon and tonumber(num)
  return (n and n >= 0) and (num .. " " .. canon) or nil
end

local function parse_period_seconds(raw)
  local s = collapse_ws(raw):lower()
  local digits, unit = s:match("^(%d+)%s*([a-z]*)$")
  local n = digits and parse_nonneg_int(digits) or nil
  if not n then return nil end
  if unit == "" or unit == "s" or unit == "sec" or unit == "secs" or unit == "second" or unit == "seconds" then
    return n
  elseif unit == "m" or unit == "min" or unit == "mins" or unit == "minute" or unit == "minutes" then
    return n * 60
  elseif unit == "h" or unit == "hr" or unit == "hrs" or unit == "hour" or unit == "hours" then
    return n * 3600
  end
  return nil
end

local function parse_checkpoint_size(raw)
  local s = collapse_ws(raw)
  local main, bytes_str = s:match("^(.-)%s*%(%s*=%s*(%d+)%s+[Bb][Yy][Tt][Ee][Ss]?%s*%)$")
  local size_val = parse_capacity_size(main or s)
  local size_bytes = bytes_str and parse_nonneg_int(bytes_str) or nil
  return size_val, size_bytes
end

local function parse_transactions(raw)
  local s = collapse_ws(raw):lower()
  local digits = s:match("^(%d+)$")
    or s:match("^(%d+)%s+txns?$")
    or s:match("^(%d+)%s+transactions?$")
  return digits and parse_nonneg_int(digits) or nil
end

local function parse_last_checkpoint(raw)
  local s = collapse_ws(raw)
  local lower = s:lower()
  if lower == "" then return nil, nil, nil end
  if lower == "never" or lower == "none" or lower == "n/a" or lower == "(never)" or lower:find("%(%s*never%s*%)$") then
    return "never", nil, nil
  end
  local main, age_str = s:match("^(.-)%s*%(%s*(%d+)%s+[Ss][Ee][Cc][A-Za-z]*%s+[Aa][Gg][Oo]%s*%)$")
  local ts = parse_timestamp_field(main or s)
  if not ts then return nil, nil, nil end
  local age = age_str and parse_nonneg_int(age_str) or nil
  return "recorded", ts, age
end

-- Count configured checkpoint directories without retaining or emitting any paths.
local function parse_dir_list_count(raw)
  local s = collapse_ws(raw)
  if s == "" then return nil end
  local inner = s:match("^%[(.-)%]$")
  if inner == nil then
    return (s:find("/", 1, true) or s:find("\\", 1, true)) and 1 or nil
  end
  inner = trim(inner)
  if inner == "" then return 0 end
  local count = 0
  for item in inner:gmatch("[^,]+") do
    if trim(item) ~= "" then
      count = count + 1
      if count >= 64 then break end
    end
  end
  return count
end

-- Extract label/value cell pairs from classic Hadoop JSP tables (handles both
-- unclosed <td>/<tr> and closed </td>/</tr> tags, plus 2-col and 3-col ':' layouts).
local function extract_table_pairs(flat_body, flat_lower, body_truncated)
  local pairs_out = {}
  if #flat_body ~= #flat_lower then return pairs_out end
  local pos, rows, iters = 1, 0, 0
  while pos <= #flat_lower and rows < MAX_ROWS and iters < 256 do
    iters = iters + 1
    local tr_s = find_next_tag(flat_lower, "<tr", pos)
    if not tr_s then break end
    local tr_gt = find_plain(flat_lower, ">", tr_s + 3)
    if not tr_gt then break end
    if tr_gt - tr_s > MAX_TAG_SCAN_BYTES then
      pos = tr_s + 3
    else
      rows = rows + 1
      local close_tr = find_plain(flat_lower, "</tr>", tr_gt + 1)
      local next_tr = find_next_tag(flat_lower, "<tr", tr_gt + 1)
      local close_tbl = find_plain(flat_lower, "</table>", tr_gt + 1)
      local row_end = min_present(close_tr, next_tr, close_tbl)
      if not row_end then
        if body_truncated then break end
        row_end = #flat_lower + 1
      end

      local slice_end = math.min(row_end - 1, tr_gt + MAX_ROW_SLICE)
      if slice_end > tr_gt then
        local row_l = flat_lower:sub(tr_gt + 1, slice_end)
        local row_r = flat_body:sub(tr_gt + 1, slice_end)
        local cells, cpos, citers = {}, 1, 0
        while cpos <= #row_l and #cells < 4 and citers < 16 do
          citers = citers + 1
          local cs = min_present(find_next_tag(row_l, "<td", cpos), find_next_tag(row_l, "<th", cpos))
          if not cs then break end
          local cgt = find_plain(row_l, ">", cs + 3)
          if not cgt or cgt - cs > MAX_TAG_SCAN_BYTES then break end
          local close_td = find_plain(row_l, "</td>", cgt + 1)
          local close_th = find_plain(row_l, "</th>", cgt + 1)
          local cend = min_present(
            close_td, close_th,
            find_next_tag(row_l, "<td", cgt + 1),
            find_next_tag(row_l, "<th", cgt + 1)
          ) or (#row_l + 1)
          cells[#cells + 1] = strip_tags(row_r:sub(cgt + 1, cend - 1))
          cpos = (cend == close_td or cend == close_th) and (cend + 5) or cend
        end

        if #cells >= 2 and cells[1] ~= "" then
          local label = trim(cells[1]:lower():gsub(":%s*$", ""))
          local val = (#cells >= 3 and cells[2] == ":") and cells[3] or (cells[2] ~= ":" and cells[2] or nil)
          if label ~= "" and val and val ~= "" then
            pairs_out[#pairs_out + 1] = { label = label, value = val }
          end
        end
      end

      pos = (row_end == close_tr) and (close_tr + 5)
        or (row_end == close_tbl) and (close_tbl + 8)
        or row_end
    end
  end
  return pairs_out
end

-- Extract bounded "Label : Value" lines from <pre> blocks rendered by SecondaryNameNode.toString().
local function extract_pre_pairs(head, body_truncated)
  local pairs_out = {}
  local head_lower = head:lower()
  if #head ~= #head_lower then return pairs_out end
  local pos, blocks, iters = 1, 0, 0
  while pos <= #head_lower and blocks < MAX_PRE_BLOCKS and iters < 64 do
    iters = iters + 1
    local s = find_next_tag(head_lower, "<pre", pos)
    if not s then break end
    local gt = find_plain(head_lower, ">", s + 4)
    if not gt then break end
    if gt - s > MAX_TAG_SCAN_BYTES then
      pos = s + 4
    else
      blocks = blocks + 1
      local close_pre = find_plain(head_lower, "</pre>", gt + 1)
      local slice = nil
      if close_pre then
        if (close_pre - 1) <= (gt + MAX_PRE_BYTES) then
          slice = head:sub(gt + 1, close_pre - 1)
        else
          local raw_slice = head:sub(gt + 1, gt + MAX_PRE_BYTES)
          local last_nl = raw_slice:match("^.*()\n")
          slice = last_nl and raw_slice:sub(1, last_nl - 1) or ""
        end
        pos = close_pre + 6
      elseif body_truncated then
        local raw_slice = head:sub(gt + 1, math.min(#head, gt + MAX_PRE_BYTES))
        local last_nl = raw_slice:match("^.*()\n")
        slice = last_nl and raw_slice:sub(1, last_nl - 1) or ""
        pos = #head_lower + 1
      else
        pos = gt + 1
      end

      if slice and slice ~= "" then
        local lpos, lines = 1, 0
        while lpos <= #slice and lines < MAX_PRE_LINES do
          lines = lines + 1
          local nl = find_plain(slice, "\n", lpos)
          local line_end = nl and (nl - 1) or #slice
          local raw_line = slice:sub(lpos, math.min(line_end, lpos + MAX_LINE_BYTES - 1))
          lpos = nl and (nl + 1) or (#slice + 1)
          local clean_line = strip_tags(raw_line)
          local raw_label, raw_val = clean_line:match("^([A-Za-z][A-Za-z0-9%s%._%-]-)%s*:%s*(.+)$")
          if raw_label and raw_val then
            local label = collapse_ws(raw_label):lower()
            local val = collapse_ws(raw_val)
            if label ~= "" and val ~= "" then
              pairs_out[#pairs_out + 1] = { label = label, value = val }
            end
          end
        end
      end
    end
  end
  return pairs_out
end

local function analyze_secondary_namenode_html(head, body_truncated)
  local flat_body = head:gsub("[%c]+", " ")
  local flat_lower = flat_body:lower()
  local signals, seen = {}, {}
  local primary_count, secondary_specific_count, corroborating_count = 0, 0, 0

  local function record(name, category)
    if seen[name] then return end
    seen[name] = true
    signals[#signals + 1] = name
    if category == "primary" then
      primary_count = primary_count + 1
    elseif category == "secondary" then
      secondary_specific_count = secondary_specific_count + 1
      corroborating_count = corroborating_count + 1
    else
      corroborating_count = corroborating_count + 1
    end
  end

  local has_closing_html = find_plain(flat_lower, "</html>") ~= nil or find_plain(flat_lower, "</body>") ~= nil
  local titles = extract_tag_inners(flat_lower, "title", 256, 2)
  local h1s = extract_tag_inners(flat_lower, "h1", 512, 4)

  local login_wall, login_reason = detect_login_wall(flat_lower, titles)
  if login_wall then
    return {
      login_wall = true, login_reason = login_reason, has_closing_html = has_closing_html,
      signals = {}, primary_count = 0, corroborating_count = 0, matched = false, soft_404 = false,
    }
  end

  for _, raw in ipairs(titles) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("hadoop", 1, true) and text:find("secondary%s*name%s*node%f[%W]") then
      record("secondary_namenode_title", "primary")
      break
    end
  end

  for _, raw in ipairs(h1s) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("secondary%s*name%s*node%f[%W]") then
      record("secondary_namenode_heading", "primary")
      break
    end
  end

  -- Anchors: boolean signals only; never capture or emit hrefs/paths.
  local logs_link_present = false
  local pos, anchor_count, iters = 1, 0, 0
  while pos <= #flat_lower and anchor_count < MAX_ANCHORS and iters < 256 do
    iters = iters + 1
    local s = find_plain(flat_lower, "<a", pos)
    if not s then break end
    if flat_lower:sub(s + 2, s + 2):match("%s") then
      anchor_count = anchor_count + 1
      local gt = find_plain(flat_lower, ">", s + 3)
      if not gt then break end
      local close = find_plain(flat_lower, "</a>", gt + 1)
      if close and gt - s <= MAX_TAG_SCAN_BYTES and close - gt <= 256 then
        local href = trim(extract_attr(flat_lower:sub(s, gt), "href") or "")
        local text = strip_tags(flat_lower:sub(gt + 1, close - 1))
        if href ~= "" and (text == "logs" or text == "log" or text == "secondarynamenode logs" or text == "secondary namenode logs") then
          logs_link_present = true
          record("logs_link", "support")
        end
        if text:find("hadoop", 1, true) then
          local rest = href:match("^https?://hadoop%.apache%.org(.*)$")
          if rest and (rest == "" or rest:sub(1, 1):match("[/%?#]")) then
            record("hadoop_branding", "support")
          end
        end
        pos = close + 4
      else
        pos = gt + 1
      end
    else
      pos = s + 2
    end
  end
  if flat_lower:find("/static/hadoop-logo", 1, true) then record("hadoop_branding", "support") end

  local started, version, revision, compiled_date = nil, nil, nil, nil
  local compiled_builder_omitted = false
  local checkpoint = {}

  local function ingest_kv(k, v)
    if (k == "started" or k == "start time") and not started then
      started = parse_timestamp_field(v)
      if started then record("started_field", "meta") end
    elseif k == "version" and not version then
      version, revision = parse_version_field(v)
      if version then record("version_field", "meta") end
    elseif k == "compiled" and not compiled_date then
      compiled_date, compiled_builder_omitted = parse_compiled_field(v)
      if compiled_date then record("compiled_field", "meta") end
    elseif (k == "namenode address" or k == "namenode") and not checkpoint.namenode_address_reported then
      if #v >= 1 and #v <= 256 then
        checkpoint.namenode_address_reported = true
        record("namenode_address_field", "support")
      end
    elseif (k == "last checkpoint time" or k == "last checkpoint") and not checkpoint.last_checkpoint_status then
      local status, ts, age = parse_last_checkpoint(v)
      if status then
        checkpoint.last_checkpoint_status = status
        if ts then checkpoint.last_checkpoint = ts end
        if age ~= nil then checkpoint.last_checkpoint_age_seconds = age end
        record("last_checkpoint_field", "secondary")
      end
    elseif k == "checkpoint period" and checkpoint.period_seconds == nil then
      local secs = parse_period_seconds(v)
      if secs ~= nil then
        checkpoint.period_seconds = secs
        record("checkpoint_period_field", "secondary")
      end
    elseif k == "checkpoint size" and checkpoint.size == nil then
      local sz, sz_bytes = parse_checkpoint_size(v)
      if sz then
        checkpoint.size = sz
        if sz_bytes ~= nil then checkpoint.size_bytes = sz_bytes end
        record("checkpoint_size_field", "secondary")
      end
    elseif k == "checkpoint transactions" and checkpoint.transactions == nil then
      local txns = parse_transactions(v)
      if txns ~= nil then
        checkpoint.transactions = txns
        record("checkpoint_transactions_field", "secondary")
      end
    elseif k == "checkpoint dirs" and checkpoint.dir_count == nil then
      local cnt = parse_dir_list_count(v)
      if cnt ~= nil then
        checkpoint.dir_count = cnt
        record("checkpoint_dirs_field", "secondary")
      end
    elseif k == "checkpoint edits dirs" and checkpoint.edits_dir_count == nil then
      local cnt = parse_dir_list_count(v)
      if cnt ~= nil then
        checkpoint.edits_dir_count = cnt
        record("checkpoint_edits_dirs_field", "secondary")
      end
    end
  end

  for _, row in ipairs(extract_table_pairs(flat_body, flat_lower, body_truncated)) do
    ingest_kv(row.label, row.value)
  end
  for _, row in ipairs(extract_pre_pairs(head, body_truncated)) do
    ingest_kv(row.label, row.value)
  end

  table.sort(signals)
  local matched = (primary_count >= 1) and (secondary_specific_count >= 1) and (corroborating_count >= 2)
  return {
    login_wall = false,
    has_closing_html = has_closing_html,
    matched = matched,
    soft_404 = (not matched) and is_soft_404_html(flat_lower, titles, h1s),
    primary_count = primary_count,
    signals = signals,
    started = started,
    version = version,
    revision = revision,
    compiled_date = compiled_date,
    compiled_builder_omitted = compiled_builder_omitted,
    logs_link_present = logs_link_present,
    checkpoint = next(checkpoint) ~= nil and checkpoint or nil,
  }
end

local function no_id_result(outcome, conf, code, basis, summary, detail, obs)
  return {
    identity = { confidence = "none", basis = basis },
    assessment = { verdict = "unknown", outcome = outcome, confidence = conf, summary = summary, observations = obs },
    reason = { code = code, detail = detail },
  }
end

local MODULE_SPEC = {
  id = "hadoop-secondary-namenode-info",
  name = "Apache Hadoop Secondary NameNode HTTP Status Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "hadoop-secondary-namenode", "http", "https", "http-alt", "https-alt",
      "ssl/http", "ssl/https", "http-proxy", "https-proxy", "www", "www-http",
    },
    products = {
      "apache hadoop", "hadoop", "hadoop-secondary-namenode", "hadoop secondary namenode",
      "apache hadoop secondary namenode", "jetty", "mort bay jetty", "eclipse jetty",
    },
    advisory_ports = { 50090, 50091, 9868, 9869 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 64,
    max_read_bytes = MAX_READ_BYTES,
    max_string_bytes = 256,
    max_list_items = 24,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_bytes = 8192,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument; only dispatch_mode and skip_conflicting_product_at are allowed (request path is fixed to " .. FIXED_PATH .. ")"
      end
    end
    return true
  end,
  observe = function(ctx)
    local resp = ctx.http_get(FIXED_PATH)
    if not resp.ok then
      return no_id_result(
        "unavailable", "none", resp.error_code or "request_failed",
        "No valid HTTP response received from " .. FIXED_PATH .. ".",
        "HTTP request to " .. FIXED_PATH .. " failed.",
        "No valid HTTP response was available.",
        { request_path = FIXED_PATH, classification = "request_failed" }
      )
    end

    local status = resp.status
    local media_type = normalized_media_type(resp.header_first("content-type"))
    local auth_scheme = auth_scheme_only(resp.header_first("www-authenticate"))
      or auth_scheme_only(resp.header_first("proxy-authenticate"))

    local function base_obs(classification)
      local obs = {
        request_path = FIXED_PATH,
        http_status = status,
        classification = classification,
        body_bytes = resp.body_bytes,
        body_truncated = resp.body_truncated == true,
      }
      if media_type then obs.content_type = media_type end
      return obs
    end

    if status == 401 or status == 403 or status == 407 then
      local obs = base_obs(status == 403 and "access_denied" or "auth_required")
      obs.access_denied = true
      obs.auth_challenge_present = auth_scheme ~= nil
      if auth_scheme then obs.auth_scheme = auth_scheme end
      return no_id_result(
        "inconclusive", "none", (status == 403) and "access_denied" or "authentication_required",
        "HTTP " .. tostring(status) .. " response denied access to " .. FIXED_PATH .. ".",
        "Access to " .. FIXED_PATH .. " was denied (HTTP " .. tostring(status) .. "); no credentials were sent.",
        "Endpoint returned HTTP " .. tostring(status) .. " without exposing public Secondary NameNode status.",
        obs
      )
    end

    if REDIRECT_STATUSES[status] then
      local obs = base_obs("redirect")
      obs.redirect_location_present = resp.has_header("location")
      return no_id_result(
        "inconclusive", "none", "redirect_not_followed",
        "HTTP " .. tostring(status) .. " redirect on " .. FIXED_PATH .. " was not followed.",
        "Endpoint redirected " .. FIXED_PATH .. " (HTTP " .. tostring(status) .. "); redirect not followed.",
        "Single fixed-path observation does not follow HTTP redirects.",
        obs
      )
    end

    if status ~= 200 then
      local not_found = (status == 404 or status == 405 or status == 410)
      return no_id_result(
        not_found and "not_matched" or "inconclusive",
        not_found and "medium" or "none",
        not_found and "endpoint_not_found" or "unexpected_http_status",
        "Non-200 HTTP status (" .. tostring(status) .. ") on " .. FIXED_PATH .. ".",
        "Endpoint returned HTTP " .. tostring(status) .. " for " .. FIXED_PATH .. ".",
        "HTTP 200 is required to inspect the Secondary NameNode status page.",
        base_obs(not_found and "not_found" or "unexpected_status")
      )
    end

    local head = resp.body_slice or ""
    if resp.body_bytes == 0 or trim(head) == "" then
      return no_id_result(
        "inconclusive", "none", "empty_response_body",
        "HTTP 200 response on " .. FIXED_PATH .. " had an empty body.",
        "HTTP 200 response for " .. FIXED_PATH .. " was empty.",
        "No HTML content was returned to evaluate Secondary NameNode status schema.",
        base_obs("empty_response")
      )
    end

    local is_html = (media_type == nil) or (media_type == "text/html") or (media_type == "application/xhtml+xml")
    if not is_html then
      return no_id_result(
        "not_matched", "medium", "non_html_response",
        "HTTP 200 response on " .. FIXED_PATH .. " used a non-HTML Content-Type.",
        "Non-HTML HTTP 200 response did not match Hadoop Secondary NameNode JSP status schema.",
        "Secondary NameNode /status.jsp renders an HTML status page.",
        base_obs("non_html_content_type")
      )
    end

    if is_binary_body(head) then
      return no_id_result(
        "inconclusive", "none", "malformed_response",
        "HTTP 200 response on " .. FIXED_PATH .. " contained binary or malformed control data.",
        "Malformed or binary HTTP 200 body on " .. FIXED_PATH .. " could not be evaluated as Secondary NameNode HTML.",
        "Binary or control-byte body does not match an HTML Secondary NameNode status page.",
        base_obs("malformed_response")
      )
    end

    if auth_scheme then
      local obs = base_obs("auth_required")
      obs.auth_challenge_present = true
      obs.auth_scheme = auth_scheme
      return no_id_result(
        "inconclusive", "none", "authentication_required",
        "HTTP 200 response on " .. FIXED_PATH .. " included an authentication challenge header.",
        "Authentication challenge header on " .. FIXED_PATH .. " prevented unauthenticated corroboration.",
        "Endpoint advertised an authentication challenge without exposing unauthenticated Secondary NameNode status.",
        obs
      )
    end

    local parsed = analyze_secondary_namenode_html(head, resp.body_truncated == true)

    if parsed.login_wall then
      local obs = base_obs("auth_required")
      obs.login_form_present = true
      obs.auth_wall_reason = parsed.login_reason
      return no_id_result(
        "inconclusive", "none", "login_page_detected",
        "HTTP 200 response on " .. FIXED_PATH .. " presented a login form or SSO page.",
        "Endpoint returned a login wall instead of a public Secondary NameNode status page.",
        "HTML login wall indicates an authentication gate rather than public Secondary NameNode status.",
        obs
      )
    end

    if parsed.matched then
      local obs = base_obs("secondary_namenode_status")
      obs.role = "secondary_namenode"
      obs.complete_status_page = parsed.has_closing_html and (resp.body_truncated ~= true)
      obs.matched_signal_count = #parsed.signals
      obs.matched_signals = parsed.signals
      if parsed.version then obs.version = parsed.version end
      if parsed.revision then obs.revision = parsed.revision end
      if parsed.compiled_date then
        obs.compiled_date = parsed.compiled_date
        obs.compiled_builder_omitted = parsed.compiled_builder_omitted
      end
      if parsed.started then obs.started = parsed.started end
      if parsed.logs_link_present then obs.logs_link_present = true end
      if parsed.checkpoint then obs.checkpoint = parsed.checkpoint end

      local conf = (obs.complete_status_page and (#parsed.signals >= 4 or parsed.version ~= nil)) and "high" or "medium"
      local parts = { "Observed Apache Hadoop Secondary NameNode HTTP status page at " .. FIXED_PATH }
      if parsed.version then parts[#parts + 1] = "version " .. parsed.version end
      if parsed.checkpoint and parsed.checkpoint.period_seconds ~= nil then
        parts[#parts + 1] = "checkpoint_period_seconds=" .. tostring(parsed.checkpoint.period_seconds)
      end
      if resp.body_truncated == true then
        parts[#parts + 1] = "truncated after " .. tostring(ctx.limits.max_read_bytes) .. " bytes"
      end

      return {
        identity = {
          service = "hadoop-secondary-namenode",
          product = "Apache Hadoop",
          version = parsed.version,
          confidence = conf,
          signals = parsed.signals,
          basis = "Corroborating Apache Hadoop Secondary NameNode " .. FIXED_PATH .. " HTML status signals observed.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "observed",
          confidence = conf,
          summary = table.concat(parts, "; ") .. ".",
          observations = obs,
        },
        reason = {
          code = "observation_only",
          detail = "Read-only public Secondary NameNode status observation; no vulnerability or policy violation is inferred.",
        },
      }
    end

    if parsed.soft_404 then
      return no_id_result(
        "not_matched", "medium", "soft_404",
        "HTTP 200 response on " .. FIXED_PATH .. " matched soft-404 error indicators.",
        "Soft-404 HTTP 200 response on " .. FIXED_PATH .. " did not match Apache Hadoop Secondary NameNode.",
        "Error page markers indicated the status page was not served.",
        base_obs("soft_404")
      )
    end

    if resp.body_truncated == true then
      local obs = base_obs("truncated_response")
      obs.complete_status_page = false
      obs.matched_signal_count = #parsed.signals
      return no_id_result(
        "inconclusive", "none", "response_truncated",
        "Truncated HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating Secondary NameNode markers.",
        "HTTP 200 response on " .. FIXED_PATH .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes before corroborating Secondary NameNode markers.",
        "Response exceeded bounded read limit without establishing corroborating Secondary NameNode schema.",
        obs
      )
    end

    if not parsed.has_closing_html then
      local obs = base_obs("partial_response")
      obs.partial_response = true
      obs.matched_signal_count = #parsed.signals
      return no_id_result(
        "inconclusive", "none", "partial_response",
        "Partial or unclosed HTTP 200 HTML response lacked corroborating Secondary NameNode schema.",
        "Partial HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating Secondary NameNode schema.",
        "HTML response ended without closing tags and without corroborating Secondary NameNode markers.",
        obs
      )
    end

    if parsed.primary_count > 0 then
      local obs = base_obs("insufficient_corroboration")
      obs.matched_signal_count = #parsed.signals
      return no_id_result(
        "inconclusive", "none", "insufficient_corroboration",
        "HTTP 200 response had a Secondary NameNode title or heading without corroborating checkpoint status fields.",
        "HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating Hadoop Secondary NameNode status fields.",
        "A Secondary NameNode title or heading alone is insufficient without corroborating checkpoint status markers.",
        obs
      )
    end

    return no_id_result(
      "not_matched", "medium", "schema_not_matched",
      "HTTP 200 HTML response did not match corroborating Apache Hadoop Secondary NameNode status schema.",
      "HTTP 200 response on " .. FIXED_PATH .. " did not match Apache Hadoop Secondary NameNode status schema.",
      "Generic or other-daemon HTML without Secondary NameNode markers did not match.",
      base_obs("not_secondary_namenode")
    )
  end,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
