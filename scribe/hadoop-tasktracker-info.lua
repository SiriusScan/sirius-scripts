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
-- Read-only native Sirius observation spec for Apache Hadoop TaskTracker HTTP
-- status pages (native replacement for nse/hadoop-tasktracker-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Verifies Apache Hadoop TaskTracker presence using positive TaskTracker-specific
-- HTML corroboration in a single bounded HTTP GET request. Prioritizes version,
-- revision, compile date, and static status structure evidence; never enumerates
-- cluster nodes, job/task contents, logs, usernames, or target lists; never
-- sends credentials, follows redirects, or follows links.
--
-- Inventory/discovery observation only: always returns verdict = "unknown" with
-- no vulnerability findings, keeping validated policy or CVE determinations
-- independent of service identity.

local DEFAULT_PATH = "/tasktracker.jsp"
local MAX_PATH_BYTES = 256
local MAX_TAG_SCAN_BYTES = 512

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

local LOGIN_PATH_MARKERS = {
  "/login",
  "/signin",
  "/sign%-in",
  "/logon",
  "/auth",
  "/sso",
  "/oauth",
  "/oidc",
  "/saml",
  "/adfs",
  "/cas/login",
  "/idp",
  "/session/new",
  "/accounts/login",
  "/users/sign_in",
  "/wp%-login%.php",
}

local function trim_ws(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

local function collapse_ws(s)
  if type(s) ~= "string" then
    return ""
  end
  local collapsed = s:gsub("[%c%s]+", " ")
  return trim_ws(collapsed)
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

-- Work around pinned golua string.find(..., init, true) returning init-relative
-- offsets when init > 1, while remaining identical under standard Lua 5.4.
local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then
    return s:find(needle, 1, true)
  end
  if init > #s then
    return nil
  end
  local rel_start, rel_end = s:sub(init):find(needle, 1, true)
  if not rel_start then
    return nil
  end
  return init + rel_start - 1, init + rel_end - 1
end

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local before_semi = raw:match("^([^;]+)")
  if not before_semi then
    return nil
  end
  local media = trim_ws(before_semi):lower()
  if media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") then
    return media
  end
  return nil
end

local function auth_scheme_only(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local scheme = trim_ws(raw):match("^([a-zA-Z][a-zA-Z0-9%-_]*)")
  if scheme then
    return scheme:lower()
  end
  return "present"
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

local function is_login_redirect(location)
  if type(location) ~= "string" or location == "" then
    return false
  end
  local lower = trim_ws(location):lower()
  local rest = lower
  if lower:sub(1, 7) == "http://" or lower:sub(1, 8) == "https://" then
    local scheme_sep = lower:find("://", 1, true)
    local after_scheme = scheme_sep + 3
    local slash = find_plain(lower, "/", after_scheme)
    local qmark = find_plain(lower, "?", after_scheme)
    local fmark = find_plain(lower, "#", after_scheme)
    local cut = nil
    for _, idx in ipairs({ slash, qmark, fmark }) do
      if idx and (cut == nil or idx < cut) then
        cut = idx
      end
    end
    rest = cut and lower:sub(cut) or ""
  end

  local qpos = rest:find("?", 1, true)
  local fpos = rest:find("#", 1, true)
  local path_end = #rest + 1
  if qpos and qpos < path_end then
    path_end = qpos
  end
  if fpos and fpos < path_end then
    path_end = fpos
  end
  local path_part = rest:sub(1, path_end - 1)
  local query_part = ""
  if qpos then
    local query_end = (fpos and fpos > qpos) and (fpos - 1) or #rest
    query_part = rest:sub(qpos + 1, query_end)
  end

  for i = 1, #LOGIN_PATH_MARKERS do
    if path_part:find(LOGIN_PATH_MARKERS[i]) then
      return true
    end
  end

  if query_part ~= "" then
    local has_return_param = query_part:find("returnurl=", 1, true)
      or query_part:find("redirect_uri=", 1, true)
      or query_part:find("samlrequest=", 1, true)
    if has_return_param and (
      lower:find("login", 1, true)
      or lower:find("signin", 1, true)
      or lower:find("auth", 1, true)
      or lower:find("sso", 1, true)
      or lower:find("oauth", 1, true)
      or lower:find("saml", 1, true)
    ) then
      return true
    end
  end

  return false
end

local function strip_tags(s)
  if type(s) ~= "string" then
    return ""
  end
  return collapse_ws(s:gsub("<[^>]*>", " "))
end

local function extract_tag_inners(flat_lower, tag_name, max_span, max_matches)
  local open_prefix = "<" .. tag_name
  local close_tag = "</" .. tag_name .. ">"
  local results = {}
  local pos = 1
  local attempts = 0
  local scan_iters = 0
  local limit_attempts = math.max(max_matches * 4, 16)

  while scan_iters < 512 and attempts < limit_attempts and #results < max_matches do
    scan_iters = scan_iters + 1
    local start_pos = find_plain(flat_lower, open_prefix, pos)
    if not start_pos then
      break
    end
    local after_idx = start_pos + #open_prefix
    local next_char = flat_lower:sub(after_idx, after_idx)
    if next_char == ">" or next_char == " " or next_char == "/" then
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

local function detect_html_login_wall(flat_lower)
  local input_count = 0
  for tag in flat_lower:gmatch("<input[^>]*>") do
    input_count = input_count + 1
    if input_count > 128 then
      break
    end
    if #tag <= MAX_TAG_SCAN_BYTES and tag:find("type%s*=%s*[\"']?password[\"']?") then
      return true, "html_login_form"
    end
  end

  local titles = extract_tag_inners(flat_lower, "title", 256, 2)
  local title = titles[1] and strip_tags(titles[1]) or ""
  local login_title = title:find("sign%s*in")
    or title:find("log%s*in")
    or title:find("login")
    or title:find("single%s+sign%-on")
    or title:find("authentication%s+required")

  local has_form = false
  local form_count = 0
  for tag in flat_lower:gmatch("<form[^>]*>") do
    has_form = true
    form_count = form_count + 1
    if form_count > 16 then
      break
    end
    if #tag <= MAX_TAG_SCAN_BYTES then
      if tag:find("login") or tag:find("signin") or tag:find("sign%-in") or tag:find("logon") or tag:find("auth") or tag:find("sso") then
        if input_count > 0 or login_title then
          return true, "html_login_form"
        end
      end
    end
  end

  if login_title and (
    has_form
    or flat_lower:find("oauth", 1, true)
    or flat_lower:find("saml", 1, true)
    or flat_lower:find("openid", 1, true)
    or flat_lower:find("single sign-on", 1, true)
  ) then
    return true, "html_login_page"
  end

  return false, nil
end

local function looks_like_error_heading(text)
  if text == "" then
    return false
  end
  if text:find("%f[%d]404%f[%D]")
    or text:find("not%s+found")
    or text:find("page%s+not%s+found")
    or text:find("file%s+not%s+found")
    or text:find("does%s+not%s+exist")
    or text:find("error%s+404") then
    return true
  end
  return false
end

local function is_soft_404_html(flat_lower, titles, h1s)
  for _, raw in ipairs(titles) do
    if looks_like_error_heading(strip_tags(raw)) then
      return true
    end
  end
  for _, raw in ipairs(h1s) do
    if looks_like_error_heading(strip_tags(raw)) then
      return true
    end
  end
  if flat_lower:find("404%s+not%s+found")
    or flat_lower:find("error%s+404%f[%D]")
    or flat_lower:find("page%s+not%s+found")
    or flat_lower:find("file%s+not%s+found")
    or flat_lower:find("cannot%s+get%s+/")
    or flat_lower:find("was%s+not%s+found%s+on%s+this%s+server")
    or flat_lower:find("resource%s+not%s+found")
    or flat_lower:find("does%s+not%s+exist") then
    return true
  end
  return false
end

-- Extract the value immediately following <b>Label:</b> or <strong>Label:</strong>
-- while preserving original case from flat_body. When body_truncated is true,
-- require a following '<' tag boundary so truncated values are not misparsed.
local function extract_bold_field(flat_body, flat_lower, target_label, body_truncated)
  if #flat_body ~= #flat_lower then
    return nil
  end
  for _, tag_name in ipairs({ "b", "strong" }) do
    local open_prefix = "<" .. tag_name
    local close_tag = "</" .. tag_name .. ">"
    local pos = 1
    local attempts = 0
    local scan_iters = 0
    while scan_iters < 512 and attempts < 64 do
      scan_iters = scan_iters + 1
      local start_pos = find_plain(flat_lower, open_prefix, pos)
      if not start_pos then
        break
      end
      local after_idx = start_pos + #open_prefix
      local next_char = flat_lower:sub(after_idx, after_idx)
      if next_char == ">" or next_char == " " then
        attempts = attempts + 1
        local gt_pos = find_plain(flat_lower, ">", after_idx)
        if not gt_pos or (gt_pos - start_pos) > 128 then
          pos = after_idx
        else
          local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
          if close_pos and (close_pos - gt_pos) <= 64 then
            local inner = collapse_ws(flat_lower:sub(gt_pos + 1, close_pos - 1))
            if inner == target_label then
              local val_start = close_pos + #close_tag
              local next_lt = find_plain(flat_lower, "<", val_start)
              if not next_lt and body_truncated then
                return nil
              end
              local val_end = next_lt and (next_lt - 1) or #flat_body
              if val_end >= val_start then
                if (val_end - val_start + 1) > 256 then
                  val_end = val_start + 255
                end
                local raw_val = collapse_ws(flat_body:sub(val_start, val_end))
                if raw_val ~= "" then
                  return raw_val
                end
              end
              return nil
            end
            pos = close_pos + #close_tag
          else
            pos = gt_pos + 1
          end
        end
      else
        pos = after_idx
      end
    end
  end
  return nil
end

local function parse_version_field(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil, nil
  end
  local comma = raw:find(",", 1, true)
  local ver_raw = comma and trim_ws(raw:sub(1, comma - 1)) or trim_ws(raw)
  local rev_raw = comma and trim_ws(raw:sub(comma + 1)) or ""

  if #ver_raw < 1 or #ver_raw > 64 then
    return nil, nil
  end
  if not ver_raw:match("^[0-9][A-Za-z0-9%.%_%+%-]*$") then
    return nil, nil
  end

  local revision = nil
  if rev_raw ~= "" then
    local rev_tok = rev_raw:match("^([A-Za-z0-9][A-Za-z0-9%_%-]*)")
    if rev_tok and #rev_tok >= 2 and #rev_tok <= 64 and rev_tok:lower() ~= "unknown" then
      revision = rev_tok
    end
  end

  return ver_raw, revision
end

-- Extract only the compile date/timestamp from Hadoop's Compiled field,
-- strictly omitting builder usernames ("by <user>"), branch names ("from <branch>"),
-- and build hosts ("on <host>").
local function parse_compiled_field(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil, false
  end
  local lower = raw:lower()
  local cut_idx = nil
  for _, pat in ipairs({ "%s+by%s+", "%s+from%s+", "%s+on%s+" }) do
    local s_idx = lower:find(pat)
    if s_idx and (cut_idx == nil or s_idx < cut_idx) then
      cut_idx = s_idx
    end
  end

  local date_part
  local builder_omitted = false
  if cut_idx then
    date_part = trim_ws(raw:sub(1, cut_idx - 1))
    builder_omitted = true
  else
    date_part = trim_ws(raw)
  end

  if #date_part < 4 or #date_part > 64 then
    return nil, builder_omitted
  end
  if not date_part:find("%d") then
    return nil, builder_omitted
  end
  if not date_part:match("^[A-Za-z0-9%s:%-%+/,%.]+$") then
    return nil, builder_omitted
  end
  return date_part, builder_omitted
end

local function has_local_logs_anchor(flat_lower)
  local pos = 1
  local attempts = 0
  local scan_iters = 0
  while scan_iters < 512 and attempts < 64 do
    scan_iters = scan_iters + 1
    local start_pos = find_plain(flat_lower, "<a", pos)
    if not start_pos then
      break
    end
    local after_idx = start_pos + 2
    local next_char = flat_lower:sub(after_idx, after_idx)
    if next_char == " " or next_char == ">" then
      attempts = attempts + 1
      local gt_pos = find_plain(flat_lower, ">", after_idx)
      if not gt_pos or (gt_pos - start_pos) > MAX_TAG_SCAN_BYTES then
        pos = after_idx
      else
        local tag_open = flat_lower:sub(start_pos, gt_pos)
        local close_pos = find_plain(flat_lower, "</a>", gt_pos + 1)
        if close_pos and (close_pos - gt_pos) <= 64 then
          if tag_open:find("href%s*=") then
            local inner = strip_tags(flat_lower:sub(gt_pos + 1, close_pos - 1))
            if inner == "log" or inner == "logs" or inner == "local logs" then
              return true
            end
          end
          pos = close_pos + 4
        else
          pos = gt_pos + 1
        end
      end
    else
      pos = after_idx
    end
  end
  return false
end

local function has_task_attempts_header(flat_lower)
  for _, tag_name in ipairs({ "td", "th" }) do
    local open_prefix = "<" .. tag_name
    local close_tag = "</" .. tag_name .. ">"
    local pos = 1
    local attempts = 0
    local scan_iters = 0
    while scan_iters < 512 and attempts < 64 do
      scan_iters = scan_iters + 1
      local start_pos = find_plain(flat_lower, open_prefix, pos)
      if not start_pos then
        break
      end
      local after_idx = start_pos + #open_prefix
      local next_char = flat_lower:sub(after_idx, after_idx)
      if next_char == ">" or next_char == " " then
        attempts = attempts + 1
        local gt_pos = find_plain(flat_lower, ">", after_idx)
        if not gt_pos or (gt_pos - start_pos) > 256 then
          pos = after_idx
        else
          local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
          if close_pos and (close_pos - gt_pos) <= 64 then
            local inner = strip_tags(flat_lower:sub(gt_pos + 1, close_pos - 1))
            if inner == "task attempts" then
              local row_tail = flat_lower:sub(close_pos + #close_tag, math.min(#flat_lower, close_pos + 256))
              if row_tail:find("status", 1, true) or row_tail:find("progress", 1, true) then
                return true
              end
            end
            pos = close_pos + #close_tag
          else
            pos = gt_pos + 1
          end
        end
      else
        pos = after_idx
      end
    end
  end
  return false
end

local function analyze_tasktracker_html(head, body_truncated)
  local flat_body = head:gsub("[%c]+", " ")
  local flat_lower = flat_body:lower()

  local signals = {}
  local seen = {}
  local primary_count = 0
  local corroborating_count = 0
  local has_build_or_task_section = false

  local function record(name, category)
    if seen[name] then
      return
    end
    seen[name] = true
    signals[#signals + 1] = name
    if category == "primary" then
      primary_count = primary_count + 1
    elseif category == "build_or_task" then
      corroborating_count = corroborating_count + 1
      has_build_or_task_section = true
    else
      corroborating_count = corroborating_count + 1
    end
  end

  local titles = extract_tag_inners(flat_lower, "title", 256, 2)
  for _, raw in ipairs(titles) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("task%s*tracker%s+status%f[%W]") then
      record("tasktracker_title", "primary")
      break
    end
  end

  local h1s = extract_tag_inners(flat_lower, "h1", 512, 4)
  for _, raw in ipairs(h1s) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("task%s*tracker%s+status%f[%W]") then
      record("tasktracker_heading", "primary")
      break
    end
  end

  local version_raw = extract_bold_field(flat_body, flat_lower, "version:", body_truncated)
  local version, revision = parse_version_field(version_raw)
  if version then
    record("version_field", "build_or_task")
  end

  local compiled_raw = extract_bold_field(flat_body, flat_lower, "compiled:", body_truncated)
  local compiled_date, compiled_builder_omitted = parse_compiled_field(compiled_raw)
  if compiled_date then
    record("compiled_field", "build_or_task")
  end

  local running_tasks_section_present = false
  local non_running_tasks_section_present = false
  local running_jobs_tasks_section_present = false
  local local_logs_section_present = false

  local h2s = extract_tag_inners(flat_lower, "h2", 256, 16)
  for _, raw in ipairs(h2s) do
    local text = strip_tags(raw)
    if text == "running tasks" then
      running_tasks_section_present = true
      record("section_running_tasks", "build_or_task")
    elseif text == "non-running tasks" then
      non_running_tasks_section_present = true
      record("section_non_running_tasks", "build_or_task")
    elseif text == "tasks from running jobs" then
      running_jobs_tasks_section_present = true
      record("section_tasks_from_running_jobs", "build_or_task")
    elseif text == "local logs" then
      local_logs_section_present = true
      record("section_local_logs", "support")
    end
  end

  if has_task_attempts_header(flat_lower) then
    record("task_attempts_table_header", "build_or_task")
  end

  local local_logs_link_present = has_local_logs_anchor(flat_lower)
  if local_logs_link_present then
    record("local_logs_link", "support")
  end

  if flat_lower:find("/static/hadoop-logo", 1, true)
    or flat_lower:find("hadoop.apache.org", 1, true) then
    record("hadoop_branding", "support")
  end

  table.sort(signals)
  local matched = (primary_count >= 1) and (corroborating_count >= 2) and has_build_or_task_section
  local soft_404 = (not matched) and is_soft_404_html(flat_lower, titles, h1s)

  return {
    matched = matched,
    soft_404 = soft_404,
    primary_count = primary_count,
    corroborating_count = corroborating_count,
    signals = signals,
    version = version,
    revision = revision,
    compiled_date = compiled_date,
    compiled_builder_omitted = compiled_builder_omitted,
    running_tasks_section_present = running_tasks_section_present,
    non_running_tasks_section_present = non_running_tasks_section_present,
    running_jobs_tasks_section_present = running_jobs_tasks_section_present,
    local_logs_section_present = local_logs_section_present,
    local_logs_link_present = local_logs_link_present,
  }
end

local MODULE_SPEC = {
  id = "hadoop-tasktracker-info",
  name = "Apache Hadoop TaskTracker HTTP Status Observation",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "hadoop-tasktracker",
      "http",
      "https",
      "http-alt",
      "https-alt",
      "ssl/http",
      "ssl/https",
      "http-proxy",
      "https-proxy",
      "www",
      "www-http",
    },
    products = {
      "apache hadoop",
      "hadoop",
      "apache hadoop tasktracker",
      "hadoop tasktracker",
      "hadoop-tasktracker",
    },
    advisory_ports = { 50060 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 16384,
    max_string_bytes = 512,
    max_list_items = 24,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_bytes = 8192,
  },
  validate_args = function(args)
    if args.path ~= nil and not is_valid_origin_path(args.path) then
      return false, "args.path must be a bounded origin-form HTTP path"
    end
    return true
  end,
  observe = function(ctx)
    local path = (type(ctx.args.path) == "string" and ctx.args.path ~= "") and ctx.args.path or DEFAULT_PATH
    local res = ctx.http_get(path)
    path = path:match("^[^?]+") or "/"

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
          summary = "Single bounded HTTP GET to " .. path .. " did not return a valid HTTP response.",
          observations = {
            checked_path = path,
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

    local status = res.status
    local media_type = normalized_media_type(res.header_first("content-type"))
    local auth_scheme = auth_scheme_only(res.header_first("www-authenticate"))
      or auth_scheme_only(res.header_first("proxy-authenticate"))
    local http_identity = {
      service = ctx.target.tls and "https" or "http",
      confidence = "low",
      signals = { "http_status_" .. tostring(status) },
      basis = "Observed an HTTP response over the target TCP endpoint.",
    }

    local function base_obs(classification)
      local obs = {
        checked_path = path,
        http_status = status,
        classification = classification,
        body_bytes = res.body_bytes,
        body_truncated = res.body_truncated == true,
      }
      if media_type then
        obs.content_type = media_type
      end
      return obs
    end

    if status == 401 or status == 407 then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = "http_status_" .. tostring(status)
      if auth_scheme then
        obs.www_authenticate_scheme = auth_scheme
      end
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " authentication challenge at " .. path .. "; no credentials were sent.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Endpoint returned an HTTP " .. tostring(status) .. " authentication challenge.",
        },
      }
    end

    if status ~= 200 and auth_scheme then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = "auth_challenge_header"
      obs.www_authenticate_scheme = auth_scheme
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " returned an authentication challenge header at " .. path .. "; no credentials were sent.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Endpoint returned an authentication challenge header.",
        },
      }
    end

    if REDIRECT_STATUSES[status] then
      local location = res.header_first("location")
      if is_login_redirect(location) then
        local obs = base_obs("auth_required")
        obs.auth_wall_reason = "login_redirect"
        return {
          identity = http_identity,
          assessment = {
            verdict = "unknown",
            outcome = "inconclusive",
            confidence = "none",
            summary = "HTTP " .. tostring(status) .. " redirected " .. path .. " to a login or SSO endpoint; redirects are not followed.",
            observations = obs,
          },
          reason = {
            code = "auth_required",
            detail = "Endpoint redirected to a login or SSO path; redirects are not followed.",
          },
        }
      end

      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " redirect returned for " .. path .. "; redirects are not followed.",
          observations = base_obs("redirect"),
        },
        reason = {
          code = "redirect_not_followed",
          detail = "Endpoint returned a 3xx redirect without serving a TaskTracker status page directly.",
        },
      }
    end

    if status == 403 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 403 access denied at " .. path .. "; TaskTracker status could not be inspected.",
          observations = base_obs("access_denied"),
        },
        reason = {
          code = "access_denied",
          detail = "HTTP 403 denied access to " .. path .. "; supplied service identity alone does not corroborate TaskTracker.",
        },
      }
    end

    if status == 404 or status == 405 or status == 410 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP " .. tostring(status) .. " at " .. path .. "; Apache Hadoop TaskTracker status page was not served at this path.",
          observations = base_obs("not_found"),
        },
        reason = {
          code = "not_found",
          detail = "HTTP " .. tostring(status) .. " did not serve " .. path .. "; supplied service metadata alone does not confirm TaskTracker.",
        },
      }
    end

    if status ~= 200 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Unexpected HTTP " .. tostring(status) .. " at " .. path .. "; TaskTracker presence could not be determined.",
          observations = base_obs("unexpected_status"),
        },
        reason = {
          code = "unexpected_http_status",
          detail = "HTTP " .. tostring(status) .. " neither corroborated TaskTracker nor confirmed absence.",
        },
      }
    end

    local head = res.body_slice or ""
    if #head == 0 or trim_ws(head) == "" then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP 200 at " .. path .. " returned an empty body; no TaskTracker status evidence observed.",
          observations = base_obs("empty_response"),
        },
        reason = {
          code = "empty_response",
          detail = "Empty HTTP 200 body contained no TaskTracker status markup.",
        },
      }
    end

    if is_binary_body(head) then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP 200 at " .. path .. " returned binary content rather than an HTML TaskTracker status page.",
          observations = base_obs("non_text_body"),
        },
        reason = {
          code = "non_text_body",
          detail = "Binary HTTP 200 response did not match HTML TaskTracker status markup.",
        },
      }
    end

    local is_html_like = (media_type == nil) or (media_type == "text/html") or (media_type == "application/xhtml+xml")
    if not is_html_like then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP 200 at " .. path .. " returned non-HTML media type " .. media_type .. "; not an HTML TaskTracker status page.",
          observations = base_obs("non_html_content_type"),
        },
        reason = {
          code = "non_html_content_type",
          detail = "Non-HTML content type is ignored to avoid false-positive TaskTracker parsing.",
        },
      }
    end

    local flat_lower = head:lower():gsub("[%c]+", " ")
    local is_login, login_reason = detect_html_login_wall(flat_lower)
    if is_login then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = login_reason
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 200 at " .. path .. " presented an HTML login wall rather than an Apache Hadoop TaskTracker status page.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "HTTP 200 response matched an HTML login wall (" .. login_reason .. ").",
        },
      }
    end

    if auth_scheme then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = "auth_challenge_header"
      obs.www_authenticate_scheme = auth_scheme
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 200 at " .. path .. " included an authentication challenge header; status page could not be corroborated.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Authentication challenge header on HTTP 200 response prevented unauthenticated corroboration.",
        },
      }
    end

    local analysis = analyze_tasktracker_html(head, res.body_truncated == true)

    if analysis.matched then
      local obs = base_obs("tasktracker_status")
      obs.matched_signal_count = #analysis.signals
      obs.matched_signals = analysis.signals
      obs.running_tasks_section_present = analysis.running_tasks_section_present
      obs.non_running_tasks_section_present = analysis.non_running_tasks_section_present
      obs.running_jobs_tasks_section_present = analysis.running_jobs_tasks_section_present
      obs.local_logs_link_present = analysis.local_logs_link_present
      if analysis.version then
        obs.version = analysis.version
      end
      if analysis.revision then
        obs.revision = analysis.revision
      end
      if analysis.compiled_date then
        obs.compiled_date = analysis.compiled_date
        obs.compiled_builder_omitted = analysis.compiled_builder_omitted
      end

      local summary_parts = { "Corroborated Apache Hadoop TaskTracker HTTP status page at " .. path }
      if analysis.version then
        if analysis.revision then
          summary_parts[#summary_parts + 1] = "version " .. analysis.version .. " (" .. analysis.revision .. ")"
        else
          summary_parts[#summary_parts + 1] = "version " .. analysis.version
        end
      end
      if analysis.compiled_date then
        summary_parts[#summary_parts + 1] = "compiled " .. analysis.compiled_date
      end
      local summary = table.concat(summary_parts, "; ") .. ". Inventory observation only; does not establish a policy violation or CVE verdict."

      return {
        identity = {
          service = "hadoop-tasktracker",
          product = "Apache Hadoop",
          version = analysis.version,
          confidence = "high",
          signals = analysis.signals,
          basis = "Corroborated Apache Hadoop TaskTracker status markers on HTTP 200 at " .. path .. ".",
        },
        assessment = {
          verdict = "unknown",
          outcome = "matched",
          confidence = "high",
          summary = summary,
          observations = obs,
        },
        reason = {
          code = "observation_only",
          detail = "Positive Apache Hadoop TaskTracker status observation recorded; service identity is independent of policy or CVE verdicts.",
        },
      }
    end

    if analysis.soft_404 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP 200 at " .. path .. " matched soft-404 error indicators and did not corroborate Apache Hadoop TaskTracker.",
          observations = base_obs("soft_404"),
        },
        reason = {
          code = "soft_404",
          detail = "Soft-404 HTTP 200 response lacked corroborating Apache Hadoop TaskTracker status markers.",
        },
      }
    end

    if res.body_truncated == true then
      local obs = base_obs("truncated_response")
      if #analysis.signals > 0 then
        obs.partial_signals = analysis.signals
      end
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 200 at " .. path .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes before TaskTracker markers could be corroborated.",
          observations = obs,
        },
        reason = {
          code = "truncated_response",
          detail = "Bounded HTTP body slice was truncated before positive TaskTracker corroboration could be completed.",
        },
      }
    end

    if analysis.primary_count > 0 then
      local obs = base_obs("insufficient_corroboration")
      obs.partial_signals = analysis.signals
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 200 at " .. path .. " contained a TaskTracker title/heading without sufficient corroborating Hadoop build or status markers.",
          observations = obs,
        },
        reason = {
          code = "insufficient_corroboration",
          detail = "Single TaskTracker title or heading without corroborating build/status markers is inconclusive.",
        },
      }
    end

    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP 200 at " .. path .. " did not match Apache Hadoop TaskTracker status markers.",
        observations = base_obs("not_tasktracker"),
      },
      reason = {
        code = "not_tasktracker",
        detail = "HTTP 200 HTML response lacked Apache Hadoop TaskTracker-specific identity and status markers.",
      },
    }
  end,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
