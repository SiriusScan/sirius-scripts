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
-- Native Sirius-dialect HTTP authentication challenge observer (http-auth).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded, unauthenticated observation of HTTP 401 (WWW-Authenticate) and
-- HTTP 407 (Proxy-Authenticate) authentication challenges:
--   * Wire budget: strictly 1 native HTTP call per assessment ("http.get" by
--     default, or "http.head" when args.method == "HEAD"). Never retries,
--     never falls back between methods, never follows redirects.
--   * Zero credentials: never reads, acquires, forwards, or synthesizes
--     credentials, cookies, Authorization, or Proxy-Authorization headers.
--   * Secret omission: only allowlisted non-secret challenge metadata
--     parameters (realm, charset, algorithm, qop, stale, userhash, scope,
--     error, sanitized domain) are emitted; token68 blobs, nonces, opaque
--     values, unknown parameters, response bodies, and raw malformed header
--     values are never echoed.
--   * Observational only: always returns verdict = "unknown" and no findings.
--     Never infers login ability, account validity, auth bypass, or a CVE.
--
-- Supported arguments (args):
--   * args.path (or fallback alias args["http-auth.path"]):
--       Origin-form request path starting with "/" (default "/"), <= 1024 bytes.
--   * args.method:
--       "GET" (default, uses ctx.http_get -> "http.get") or
--       "HEAD" (uses ctx.http_head -> "http.head").
--       Any other method fails validate_args before any wire call.
--   * args.dispatch_mode:
--       "identity-filtered" (opt-in; requires matching supplied HTTP service),
--       "permissive" (default, including unknown service on nonstandard ports),
--       or "disabled" (zero-wire skip).
--

local MAX_PATH_BYTES = 1024
local MAX_HEADER_LINES = 16
local MAX_HEADER_LINE_BYTES = 512
local MAX_CHALLENGES = 16
local MAX_PARAMS_PER_CHALLENGE = 16
local MAX_SCHEME_BYTES = 64
local MAX_PARAM_NAME_BYTES = 64

-- RFC 9110 / RFC 7616 / RFC 7617 / RFC 6750 parameter names whose values are
-- non-secret challenge metadata. Every other parameter (nonce, opaque, cnonce,
-- salt, token, secret, password, error_description, custom parameters, etc.)
-- has its value omitted and only its name recorded.
local SAFE_PARAM_LIMITS = {
  realm = 256,
  charset = 64,
  algorithm = 64,
  qop = 128,
  stale = 16,
  userhash = 16,
  scope = 256,
  error = 64,
  domain = 256,
}

-- Known auth-param names used to disambiguate malformed empty params
-- (e.g. "Basic realm=") from base64 token68 padding ("Negotiate YWJj=").
local KNOWN_PARAM_NAMES = {
  realm = true,
  charset = true,
  algorithm = true,
  qop = true,
  stale = true,
  userhash = true,
  scope = true,
  error = true,
  error_description = true,
  error_uri = true,
  domain = true,
  nonce = true,
  opaque = true,
  cnonce = true,
  snonce = true,
  nextnonce = true,
  response = true,
  rspauth = true,
  salt = true,
  sid = true,
  token = true,
  secret = true,
}

local PARAM_ONLY_SCHEMES = {
  basic = true,
  digest = true,
}

local TCHAR_BYTES = {}
do
  local chars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
  for i = 1, #chars do
    TCHAR_BYTES[chars:byte(i)] = true
  end
end

local TOKEN68_BODY_BYTES = {}
do
  local chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/"
  for i = 1, #chars do
    TOKEN68_BODY_BYTES[chars:byte(i)] = true
  end
end

local function is_ows(b)
  return b == 32 or b == 9
end

local function is_tchar(b)
  return b ~= nil and TCHAR_BYTES[b] == true
end

local function is_token68_body(b)
  return b ~= nil and TOKEN68_BODY_BYTES[b] == true
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function resolve_path_arg(args)
  local raw_path = args.path
  if raw_path == nil then
    raw_path = args["http-auth.path"]
  end
  if raw_path == nil then
    return "/", nil
  end
  if type(raw_path) ~= "string" or #raw_path == 0 or #raw_path > MAX_PATH_BYTES then
    return nil, "path must be a non-empty string of at most 1024 bytes"
  end
  if raw_path:sub(1, 1) ~= "/" or raw_path:sub(1, 2) == "//" then
    return nil, "path must be an origin-form path starting with a single '/'"
  end
  for i = 1, #raw_path do
    local b = raw_path:byte(i)
    if b <= 32 or b == 127 or b == 35 or b == 92 then
      return nil, "path contains disallowed whitespace, control, fragment, or backslash characters"
    end
  end
  return raw_path, nil
end

local function resolve_method_arg(args)
  local raw_method = args.method
  if raw_method == nil then
    return "GET", nil
  end
  if type(raw_method) ~= "string" then
    return nil, "method must be a string ('GET' or 'HEAD')"
  end
  local upper = raw_method:upper()
  if upper == "GET" or upper == "HEAD" then
    return upper, nil
  end
  return nil, "unsupported method (only 'GET' and 'HEAD' are permitted)"
end

local function sanitize_domain(raw_value, diagnostics, diag_seen)
  -- RFC 7616 domain is a space-separated list of URI references.
  -- Strip userinfo, query strings, and fragments so embedded tokens/credentials
  -- can never leak into observation output.
  local cleaned = {}
  local sanitized = false
  for uri in raw_value:gmatch("%S+") do
    local out = uri
    local hash_idx = out:find("#", 1, true)
    if hash_idx then
      out = out:sub(1, hash_idx - 1)
      sanitized = true
    end
    local q_idx = out:find("?", 1, true)
    if q_idx then
      out = out:sub(1, q_idx - 1)
      sanitized = true
    end
    local scheme, rest = out:match("^([A-Za-z][A-Za-z0-9%+%-%.]*://)(.+)$")
    if scheme and rest then
      local slash_idx = rest:find("/", 1, true)
      local authority = slash_idx and rest:sub(1, slash_idx - 1) or rest
      local suffix = slash_idx and rest:sub(slash_idx) or ""
      local at_idx = authority:find("@", 1, true)
      if at_idx then
        out = scheme .. authority:sub(at_idx + 1) .. suffix
        sanitized = true
      end
    end
    if out ~= "" then
      cleaned[#cleaned + 1] = out
    end
  end
  if sanitized then
    add_unique(diagnostics, diag_seen, "sanitized_domain_uri")
  end
  return table.concat(cleaned, " "), sanitized
end

local function sanitize_safe_param(name, value, diagnostics, diag_seen)
  local limit = SAFE_PARAM_LIMITS[name]
  if not limit then
    return nil, false
  end
  if utf8.len(value) == nil then
    add_unique(diagnostics, diag_seen, "non_utf8_param_value")
    return nil, true
  end
  for i = 1, #value do
    local b = value:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then
      add_unique(diagnostics, diag_seen, "control_character_in_param_value")
      return nil, true
    end
  end

  local cleaned = value
  local redacted_part = false
  if name == "domain" then
    cleaned, redacted_part = sanitize_domain(cleaned, diagnostics, diag_seen)
  elseif name == "stale" or name == "userhash" then
    local lower = cleaned:lower()
    if lower ~= "true" and lower ~= "false" then
      add_unique(diagnostics, diag_seen, "non_boolean_" .. name .. "_value")
      return nil, true
    end
    cleaned = lower
  elseif name == "error" then
    if not cleaned:match("^[A-Za-z0-9_%-%.]+$") then
      add_unique(diagnostics, diag_seen, "nonstandard_error_param")
      return nil, true
    end
  end

  if #cleaned > limit then
    local cut = limit
    while cut > 0 and utf8.len(cleaned:sub(1, cut)) == nil do
      cut = cut - 1
    end
    cleaned = cleaned:sub(1, cut)
    add_unique(diagnostics, diag_seen, "truncated_safe_param_value")
  end
  return cleaned, redacted_part
end

local function skip_ows(s, pos, len)
  while pos <= len and is_ows(s:byte(pos)) do
    pos = pos + 1
  end
  return pos
end

local function scan_token(s, pos, len)
  local start = pos
  while pos <= len and is_tchar(s:byte(pos)) do
    pos = pos + 1
  end
  return s:sub(start, pos - 1), pos
end

local function scan_token68(s, pos, len)
  local start = pos
  while pos <= len and is_token68_body(s:byte(pos)) do
    pos = pos + 1
  end
  if pos == start then
    return nil, start
  end
  while pos <= len and s:byte(pos) == 61 do -- '='
    pos = pos + 1
  end
  return s:sub(start, pos - 1), pos
end

local function parse_quoted_string(s, pos, len)
  pos = pos + 1
  local parts = {}
  while pos <= len do
    local b = s:byte(pos)
    if b == 92 then -- '\'
      if pos + 1 > len then
        return nil, pos, "unterminated_escape_sequence"
      end
      parts[#parts + 1] = s:sub(pos + 1, pos + 1)
      pos = pos + 2
    elseif b == 34 then -- '"'
      return table.concat(parts), pos + 1, nil
    else
      parts[#parts + 1] = s:sub(pos, pos)
      pos = pos + 1
    end
  end
  return nil, pos, "unterminated_quoted_string"
end

-- Parse a single WWW-Authenticate / Proxy-Authenticate header line per RFC 9110
-- Section 11.2 / 11.6.1 without echoing raw header bytes or secrets.
local function parse_challenge_line(raw, state)
  if type(raw) ~= "string" then
    state.malformed = true
    add_unique(state.diagnostics, state.diag_seen, "non_string_header_value")
    return
  end
  local len = #raw
  if len > MAX_HEADER_LINE_BYTES then
    state.malformed = true
    add_unique(state.diagnostics, state.diag_seen, "header_line_too_long")
    return
  end
  for i = 1, len do
    local b = raw:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then
      state.malformed = true
      add_unique(state.diagnostics, state.diag_seen, "control_character_in_header")
      return
    end
  end

  local pos = skip_ows(raw, 1, len)
  if pos > len then
    state.malformed = true
    add_unique(state.diagnostics, state.diag_seen, "empty_challenge_header")
    return
  end

  local parsed_in_line = 0
  while pos <= len do
    while pos <= len do
      pos = skip_ows(raw, pos, len)
      if pos <= len and raw:byte(pos) == 44 then -- ','
        pos = pos + 1
      else
        break
      end
    end
    if pos > len then
      break
    end

    if #state.challenges >= MAX_CHALLENGES then
      state.ambiguous = true
      add_unique(state.diagnostics, state.diag_seen, "challenge_limit_reached")
      break
    end

    local scheme, next_pos = scan_token(raw, pos, len)
    if #scheme == 0 then
      state.malformed = true
      add_unique(state.diagnostics, state.diag_seen, "invalid_scheme_token")
      break
    end
    if #scheme > MAX_SCHEME_BYTES then
      state.malformed = true
      add_unique(state.diagnostics, state.diag_seen, "oversized_scheme_token")
      break
    end

    local after_scheme = skip_ows(raw, next_pos, len)
    local had_space = after_scheme > next_pos

    if after_scheme <= len and raw:byte(after_scheme) == 61 then -- '='
      state.malformed = true
      add_unique(state.diagnostics, state.diag_seen, "missing_auth_scheme")
      break
    end

    local scheme_lower = scheme:lower()
    local challenge = {
      scheme = scheme,
      scheme_lower = scheme_lower,
      params = {},
      has_token68 = false,
      omitted_set = {},
      omitted_list = {},
      seen_params = {},
      param_count = 0,
    }

    local function commit_challenge()
      if #challenge.omitted_list > 1 then
        table.sort(challenge.omitted_list)
      end
      local entry = {
        scheme = challenge.scheme,
        scheme_lower = challenge.scheme_lower,
        params = challenge.params,
        has_token68 = challenge.has_token68,
      }
      if #challenge.omitted_list > 0 then
        entry.omitted_params = challenge.omitted_list
      end
      state.challenges[#state.challenges + 1] = entry
      if not state.scheme_seen[challenge.scheme_lower] then
        state.scheme_seen[challenge.scheme_lower] = true
        state.schemes[#state.schemes + 1] = challenge.scheme
      end
      parsed_in_line = parsed_in_line + 1
    end

    if after_scheme > len then
      commit_challenge()
      pos = after_scheme
      break
    end

    if raw:byte(after_scheme) == 44 then -- ','
      commit_challenge()
      pos = after_scheme + 1
    else
      if not had_space then
        state.malformed = true
        add_unique(state.diagnostics, state.diag_seen, "missing_space_after_scheme")
        break
      end

      pos = after_scheme
      local key_cand, key_end = scan_token(raw, pos, len)
      local eq_pos = skip_ows(raw, key_end, len)
      local is_auth_param = false
      local is_t68 = false

      if #key_cand > 0 and eq_pos <= len and raw:byte(eq_pos) == 61 then
        local had_bws = eq_pos > key_end
        local val_start = skip_ows(raw, eq_pos + 1, len)
        local t68_val, t68_end = scan_token68(raw, pos, len)
        local after_t68 = skip_ows(raw, t68_end, len)
        local looks_like_padded_token68 = (not had_bws)
          and t68_val ~= nil
          and t68_end > eq_pos
          and (after_t68 > len or raw:byte(after_t68) == 44)
          and (not PARAM_ONLY_SCHEMES[scheme_lower])
          and (not KNOWN_PARAM_NAMES[key_cand:lower()])

        if looks_like_padded_token68 then
          is_t68 = true
          pos = after_t68
        elseif val_start > len or raw:byte(val_start) == 44 then
          state.malformed = true
          add_unique(state.diagnostics, state.diag_seen, "empty_param_value")
          break
        else
          is_auth_param = true
        end
      else
        local t68_val, t68_end = scan_token68(raw, pos, len)
        local after_t68 = skip_ows(raw, t68_end, len)
        if t68_val ~= nil and (after_t68 > len or raw:byte(after_t68) == 44) and not PARAM_ONLY_SCHEMES[scheme_lower] then
          is_t68 = true
          pos = after_t68
        else
          state.malformed = true
          add_unique(state.diagnostics, state.diag_seen, "malformed_challenge_parameter")
          break
        end
      end

      if is_t68 then
        challenge.has_token68 = true
        state.omitted_secret_count = state.omitted_secret_count + 1
        commit_challenge()
        if pos <= len and raw:byte(pos) == 44 then
          pos = pos + 1
        end
      elseif is_auth_param then
        local line_aborted = false
        while pos <= len do
          local pname, p_end = scan_token(raw, pos, len)
          if #pname == 0 then
            state.malformed = true
            add_unique(state.diagnostics, state.diag_seen, "invalid_param_name")
            line_aborted = true
            break
          end
          local p_eq = skip_ows(raw, p_end, len)
          if p_eq > len or raw:byte(p_eq) ~= 61 then
            state.malformed = true
            add_unique(state.diagnostics, state.diag_seen, "missing_param_equals")
            line_aborted = true
            break
          end
          local v_start = skip_ows(raw, p_eq + 1, len)
          if v_start > len or raw:byte(v_start) == 44 then
            state.malformed = true
            add_unique(state.diagnostics, state.diag_seen, "empty_param_value")
            line_aborted = true
            break
          end

          local pval
          if raw:byte(v_start) == 34 then -- '"'
            local err_code
            pval, pos, err_code = parse_quoted_string(raw, v_start, len)
            if err_code then
              state.malformed = true
              add_unique(state.diagnostics, state.diag_seen, err_code)
              line_aborted = true
              break
            end
          else
            if raw:byte(v_start) == 61 then
              state.malformed = true
              add_unique(state.diagnostics, state.diag_seen, "invalid_param_value")
              line_aborted = true
              break
            end
            local v_tok, v_end = scan_token(raw, v_start, len)
            if v_end <= len and (raw:byte(v_end) == 47 or (#v_tok > 0 and raw:byte(v_end) == 61)) then
              local ext_end = v_end
              while ext_end <= len do
                local b = raw:byte(ext_end)
                if is_tchar(b) or b == 47 or b == 61 then
                  ext_end = ext_end + 1
                else
                  break
                end
              end
              pval = raw:sub(v_start, ext_end - 1)
              pos = ext_end
              state.ambiguous = true
              add_unique(state.diagnostics, state.diag_seen, "nonstandard_unquoted_param_value")
            elseif #v_tok > 0 then
              pval = v_tok
              pos = v_end
            else
              state.malformed = true
              add_unique(state.diagnostics, state.diag_seen, "invalid_param_value")
              line_aborted = true
              break
            end
          end

          if challenge.param_count >= MAX_PARAMS_PER_CHALLENGE then
            state.ambiguous = true
            add_unique(state.diagnostics, state.diag_seen, "param_limit_reached")
          else
            challenge.param_count = challenge.param_count + 1
            local pname_lower = pname:lower()
            if #pname_lower > MAX_PARAM_NAME_BYTES then
              state.ambiguous = true
              add_unique(state.diagnostics, state.diag_seen, "oversized_param_name")
              state.omitted_secret_count = state.omitted_secret_count + 1
            elseif challenge.seen_params[pname_lower] then
              state.ambiguous = true
              add_unique(state.diagnostics, state.diag_seen, "duplicate_auth_param")
            else
              challenge.seen_params[pname_lower] = true
              if SAFE_PARAM_LIMITS[pname_lower] then
                local safe_val, had_redaction = sanitize_safe_param(pname_lower, pval, state.diagnostics, state.diag_seen)
                if safe_val ~= nil then
                  challenge.params[pname_lower] = safe_val
                  if had_redaction then
                    state.omitted_secret_count = state.omitted_secret_count + 1
                  end
                else
                  add_unique(challenge.omitted_list, challenge.omitted_set, pname_lower)
                  state.omitted_secret_count = state.omitted_secret_count + 1
                end
              else
                add_unique(challenge.omitted_list, challenge.omitted_set, pname_lower)
                state.omitted_secret_count = state.omitted_secret_count + 1
              end
            end
          end

          pos = skip_ows(raw, pos, len)
          if pos > len then
            break
          end
          if raw:byte(pos) == 44 then -- ','
            pos = pos + 1
            while pos <= len do
              pos = skip_ows(raw, pos, len)
              if pos <= len and raw:byte(pos) == 44 then
                pos = pos + 1
              else
                break
              end
            end
            if pos > len then
              break
            end
            local next_word, w_end = scan_token(raw, pos, len)
            if #next_word == 0 then
              state.malformed = true
              add_unique(state.diagnostics, state.diag_seen, "unexpected_token_after_comma")
              line_aborted = true
              break
            end
            local after_word = skip_ows(raw, w_end, len)
            if after_word <= len and raw:byte(after_word) == 61 then
              -- Another auth-param belonging to this challenge; continue inner loop.
            else
              -- New challenge starts at pos; commit current challenge and exit inner loop.
              break
            end
          else
            state.malformed = true
            add_unique(state.diagnostics, state.diag_seen, "missing_comma_separator")
            line_aborted = true
            break
          end
        end

        if not line_aborted then
          commit_challenge()
        else
          break
        end
      end
    end
  end

  if parsed_in_line == 0 and not state.malformed then
    state.malformed = true
    add_unique(state.diagnostics, state.diag_seen, "empty_challenge_header")
  end
end

local function parse_header_values(values)
  local state = {
    challenges = {},
    schemes = {},
    scheme_seen = {},
    diagnostics = {},
    diag_seen = {},
    malformed = false,
    ambiguous = false,
    omitted_secret_count = 0,
    header_count = 0,
  }
  if type(values) ~= "table" then
    return state
  end
  local count = #values
  if count > MAX_HEADER_LINES then
    state.ambiguous = true
    add_unique(state.diagnostics, state.diag_seen, "header_line_limit_reached")
    count = MAX_HEADER_LINES
  end
  state.header_count = count
  for i = 1, count do
    parse_challenge_line(values[i], state)
  end
  return state
end

local function build_summary(obs)
  local req_desc = obs.method .. " " .. obs.path
  if obs.challenge_state == "request_failed" then
    return "HTTP " .. req_desc .. " failed; no HTTP response observed."
  end
  local status_str = tostring(obs.status)
  if obs.challenge_state == "not_challenged" then
    return "HTTP " .. status_str .. " response observed via " .. req_desc .. " without an authentication challenge."
  end
  local header_label = obs.challenge_header == "proxy-authenticate" and "Proxy-Authenticate" or "WWW-Authenticate"
  if obs.challenge_state == "missing_header" then
    return "HTTP " .. status_str .. " response observed via " .. req_desc .. " without a " .. header_label .. " header."
  end
  local scheme_suffix = ""
  if obs.schemes and #obs.schemes > 0 then
    scheme_suffix = " (schemes: " .. table.concat(obs.schemes, ", ") .. ")"
  end
  if obs.challenge_state == "malformed" then
    return "HTTP " .. status_str .. " response observed via " .. req_desc .. " with malformed " .. header_label .. " header(s)" .. scheme_suffix .. "; raw challenge values omitted."
  end
  if obs.challenge_state == "ambiguous" then
    return "HTTP " .. status_str .. " response observed via " .. req_desc .. " with ambiguous " .. header_label .. " observation" .. scheme_suffix .. "."
  end
  return "HTTP " .. status_str .. " authentication challenge observed via " .. req_desc .. scheme_suffix .. "."
end

local function observe_http_auth(ctx)
  local path, path_err = resolve_path_arg(ctx.args)
  if path_err then
    error(path_err)
  end
  local method, method_err = resolve_method_arg(ctx.args)
  if method_err then
    error(method_err)
  end
  local tls = ctx.target.tls == true

  -- Strictly one unauthenticated native HTTP call; no request headers or credentials sent.
  local res
  if method == "HEAD" then
    res = ctx.http_head(path)
  else
    res = ctx.http_get(path)
  end

  path = path:match("^[^?]+") or "/"

  if not res.ok then
    local obs = {
      method = method,
      path = path,
      tls = tls,
      requests_sent = 1,
      credentials_sent = false,
      auth_required = false,
      challenge_scope = "none",
      challenge_state = "request_failed",
      header_count = 0,
      challenge_count = 0,
      omitted_secret_count = 0,
      diagnostics = { "http_request_failed" },
    }
    return {
      identity = {
        confidence = "none",
        basis = "Single bounded HTTP request failed before an HTTP status was observed.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = build_summary(obs),
        observations = obs,
      },
      reason = {
        code = "http_request_failed",
        detail = "Single bounded HTTP request did not yield a usable HTTP response.",
      },
    }
  end

  local status = res.status
  local auth_required = false
  local challenge_scope = "none"
  local challenge_header = nil
  local header_values = nil

  if status == 401 then
    auth_required = true
    challenge_scope = "origin"
    challenge_header = "www-authenticate"
    header_values = res.header_values("www-authenticate")
  elseif status == 407 then
    auth_required = true
    challenge_scope = "proxy"
    challenge_header = "proxy-authenticate"
    header_values = res.header_values("proxy-authenticate")
  else
    if res.has_header("www-authenticate") then
      challenge_header = "www-authenticate"
      header_values = res.header_values("www-authenticate")
    elseif res.has_header("proxy-authenticate") then
      challenge_header = "proxy-authenticate"
      header_values = res.header_values("proxy-authenticate")
    end
  end

  local parsed = parse_header_values(header_values)
  if challenge_header and res.header_truncated(challenge_header) then
    parsed.ambiguous = true
    add_unique(parsed.diagnostics, parsed.diag_seen, "challenge_header_truncated")
  end
  local challenge_state
  local outcome
  local confidence
  local reason_code
  local reason_detail

  if auth_required then
    if parsed.header_count == 0 then
      challenge_state = "missing_header"
      outcome = "inconclusive"
      confidence = "low"
      reason_code = "missing_challenge_header"
      reason_detail = "HTTP " .. tostring(status) .. " response omitted its authentication challenge header."
      local missing_code = challenge_header == "proxy-authenticate"
        and "missing_proxy_authenticate_header"
        or "missing_www_authenticate_header"
      add_unique(parsed.diagnostics, parsed.diag_seen, missing_code)
    elseif parsed.malformed then
      challenge_state = "malformed"
      outcome = "inconclusive"
      confidence = "low"
      reason_code = "malformed_challenge"
      reason_detail = "HTTP authentication challenge header was malformed; raw challenge values were omitted."
    elseif parsed.ambiguous then
      challenge_state = "ambiguous"
      outcome = "inconclusive"
      confidence = "medium"
      reason_code = "ambiguous_challenge"
      reason_detail = "HTTP authentication challenge observation was ambiguous; secrets were omitted."
    else
      challenge_state = "observed"
      outcome = "observed"
      confidence = "high"
      reason_code = "observation_only"
      reason_detail = "Observed HTTP authentication challenge metadata without sending credentials; login ability and vulnerabilities are not inferred."
    end
  else
    if parsed.header_count == 0 then
      challenge_state = "not_challenged"
      outcome = "not_matched"
      confidence = "high"
      reason_code = "not_challenged"
      reason_detail = "HTTP response did not require authentication on the requested path; authentication requirements elsewhere and vulnerabilities are not inferred."
    else
      add_unique(parsed.diagnostics, parsed.diag_seen, "challenge_header_without_401_or_407")
      if parsed.malformed then
        challenge_state = "malformed"
        outcome = "inconclusive"
        confidence = "low"
        reason_code = "malformed_challenge"
        reason_detail = "Non-401/407 HTTP response included a malformed challenge header; raw values were omitted."
      else
        challenge_state = "ambiguous"
        outcome = "inconclusive"
        confidence = "medium"
        reason_code = "ambiguous_challenge"
        reason_detail = "Non-401/407 HTTP response included an unexpected challenge header; secrets were omitted."
      end
    end
  end

  local obs = {
    method = method,
    path = path,
    tls = tls,
    requests_sent = 1,
    credentials_sent = false,
    status = status,
    auth_required = auth_required,
    challenge_scope = challenge_scope,
    challenge_state = challenge_state,
    header_count = parsed.header_count,
    challenge_count = #parsed.challenges,
    omitted_secret_count = parsed.omitted_secret_count,
  }
  if challenge_header ~= nil then
    obs.challenge_header = challenge_header
  end
  if #parsed.schemes > 0 then
    obs.schemes = parsed.schemes
  end
  if #parsed.challenges > 0 then
    obs.challenges = parsed.challenges
  end
  if #parsed.diagnostics > 0 then
    obs.diagnostics = parsed.diagnostics
  end

  local observed_service = tls and "https" or "http"
  local signals = { "http_status_" .. tostring(status) }
  if challenge_header ~= nil and parsed.header_count > 0 then
    signals[#signals + 1] = "header_" .. challenge_header
  end

  return {
    identity = {
      service = observed_service,
      confidence = "medium",
      signals = signals,
      basis = "Observed valid HTTP status " .. tostring(status) .. " over " .. (tls and "TLS" or "plaintext TCP") .. ".",
    },
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = build_summary(obs),
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = reason_detail,
    },
  }
end

local MODULE_SPEC = {
  id = "http-auth",
  name = "HTTP Authentication Challenge Observer",
  transport = "tcp",
  capabilities = { "http.get", "http.head" },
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
      "http-mgmt",
      "ipp",
    },
    products = {},
    advisory_ports = { 80, 443, 631, 8000, 8008, 8080, 8081, 8088, 8180, 8443, 8888, 9080, 9090 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 1024,
    max_read_bytes = 4096,
    max_string_bytes = 256,
    max_list_items = 32,
    max_output_nodes = 512,
    max_output_bytes = 16384,
    max_output_depth = 6,
  },
  validate_args = function(args)
    local _, path_err = resolve_path_arg(args)
    if path_err then
      return false, path_err
    end
    local _, method_err = resolve_method_arg(args)
    if method_err then
      return false, method_err
    end
    return true
  end,
  observe = observe_http_auth,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
