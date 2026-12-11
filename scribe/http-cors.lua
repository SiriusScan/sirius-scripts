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
-- Native Sirius-dialect passive HTTP CORS header observer (http-cors).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Partial-parity passive observation of declared CORS response metadata from a
-- single ordinary, credential-free HTTP GET or HEAD request:
--   * Wire budget: strictly 1 same-endpoint read-only HTTP call ("http.get" by
--     default, or "http.head" when args.method == "HEAD"). Never retries, never
--     follows redirects, never sends OPTIONS, Origin, Access-Control-Request-*,
--     cookies, Authorization, or custom outbound headers.
--   * Categories and counts only: classifies standard Access-Control-* response
--     headers as absent, valid, wildcard, duplicate, invalid, or truncated, and
--     reports counts/categories without emitting raw header values, cookies,
--     origin URLs, Location URLs, or response bodies.
--   * Inventory only: always returns verdict = "unknown" with zero findings.
--     Never performs origin reflection tests, method sweeps, or vulnerability
--     inference. Wildcard Access-Control-Allow-Origin paired with
--     Access-Control-Allow-Credentials: true is recorded as declared metadata
--     only (rejected by compliant browsers) and never treated as a credential
--     leak.
--   * Dispatch: defaults to "permissive" (runs on unknown, conflicting, and
--     nonstandard-port endpoints), with operator-selectable "disabled" and
--     "identity-filtered" modes.
--
-- Scope differences from nse/http-cors.nse:
--   1. Omits the 9-method OPTIONS preflight sweep (HEAD/GET/POST/PUT/DELETE/
--      TRACE/OPTIONS/CONNECT/PATCH) and omits sending Origin or
--      Access-Control-Request-Method headers.
--   2. Rejects active-probing arguments (origin, http-cors.origin, methods,
--      headers, request_headers, credentials) before any network I/O.
--   3. Inspects one ordinary GET / or HEAD / response for declared CORS
--      metadata across all six standard Access-Control-* response headers,
--      distinguishing absent, valid, wildcard, duplicate, invalid, and
--      truncated states without echoing origin URLs or raw headers.
--
-- Supported arguments (args):
--   * args.path (or NSE alias args["http-cors.path"]):
--       Origin-form request path starting with "/" (default "/"), <= 1024 bytes.
--   * args.method:
--       "GET" (default, uses ctx.http_get) or "HEAD" (uses ctx.http_head).
--   * args.dispatch_mode:
--       "permissive" (default), "disabled" (zero-wire skip), or
--       "identity-filtered" (zero-wire skip unless supplied service matches).
--   * args.skip_conflicting_product_at:
--       Optional confidence cutoff in (0, 1] handled by ObservationCore.
--

local MAX_PATH_BYTES = 1024
local MAX_TOKEN_BYTES = 128

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

local SAFELISTED_METHODS = {
  GET = true,
  HEAD = true,
  POST = true,
}

local STANDARD_CORS_HEADERS = {
  ["access-control-allow-origin"] = true,
  ["access-control-allow-credentials"] = true,
  ["access-control-allow-methods"] = true,
  ["access-control-allow-headers"] = true,
  ["access-control-expose-headers"] = true,
  ["access-control-max-age"] = true,
}

local DISALLOWED_ACTIVE_ARGS = {
  "origin",
  "http-cors.origin",
  "methods",
  "headers",
  "request_headers",
  "credentials",
}

local TCHAR_BYTES = {}
do
  local chars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
  for i = 1, #chars do
    TCHAR_BYTES[chars:byte(i)] = true
  end
end

local function trim_ows(text)
  local start_idx = 1
  local end_idx = #text
  while start_idx <= end_idx do
    local b = text:byte(start_idx)
    if b == 32 or b == 9 then
      start_idx = start_idx + 1
    else
      break
    end
  end
  while end_idx >= start_idx do
    local b = text:byte(end_idx)
    if b == 32 or b == 9 then
      end_idx = end_idx - 1
    else
      break
    end
  end
  if start_idx > end_idx then
    return ""
  end
  return text:sub(start_idx, end_idx)
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function has_invalid_bytes(s)
  if type(s) ~= "string" or utf8.len(s) == nil then
    return true
  end
  for i = 1, #s do
    local b = s:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then
      return true
    end
  end
  return false
end

local function is_valid_token(s)
  if type(s) ~= "string" or #s == 0 or #s > MAX_TOKEN_BYTES then
    return false
  end
  for i = 1, #s do
    if not TCHAR_BYTES[s:byte(i)] then
      return false
    end
  end
  return true
end

local function split_csv(s)
  local parts = {}
  local start_idx = 1
  local len = #s
  for i = 1, len do
    if s:byte(i) == 44 then -- ','
      parts[#parts + 1] = s:sub(start_idx, i - 1)
      start_idx = i + 1
    end
  end
  parts[#parts + 1] = s:sub(start_idx)
  return parts
end

local function validate_path_value(raw_path)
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

local function resolve_path_arg(args)
  local primary = args.path
  local alias = args["http-cors.path"]
  if primary ~= nil then
    local ok_p, err_p = validate_path_value(primary)
    if not ok_p then
      return nil, err_p
    end
  end
  if alias ~= nil then
    local ok_a, err_a = validate_path_value(alias)
    if not ok_a then
      return nil, err_a
    end
  end
  if primary ~= nil and alias ~= nil and primary ~= alias then
    return nil, "conflicting path and http-cors.path arguments"
  end
  return primary or alias or "/", nil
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
  return nil, "unsupported method (only 'GET' and 'HEAD' are permitted; OPTIONS sweeps are not supported)"
end

local function check_disallowed_args(args)
  for _, name in ipairs(DISALLOWED_ACTIVE_ARGS) do
    if args[name] ~= nil then
      return false, "active CORS probing argument '" .. name .. "' is not supported in passive observation mode"
    end
  end
  return true, nil
end

local function is_valid_port_str(port_str)
  if #port_str == 0 or #port_str > 5 then
    return false
  end
  if port_str:byte(1) == 48 then
    return false
  end
  if not port_str:match("^%d+$") then
    return false
  end
  local n = tonumber(port_str)
  return n ~= nil and n >= 1 and n <= 65535
end

local function is_valid_ipv4(host)
  local a, b, c, d = host:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return false
  end
  for _, oct in ipairs({ a, b, c, d }) do
    if #oct > 3 or (#oct > 1 and oct:byte(1) == 48) then
      return false
    end
    local n = tonumber(oct)
    if not n or n > 255 then
      return false
    end
  end
  return true
end

local function is_valid_hostname(host)
  local len = #host
  if len == 0 or len > 253 then
    return false
  end
  if host:byte(1) == 46 or host:byte(len) == 46 then
    return false
  end
  local all_numeric = true
  local start_idx = 1
  for i = 1, len + 1 do
    if i > len or host:byte(i) == 46 then -- '.'
      local label = host:sub(start_idx, i - 1)
      if #label == 0 or #label > 63 then
        return false
      end
      if label:byte(1) == 45 or label:byte(#label) == 45 then
        return false
      end
      if not label:match("^[A-Za-z0-9%-]+$") then
        return false
      end
      if not label:match("^%d+$") then
        all_numeric = false
      end
      start_idx = i + 1
    end
  end
  if all_numeric then
    return is_valid_ipv4(host)
  end
  return true
end

local function is_valid_serialized_origin(s)
  if #s == 0 or #s > 512 then
    return false
  end
  local scheme, authority = s:match("^([A-Za-z][A-Za-z0-9%+%-%.]*)://(.+)$")
  if not scheme or not authority then
    return false
  end
  local scheme_lower = scheme:lower()
  if scheme_lower ~= "http" and scheme_lower ~= "https" then
    return false
  end
  if authority:find("[/%?#@\\%s]") then
    return false
  end
  if authority:sub(1, 1) == "[" then
    local close = nil
    for i = 2, #authority do
      if authority:byte(i) == 93 then -- ']'
        close = i
        break
      end
    end
    if not close then
      return false
    end
    local ipv6 = authority:sub(2, close - 1)
    local rest = authority:sub(close + 1)
    if #ipv6 < 2 or not ipv6:find(":", 1, true) or not ipv6:match("^[0-9A-Fa-f:%.]+$") then
      return false
    end
    if rest == "" then
      return true
    end
    if rest:sub(1, 1) ~= ":" then
      return false
    end
    return is_valid_port_str(rest:sub(2))
  end
  local colon = nil
  for i = 1, #authority do
    if authority:byte(i) == 58 then -- ':'
      if colon ~= nil then
        return false
      end
      colon = i
    end
  end
  local host = authority
  if colon then
    host = authority:sub(1, colon - 1)
    if not is_valid_port_str(authority:sub(colon + 1)) then
      return false
    end
  end
  return is_valid_hostname(host)
end

local function is_valid_origin_atom(atom)
  return atom == "*" or atom == "null" or is_valid_serialized_origin(atom)
end

local function is_valid_delta_seconds(s)
  if #s == 0 or #s > 10 or not s:match("^%d+$") then
    return false
  end
  local n = tonumber(s)
  return n ~= nil and n >= 0 and n <= 2147483647
end

local function classify_allow_origin(resp, diagnostics, diag_seen)
  local name = "access-control-allow-origin"
  local lines = resp.header_values(name)
  if resp.header_truncated(name) then
    add_unique(diagnostics, diag_seen, "allow_origin_truncated")
    return { state = "truncated", category = "truncated", line_count = #lines, has_wildcard = false }
  end
  if #lines == 0 then
    return { state = "absent", category = "absent", line_count = 0, has_wildcard = false }
  end
  local any_invalid_bytes = false
  local any_wildcard = false
  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      any_invalid_bytes = true
    elseif trim_ows(line) == "*" then
      any_wildcard = true
    end
  end
  if any_invalid_bytes then
    add_unique(diagnostics, diag_seen, "allow_origin_invalid_bytes")
    return { state = "invalid", category = "invalid", line_count = #lines, has_wildcard = any_wildcard }
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "allow_origin_duplicate_lines")
    return { state = "duplicate", category = "duplicate_lines", line_count = #lines, has_wildcard = any_wildcard }
  end
  local val = trim_ows(lines[1])
  if val == "" then
    add_unique(diagnostics, diag_seen, "allow_origin_empty")
    return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = false }
  end
  if val == "*" then
    return { state = "wildcard", category = "wildcard", line_count = 1, has_wildcard = true }
  end
  if val == "null" then
    return { state = "valid", category = "null_origin", line_count = 1, has_wildcard = false }
  end
  if val:find(",", 1, true) then
    local parts = split_csv(val)
    local all_valid = #parts >= 2
    local folded_wildcard = false
    for _, part in ipairs(parts) do
      local atom = trim_ows(part)
      if atom == "*" then
        folded_wildcard = true
      end
      if not is_valid_origin_atom(atom) then
        all_valid = false
      end
    end
    if all_valid then
      add_unique(diagnostics, diag_seen, "allow_origin_duplicate_folded")
      return { state = "duplicate", category = "duplicate_folded", line_count = 1, has_wildcard = folded_wildcard }
    end
    add_unique(diagnostics, diag_seen, "allow_origin_invalid")
    return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = folded_wildcard }
  end
  if is_valid_serialized_origin(val) then
    return { state = "valid", category = "specific_origin", line_count = 1, has_wildcard = false }
  end
  add_unique(diagnostics, diag_seen, "allow_origin_invalid")
  return { state = "invalid", category = "invalid", line_count = 1, has_wildcard = false }
end

local function classify_allow_credentials(resp, diagnostics, diag_seen)
  local name = "access-control-allow-credentials"
  local lines = resp.header_values(name)
  if resp.header_truncated(name) then
    add_unique(diagnostics, diag_seen, "allow_credentials_truncated")
    return { state = "truncated", category = "truncated", line_count = #lines }
  end
  if #lines == 0 then
    return { state = "absent", category = "absent", line_count = 0 }
  end
  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      add_unique(diagnostics, diag_seen, "allow_credentials_invalid_bytes")
      return { state = "invalid", category = "invalid", line_count = #lines }
    end
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "allow_credentials_duplicate_lines")
    return { state = "duplicate", category = "duplicate_lines", line_count = #lines }
  end
  local val = trim_ows(lines[1])
  if val == "true" then
    return { state = "valid", category = "true", line_count = 1 }
  end
  if val:find(",", 1, true) then
    local parts = split_csv(val)
    local all_true = #parts >= 2
    for _, part in ipairs(parts) do
      if trim_ows(part) ~= "true" then
        all_true = false
      end
    end
    if all_true then
      add_unique(diagnostics, diag_seen, "allow_credentials_duplicate_folded")
      return { state = "duplicate", category = "duplicate_folded", line_count = 1 }
    end
  end
  add_unique(diagnostics, diag_seen, "allow_credentials_invalid")
  return { state = "invalid", category = "invalid", line_count = 1 }
end

local function classify_max_age(resp, diagnostics, diag_seen)
  local name = "access-control-max-age"
  local lines = resp.header_values(name)
  if resp.header_truncated(name) then
    add_unique(diagnostics, diag_seen, "max_age_truncated")
    return { state = "truncated", category = "truncated", line_count = #lines }
  end
  if #lines == 0 then
    return { state = "absent", category = "absent", line_count = 0 }
  end
  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      add_unique(diagnostics, diag_seen, "max_age_invalid_bytes")
      return { state = "invalid", category = "invalid", line_count = #lines }
    end
  end
  if #lines > 1 then
    add_unique(diagnostics, diag_seen, "max_age_duplicate_lines")
    return { state = "duplicate", category = "duplicate_lines", line_count = #lines }
  end
  local val = trim_ows(lines[1])
  if is_valid_delta_seconds(val) then
    local n = tonumber(val)
    return {
      state = "valid",
      category = n == 0 and "zero" or "positive",
      line_count = 1,
      seconds = n,
    }
  end
  if val:find(",", 1, true) then
    local parts = split_csv(val)
    local all_valid = #parts >= 2
    for _, part in ipairs(parts) do
      if not is_valid_delta_seconds(trim_ows(part)) then
        all_valid = false
      end
    end
    if all_valid then
      add_unique(diagnostics, diag_seen, "max_age_duplicate_folded")
      return { state = "duplicate", category = "duplicate_folded", line_count = 1 }
    end
  end
  add_unique(diagnostics, diag_seen, "max_age_invalid")
  return { state = "invalid", category = "invalid", line_count = 1 }
end

local function classify_token_list_header(resp, header_name, short_name, is_methods, diagnostics, diag_seen)
  local lines = resp.header_values(header_name)
  local base = {
    state = "absent",
    category = "absent",
    line_count = #lines,
    item_count = 0,
    duplicate_item_count = 0,
    invalid_item_count = 0,
    has_wildcard = false,
  }
  if is_methods then
    base.safelisted_count = 0
    base.non_safelisted_count = 0
  end
  if resp.header_truncated(header_name) then
    base.state = "truncated"
    base.category = "truncated"
    add_unique(diagnostics, diag_seen, short_name .. "_truncated")
    return base
  end
  if #lines == 0 then
    return base
  end

  local seen = {}
  local has_invalid = false

  for _, line in ipairs(lines) do
    if has_invalid_bytes(line) then
      has_invalid = true
      base.invalid_item_count = base.invalid_item_count + 1
    else
      local trimmed_line = trim_ows(line)
      for _, raw_part in ipairs(split_csv(trimmed_line)) do
        local tok = trim_ows(raw_part)
        if tok == "*" then
          if base.has_wildcard then
            base.duplicate_item_count = base.duplicate_item_count + 1
          else
            base.has_wildcard = true
            base.item_count = base.item_count + 1
          end
        elseif is_valid_token(tok) then
          local key = is_methods and tok or tok:lower()
          if seen[key] then
            base.duplicate_item_count = base.duplicate_item_count + 1
          else
            seen[key] = true
            base.item_count = base.item_count + 1
            if is_methods then
              if SAFELISTED_METHODS[tok] then
                base.safelisted_count = base.safelisted_count + 1
              else
                base.non_safelisted_count = base.non_safelisted_count + 1
              end
            end
          end
        elseif tok ~= "" then
          has_invalid = true
          base.invalid_item_count = base.invalid_item_count + 1
        end
      end
    end
  end

  if has_invalid then
    base.state = "invalid"
    base.category = "invalid"
    add_unique(diagnostics, diag_seen, short_name .. "_invalid")
  elseif base.has_wildcard then
    base.state = "wildcard"
    base.category = base.item_count > 1 and "wildcard_with_items" or "wildcard"
  else
    base.state = "valid"
    if is_methods then
      base.category = base.non_safelisted_count > 0 and "includes_non_safelisted" or "safelisted_only"
    else
      base.category = "named_list"
    end
  end

  return base
end

local function inspect_vary_origin(resp, diagnostics, diag_seen)
  if resp.header_truncated("vary") then
    add_unique(diagnostics, diag_seen, "vary_header_truncated")
    return "truncated"
  end
  local lines = resp.header_values("vary")
  if #lines == 0 then
    return "absent"
  end
  local saw_origin = false
  local saw_wildcard = false
  for _, line in ipairs(lines) do
    if not has_invalid_bytes(line) then
      for _, part in ipairs(split_csv(line)) do
        local tok = trim_ows(part):lower()
        if tok == "origin" then
          saw_origin = true
        elseif tok == "*" then
          saw_wildcard = true
        end
      end
    end
  end
  if saw_origin then
    return "present"
  end
  if saw_wildcard then
    return "wildcard"
  end
  return "absent"
end

local function count_other_cors_headers(resp)
  local count = 0
  for _, name in ipairs(resp.header_names()) do
    if name:sub(1, 15) == "access-control-" and not STANDARD_CORS_HEADERS[name] then
      count = count + 1
    end
  end
  return count
end

local function build_summary(obs)
  local req_desc = obs.method .. " " .. obs.checked_path
  if obs.cors_state == "request_failed" then
    return "HTTP " .. req_desc .. " failed; no HTTP response observed."
  end
  local status = obs.http_status
  local c = obs.counts
  if obs.cors_state == "truncated" then
    return string.format(
      "HTTP %d at %s returned truncated CORS header(s) (%d truncated, %d present); observation is inconclusive and raw values are omitted.",
      status, obs.checked_path, c.truncated_headers, c.standard_headers_present
    )
  end
  if obs.cors_state == "invalid" then
    return string.format(
      "HTTP %d at %s returned invalid CORS header(s) (%d invalid, %d present); observation is inconclusive and raw values are omitted.",
      status, obs.checked_path, c.invalid_headers, c.standard_headers_present
    )
  end
  if obs.cors_state == "duplicate" then
    return string.format(
      "HTTP %d at %s returned duplicate CORS header(s) (%d duplicate, %d present); observation is inconclusive and raw values are omitted.",
      status, obs.checked_path, c.duplicate_headers, c.standard_headers_present
    )
  end
  if obs.wildcard_with_credentials_declared then
    return string.format(
      "HTTP %d at %s declared wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true (%d CORS header(s)); browsers reject this combination and it is not treated as a credential leak.",
      status, obs.checked_path, c.standard_headers_present
    )
  end
  if obs.cors_state == "wildcard" then
    return string.format(
      "HTTP %d at %s declared wildcard CORS metadata across %d standard CORS header(s); inventory observation only, raw values omitted.",
      status, obs.checked_path, c.standard_headers_present
    )
  end
  if obs.cors_state == "observed" then
    if c.standard_headers_present > 0 then
      return string.format(
        "HTTP %d at %s declared valid CORS metadata across %d standard CORS header(s); inventory observation only, raw values omitted.",
        status, obs.checked_path, c.standard_headers_present
      )
    end
    return string.format(
      "HTTP %d at %s declared %d nonstandard Access-Control-* header(s) without standard CORS headers; raw values omitted.",
      status, obs.checked_path, c.other_cors_headers
    )
  end
  if obs.redirect_not_followed then
    return string.format(
      "HTTP %d redirect at %s declared no CORS response headers; redirects were not followed.",
      status, obs.checked_path
    )
  end
  if obs.auth_challenge then
    return string.format(
      "HTTP %d authentication challenge at %s declared no CORS response headers; no credentials were sent.",
      status, obs.checked_path
    )
  end
  return string.format(
    "HTTP %d at %s declared no CORS response headers.",
    status, obs.checked_path
  )
end

local function observe_http_cors(ctx)
  local path, path_err = resolve_path_arg(ctx.args)
  if path_err then
    error(path_err)
  end
  local method, method_err = resolve_method_arg(ctx.args)
  if method_err then
    error(method_err)
  end
  local ok_active, active_err = check_disallowed_args(ctx.args)
  if not ok_active then
    error(active_err)
  end

  local tls = ctx.target.tls == true
  local safe_path = path:match("^[^?]+") or "/"

  -- Strictly one ordinary credential-free HTTP call; no Origin or custom headers.
  local resp = method == "HEAD" and ctx.http_head(path) or ctx.http_get(path)
  if not resp.ok then
    local obs = {
      method = method,
      checked_path = safe_path,
      tls = tls,
      requests_sent = 1,
      credentials_sent = false,
      origin_header_sent = false,
      redirect_not_followed = false,
      auth_challenge = false,
      cors_state = "request_failed",
      cors_headers_present = false,
      wildcard_with_credentials_declared = false,
      vary_origin_state = "absent",
      counts = {
        standard_headers_present = 0,
        standard_headers_absent = 6,
        valid_headers = 0,
        wildcard_headers = 0,
        duplicate_headers = 0,
        invalid_headers = 0,
        truncated_headers = 0,
        total_cors_header_lines = 0,
        other_cors_headers = 0,
        allow_methods_items = 0,
        allow_headers_items = 0,
        expose_headers_items = 0,
      },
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
        code = resp.error_code or "http_request_failed",
        detail = "Single bounded HTTP request did not yield a usable HTTP response.",
      },
    }
  end

  local status = resp.status
  local redirect_not_followed = REDIRECT_STATUSES[status] == true
  local auth_challenge = (status == 401 or status == 407)
  local diagnostics = {}
  local diag_seen = {}

  if redirect_not_followed then
    add_unique(diagnostics, diag_seen, "redirect_not_followed")
  end
  if auth_challenge then
    add_unique(diagnostics, diag_seen, "auth_challenge_response")
  end

  local acao = classify_allow_origin(resp, diagnostics, diag_seen)
  local acac = classify_allow_credentials(resp, diagnostics, diag_seen)
  local acam = classify_token_list_header(resp, "access-control-allow-methods", "allow_methods", true, diagnostics, diag_seen)
  local acah = classify_token_list_header(resp, "access-control-allow-headers", "allow_headers", false, diagnostics, diag_seen)
  local aceh = classify_token_list_header(resp, "access-control-expose-headers", "expose_headers", false, diagnostics, diag_seen)
  local acma = classify_max_age(resp, diagnostics, diag_seen)
  local vary_origin_state = inspect_vary_origin(resp, diagnostics, diag_seen)
  local other_cors = count_other_cors_headers(resp)

  local all_fields = { acao, acac, acam, acah, aceh, acma }
  local present_count = 0
  local absent_count = 0
  local valid_count = 0
  local wildcard_count = 0
  local duplicate_count = 0
  local invalid_count = 0
  local truncated_count = 0
  local total_lines = 0

  for _, f in ipairs(all_fields) do
    total_lines = total_lines + f.line_count
    if f.state == "absent" then
      absent_count = absent_count + 1
    else
      present_count = present_count + 1
      if f.state == "valid" then
        valid_count = valid_count + 1
      elseif f.state == "wildcard" then
        wildcard_count = wildcard_count + 1
      elseif f.state == "duplicate" then
        duplicate_count = duplicate_count + 1
      elseif f.state == "invalid" then
        invalid_count = invalid_count + 1
      elseif f.state == "truncated" then
        truncated_count = truncated_count + 1
      end
    end
  end

  local wildcard_with_credentials_declared = (acao.state == "wildcard" and acac.state == "valid" and acac.category == "true")
  if wildcard_with_credentials_declared then
    add_unique(diagnostics, diag_seen, "wildcard_with_allow_credentials_declared")
  end
  if other_cors > 0 then
    add_unique(diagnostics, diag_seen, "other_cors_headers_present")
  end

  local cors_headers_present = (present_count > 0 or other_cors > 0)
  local cors_state
  local outcome
  local confidence
  local reason_code
  local reason_detail

  if truncated_count > 0 then
    cors_state = "truncated"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "cors_header_truncated"
    reason_detail = "One or more CORS response headers were truncated at ObservationCore bounds; raw values were omitted."
  elseif invalid_count > 0 then
    cors_state = "invalid"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "cors_header_invalid"
    reason_detail = "One or more CORS response headers had invalid syntax or disallowed bytes; raw values were omitted."
  elseif duplicate_count > 0 then
    cors_state = "duplicate"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "cors_header_duplicate"
    reason_detail = "One or more CORS response headers contained duplicate lines or folded entries; raw values were omitted."
  elseif wildcard_count > 0 then
    cors_state = "wildcard"
    outcome = "observed"
    confidence = "high"
    if wildcard_with_credentials_declared then
      reason_code = "cors_wildcard_with_credentials_declared"
      reason_detail = "Observed wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true; browsers reject this combination for credentialed requests and it is not treated as a credential leak."
    else
      reason_code = "cors_wildcard_observed"
      reason_detail = "Observed declared wildcard CORS response metadata via passive request; inventory only without vulnerability inference."
    end
  elseif present_count > 0 then
    cors_state = "observed"
    outcome = "observed"
    confidence = "high"
    reason_code = "cors_headers_observed"
    reason_detail = "Observed declared CORS response metadata via passive request; inventory only without origin reflection or vulnerability inference."
  elseif other_cors > 0 then
    cors_state = "observed"
    outcome = "observed"
    confidence = "medium"
    reason_code = "nonstandard_cors_headers_observed"
    reason_detail = "Observed nonstandard Access-Control-* response header(s) without standard CORS headers; raw values were omitted."
  elseif redirect_not_followed then
    cors_state = "absent"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "redirect_not_followed"
    reason_detail = "No CORS response headers observed on HTTP redirect response; redirects are deliberately not followed."
  elseif auth_challenge then
    cors_state = "absent"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "auth_challenge_no_cors"
    reason_detail = "No CORS response headers observed on HTTP authentication challenge; credentials are never sent."
  else
    cors_state = "absent"
    outcome = "not_matched"
    confidence = status >= 500 and "medium" or "high"
    reason_code = "no_cors_headers"
    reason_detail = "No declared CORS response headers were observed on the passive HTTP response; preflight and origin-conditional policies are not probed."
  end

  local obs = {
    method = method,
    checked_path = safe_path,
    tls = tls,
    requests_sent = 1,
    credentials_sent = false,
    origin_header_sent = false,
    http_status = status,
    redirect_not_followed = redirect_not_followed,
    auth_challenge = auth_challenge,
    cors_state = cors_state,
    cors_headers_present = cors_headers_present,
    wildcard_with_credentials_declared = wildcard_with_credentials_declared,
    vary_origin_state = vary_origin_state,
    counts = {
      standard_headers_present = present_count,
      standard_headers_absent = absent_count,
      valid_headers = valid_count,
      wildcard_headers = wildcard_count,
      duplicate_headers = duplicate_count,
      invalid_headers = invalid_count,
      truncated_headers = truncated_count,
      total_cors_header_lines = total_lines,
      other_cors_headers = other_cors,
      allow_methods_items = acam.item_count,
      allow_headers_items = acah.item_count,
      expose_headers_items = aceh.item_count,
    },
    cors_fields = {
      allow_origin = acao,
      allow_credentials = acac,
      allow_methods = acam,
      allow_headers = acah,
      expose_headers = aceh,
      max_age = acma,
    },
  }
  if #diagnostics > 0 then
    obs.diagnostics = diagnostics
  end

  local signals = { "http_status_" .. tostring(status) }
  if cors_headers_present then
    signals[#signals + 1] = "cors_state_" .. cors_state
  end
  if wildcard_with_credentials_declared then
    signals[#signals + 1] = "cors_wildcard_with_credentials_declared"
  end
  if redirect_not_followed then
    signals[#signals + 1] = "redirect_not_followed"
  end
  if auth_challenge then
    signals[#signals + 1] = "auth_challenge"
  end

  return {
    identity = {
      service = tls and "https" or "http",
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
  id = "http-cors",
  name = "HTTP CORS Response Metadata Observer",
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
      "ssl/https",
      "http-mgmt",
      "https-mgmt",
      "www",
      "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8180, 8443, 8888, 9080, 9090 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 1024,
    max_string_bytes = 256,
    max_list_items = 32,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_nodes = 256,
    max_output_bytes = 8192,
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
    local ok_active, active_err = check_disallowed_args(args)
    if not ok_active then
      return false, active_err
    end
    return true
  end,
  observe = observe_http_cors,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
