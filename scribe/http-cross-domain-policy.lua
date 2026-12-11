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
-- Native Sirius-dialect HTTP Cross-Domain Policy Collector (http-cross-domain-policy).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded, zero-auth, read-only inventory collector for the two fixed public
-- cross-domain policy documents on a caller-supplied TCP HTTP(S) endpoint:
--   1. GET /crossdomain.xml         (Adobe Cross-Domain Policy File spec)
--   2. GET /clientaccesspolicy.xml  (Microsoft Silverlight Client Access Policy spec)
--
-- Safety and operational guarantees:
--   * Wire budget: at most 2 read-only HTTP GET requests (the two fixed paths).
--     Never follows redirects, never resolves external DNS, never contacts
--     third-party services (e.g. instantdomainsearch.com), never expands
--     targets, never fetches linked DTDs/resources, never sends credentials or
--     mutating methods.
--   * Dispatch: defaults to "permissive" (runs when service identity is missing
--     or unknown and on nonstandard ports) while enforcing ObservationCore hard
--     protocol/state/port/host guards. Strict identity matching is opt-in via
--     args.dispatch_mode = "identity-filtered", and "disabled" skips with zero
--     requests.
--   * Strict validation: parses XML with a bounded stack-based parser, enforces
--     expected policy root and element schemas, rejects soft 404s, HTML pages,
--     unsupported media types, binary payloads, malformed XML, and incomplete
--     or truncated XML. Commented-out entries are ignored.
--   * Inventory only: always returns verdict = "unknown" with no findings.
--     Inventories validated policy entries, wildcards, and metadata without
--     ever inferring a vulnerability or CVE.
--
-- Supported arguments (args):
--   * args.dispatch_mode:
--       "permissive" (default), "identity-filtered" (opt-in strict HTTP service
--       matching), or "disabled" (zero-request skip).
--   * Unsupported legacy/expansion arguments (truthy domain-lookup /
--     http-cross-domain-policy.domain-lookup, custom path/paths/url, or
--     truthy follow_redirects) fail validate_args before any network I/O.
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
  local site_control_all_detected = false
  local insecure_transport_allowed = false
  local site_control = nil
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

local function observe_cross_domain_policy(ctx)
  local tls = ctx.target.tls == true
  local service_name = tls and "https" or "http"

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
  local valid_count = 0
  local ambiguous_count = 0
  local not_found_count = 0
  local failed_count = 0
  local total_entries = 0
  local any_wildcard = false
  local any_sub_wildcard = false
  local any_hdr_wildcard = false
  local any_port_wildcard = false
  local any_site_control_all = false
  local any_insecure = false

  local trusted_domains, seen_domains = {}, {}
  local trusted_omitted = 0
  local wildcard_entries, seen_wildcards = {}, {}
  local subdomain_wildcards, seen_sub_wildcards = {}, {}

  local function collect_entries(doc_val)
    if not doc_val or not doc_val.ok then
      return
    end
    if doc_val.wildcard_header_detected then
      any_hdr_wildcard = true
    end
    if doc_val.wildcard_port_detected then
      any_port_wildcard = true
    end
    if doc_val.site_control_all_detected then
      any_site_control_all = true
    end
    if doc_val.insecure_transport_allowed then
      any_insecure = true
    end
    for _, value in ipairs(doc_val.all_domains) do
      local added, omitted = add_unique_bounded(trusted_domains, seen_domains, value, MAX_RECORDED_DOMAINS)
      if added and omitted then
        trusted_omitted = trusted_omitted + 1
      end
    end
    for _, value in ipairs(doc_val.all_wildcards) do
      add_unique_bounded(wildcard_entries, seen_wildcards, value, MAX_RECORDED_WILDCARDS)
    end
    for _, value in ipairs(doc_val.all_sub_wildcards) do
      add_unique_bounded(subdomain_wildcards, seen_sub_wildcards, value, MAX_RECORDED_WILDCARDS)
    end
  end

  collect_entries(cd_val)
  collect_entries(ca_val)

  for _, d in ipairs(docs) do
    if d.valid then
      valid_count = valid_count + 1
      total_entries = total_entries + (d.entry_count or 0)
      if d.wildcard_detected then
        any_wildcard = true
      end
      if d.subdomain_wildcard_detected then
        any_sub_wildcard = true
      end
    elseif d.ambiguous then
      ambiguous_count = ambiguous_count + 1
    elseif d.transport_failed then
      failed_count = failed_count + 1
    else
      not_found_count = not_found_count + 1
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
    inventory_only = true,
    proves_vulnerability = false,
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
    wildcard_detected = any_wildcard,
    subdomain_wildcard_detected = any_sub_wildcard,
    wildcard_header_detected = any_hdr_wildcard,
    wildcard_port_detected = any_port_wildcard,
    site_control_all_detected = any_site_control_all,
    insecure_transport_allowed = any_insecure,
    documents = {
      crossdomain = sanitize_doc_for_output(cd_doc),
      clientaccesspolicy = sanitize_doc_for_output(ca_doc),
    },
  }

  if #trusted_domains > 0 then
    obs.trusted_domains = trusted_domains
  end
  if trusted_omitted > 0 then
    obs.trusted_domains_omitted = trusted_omitted
  end
  if #wildcard_entries > 0 then
    obs.wildcard_entries = wildcard_entries
  end
  if #subdomain_wildcards > 0 then
    obs.subdomain_wildcards = subdomain_wildcards
  end

  -- Case 1: At least one validated policy document was observed.
  if valid_count > 0 then
    obs.classification = any_wildcard and "policy_observed_with_wildcards" or "policy_observed"
    local assess_conf = (ambiguous_count == 0 and failed_count == 0) and "high" or "medium"
    local summary
    if any_wildcard then
      summary = string.format(
        "Validated %d cross-domain policy document(s) with %d entry/entries including %d wildcard entry/entries (%s). Inventory only; does not infer a CVE.",
        valid_count,
        total_entries,
        #wildcard_entries,
        table.concat(wildcard_entries, ", ")
      )
    elseif total_entries > 0 then
      summary = string.format(
        "Validated %d cross-domain policy document(s) with %d scoped policy entry/entries and no unrestricted wildcards. Inventory only; does not infer a CVE.",
        valid_count,
        total_entries
      )
    else
      summary = string.format(
        "Validated %d restrictive cross-domain policy document(s) with 0 allowed domain entries. Inventory only; does not infer a CVE.",
        valid_count
      )
    end

    local detail = "Validated public cross-domain policy inventory collected; policy presence and wildcards are observational evidence and do not establish a CVE."
    if ambiguous_count > 0 or failed_count > 0 then
      detail = detail .. " The companion policy path returned an ambiguous or unavailable response."
    end

    return {
      identity = {
        service = service_name,
        confidence = "high",
        signals = id_signals,
        basis = "Endpoint returned HTTP 200 with validated XML cross-domain policy document(s).",
      },
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = assess_conf,
        summary = summary,
        observations = obs,
      },
      reason = {
        code = "inventory_only",
        detail = detail,
      },
    }
  end

  -- Case 2: Neither policy document exists (clean 404/410/204 on both paths).
  if not_found_count == 2 then
    obs.classification = "no_policy_documents"
    return {
      identity = {
        service = service_name,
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
        detail = "Both fixed policy paths returned absence statuses (404/410/204); inventory only.",
      },
    }
  end

  -- Case 3: No HTTP response received at all (transport failure).
  if http_responses == 0 and failed_count > 0 then
    obs.classification = "request_failed"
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

  -- Case 4: Ambiguous / rejected responses (soft 404, HTML, malformed/incomplete XML, redirects, auth walls, 5xx, etc.)
  obs.classification = "ambiguous"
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
      service = service_name,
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
  id = "http-cross-domain-policy",
  name = "HTTP Cross-Domain Policy Collector",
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
    return true
  end,
  observe = observe_cross_domain_policy,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
