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
-- Native Sirius-dialect declared HTML generator metadata observer (http-devframework).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded native observation for the declared generator metadata subset of
-- retained/nse/http-devframework.nse:
--   * Wire budget: strictly 1 ordinary, endpoint-bound, unauthenticated HTTP
--     GET / via Scribe's host HTTP capability. Never crawls links, never probes
--     extra paths, never follows redirects, never sends cookies or credentials,
--     and never loads external or user-supplied Lua fingerprint files.
--   * Scope: inventories explicit HTML <head> <meta name="generator" content="...">
--     declarations against a short documented allowlist of publicly self-declared
--     software family names. Versions, arbitrary/unlisted generator strings,
--     cookies, headers, and raw response bodies are omitted.
--   * Distinctions:
--       - Distinguishes absent, unlisted, partial/malformed, conflicting,
--         truncated, and inert/non-head lookalike markup (<body>, <template>,
--         comments, CDATA, and raw-text elements).
--       - Separates self-declared HTML metadata from observed runtime identity:
--         observed identity records HTTP/HTTPS service only and never promotes
--         <meta name="generator"> into identity.product or identity.version.
--   * Inventory only: always returns verdict = "unknown" with zero findings;
--     never performs CVE or vulnerability inference.
--   * Dispatch: protocol-only static TCP match, permissive default (eligible on
--     missing, unknown, conflicting, and nonstandard-port targets), with shared
--     "identity-filtered" and "disabled" modes sending zero connects on skip.
--

local FIXED_PATH = "/"
local MAX_TAG_BYTES = 4096
local MAX_ATTRS_PER_TAG = 64
local MAX_HEAD_META_TAGS = 256
local MAX_SCAN_TOKENS = 4096
local MAX_CONTENT_BYTES = 512

local REDIRECT_STATUSES = {
  [300] = true, [301] = true, [302] = true,
  [303] = true, [307] = true, [308] = true,
}

-- Elements permitted inside <head> (HTML5); any other start tag implicitly closes <head>.
local HEAD_ALLOWED_TAGS = {
  base = true, basefont = true, bgsound = true, link = true, meta = true,
  title = true, noscript = true, noframes = true, style = true, script = true,
  template = true,
}

-- Elements whose interior is raw text / RCDATA / fallback text rather than active HTML tags.
local RAW_TEXT_TAGS = {
  script = true, style = true, title = true, textarea = true,
  xmp = true, iframe = true, noembed = true, noframes = true, noscript = true,
}

local NAMED_ENTITIES = { amp = "&", lt = "<", gt = ">", quot = "\"", apos = "'" }
local HTML_MARKUP_HINTS = {
  "<!doctype", "<html", "<head", "<body", "<meta", "<title", "<link", "<script", "<div", "<p",
}

-- Short documented allowlist of publicly self-declared software family names
-- commonly emitted in HTML <head> <meta name="generator" content="...">.
-- Matched strictly at the start of a declaration (case-insensitive) followed by
-- end-of-string or a non-word delimiter; versions and trailing details are discarded.
local GENERATOR_ALLOWLIST = {
  { family = "wordpress",   prefixes = { "wordpress.com", "wordpress" } },
  { family = "drupal",      prefixes = { "drupal" } },
  { family = "joomla",      prefixes = { "joomla!", "joomla" } },
  { family = "mediawiki",   prefixes = { "mediawiki" } },
  { family = "typo3",       prefixes = { "typo3" } },
  { family = "ghost",       prefixes = { "ghost" } },
  { family = "moodle",      prefixes = { "moodle" } },
  { family = "magento",     prefixes = { "magento" } },
  { family = "prestashop",  prefixes = { "prestashop" } },
  { family = "shopify",     prefixes = { "shopify" } },
  { family = "wix",         prefixes = { "wix.com", "wix" } },
  { family = "squarespace", prefixes = { "squarespace" } },
  { family = "hugo",        prefixes = { "hugo" } },
  { family = "jekyll",      prefixes = { "jekyll" } },
  { family = "gatsby",      prefixes = { "gatsby" } },
  { family = "nextjs",      prefixes = { "next.js" } },
  { family = "nuxt",        prefixes = { "nuxt.js", "nuxt" } },
  { family = "astro",       prefixes = { "astro" } },
  { family = "eleventy",    prefixes = { "eleventy" } },
  { family = "docusaurus",  prefixes = { "docusaurus" } },
  { family = "mkdocs",      prefixes = { "mkdocs" } },
  { family = "sphinx",      prefixes = { "sphinx" } },
}

local function is_ascii_ws(b)
  return b == 32 or b == 9 or b == 10 or b == 13 or b == 12
end

local function is_ascii_alpha(b)
  return (b >= 65 and b <= 90) or (b >= 97 and b <= 122)
end

local function is_tag_name_byte(b)
  return is_ascii_alpha(b) or (b >= 48 and b <= 57) or b == 45 or b == 95 or b == 58
end

local function is_family_boundary(b)
  if b == nil then return true end
  return is_ascii_ws(b)
    or b == 47 or b == 45 or b == 59 or b == 44
    or b == 40 or b == 58 or b == 43 or b == 124
end

local function trim_ascii_ws(text)
  if type(text) ~= "string" then return "" end
  local s, e = 1, #text
  while s <= e and is_ascii_ws(text:byte(s)) do s = s + 1 end
  while e >= s and is_ascii_ws(text:byte(e)) do e = e - 1 end
  return s > e and "" or text:sub(s, e)
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local pat = needle:gsub("([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
  return s:find(pat, init)
end

local function has_non_ws_in_range(s, start_idx, end_idx)
  for i = start_idx, end_idx do
    if not is_ascii_ws(s:byte(i)) then return true end
  end
  return false
end

local function decode_html_entities(raw)
  if type(raw) ~= "string" or not raw:find("&", 1, true) then return raw or "" end
  local out, pos, len, count = {}, 1, #raw, 0
  while pos <= len do
    local amp = raw:find("&", pos)
    if not amp or count >= 64 then
      out[#out + 1] = raw:sub(pos)
      break
    end
    if amp > pos then out[#out + 1] = raw:sub(pos, amp - 1) end
    local semi = raw:find(";", amp + 1)
    local repl = nil
    if semi and (semi - amp) <= 12 then
      local entity = raw:sub(amp + 1, semi - 1)
      local lowered = entity:lower()
      if NAMED_ENTITIES[lowered] then
        repl = NAMED_ENTITIES[lowered]
      elseif entity:sub(1, 2) == "#x" or entity:sub(1, 2) == "#X" then
        local hex = entity:sub(3)
        if #hex >= 1 and #hex <= 6 and hex:match("^[0-9A-Fa-f]+$") then
          local cp = tonumber(hex, 16)
          if cp and cp >= 0 and cp <= 127 then repl = string.char(cp) end
        end
      elseif entity:sub(1, 1) == "#" then
        local dec = entity:sub(2)
        if #dec >= 1 and #dec <= 7 and dec:match("^%d+$") then
          local cp = tonumber(dec, 10)
          if cp and cp >= 0 and cp <= 127 then repl = string.char(cp) end
        end
      end
    end
    if repl ~= nil then
      out[#out + 1] = repl
      pos = semi + 1
      count = count + 1
    else
      out[#out + 1] = "&"
      pos = amp + 1
    end
  end
  return table.concat(out)
end

local function parse_media_type(raw)
  if type(raw) ~= "string" or raw == "" then return nil end
  local media = trim_ascii_ws(raw:match("^([^;]+)") or ""):lower()
  if media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") then return media end
  return nil
end

local function is_binary_body(body)
  local check_len = math.min(#body, 2048)
  if check_len == 0 then return false end
  local ctrl = 0
  for i = 1, check_len do
    local b = body:byte(i)
    if b == 0 then return true end
    if b < 32 and b ~= 9 and b ~= 10 and b ~= 13 and b ~= 12 then ctrl = ctrl + 1 end
  end
  return (ctrl * 10) > check_len
end

local function has_html_markup_hint(body_lower)
  local prefix = body_lower:sub(1, 2048)
  for _, token in ipairs(HTML_MARKUP_HINTS) do
    if prefix:find(token, 1, true) then return true end
  end
  return false
end

local function match_allowlist_prefix(segment_lower)
  if segment_lower == "" then return nil end
  for _, entry in ipairs(GENERATOR_ALLOWLIST) do
    for _, pfx in ipairs(entry.prefixes) do
      local plen = #pfx
      if #segment_lower >= plen and segment_lower:sub(1, plen) == pfx then
        if is_family_boundary(segment_lower:byte(plen + 1)) then
          return entry.family
        end
      end
    end
  end
  return nil
end

-- Classify a single <meta name="generator" content="..."> value without retaining raw text.
-- Returns status ("empty" | "allowlisted" | "unlisted"), matched_families (array).
local function classify_generator_content(raw_content)
  if type(raw_content) ~= "string" then return "empty", {} end
  local clipped = #raw_content > MAX_CONTENT_BYTES and raw_content:sub(1, MAX_CONTENT_BYTES) or raw_content
  local cleaned = trim_ascii_ws(decode_html_entities(clipped))
  if cleaned == "" then return "empty", {} end

  local lower = cleaned:lower()
  local primary = match_allowlist_prefix(lower)
  if not primary then
    return "unlisted", {}
  end

  local families, seen = { primary }, { [primary] = true }
  -- Check separated secondary segments (e.g. "WordPress 6.5, Drupal 10") for explicit
  -- conflicting allowlisted declarations without misclassifying version/metadata tails.
  local sep_pos = 1
  local sep_steps = 0
  while sep_pos <= #lower and sep_steps < 16 do
    sep_steps = sep_steps + 1
    local idx = lower:find("[,;|/+]", sep_pos)
    if not idx then break end
    local tail = trim_ascii_ws(lower:sub(idx + 1))
    local extra = match_allowlist_prefix(tail)
    if extra then add_unique(families, seen, extra) end
    sep_pos = idx + 1
  end

  return "allowlisted", families
end

local function contains_generator_lookalike(seg_lower)
  local pos, len, steps = 1, #seg_lower, 0
  while pos <= len and steps < 32 do
    steps = steps + 1
    local s = find_plain(seg_lower, "<meta", pos)
    if not s then return false end
    local after = s + 5
    local b = after <= len and seg_lower:byte(after) or nil
    if b and (is_ascii_ws(b) or b == 47 or b == 62) then
      local gt = seg_lower:find(">", after)
      local tag_end = gt or math.min(len, s + 512)
      if (tag_end - s) <= 512 then
        local tag = seg_lower:sub(s, tag_end)
        if tag:find("name%s*=%s*[\"']?generator[\"']?[%s/>]")
          or tag:find("name%s*=%s*[\"']?generator[\"']?$") then
          return true
        end
      end
      pos = (gt and gt + 1) or (s + 5)
    else
      pos = s + 5
    end
  end
  return false
end

local function find_rawtext_close(body_lower, tag_name, start_pos)
  local needle = "</" .. tag_name
  local nlen, len, pos = #needle, #body_lower, start_pos
  while pos <= len do
    local s = find_plain(body_lower, needle, pos)
    if not s then return nil, nil end
    local after = s + nlen
    local b = after <= len and body_lower:byte(after) or nil
    if b == 62 or b == 47 or is_ascii_ws(b) then
      local gt = body_lower:find(">", after)
      if not gt then return nil, nil end
      return gt + 1, s
    end
    pos = after
  end
  return nil, nil
end

local function parse_start_tag(body, start_pos, capture_attrs)
  local len = #body
  local max_end = math.min(len, start_pos + MAX_TAG_BYTES)
  local pos, attr_count = start_pos, 0
  local attrs = capture_attrs and {} or nil

  while pos <= max_end do
    while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
    if pos > max_end then break end
    local b = body:byte(pos)
    if b == 62 then return pos, attrs, false, false, false end
    if b == 47 then
      if pos + 1 <= max_end and body:byte(pos + 1) == 62 then
        return pos + 1, attrs, true, false, false
      end
      pos = pos + 1
    else
      local name_start = pos
      while pos <= max_end do
        local nb = body:byte(pos)
        if is_ascii_ws(nb) or nb == 61 or nb == 62 or nb == 47 then break end
        pos = pos + 1
      end
      local attr_name = capture_attrs and body:sub(name_start, pos - 1):lower() or nil
      while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
      local attr_val = ""
      if pos <= max_end and body:byte(pos) == 61 then
        pos = pos + 1
        while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
        if pos <= max_end then
          local qb = body:byte(pos)
          if qb == 34 or qb == 39 then
            pos = pos + 1
            local close_q = body:find(string.char(qb), pos)
            if not close_q or close_q > max_end then
              local has_later = (close_q ~= nil)
              return nil, nil, false, (not has_later), has_later
            end
            if capture_attrs then attr_val = body:sub(pos, close_q - 1) end
            pos = close_q + 1
          else
            local val_start = pos
            while pos <= max_end do
              local vb = body:byte(pos)
              if is_ascii_ws(vb) or vb == 62 then break end
              pos = pos + 1
            end
            if capture_attrs then attr_val = body:sub(val_start, pos - 1) end
          end
        end
      end
      attr_count = attr_count + 1
      if capture_attrs and attr_name and attr_name ~= "" and attr_count <= MAX_ATTRS_PER_TAG then
        if attrs[attr_name] == nil then attrs[attr_name] = attr_val end
      end
      if capture_attrs and attr_count > MAX_ATTRS_PER_TAG then
        return nil, nil, false, false, true
      end
    end
  end

  local hit_eof = (pos > len)
  return nil, nil, false, hit_eof, (not hit_eof)
end

local function scan_html_head_generators(body, body_lower, is_xhtml, body_truncated)
  local len, steps = #body, 0
  local pos = (body:sub(1, 3) == "\239\187\191") and 4 or 1
  local head_state = "before_head"
  local template_depth = 0
  local head_closed = false
  local head_parse_truncated = false
  local head_limit_reached = false
  local single_tag_conflict = false
  local declared_families, family_seen = {}, {}
  local diagnostics, diag_seen = {}, {}

  local counts = {
    head_meta_tags_total = 0,
    head_generator_tags_total = 0,
    allowlisted_head_generators = 0,
    distinct_declared_families = 0,
    unlisted_head_generators = 0,
    empty_head_generators = 0,
    malformed_head_meta_tags = 0,
    body_meta_generators = 0,
    template_generator_lookalikes = 0,
    comment_generator_lookalikes = 0,
    rawtext_generator_lookalikes = 0,
    inert_or_non_head_lookalikes = 0,
  }

  local function close_head()
    head_state = "in_body"
    head_closed = true
  end

  local function mark_eof_construct()
    if not head_closed then
      head_parse_truncated = true
      add_unique(diagnostics, diag_seen, body_truncated and "head_truncated" or "head_parse_truncated")
    end
  end

  local function handle_head_meta(attrs)
    local raw_name = attrs and attrs["name"]
    if raw_name == nil then return end
    if decode_html_entities(raw_name):lower() ~= "generator" then return end

    counts.head_generator_tags_total = counts.head_generator_tags_total + 1
    local status, families = classify_generator_content(attrs["content"])
    if status == "empty" then
      counts.empty_head_generators = counts.empty_head_generators + 1
      add_unique(diagnostics, diag_seen, "empty_or_missing_content")
    elseif status == "unlisted" then
      counts.unlisted_head_generators = counts.unlisted_head_generators + 1
      add_unique(diagnostics, diag_seen, "unlisted_generator_omitted")
    else
      counts.allowlisted_head_generators = counts.allowlisted_head_generators + 1
      if #families > 1 then
        single_tag_conflict = true
        add_unique(diagnostics, diag_seen, "single_tag_conflicting_families")
      end
      for _, fam in ipairs(families) do
        add_unique(declared_families, family_seen, fam)
      end
    end
  end

  while pos <= len do
    local lt = body:find("<", pos)
    if not lt then
      if (not head_closed) and has_non_ws_in_range(body, pos, len) then
        close_head()
      end
      break
    end
    if template_depth == 0 and (not head_closed) and lt > pos and has_non_ws_in_range(body, pos, lt - 1) then
      close_head()
    end

    steps = steps + 1
    if steps > MAX_SCAN_TOKENS then
      if not head_closed then
        head_limit_reached = true
        add_unique(diagnostics, diag_seen, "scan_token_limit_reached")
      end
      break
    end

    local b2 = lt + 1 <= len and body:byte(lt + 1) or nil
    if not b2 then mark_eof_construct(); break end

    if b2 == 33 then -- '!' comment, CDATA, or declaration
      if body:sub(lt, lt + 3) == "<!--" then
        if body:sub(lt, lt + 4) == "<!-->" then
          pos = lt + 5
        elseif body:sub(lt, lt + 5) == "<!--->" then
          pos = lt + 6
        else
          local close_s, close_e = body:find("%-%-!?>", lt + 4)
          if not close_s then mark_eof_construct(); break end
          if contains_generator_lookalike(body_lower:sub(lt + 4, close_s - 1)) then
            counts.comment_generator_lookalikes = counts.comment_generator_lookalikes + 1
          end
          pos = close_e + 1
        end
      elseif body_lower:sub(lt, lt + 8) == "<![cdata[" then
        local close_s, close_e = find_plain(body, "]]>", lt + 9)
        if not close_s then mark_eof_construct(); break end
        if contains_generator_lookalike(body_lower:sub(lt + 9, close_s - 1)) then
          counts.comment_generator_lookalikes = counts.comment_generator_lookalikes + 1
        end
        pos = close_e + 1
      else
        local gt = body:find(">", lt + 2)
        if not gt then mark_eof_construct(); break end
        pos = gt + 1
      end
    elseif b2 == 63 then -- '?' processing instruction
      local gt = body:find(">", lt + 2)
      if not gt then mark_eof_construct(); break end
      pos = gt + 1
    elseif b2 == 47 then -- '/' closing tag
      local name_end = lt + 2
      while name_end <= len and is_tag_name_byte(body:byte(name_end)) do
        name_end = name_end + 1
      end
      local gt = body:find(">", name_end)
      if not gt then mark_eof_construct(); break end
      local close_name = body_lower:sub(lt + 2, name_end - 1)
      if close_name == "template" and template_depth > 0 then
        template_depth = template_depth - 1
      elseif template_depth == 0 and close_name == "head" and not head_closed then
        close_head()
      end
      pos = gt + 1
    elseif is_ascii_alpha(b2) then
      local name_end = lt + 1
      while name_end <= len and is_tag_name_byte(body:byte(name_end)) do
        name_end = name_end + 1
      end
      local after_b = name_end <= len and body:byte(name_end) or nil
      if not after_b then
        if (not head_closed) and body_lower:sub(lt + 1, name_end - 1) == "meta" then
          counts.malformed_head_meta_tags = counts.malformed_head_meta_tags + 1
        end
        mark_eof_construct()
        break
      end
      if not (is_ascii_ws(after_b) or after_b == 62 or after_b == 47) then
        if not head_closed then close_head() end
        pos = lt + 1
      else
        local tag_name = body_lower:sub(lt + 1, name_end - 1)
        if template_depth > 0 or tag_name == "html" then
          -- Template contents and the root element do not change the active head.
        elseif tag_name == "head" then
          if head_state == "before_head" then head_state = "in_head" end
        elseif HEAD_ALLOWED_TAGS[tag_name] then
          if head_state == "before_head" then head_state = "in_head" end
        elseif not head_closed then
          close_head()
        end

        local capture = (tag_name == "meta")
        local tag_end, attrs, self_closing, hit_eof, hit_tag_limit = parse_start_tag(body, name_end, capture)
        if not tag_end then
          if hit_eof then
            if capture and head_state == "in_head" then
              counts.malformed_head_meta_tags = counts.malformed_head_meta_tags + 1
            end
            mark_eof_construct()
            break
          end
          if (not head_closed) and (capture or hit_tag_limit) then
            head_limit_reached = true
            add_unique(diagnostics, diag_seen, "tag_parse_limit_reached")
            if capture then
              counts.malformed_head_meta_tags = counts.malformed_head_meta_tags + 1
            end
          end
          local fallback_gt = body:find(">", name_end)
          if not fallback_gt then mark_eof_construct(); break end
          pos = fallback_gt + 1
        else
          pos = tag_end + 1
          if tag_name == "meta" then
            if template_depth > 0 then
              if attrs and decode_html_entities(attrs["name"] or ""):lower() == "generator" then
                counts.template_generator_lookalikes = counts.template_generator_lookalikes + 1
              end
            elseif head_state == "in_head" then
              counts.head_meta_tags_total = counts.head_meta_tags_total + 1
              if counts.head_meta_tags_total > MAX_HEAD_META_TAGS then
                counts.head_meta_tags_total = MAX_HEAD_META_TAGS
                head_limit_reached = true
                add_unique(diagnostics, diag_seen, "head_meta_limit_reached")
                break
              end
              handle_head_meta(attrs)
            elseif attrs and attrs["name"] ~= nil
              and decode_html_entities(attrs["name"]):lower() == "generator" then
              counts.body_meta_generators = counts.body_meta_generators + 1
            end
          elseif tag_name == "template" then
            if not (is_xhtml and self_closing) then template_depth = template_depth + 1 end
          elseif RAW_TEXT_TAGS[tag_name] then
            if not (is_xhtml and self_closing) then
              local next_pos, close_start = find_rawtext_close(body_lower, tag_name, pos)
              if not next_pos then mark_eof_construct(); break end
              if contains_generator_lookalike(body_lower:sub(pos, close_start - 1)) then
                counts.rawtext_generator_lookalikes = counts.rawtext_generator_lookalikes + 1
              end
              pos = next_pos
            end
          end
        end
      end
    else
      if not head_closed then close_head() end
      pos = lt + 1
    end
  end

  table.sort(declared_families)
  counts.distinct_declared_families = #declared_families
  counts.inert_or_non_head_lookalikes = counts.body_meta_generators
    + counts.template_generator_lookalikes
    + counts.comment_generator_lookalikes
    + counts.rawtext_generator_lookalikes

  local head_complete = head_closed
    or ((not body_truncated) and (not head_parse_truncated) and (not head_limit_reached))

  return {
    declared_families = declared_families,
    counts = counts,
    head_closed = head_closed,
    head_complete = head_complete,
    head_parse_truncated = head_parse_truncated,
    head_limit_reached = head_limit_reached,
    single_tag_conflict = single_tag_conflict,
    diagnostics = diagnostics,
  }
end

local function observe_http_devframework(ctx)
  local tls = ctx.target.tls == true
  local resp = ctx.http_get(FIXED_PATH)

  if not resp.ok then
    return {
      identity = {
        confidence = "none",
        basis = "No valid HTTP response was received from fixed path '/'.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "Passive HTTP GET / failed before HTML generator metadata could be observed.",
        observations = {
          method = "GET",
          request_path = FIXED_PATH,
          tls = tls,
          requests_sent = ctx.io_stats().requests_attempted,
          credentials_sent = false,
          crawled = false,
          redirect_followed = false,
          evidence_kind = "self_declared_html_head_meta_generator",
          authoritative_runtime_identity = false,
          head_complete = false,
          classification = "unavailable",
          declared_generator_observed = false,
          conflict_detected = false,
        },
      },
      reason = {
        code = resp.error_code or "transport_error",
        detail = "Endpoint did not return a valid HTTP response.",
      },
    }
  end

  local status = resp.status
  local raw_ct = resp.header_first("content-type")
  local media_type = parse_media_type(raw_ct)
  local media_category = "non_html"
  if media_type == nil then
    media_category = (raw_ct == nil or trim_ascii_ws(raw_ct) == "") and "missing" or "non_html"
  elseif media_type == "text/html" then
    media_category = "html"
  elseif media_type == "application/xhtml+xml" then
    media_category = "xhtml"
  end

  local body = resp.body_slice or ""
  local body_truncated = resp.body_truncated == true
  local cl_raw = resp.header_first("content-length")
  local ce_raw = resp.header_first("content-encoding")
  if (not body_truncated) and cl_raw and (not ce_raw or trim_ascii_ws(ce_raw) == "") then
    local cl_num = tonumber(trim_ascii_ws(cl_raw))
    if cl_num and cl_num > #body then body_truncated = true end
  end

  local function base_obs(classification)
    return {
      method = "GET",
      request_path = FIXED_PATH,
      tls = tls,
      requests_sent = 1,
      credentials_sent = false,
      crawled = false,
      redirect_followed = false,
      evidence_kind = "self_declared_html_head_meta_generator",
      authoritative_runtime_identity = false,
      http_status = status,
      media_type_category = media_category,
      body_bytes = resp.body_bytes or #body,
      body_truncated = body_truncated,
      head_complete = false,
      classification = classification,
      declared_generator_observed = false,
      conflict_detected = false,
    }
  end

  -- Observed runtime identity records HTTP/HTTPS protocol service only; HTML
  -- meta generator tags are self-declared document metadata, never proof of runtime product.
  local function make_identity(extra_signal)
    local signals = { "http_status_" .. tostring(status) }
    if extra_signal then signals[#signals + 1] = extra_signal end
    return {
      service = tls and "https" or "http",
      confidence = "medium",
      signals = signals,
      basis = "Observed valid HTTP status " .. tostring(status) .. " over "
        .. (tls and "TLS" or "plaintext TCP")
        .. "; HTML meta generator declarations are self-declared document metadata and do not prove runtime identity.",
    }
  end

  local function inconclusive(cls, code, summary, detail)
    return {
      identity = make_identity(code),
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = summary,
        observations = base_obs(cls),
      },
      reason = { code = code, detail = detail },
    }
  end

  if REDIRECT_STATUSES[status] then
    return inconclusive(
      "redirect_not_followed", "redirect_not_followed",
      "HTTP GET / returned redirect status " .. tostring(status) .. "; redirects are not followed.",
      "Endpoint returned an HTTP redirect; redirects are never followed by this single-page observation."
    )
  end
  if status == 401 or status == 407 then
    return inconclusive(
      "auth_required", "auth_required",
      "HTTP GET / returned authentication challenge " .. tostring(status) .. "; credentials are never sent.",
      "Endpoint required authentication; unauthenticated single-page inspection could not read HTML head metadata."
    )
  end
  if status ~= 200 then
    return inconclusive(
      "non_200_status", "non_200_http_status",
      "HTTP GET / returned non-200 status " .. tostring(status) .. "; HTML head generator metadata was not inspected.",
      "Only HTTP 200 HTML responses are inspected for landing-page generator metadata."
    )
  end
  if media_category == "non_html" then
    return inconclusive(
      "non_html_content_type", "non_html_content_type",
      "HTTP 200 response on GET / declared a non-HTML Content-Type; no HTML head was inspected.",
      "Response Content-Type is not HTML or XHTML; generator metadata observation requires an HTML document."
    )
  end
  if #body == 0 then
    return inconclusive(
      "empty_body", "empty_body",
      "HTTP 200 response on GET / had an empty body; no HTML head was available to inspect.",
      "Empty HTTP 200 response body provided no HTML document to inspect."
    )
  end
  if is_binary_body(body) then
    return inconclusive(
      "binary_body", "binary_body",
      "HTTP 200 response on GET / contained binary data rather than HTML.",
      "Response body contained binary bytes rather than parseable HTML."
    )
  end

  local body_lower = body:lower()
  if media_category == "missing" and not has_html_markup_hint(body_lower) then
    return inconclusive(
      "non_html_content_type", "missing_content_type_non_html",
      "HTTP 200 response on GET / omitted Content-Type and lacked HTML markup.",
      "Response omitted Content-Type and did not contain recognizable HTML markup."
    )
  end

  local parsed = scan_html_head_generators(body, body_lower, media_category == "xhtml", body_truncated)
  local c = parsed.counts
  local families = parsed.declared_families
  local family_count = #families
  local has_conflict = (family_count > 1)
    or (family_count == 1 and c.unlisted_head_generators > 0)
    or parsed.single_tag_conflict
  local has_partial_meta = (c.empty_head_generators > 0) or (c.malformed_head_meta_tags > 0)

  local classification, outcome, confidence, reason_code, reason_detail, summary
  local declared_observed = (family_count > 0)

  if has_conflict then
    classification = "conflicting_declared_generators"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "conflicting_declared_generators"
    reason_detail = "HTML <head> contained conflicting meta name=generator declarations; self-declared metadata does not establish a single family or runtime identity."
    summary = string.format(
      "Observed conflicting HTML <head> meta generator declarations on GET / (%d allowlisted family name(s), %d unlisted declaration(s)); self-declared metadata only.",
      family_count, c.unlisted_head_generators
    )
  elseif family_count == 1 then
    outcome = "observed"
    if parsed.head_complete and not has_partial_meta then
      classification = "declared_generator_observed"
      confidence = (media_category == "missing") and "medium" or "high"
      reason_code = "declared_generator_observed"
      reason_detail = "Observed an explicit allowlisted HTML <head> meta name=generator declaration on GET /; self-declared document metadata only, versions omitted, and runtime identity is not proven."
      summary = "Observed self-declared HTML <head> generator family '" .. families[1] .. "' on GET / (versions omitted; not authoritative runtime identity)."
    else
      classification = "declared_generator_observed_partial"
      confidence = "medium"
      reason_code = "declared_generator_observed_partial"
      reason_detail = "Observed an allowlisted HTML <head> meta name=generator declaration before head inspection completed cleanly or alongside malformed/empty generator markup; self-declared metadata only."
      summary = "Observed self-declared HTML <head> generator family '" .. families[1] .. "' on GET / with partial or truncated <head> markup (not authoritative runtime identity)."
    end
  elseif has_partial_meta then
    classification = "partial_or_malformed_generator"
    outcome = "inconclusive"
    confidence = "none"
    reason_code = "partial_or_malformed_generator"
    reason_detail = "HTML <head> contained empty, missing-content, or malformed/truncated meta generator markup with no valid allowlisted declaration."
    summary = "Inspected GET / HTML <head>; found partial or malformed meta generator markup without a valid allowlisted family declaration."
  elseif not parsed.head_complete then
    outcome = "inconclusive"
    confidence = "none"
    if body_truncated or parsed.head_limit_reached then
      classification = "truncated_head_inconclusive"
      reason_code = "head_truncated"
      reason_detail = "HTML <head> reached bounded read or scan limits with 0 allowlisted generator declarations in the inspected prefix; absence could not be confirmed."
      summary = "HTTP 200 HTML response on GET / reached bounded read or scan limits before <head> finished."
    else
      classification = "malformed_head_inconclusive"
      reason_code = "malformed_head_markup"
      reason_detail = "HTML <head> ended inside an unclosed tag, comment, template, or raw-text construct with 0 allowlisted generator declarations; absence could not be confirmed."
      summary = "HTTP 200 HTML response on GET / contained unclosed markup in <head> before generator inspection could complete."
    end
  elseif c.unlisted_head_generators > 0 then
    classification = "unlisted_declared_generator"
    outcome = "not_matched"
    confidence = (media_category == "missing") and "medium" or "high"
    reason_code = "unlisted_declared_generator"
    reason_detail = "Completed HTML <head> inspection on GET /; found non-empty meta name=generator declaration(s) outside the documented allowlist (arbitrary names and versions omitted)."
    summary = string.format(
      "Inspected GET / HTML <head>; observed %d unlisted meta generator declaration(s) outside the allowlist (raw values omitted).",
      c.unlisted_head_generators
    )
  elseif c.inert_or_non_head_lookalikes > 0 then
    classification = "inert_or_non_head_generator_only"
    outcome = "not_matched"
    confidence = (media_category == "missing") and "medium" or "high"
    reason_code = "inert_or_non_head_generator_only"
    reason_detail = "Completed HTML <head> inspection on GET / with 0 active <head> meta name=generator declarations; only inert or non-head lookalike markup was observed."
    summary = string.format(
      "Inspected GET / HTML <head>; observed 0 active <head> generator declarations (%d inert or non-head lookalike(s) ignored).",
      c.inert_or_non_head_lookalikes
    )
  else
    classification = "no_declared_generator"
    outcome = "not_matched"
    confidence = (media_category == "missing") and "medium" or "high"
    reason_code = "no_declared_generator"
    reason_detail = "Completed HTML <head> inspection on GET / with 0 active <head> meta name=generator declarations and 0 inert or non-head lookalikes."
    summary = "Inspected GET / HTML <head>; observed 0 declared meta generator tags."
  end

  local obs = base_obs(classification)
  obs.head_complete = parsed.head_complete
  obs.declared_generator_observed = declared_observed
  obs.conflict_detected = has_conflict
  if family_count > 0 then obs.declared_families = families end
  obs.counts = c
  if #parsed.diagnostics > 0 then obs.diagnostics = parsed.diagnostics end

  return {
    identity = make_identity(classification),
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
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
  id = "http-devframework",
  name = "HTTP Declared Generator Metadata Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http", "https", "http-alt", "https-alt",
      "http-proxy", "https-proxy", "ssl/http", "ssl/https",
      "http-mgmt", "https-mgmt", "www", "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8180, 8443, 8888, 9080, 9090 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 64,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_list_items = 24,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_nodes = 200,
    max_output_bytes = 8192,
    max_output_depth = 6,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument (fixed single GET '/', allowlisted head meta generator only; no rapid/crawler/fingerprintfile/path/header/cookie options)"
      end
    end
    return true
  end,
  observe = observe_http_devframework,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
