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
-- Observe conventional Drupal 7 asset path references in one root HTML response.
-- See the fixture README for the supported HTML and lexical URL subset.

-- Bounded HTML and URL recognizer for the WordPress and Drupal root-page observers.

local MAX_TAG_BYTES = 4096
local MAX_ATTRS_PER_TAG = 64
local MAX_DEPTH = 128
local MAX_TOKENS = 1024
local WS = "[ \t\n\r\f]"

local VOID_TAGS = {
  area = true, base = true, br = true, col = true, embed = true, hr = true,
  img = true, input = true, link = true, meta = true, param = true,
  source = true, track = true, wbr = true,
}

local RAW_TEXT_TAGS = {
  script = true, style = true, title = true, textarea = true, xmp = true,
  iframe = true, noembed = true, noframes = true, noscript = true,
}

-- These contexts need tree-builder state to determine active references.
local UNSUPPORTED_TAGS = {
  svg = true, math = true, select = true, frameset = true, plaintext = true,
}

local JS_SCRIPT_TYPES = {
  [""] = true, ["module"] = true,
  ["application/ecmascript"] = true, ["application/javascript"] = true,
  ["application/x-ecmascript"] = true, ["application/x-javascript"] = true,
  ["text/ecmascript"] = true, ["text/javascript"] = true,
  ["text/javascript1.0"] = true, ["text/javascript1.1"] = true,
  ["text/javascript1.2"] = true, ["text/javascript1.3"] = true,
  ["text/javascript1.4"] = true, ["text/javascript1.5"] = true,
  ["text/jscript"] = true, ["text/livescript"] = true,
  ["text/x-ecmascript"] = true, ["text/x-javascript"] = true,
}

local function trim(text)
  local first = text:find("[^ \t\n\r\f]")
  if not first then return "" end
  local last = #text
  while text:sub(last, last):match(WS) do last = last - 1 end
  return text:sub(first, last)
end

local function is_script_reference(attrs)
  if attrs.src == nil then return false end
  local kind = attrs.type
  if kind == nil and attrs.language and attrs.language ~= "" then
    kind = "text/" .. attrs.language
  end
  return JS_SCRIPT_TYPES[trim(kind or ""):lower()] == true
end

local function is_stylesheet(rel)
  return (" " .. (rel or ""):lower():gsub(WS .. "+", " ") .. " "):find(" stylesheet ", 1, true) ~= nil
end

local function conventional_authority(authority)
  local host = authority
  if authority:find(":", 1, true) then
    local port
    host, port = authority:match("^([^:]+):([0-9]+)$")
    if not port or #port > 5 or tonumber(port) < 1 or tonumber(port) > 65535 then return false end
  end
  if #host > 253 or host:find("..", 1, true) or host:sub(1, 1) == "." or host:sub(-1) == "." then
    return false
  end
  local last_label = host:match("([^.]+)$")
  if last_label:match("^[0-9]+$") or last_label:lower():match("^0x[0-9a-f]*$") then
    -- Give numeric authorities only the conventional dotted-decimal form.
    if not host:match("^[0-9]+%.[0-9]+%.[0-9]+%.[0-9]+$") then return false end
    for octet in host:gmatch("[0-9]+") do
      if #octet > 3 or (#octet > 1 and octet:sub(1, 1) == "0") or tonumber(octet) > 255 then return false end
    end
    return true
  end
  for label in host:gmatch("[^.]+") do
    if #label > 63 or not label:match("^[A-Za-z0-9%-]+$")
      or label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return false
    end
  end
  return true
end

local function lexical_path(url)
  -- Query and fragment text cannot form any part of the path evidence.
  local path = trim(url):match("^[^?#]*")
  local scheme, rest = path:match("^([A-Za-z][A-Za-z0-9+%.%-]*):(.*)$")
  if scheme then
    scheme = scheme:lower()
    if (scheme ~= "http" and scheme ~= "https") or rest:sub(1, 2) ~= "//" then return nil end
    path = rest
  end
  if path:sub(1, 2) == "//" then
    local authority
    authority, path = path:match("^//([^/]+)(/.*)$")
    if not authority or not conventional_authority(authority) then return nil end
  end
  -- Require literal ASCII path segments. This rules out character-reference
  -- syntax, escapes at any depth, and URL normalizations that can move a slash.
  if not path:match("^[A-Za-z0-9._~/%-]+$") or path:sub(-1) == "/" then return nil end
  path = "/" .. path
  if path:find("/./", 1, true) or path:find("/../", 1, true)
    or path:sub(-2) == "/." or path:sub(-3) == "/.." then
    return nil
  end
  return path
end

-- Bound attributes to a single tag and keep only the first value for each name.
-- As in the nearby HTML observers, slash in an unquoted value is value text.
local function start_tag(body, lt, pos, capture)
  local attrs = capture and {} or nil
  local limit = math.min(#body, lt + MAX_TAG_BYTES - 1)
  local count = 0
  while pos <= limit do
    local spaced = body:match("^" .. WS .. "*()", pos)
    if spaced > limit then return nil end
    if body:sub(spaced, spaced) == ">" then return spaced + 1, attrs end
    if spaced < limit and body:sub(spaced, spaced + 1) == "/>" then return spaced + 2, attrs end
    if spaced == pos then return nil end

    local name, after_name = body:match([[^([^%s%c=<>/"'`]+)()]], spaced)
    if not name or after_name > limit then return nil end
    local value = ""
    pos = after_name
    local equals = body:match("^" .. WS .. "*()", pos)
    if body:sub(equals, equals) == "=" then
      pos = body:match("^" .. WS .. "*()", equals + 1)
      if pos > limit then return nil end
      local quote = body:sub(pos, pos)
      if quote == '"' or quote == "'" then
        local close = body:find(quote, pos + 1)
        if not close or close > limit then return nil end
        if capture then value = body:sub(pos + 1, close - 1) end
        pos = close + 1
      else
        value, pos = body:match([[^([^%s%c<>=`"']+)()]], pos)
        if not value or pos > limit then return nil end
      end
    end
    count = count + 1
    if count > MAX_ATTRS_PER_TAG then return nil end
    if capture then
      name = name:lower()
      if attrs[name] == nil then attrs[name] = value end
    end
  end
end

local function raw_text_end(body_lower, name, pos, accepts_wrapper)
  local needle = "</" .. name
  local search = pos
  while true do
    local first, last = body_lower:find(needle, search)
    if not first then return nil end
    local after = last + 1
    local delimiter = body_lower:sub(after, after)
    if delimiter == ">" or delimiter == "/" or delimiter:match(WS) then
      if name == "script" then
        local text = body_lower:sub(pos, first - 1)
        if text:find("<!--", 1, true) then
          -- A nested script start can enter the HTML double-escaped state,
          -- where the first apparent end tag remains script text.
          if not accepts_wrapper or text:find("<script", 1, true) or not accepts_wrapper(trim(text)) then
            return nil
          end
        end
      end
      return body_lower:match("^" .. WS .. "*>()", after)
    end
    search = after
  end
end

local function scan_html(body, counts, spec)
  if body:find("[%z\1-\8\11\14-\31\127]") then return nil end
  local lower = body:lower()
  local pos = (body:sub(1, 3) == "\239\187\191") and 4 or 1
  local template_depth, tokens = 0, 0
  local at_document_start = true
  local stack = {}
  while true do
    local lt = body:find("<", pos)
    if not lt then break end
    tokens = tokens + 1
    if tokens > MAX_TOKENS then return nil end
    if at_document_start and body:sub(pos, lt - 1):find("[^ \t\n\r\f]") then at_document_start = false end
    if body:sub(lt, lt + 3) == "<!--" then
      local first, last = body:find("%-%-!?>", lt + 4)
      if not first or last - first ~= 2 then return nil end
      local comment = body:sub(lt + 4, first - 1)
      if comment:match("^%-?>") or comment:find("<!--", 1, true) then return nil end
      pos = last + 1
    elseif lower:sub(lt, lt + 8) == "<!doctype" then
      if not at_document_start then return nil end
      at_document_start = false
      pos = lower:match("^<!doctype" .. WS .. "+html" .. WS .. "*>()", lt)
      if not pos and spec.public_doctype then
        local last = body:find(">", lt, true)
        if last and last - lt < 256 and body:sub(lt, last):gsub(WS .. "+", " ") == spec.public_doctype then
          pos = last + 1
        end
      end
      if not pos then return nil end
    else
      at_document_start = false
      local slash, name, after = lower:match("^<(/?)([a-z][a-z0-9:_%-]*)()", lt)
      if not name or UNSUPPORTED_TAGS[name] then return nil end
      if slash == "/" then
        pos = lower:match("^" .. WS .. "*>()", after)
        if not pos or stack[#stack] ~= name then return nil end
        stack[#stack] = nil
        if name == "template" then template_depth = template_depth - 1 end
      else
        local capture = template_depth == 0 and (name == "script" or name == "link")
        local attrs
        pos, attrs = start_tag(body, lt, after, capture)
        if not pos then return nil end
        if RAW_TEXT_TAGS[name] then
          pos = raw_text_end(lower, name, pos, spec.accepts_script_wrapper)
          if not pos then return nil end
        elseif not VOID_TAGS[name] then
          if #stack >= MAX_DEPTH then return nil end
          stack[#stack + 1] = name
          if name == "template" then template_depth = template_depth + 1 end
        end
        if capture then
          local url
          if name == "script" and is_script_reference(attrs) then
            url = attrs.src
          elseif name == "link" and is_stylesheet(attrs.rel) then
            url = attrs.href
          end
          local path = url and lexical_path(url)
          if path then spec.classify_path(path, counts) end
        end
      end
    end
  end
  return #stack == 0
end

local function no_counts(code, summary)
  return {
    assessment = {
      verdict = "unknown", outcome = "inconclusive", confidence = "none",
      summary = summary,
    },
    reason = { code = code, detail = summary },
  }
end

local function observe_root_asset_references(ctx, spec)
  local response = ctx.http_get("/")
  if not response.ok then
    return no_counts("transport_error", "No usable HTTP response from GET /.")
  end
  local status = response.status
  if status == 401 or status == 407 then
    return no_counts("auth_required", "GET / returned an authentication challenge.")
  end
  if status >= 300 and status < 400 then
    return no_counts("redirect_not_followed", "GET / returned a redirect.")
  end
  if status ~= 200 then return no_counts("non_200_status", "GET / did not return HTTP 200.") end

  local types = response.header_values("content-type")
  local media = #types == 1 and types[1]:lower() or ""
  local html = media:match("^%s*text/html%s*$")
    or media:match("^%s*text/html%s*;%s*charset%s*=%s*utf%-8%s*$")
    or media:match('^%s*text/html%s*;%s*charset%s*=%s*"utf%-8"%s*$')
  if not html or response.header_truncated("content-type") then
    return no_counts("unsupported_media_type", "Expected a text/html response from GET /.")
  end

  local encodings = response.header_values("content-encoding")
  if #encodings > 0 and (#encodings ~= 1 or response.header_truncated("content-encoding")
    or trim(encodings[1]):lower() ~= "identity") then
    return no_counts("unsupported_content_encoding", "GET / returned an unsupported content encoding.")
  end
  local body = response.body_slice
  local lengths = response.header_values("content-length")
  if response.body_truncated or (#lengths > 0 and (#lengths ~= 1
    or response.has_header("transfer-encoding") or response.header_truncated("content-length")
    or not trim(lengths[1]):match("^[0-9]+$") or tonumber(trim(lengths[1])) ~= #body)) then
    return no_counts("incomplete_body", "GET / did not yield a complete bounded HTML body.")
  end
  if body == "" then return no_counts("empty_body", "GET / returned an empty HTML body.") end

  local counts = {}
  for _, key in ipairs(spec.count_keys) do counts[key] = 0 end
  if not scan_html(body, counts, spec) then
    return no_counts("unsupported_html", "GET / returned malformed HTML or markup outside the supported subset.")
  end
  local outcome = "not_matched"
  for _, count in pairs(counts) do
    if count > 0 then
      outcome = "observed"
      break
    end
  end
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = "medium",
      summary = spec.summary,
      observations = counts,
    },
  }
end

-- Each spec selects its document grammar and classifies local path text.
local function root_asset_reference_spec(spec)
  return {
    id = spec.id,
    name = spec.name,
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
      products = spec.products,
      require_service = true,
    },
    limits = {
      max_requests = 1,
      max_read_bytes = 16384,
    },
    validate_args = function(args)
      for k in pairs(args) do
        if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
          return false, "unsupported argument for fixed GET / observation"
        end
      end
      return true
    end,
    observe = function(ctx) return observe_root_asset_references(ctx, spec) end,
  }
end

local MODULE_SPEC = root_asset_reference_spec({
  id = "http-drupal-enum",
  name = "HTTP Drupal Asset Reference Observer",
  products = { "drupal" },
  summary = "Counted supported Drupal asset path references in the root HTML response.",
  count_keys = { "module_references", "theme_references" },
  public_doctype = '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML+RDFa 1.0//EN" "http://www.w3.org/MarkUp/DTD/xhtml-rdfa-1.dtd">',
  accepts_script_wrapper = function(lower_text)
    local prefix, suffix = "<!--//--><![cdata[//><!--", "//--><!]]>"
    return lower_text:sub(1, #prefix) == prefix and lower_text:sub(-#suffix) == suffix
  end,
  classify_path = function(path, counts)
    if path:find("/sites/all/modules/[^/]+/[^/]+")
      or path:find("/sites/default/modules/[^/]+/[^/]+") then
      counts.module_references = counts.module_references + 1
    end
    if path:find("/sites/all/themes/[^/]+/[^/]+")
      or path:find("/sites/default/themes/[^/]+/[^/]+") then
      counts.theme_references = counts.theme_references + 1
    end
  end,
})

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
