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
-- Native Sirius observation spec for HTTP directory-index configuration (http-ls).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Sends at most one unauthenticated, endpoint-bound HTTP GET to "/" (or a single
-- operator-selected origin-form path) and classifies directory-index exposure
-- using counts and corroborated schema signals only.
--
-- Security and privacy invariants:
--   * Never follows listed entries, downloads files, or computes checksums.
--   * Never follows redirects or guesses directories.
--   * Never emits filenames, hrefs, URLs, query values, raw headers, raw bodies,
--     or credentials in output, summaries, or logs.
--   * Always separates caller-supplied target identity from wire evidence.
--   * Always reports verdict = "unknown" (index observation alone does not
--     establish a vulnerability).
--

local DEFAULT_PATH = "/"
local MAX_PATH_BYTES = 256
local MAX_SCAN_ROWS = 500
local MAX_TAG_BYTES = 512

local ALLOWED_ARGS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  path = true,
  url = true,
  ["http-ls.url"] = true,
  checksum = true,
  ["http-ls.checksum"] = true,
  ["ls.checksum"] = true,
  maxdepth = true,
  ["ls.maxdepth"] = true,
  ["http-ls.maxdepth"] = true,
  recursive = true,
  follow_redirects = true,
}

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
  "/accounts/login",
  "/users/sign_in",
  "/wp%-login%.php",
}

local PROSE_OR_APP_TAGS = {
  "<p>",
  "<p ",
  "<nav",
  "<article",
  "<main",
  "<section",
  "<header",
  "<footer",
  "<form",
}

local function trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then
    return s:find(needle, 1, true)
  end
  if init > #s then
    return nil
  end
  local rel_s, rel_e = s:sub(init):find(needle, 1, true)
  if not rel_s then
    return nil
  end
  return init + rel_s - 1, init + rel_e - 1
end

local function is_valid_origin_path(path)
  if type(path) ~= "string" or #path == 0 or #path > MAX_PATH_BYTES then
    return false
  end
  if path:sub(1, 1) ~= "/" or path:sub(1, 2) == "//" then
    return false
  end
  if path:find("[?#\\@]") then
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

local function resolve_path_arg(args)
  local chosen = nil
  for _, key in ipairs({ "path", "url", "http-ls.url" }) do
    local val = args[key]
    if val ~= nil then
      if not is_valid_origin_path(val) then
        return nil, key .. " must be an origin-form path starting with '/' (no query, fragment, whitespace, or authority; max " .. tostring(MAX_PATH_BYTES) .. " bytes)"
      end
      if chosen ~= nil and chosen ~= val then
        return nil, "conflicting path/url arguments supplied"
      end
      chosen = val
    end
  end
  return chosen or DEFAULT_PATH, nil
end

local function validate_module_args(args)
  for k, _ in pairs(args) do
    if not ALLOWED_ARGS[k] then
      return false, "unsupported argument '" .. tostring(k) .. "'"
    end
  end

  for _, key in ipairs({ "checksum", "http-ls.checksum", "ls.checksum" }) do
    if args[key] ~= nil and args[key] ~= false then
      return false, "checksum mode is unsupported: module performs a single read-only index observation and never downloads files"
    end
  end

  for _, key in ipairs({ "maxdepth", "ls.maxdepth", "http-ls.maxdepth" }) do
    if args[key] ~= nil and args[key] ~= 0 then
      return false, "recursive traversal (" .. key .. ") is unsupported: module sends at most one request"
    end
  end

  if args.recursive ~= nil and args.recursive ~= false then
    return false, "recursive traversal is unsupported: module sends at most one request"
  end
  if args.follow_redirects ~= nil and args.follow_redirects ~= false then
    return false, "follow_redirects is unsupported: redirects are never followed"
  end

  local _, path_err = resolve_path_arg(args)
  if path_err then
    return false, path_err
  end
  return true
end

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local before_semi = raw:match("^([^;]+)")
  local media = trim(before_semi or ""):lower()
  if media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") then
    return media
  end
  return nil
end

local function extract_auth_schemes(resp)
  local seen = {}
  local schemes = {}
  for _, name in ipairs({ "www-authenticate", "proxy-authenticate" }) do
    for _, raw in ipairs(resp.header_values(name)) do
      if type(raw) == "string" then
        local token = trim(raw):match("^([A-Za-z][A-Za-z0-9%-_]*)")
        if token then
          local lowered = token:lower()
          if not seen[lowered] and #schemes < 4 then
            seen[lowered] = true
            schemes[#schemes + 1] = lowered
          end
        end
      end
    end
  end
  if #schemes == 0 then
    return nil
  end
  return schemes
end

local function parse_wire_server(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil, nil
  end
  local cleaned = trim(raw)
  local prod, ver = cleaned:match("^([A-Za-z][A-Za-z0-9%-_]+)/([0-9][0-9%.%-_A-Za-z]*)")
  if prod then
    return prod:sub(1, 32):lower(), ver:sub(1, 24)
  end
  local bare = cleaned:match("^([A-Za-z][A-Za-z0-9%-_]+)")
  if bare then
    return bare:sub(1, 32):lower(), nil
  end
  return nil, nil
end

local function is_login_redirect(location)
  if type(location) ~= "string" or location == "" then
    return false
  end
  local lower = trim(location):lower()
  local rest = lower
  if lower:sub(1, 7) == "http://" or lower:sub(1, 8) == "https://" then
    local sep = find_plain(lower, "://", 1)
    local after = sep + 3
    local slash = find_plain(lower, "/", after)
    local qmark = find_plain(lower, "?", after)
    local fmark = find_plain(lower, "#", after)
    local cut = slash or qmark or fmark
    rest = cut and lower:sub(cut) or ""
  end
  local qpos = find_plain(rest, "?", 1)
  local fpos = find_plain(rest, "#", 1)
  local path_end = qpos or fpos or (#rest + 1)
  local path_part = rest:sub(1, path_end - 1)
  for i = 1, #LOGIN_PATH_MARKERS do
    if path_part:find(LOGIN_PATH_MARKERS[i]) then
      return true
    end
  end
  if qpos then
    local query_end = (fpos and fpos > qpos) and (fpos - 1) or #rest
    local query_part = rest:sub(qpos + 1, query_end)
    if (query_part:find("returnurl=", 1, true) or query_part:find("redirect_uri=", 1, true) or query_part:find("samlrequest=", 1, true))
      and (lower:find("login", 1, true) or lower:find("signin", 1, true) or lower:find("auth", 1, true) or lower:find("sso", 1, true) or lower:find("oauth", 1, true) or lower:find("saml", 1, true)) then
      return true
    end
  end
  return false
end

local function extract_tag_inner(flat_lower, tag_name, max_span)
  local open_prefix = "<" .. tag_name
  local close_tag = "</" .. tag_name .. ">"
  local pos = 1
  for _ = 1, 8 do
    local s_idx = find_plain(flat_lower, open_prefix, pos)
    if not s_idx then
      return nil
    end
    local after = s_idx + #open_prefix
    local ch = flat_lower:sub(after, after)
    if ch == ">" or ch == " " then
      local gt = find_plain(flat_lower, ">", after)
      if not gt or (gt - s_idx) > MAX_TAG_BYTES then
        return nil
      end
      local close_idx = find_plain(flat_lower, close_tag, gt + 1)
      if not close_idx or (close_idx - gt) > max_span then
        return nil
      end
      return flat_lower:sub(gt + 1, close_idx - 1)
    end
    pos = after
  end
  return nil
end

local function strip_tags(s)
  return trim((s or ""):gsub("<[^>]+>", " "):gsub("&nbsp;", " "):gsub("%s+", " "))
end

local function detect_html_login_wall(flat_lower)
  local input_count = 0
  for tag in flat_lower:gmatch("<input[^>]*>") do
    input_count = input_count + 1
    if input_count > 128 then
      break
    end
    if #tag <= MAX_TAG_BYTES and tag:find("type%s*=%s*[\"']?password[\"']?") then
      return true, "html_login_form"
    end
  end

  local title = strip_tags(extract_tag_inner(flat_lower, "title", 256))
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
    if #tag <= MAX_TAG_BYTES and (tag:find("login") or tag:find("signin") or tag:find("sign%-in") or tag:find("logon") or tag:find("auth") or tag:find("sso")) then
      if input_count > 0 or login_title then
        return true, "html_login_form"
      end
    end
  end

  if login_title and (has_form or flat_lower:find("oauth", 1, true) or flat_lower:find("saml", 1, true) or flat_lower:find("openid", 1, true)) then
    return true, "html_login_page"
  end
  return false, nil
end

local function is_binary_body(body)
  return body:sub(1, 1024):find("\0", 1, true) ~= nil
end

local function has_date_token(text)
  if text:find("%d%d%d%d%-%d%d%-%d%d%s+%d%d?:%d%d") then
    return true
  end
  if text:find("%d%d?%-[a-z][a-z][a-z]%-%d%d%d%d%s+%d%d?:%d%d") then
    return true
  end
  if text:find("%d%d%d%d%-[a-z][a-z][a-z]%-%d%d?%s+%d%d?:%d%d") then
    return true
  end
  if text:find("%d%d?/%d%d?/%d%d%d%d%s+%d%d?:%d%d%s*[ap]m") then
    return true
  end
  return false
end

local function classify_size_token(raw)
  local t = trim((raw or ""):gsub("&nbsp;", " "):gsub("%s+", " "))
  if t == "-" or t == "&lt;dir&gt;" or t == "<dir>" or t == "dir" then
    return true, true -- valid size, is_dir
  end
  if t:match("^%d[%d,]*%.?%d*%s*[kmgtpe]?i?b?$") then
    return true, false
  end
  return false, false
end

local function extract_first_anchor(fragment)
  local open_s, open_e = fragment:find("<a%s[^>]->")
  if not open_s or (open_e - open_s) > MAX_TAG_BYTES then
    return nil, nil, nil
  end
  local tag = fragment:sub(open_s, open_e)
  local href = tag:match("href%s*=%s*\"([^\"]+)\"") or tag:match("href%s*=%s*'([^']+)'")
  if not href then
    return nil, nil, nil
  end
  local close_s, close_e = find_plain(fragment, "</a>", open_e + 1)
  if not close_s or (close_s - open_e) > MAX_TAG_BYTES then
    return nil, nil, nil
  end
  local label = strip_tags(fragment:sub(open_e + 1, close_s - 1))
  return trim(href), label, close_e
end

local function is_parent_link(href, label)
  if href == "../" or href == ".." or href == "./" then
    return true
  end
  if label == "parent directory" or label == "to parent directory" or label == ".." or label == "../" then
    return true
  end
  return false
end

local function is_sort_href(href)
  return href:sub(1, 1) == "?"
end

local function is_external_or_fragment_href(href)
  if href == "" or href:sub(1, 1) == "#" or href:sub(1, 2) == "//" then
    return true
  end
  if href:match("^[a-z][a-z0-9%+%.%-]*:") then
    return true
  end
  return false
end

local function match_index_heading_text(text)
  if text == "" then
    return false, false, false
  end
  local std = (text:match("^index%s+of%s+/") ~= nil) or (text:match("^directory%s+listing%s+for%s+/") ~= nil)
  local strict_std = std and (text:find(" - ", 1, true) == nil)
  local iis = (not std) and (text:match("^[%w%.%-%:]+%s+%-%s+/") ~= nil)
  return std, strict_std, iis
end

local function count_apache_sort_keys(text)
  local seen = {}
  local n = 0
  for key in text:gmatch("%?c=([nmsd]);o=[ad]") do
    if not seen[key] then
      seen[key] = true
      n = n + 1
    end
  end
  return n
end

local function add_signal(list, seen, name)
  if not seen[name] then
    seen[name] = true
    list[#list + 1] = name
  end
end

local function scan_table_index(flat_lower)
  local has_table = find_plain(flat_lower, "<table", 1) ~= nil
  local res = {
    has_table = has_table,
    apache_sort_headers = false,
    index_table_columns = false,
    parent_links = 0,
    entries_total = 0,
    file_entries = 0,
    directory_entries = 0,
    dated_entries = 0,
    sized_entries = 0,
    scan_truncated = false,
  }
  if not has_table then
    return res
  end
  res.apache_sort_headers = count_apache_sort_keys(flat_lower) >= 2

  local has_name_col, has_mod_col, has_size_col = false, false, false
  local th_count = 0
  for cell in flat_lower:gmatch("<th[^>]*>(.-)</th>") do
    th_count = th_count + 1
    if th_count > 16 then
      break
    end
    local t = strip_tags(cell)
    if t == "name" or t == "filename" or t == "file name" then
      has_name_col = true
    elseif t == "last modified" or t == "modified" or t == "date" then
      has_mod_col = true
    elseif t == "size" then
      has_size_col = true
    end
  end
  if has_name_col and (has_mod_col or has_size_col) then
    res.index_table_columns = true
  end

  local rows_scanned = 0
  for row in flat_lower:gmatch("<tr[^>]*>(.-)</tr>") do
    rows_scanned = rows_scanned + 1
    if rows_scanned > MAX_SCAN_ROWS then
      res.scan_truncated = true
      break
    end
    local row_href, row_label = nil, nil
    local row_has_date = false
    local row_has_size, row_size_is_dir = false, false
    local td_count = 0
    for cell in row:gmatch("<td[^>]*>(.-)</td>") do
      td_count = td_count + 1
      if td_count > 12 then
        break
      end
      local is_anchor_cell = false
      if not row_href then
        local href, label = extract_first_anchor(cell)
        if href then
          row_href, row_label = href, label
          is_anchor_cell = true
        end
      end
      if not is_anchor_cell then
        local cell_text = strip_tags(cell)
        if not row_has_date and has_date_token(cell_text) then
          row_has_date = true
        elseif not row_has_size and cell_text ~= "" then
          local ok_sz, is_dir = classify_size_token(cell_text)
          if ok_sz then
            row_has_size = true
            row_size_is_dir = is_dir
          end
        end
      end
    end

    if row_href and not is_sort_href(row_href) then
      if is_parent_link(row_href, row_label) then
        res.parent_links = res.parent_links + 1
      elseif row_has_date and row_has_size then
        res.entries_total = res.entries_total + 1
        res.dated_entries = res.dated_entries + 1
        res.sized_entries = res.sized_entries + 1
        if row_href:sub(-1) == "/" or row_size_is_dir then
          res.directory_entries = res.directory_entries + 1
        else
          res.file_entries = res.file_entries + 1
        end
      end
    end
  end

  return res
end

local function scan_pre_index(raw_lower, body_truncated)
  local res = {
    has_pre = false,
    hr_pre = false,
    apache_sort_headers = false,
    pre_column_headers = false,
    iis_rows = 0,
    parent_links = 0,
    entries_total = 0,
    file_entries = 0,
    directory_entries = 0,
    dated_entries = 0,
    sized_entries = 0,
    scan_truncated = false,
  }

  local pre_s = find_plain(raw_lower, "<pre", 1)
  if not pre_s then
    return res
  end
  local ch = raw_lower:sub(pre_s + 4, pre_s + 4)
  if ch ~= ">" and ch ~= " " and ch ~= "\t" and ch ~= "\n" and ch ~= "\r" then
    return res
  end
  local pre_gt = find_plain(raw_lower, ">", pre_s + 4)
  if not pre_gt or (pre_gt - pre_s) > MAX_TAG_BYTES then
    return res
  end
  res.has_pre = true

  local prefix_window = raw_lower:sub(math.max(1, pre_s - 64), pre_s)
  if prefix_window:find("<hr", 1, true) then
    res.hr_pre = true
  end

  local pre_close = find_plain(raw_lower, "</pre>", pre_gt + 1)
  local block
  if pre_close then
    block = raw_lower:sub(pre_gt + 1, pre_close - 1)
  elseif body_truncated then
    block = raw_lower:sub(pre_gt + 1)
    local last_nl = block:match(".*()[\r\n]")
    if last_nl and last_nl > 1 then
      block = block:sub(1, last_nl - 1)
    else
      return res
    end
  else
    return res
  end

  if count_apache_sort_keys(block) >= 2 then
    res.apache_sort_headers = true
  end

  local normalized = block:gsub("\r\n", "\n"):gsub("\r", "\n"):gsub("<hr[^>]*>", "\n")
  local lines_scanned = 0
  for line in (normalized .. "\n"):gmatch("([^\n]*)\n") do
    lines_scanned = lines_scanned + 1
    if lines_scanned > MAX_SCAN_ROWS then
      res.scan_truncated = true
      break
    end
    local plain = strip_tags(line)
    if plain:find("name", 1, true) and (plain:find("last modified", 1, true) or plain:find("modified", 1, true)) and plain:find("size", 1, true) then
      res.pre_column_headers = true
    else
      local href, label, close_e = extract_first_anchor(line)
      if href and not is_sort_href(href) then
        if is_parent_link(href, label) then
          res.parent_links = res.parent_links + 1
        else
          local after = strip_tags(line:sub(close_e + 1))
          local a_pos = line:find("<a%s") or 1
          local raw_before = line:sub(1, a_pos - 1)
          local before = strip_tags(raw_before:gsub("<dir>", "&lt;dir&gt;"))
          local matched = false
          local is_dir = false

          if has_date_token(after) then
            local tail_token = after:match("(%S+)%s*$")
            local ok_sz, sz_dir = classify_size_token(tail_token)
            if ok_sz then
              matched = true
              is_dir = (href:sub(-1) == "/") or sz_dir
            end
          elseif has_date_token(before) then
            local tail_token = before:match("(%S+)%s*$")
            local ok_sz, sz_dir = classify_size_token(tail_token)
            if ok_sz then
              matched = true
              is_dir = (href:sub(-1) == "/") or sz_dir
              res.iis_rows = res.iis_rows + 1
            end
          end

          if matched then
            res.entries_total = res.entries_total + 1
            res.dated_entries = res.dated_entries + 1
            res.sized_entries = res.sized_entries + 1
            if is_dir then
              res.directory_entries = res.directory_entries + 1
            else
              res.file_entries = res.file_entries + 1
            end
          end
        end
      end
    end
  end

  return res
end

local function has_prose_or_app_tags(flat_lower)
  for i = 1, #PROSE_OR_APP_TAGS do
    if flat_lower:find(PROSE_OR_APP_TAGS[i], 1, true) then
      return true
    end
  end
  return false
end

local function scan_ul_index(flat_lower, body_truncated)
  local res = {
    has_ul = false,
    ul_closed = false,
    hr_framed = false,
    parent_links = 0,
    entries_total = 0,
    file_entries = 0,
    directory_entries = 0,
    external_links = 0,
    scan_truncated = false,
  }

  local ul_s = find_plain(flat_lower, "<ul", 1)
  if not ul_s then
    return res
  end
  local ch = flat_lower:sub(ul_s + 3, ul_s + 3)
  if ch ~= ">" and ch ~= " " then
    return res
  end
  local ul_gt = find_plain(flat_lower, ">", ul_s + 3)
  if not ul_gt or (ul_gt - ul_s) > MAX_TAG_BYTES then
    return res
  end
  res.has_ul = true

  local ul_close = find_plain(flat_lower, "</ul>", ul_gt + 1)
  local block
  if ul_close then
    res.ul_closed = true
    block = flat_lower:sub(ul_gt + 1, ul_close - 1)
    local before_hr = flat_lower:sub(math.max(1, ul_s - 64), ul_s):find("<hr", 1, true) ~= nil
    local after_hr = flat_lower:sub(ul_close + 5, math.min(#flat_lower, ul_close + 69)):find("<hr", 1, true) ~= nil
    res.hr_framed = before_hr and after_hr
  elseif body_truncated then
    block = flat_lower:sub(ul_gt + 1)
    local before_hr = flat_lower:sub(math.max(1, ul_s - 64), ul_s):find("<hr", 1, true) ~= nil
    res.hr_framed = before_hr
  else
    return res
  end

  local items_scanned = 0
  for item in block:gmatch("<li[^>]*>(.-)</li>") do
    items_scanned = items_scanned + 1
    if items_scanned > MAX_SCAN_ROWS then
      res.scan_truncated = true
      break
    end
    local href, label = extract_first_anchor(item)
    if href then
      if is_external_or_fragment_href(href) then
        res.external_links = res.external_links + 1
      elseif is_parent_link(href, label) then
        res.parent_links = res.parent_links + 1
      else
        res.entries_total = res.entries_total + 1
        if href:sub(-1) == "/" then
          res.directory_entries = res.directory_entries + 1
        else
          res.file_entries = res.file_entries + 1
        end
      end
    end
  end

  return res
end

local function analyze_directory_index(body_slice, body_truncated)
  local raw_lower = body_slice:lower()
  local flat_lower = raw_lower:gsub("[%c]+", " ")

  local title_text = strip_tags(extract_tag_inner(flat_lower, "title", 256))
  local h1_text = strip_tags(extract_tag_inner(flat_lower, "h1", 256))
  local h2_text = strip_tags(extract_tag_inner(flat_lower, "h2", 256))

  local title_std, title_strict, title_iis = match_index_heading_text(title_text)
  local h1_std, h1_strict, h1_iis = match_index_heading_text(h1_text)
  local h2_std, h2_strict, h2_iis = match_index_heading_text(h2_text)

  local heading_std = h1_std or h2_std
  local heading_strict = h1_strict or h2_strict
  local heading_iis = h1_iis or h2_iis

  local tbl = scan_table_index(flat_lower)
  local pre = scan_pre_index(raw_lower, body_truncated)
  local ul = scan_ul_index(flat_lower, body_truncated)

  local signals = {}
  local seen_signals = {}
  if title_std then add_signal(signals, seen_signals, "title_index_of") end
  if heading_std then add_signal(signals, seen_signals, "heading_index_of") end
  if title_iis and heading_iis then add_signal(signals, seen_signals, "iis_index_heading") end

  -- 1. Prefer HTML table index with dated+sized rows or explicit directory columns.
  if tbl.has_table and (title_std or heading_std) and (tbl.entries_total > 0 or (title_std and heading_std and (tbl.apache_sort_headers or tbl.index_table_columns))) then
    if tbl.apache_sort_headers then add_signal(signals, seen_signals, "apache_sort_headers") end
    if tbl.index_table_columns then add_signal(signals, seen_signals, "index_table_columns") end
    if tbl.entries_total > 0 then add_signal(signals, seen_signals, "dated_sized_table_rows") end
    if tbl.parent_links > 0 then add_signal(signals, seen_signals, "parent_directory_link") end
    return {
      matched = true,
      format = "html_table_index",
      signals = signals,
      scan_truncated = tbl.scan_truncated,
      counts = {
        entries_total = tbl.entries_total,
        file_entries = tbl.file_entries,
        directory_entries = tbl.directory_entries,
        parent_links = tbl.parent_links,
        dated_entries = tbl.dated_entries,
        sized_entries = tbl.sized_entries,
      },
    }
  end

  -- 2. Preformatted index (nginx, Apache classic <pre>, or IIS <pre>).
  local pre_title_ok = title_std or heading_std or (title_iis and heading_iis)
  if pre.has_pre and pre_title_ok and (pre.entries_total > 0 or (title_std and heading_std and (pre.apache_sort_headers or pre.pre_column_headers or (pre.hr_pre and pre.parent_links > 0)))) then
    if pre.hr_pre then add_signal(signals, seen_signals, "hr_pre_container") end
    if pre.apache_sort_headers then add_signal(signals, seen_signals, "apache_sort_headers") end
    if pre.pre_column_headers then add_signal(signals, seen_signals, "pre_column_headers") end
    if pre.entries_total > 0 then add_signal(signals, seen_signals, "dated_sized_pre_rows") end
    if pre.parent_links > 0 then add_signal(signals, seen_signals, "parent_directory_link") end
    local fmt = (pre.iis_rows > 0 or (title_iis and heading_iis)) and "iis_pre_index" or "pre_index"
    return {
      matched = true,
      format = fmt,
      signals = signals,
      scan_truncated = pre.scan_truncated,
      counts = {
        entries_total = pre.entries_total,
        file_entries = pre.file_entries,
        directory_entries = pre.directory_entries,
        parent_links = pre.parent_links,
        dated_entries = pre.dated_entries,
        sized_entries = pre.sized_entries,
      },
    }
  end

  -- 3. Simple <ul> listing (Python http.server / Apache non-FancyIndexing) with strict anti-lookalike corroboration.
  local has_address = flat_lower:find("<address>", 1, true) ~= nil or flat_lower:find("<address ", 1, true) ~= nil
  local clean_simple_page = not has_prose_or_app_tags(flat_lower)
  if ul.has_ul and title_strict and heading_strict and clean_simple_page and ul.external_links == 0 then
    local corroborated_ul = (ul.entries_total > 0 and (ul.hr_framed or ul.parent_links > 0 or has_address))
      or (ul.ul_closed and ul.hr_framed)
    if corroborated_ul then
      if ul.hr_framed then add_signal(signals, seen_signals, "hr_ul_container") end
      if ul.entries_total > 0 then add_signal(signals, seen_signals, "ul_entry_links") end
      if ul.parent_links > 0 then add_signal(signals, seen_signals, "parent_directory_link") end
      if has_address then add_signal(signals, seen_signals, "server_address_footer") end
      return {
        matched = true,
        format = "ul_index",
        signals = signals,
        scan_truncated = ul.scan_truncated,
        counts = {
          entries_total = ul.entries_total,
          file_entries = ul.file_entries,
          directory_entries = ul.directory_entries,
          parent_links = ul.parent_links,
          dated_entries = 0,
          sized_entries = 0,
        },
      }
    end
  end

  return {
    matched = false,
    format = "none",
    signals = signals,
    scan_truncated = false,
    counts = {
      entries_total = 0,
      file_entries = 0,
      directory_entries = 0,
      parent_links = tbl.parent_links + pre.parent_links + ul.parent_links,
      dated_entries = 0,
      sized_entries = 0,
    },
  }
end

local function build_wire_identity(resp, media_type, extra_signal)
  local server_prod, server_ver = parse_wire_server(resp.header_first("server"))
  local signals = { "http_status_" .. tostring(resp.status) }
  if media_type then
    signals[#signals + 1] = "content_type_" .. media_type:gsub("[^a-z0-9]+", "_")
  end
  if server_prod then
    signals[#signals + 1] = "server_header_present"
  end
  if extra_signal then
    signals[#signals + 1] = extra_signal
  end
  return {
    service = "http",
    product = server_prod,
    version = server_ver,
    confidence = (server_prod or extra_signal) and "medium" or "low",
    signals = signals,
    basis = "Derived strictly from the observed HTTP wire response; caller-supplied target identity is recorded separately.",
  }
end

local function observe_http_ls(ctx)
  local path = resolve_path_arg(ctx.args)
  local requested_root = (path == "/")

  local function base_obs(classification, resp, media_type)
    local obs = {
      inventory_only = true,
      proves_vulnerability = false,
      followed_entries = false,
      downloaded_files = false,
      checksums_computed = false,
      requested_root = requested_root,
      custom_path_selected = not requested_root,
      classification = classification,
      directory_index_observed = false,
    }
    if resp and resp.ok then
      obs.http_status = resp.status
      obs.body_bytes = resp.body_bytes
      obs.body_truncated = resp.body_truncated
      if media_type then
        obs.content_type = media_type
      end
    end
    return obs
  end

  local resp = ctx.http_get(path)
  if not resp.ok then
    return {
      identity = {
        confidence = "none",
        basis = "No HTTP response received over the target TCP endpoint.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "HTTP GET request failed; directory-index configuration could not be observed.",
        observations = base_obs("request_failed", nil, nil),
      },
      reason = {
        code = resp.error_code or "request_failed",
        detail = resp.error or "HTTP request failed before a response was received.",
      },
    }
  end

  local status = resp.status
  local media_type = normalized_media_type(resp.header_first("content-type"))
  local auth_schemes = extract_auth_schemes(resp)
  local wire_identity = build_wire_identity(resp, media_type, nil)

  if status == 401 or status == 407 or (status ~= 200 and auth_schemes ~= nil) then
    local obs = base_obs("auth_required", resp, media_type)
    obs.auth_wall_reason = (status == 401 or status == 407) and ("http_status_" .. tostring(status)) or "auth_challenge_header"
    if auth_schemes then
      obs.auth_schemes = auth_schemes
    end
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP " .. tostring(status) .. " authentication challenge returned; no unauthenticated directory index observed.",
        observations = obs,
      },
      reason = {
        code = "auth_required",
        detail = "Endpoint requires authentication (HTTP " .. tostring(status) .. "); unauthenticated directory listing was not observed.",
      },
    }
  end

  if REDIRECT_STATUSES[status] then
    local location = resp.header_first("location")
    if is_login_redirect(location) then
      local obs = base_obs("auth_required", resp, media_type)
      obs.auth_wall_reason = "login_redirect"
      return {
        identity = wire_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " redirected toward a login or SSO path; redirects are not followed.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Endpoint redirected to a login or SSO location without serving an unauthenticated directory index.",
        },
      }
    end
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP " .. tostring(status) .. " redirect returned; redirects are not followed.",
        observations = base_obs("redirect", resp, media_type),
      },
      reason = {
        code = "redirect_not_followed",
        detail = "Endpoint returned a 3xx redirect; redirects are never followed by this observation.",
      },
    }
  end

  if status == 403 or status == 404 or status == 405 or status == 410 then
    local code = (status == 403) and "access_denied" or "not_found"
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP " .. tostring(status) .. " returned; no unauthenticated directory index was served.",
        observations = base_obs(code, resp, media_type),
      },
      reason = {
        code = code,
        detail = "Endpoint returned HTTP " .. tostring(status) .. " rather than an unauthenticated directory index.",
      },
    }
  end

  if status ~= 200 then
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Unexpected HTTP " .. tostring(status) .. " returned; directory-index state could not be determined.",
        observations = base_obs("unexpected_status", resp, media_type),
      },
      reason = {
        code = "unexpected_http_status",
        detail = "HTTP " .. tostring(status) .. " neither served a directory index nor confirmed absence.",
      },
    }
  end

  local is_html_like = (media_type == nil) or (media_type == "text/html") or (media_type == "application/xhtml+xml")
  if not is_html_like then
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP 200 returned a non-HTML content type; not an HTML directory index.",
        observations = base_obs("non_html_content_type", resp, media_type),
      },
      reason = {
        code = "non_html_content_type",
        detail = "Response Content-Type is not HTML; HTML directory-index schema check did not match.",
      },
    }
  end

  local body = resp.body_slice or ""
  if #body == 0 then
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP 200 returned an empty response body; no directory index observed.",
        observations = base_obs("empty_body", resp, media_type),
      },
      reason = {
        code = "empty_body",
        detail = "Empty HTTP 200 body does not contain a directory index.",
      },
    }
  end

  if is_binary_body(body) then
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP 200 returned binary data rather than an HTML directory index.",
        observations = base_obs("binary_body", resp, media_type),
      },
      reason = {
        code = "binary_body",
        detail = "Response body contains binary data and is not an HTML directory index.",
      },
    }
  end

  local flat_lower = body:lower():gsub("[%c]+", " ")
  local is_login, login_reason = detect_html_login_wall(flat_lower)
  if is_login then
    local obs = base_obs("auth_required", resp, media_type)
    obs.auth_wall_reason = login_reason
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 presented an HTML login wall; no unauthenticated directory index observed.",
        observations = obs,
      },
      reason = {
        code = "auth_required",
        detail = "HTTP 200 response matched an HTML login wall (" .. login_reason .. ").",
      },
    }
  end

  local parsed = analyze_directory_index(body, resp.body_truncated)
  local counts_complete = (not resp.body_truncated) and (not parsed.scan_truncated)

  if parsed.matched then
    local cls = resp.body_truncated and "directory_index_truncated" or "directory_index_observed"
    local obs = base_obs(cls, resp, media_type)
    obs.directory_index_observed = true
    obs.index_format = parsed.format
    obs.schema_signals = parsed.signals
    obs.counts = parsed.counts
    obs.counts_complete = counts_complete
    local idx_identity = build_wire_identity(resp, media_type, "index_schema_" .. parsed.format)
    local detail = resp.body_truncated
      and "Corroborated directory-index schema observed before response body truncation; entry counts are lower bounds and index presence alone does not establish a vulnerability."
      or "Corroborated unauthenticated directory-index configuration observed; index presence alone does not establish a vulnerability."
    return {
      identity = idx_identity,
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = resp.body_truncated and "medium" or "high",
        summary = string.format(
          "Observed unauthenticated HTTP directory index (%s; %d entries: %d files, %d directories%s); configuration observation only.",
          parsed.format,
          parsed.counts.entries_total,
          parsed.counts.file_entries,
          parsed.counts.directory_entries,
          counts_complete and "" or ", truncated"
        ),
        observations = obs,
      },
      reason = {
        code = resp.body_truncated and "observation_only_truncated" or "observation_only",
        detail = detail,
      },
    }
  end

  if resp.body_truncated then
    local obs = base_obs("truncated_inconclusive", resp, media_type)
    obs.index_format = "none"
    obs.counts_complete = false
    if #parsed.signals > 0 then
      obs.schema_signals = parsed.signals
    end
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 response exceeded read limit before corroborating directory-index schema signals were complete.",
        observations = obs,
      },
      reason = {
        code = "response_truncated",
        detail = "Response body was truncated at the bounded read limit before directory-index schema corroboration could complete.",
      },
    }
  end

  local obs = base_obs("not_directory_index", resp, media_type)
  obs.index_format = "none"
  obs.counts_complete = true
  if #parsed.signals > 0 then
    obs.schema_signals = parsed.signals
  end
  return {
    identity = wire_identity,
    assessment = {
      verdict = "unknown",
      outcome = "not_matched",
      confidence = "high",
      summary = "HTTP 200 HTML response did not match corroborated directory-index schema signals.",
      observations = obs,
    },
    reason = {
      code = "not_directory_index",
      detail = "Response lacked corroborated directory-index schema markers.",
    },
  }
end

local MODULE_SPEC = {
  id = "http-ls",
  name = "HTTP Directory Index Configuration Observer",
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
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8443 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_output_bytes = 8192,
  },
  validate_args = validate_module_args,
  observe = observe_http_ls,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
