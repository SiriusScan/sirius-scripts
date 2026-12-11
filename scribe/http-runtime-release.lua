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
    observed_at = type(origin.observed_at) == "string" and origin.observed_at or nil,
    headers_complete = type(response.headers) == "table" and origin.headers_complete == true,
    body_bytes = body_bytes,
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

  local function do_http(cap_name, path, headers, selected_origin)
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
    if selected_origin then
      ok, response = pcall(sirius.call, cap_name, path, "selected-origin")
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
    http_get_selected_origin = function(path)
      return do_http("http.get", path, nil, true)
    end,
    http_head = function(path, headers)
      return do_http("http.head", path, headers)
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
-- Upstream calendar and public stable release indexes checked 2026-12-11.
-- Each entry records the final support day and exact release suffix/publication
-- pairs (YYYYMMDD). See the module README for the upstream sources.
local CALENDAR_AS_OF = "2026-12-11"
local PHP_SUPPORT = {
  ["4.0"] = { end_date = "2001-06-23", published = [[
    0:20000522 1:20000628 2:20000829 3:20001011 4:20001219 5:20010430 6:20010623
  ]] },
  ["4.1"] = { end_date = "2002-03-12", published = [[
    0:20011210 1:20011226 2:20020312
  ]] },
  ["4.2"] = { end_date = "2002-09-06", published = [[
    0:20020422 1:20020513 2:20020722 3:20020906
  ]] },
  ["4.3"] = { end_date = "2005-03-31", published = [[
    0:20021227 1:20030217 2:20030529 3:20030825 4:20031103 5:20040326 6:20040415 7:20040603 8:20040713
    9:20040922 10:20041215 11:20050331
  ]] },
  ["4.4"] = { end_date = "2008-08-07", published = [[
    0:20050711 1:20051031 2:20060113 3:20060803 4:20060817 5:20070214 6:20070301 7:20070503 8:20080103
    9:20080807
  ]] },
  ["5.0"] = { end_date = "2005-09-05", published = [[
    0:20040713 1:20040812 2:20040923 3:20041215 4:20050331 5:20050905
  ]] },
  ["5.1"] = { end_date = "2006-08-24", published = [[
    0:20051124 1:20051128 2:20060112 3:20060502 4:20060504 5:20060817 6:20060824
  ]] },
  ["5.2"] = { end_date = "2011-01-06", published = [[
    0:20061102 1:20070208 2:20070503 3:20070531 4:20070830 5:20071108 6:20080501 8:20081208 9:20090226
    10:20090618 11:20090917 12:20091217 13:20100225 14:20100722 15:20101209 16:20101216 17:20110106
  ]] },
  ["5.3"] = { end_date = "2014-08-14", published = [[
    0:20090630 1:20091119 2:20100304 3:20100722 4:20101209 5:20110106 6:20110319 7:20110818 8:20110823
    9:20120110 10:20120202 11:20120426 12:20120503 13:20120508 14:20120614 15:20120719 16:20120816
    17:20120913 18:20121018 19:20121122 20:20121220 21:20130117 22:20130221 23:20130314 24:20130411
    25:20130509 26:20130606 27:20130711 28:20130711 29:20140814
  ]] },
  ["5.4"] = { end_date = "2015-09-03", published = [[
    0:20120301 1:20120426 2:20120503 3:20120508 4:20120614 5:20120719 6:20120816 7:20120913 8:20121018
    9:20121122 10:20121220 11:20130117 12:20130221 13:20130314 14:20130411 15:20130509 16:20130509
    17:20130704 18:20130704 19:20130822 20:20130919 21:20131017 22:20131114 23:20131212 24:20140109
    25:20140206 26:20140306 27:20140403 28:20140502 29:20140529 30:20140626 31:20140724 32:20140821
    33:20140918 34:20141016 35:20141113 36:20141218 37:20150122 38:20150219 39:20150319 40:20150416
    41:20150514 42:20150611 43:20150709 44:20150806 45:20150903
  ]] },
  ["5.5"] = { end_date = "2016-07-21", published = [[
    0:20130620 1:20130718 2:20130815 3:20130822 4:20130919 5:20131017 6:20131114 7:20131212 8:20140109
    9:20140206 10:20140306 11:20140403 12:20140430 13:20140529 14:20140626 15:20140724 16:20140821
    17:20140918 18:20141016 19:20141113 20:20141218 21:20150122 22:20150220 23:20150220 24:20150416
    25:20150514 26:20150611 27:20150709 28:20150806 29:20150903 30:20151001 31:20160107 32:20160204
    33:20160303 34:20160331 35:20160331 36:20160526 37:20160623 38:20160721
  ]] },
  ["5.6"] = { end_date = "2018-12-31", published = [[
    0:20140828 1:20141002 2:20141016 3:20141113 4:20141218 5:20150122 6:20150219 7:20150319 8:20150416
    9:20150514 10:20150611 11:20150710 12:20150806 13:20150903 14:20151001 15:20151029 16:20151126
    17:20160107 18:20160204 19:20160303 20:20160331 21:20160428 22:20160526 23:20160623 24:20160721
    25:20160818 26:20160915 27:20161013 28:20161110 29:20161208 30:20170119 31:20170706 32:20171026
    33:20180104 34:20180301 35:20180329 36:20180426 37:20180719 38:20180913 39:20181206 40:20190110
  ]] },
  ["7.0"] = { end_date = "2019-01-10", published = [[
    0:20151203 1:20151217 2:20160107 3:20160204 4:20160303 5:20160331 6:20160428 7:20160526 8:20160623
    9:20160721 10:20160818 11:20160915 12:20161013 13:20161110 14:20161208 15:20170119 16:20170216
    17:20170330 18:20170413 19:20170511 20:20170608 21:20170706 22:20170803 23:20170831 24:20170928
    25:20171026 26:20171123 27:20180104 28:20180301 29:20180329 30:20180426 31:20180719 32:20180913
    33:20190110
  ]] },
  ["7.1"] = { end_date = "2019-12-01", published = [[
    0:20161201 1:20170119 2:20170216 3:20170316 4:20170413 5:20170511 6:20170608 7:20170706 8:20170803
    9:20170831 10:20170928 11:20171026 12:20171123 13:20180104 14:20180201 15:20180301 16:20180329
    17:20180426 18:20180524 19:20180621 20:20180816 21:20180913 22:20180913 23:20181011 24:20181108
    25:20181206 26:20190110 27:20190307 28:20190502 29:20190502 30:20190530 31:20190801 32:20190829
    33:20191024
  ]] },
  ["7.2"] = { end_date = "2020-11-30", published = [[
    0:20171130 1:20180104 2:20180201 3:20180301 4:20180329 5:20180426 6:20180524 7:20180621 8:20180719
    9:20180816 10:20180913 11:20181011 12:20181108 13:20181206 14:20190207 15:20190307 16:20190404
    17:20190502 18:20190530 19:20190530 20:20190704 21:20190801 22:20190829 23:20190926 24:20191024
    25:20191121 26:20191218 27:20200123 28:20200220 29:20200319 30:20200416 31:20200514 32:20200709
    33:20200806 34:20201001
  ]] },
  ["7.3"] = { end_date = "2021-12-06", published = [[
    0:20181206 1:20190110 2:20190207 3:20190307 4:20190404 5:20190502 6:20190530 7:20190704 8:20190801
    9:20190829 10:20190926 11:20191024 12:20191121 13:20191218 14:20200123 15:20200220 16:20200319
    17:20200416 18:20200514 19:20200611 20:20200709 21:20200806 22:20200903 23:20201001 24:20201029
    25:20201126 26:20210107 27:20210204 28:20210429 29:20210701 30:20210826 31:20210923 32:20211028
    33:20211118
  ]] },
  ["7.4"] = { end_date = "2022-11-28", published = [[
    0:20191128 1:20191218 2:20200123 3:20200220 4:20200319 5:20200416 6:20200514 7:20200611 8:20200709
    9:20200806 10:20200903 11:20201001 12:20201029 13:20201126 14:20210107 15:20210204 16:20210304
    18:20210429 19:20210506 20:20210603 21:20210701 22:20210729 23:20210826 24:20210923 25:20211021
    26:20211118 27:20211216 28:20220217 29:20220414 30:20220609 32:20220929 33:20221103
  ]] },
  ["8.0"] = { end_date = "2023-11-26", published = [[
    0:20201126 1:20210107 2:20210204 3:20210304 5:20210429 6:20210506 7:20210603 8:20210701 9:20210729
    10:20210826 11:20210923 12:20211021 13:20211118 14:20211216 15:20220120 16:20220217 17:20220317
    18:20220414 19:20220512 20:20220609 21:20220707 22:20220804 23:20220901 24:20220929 25:20221027
    26:20221124 27:20230105 28:20230214 29:20230608 30:20230803
  ]] },
  ["8.1"] = { end_date = "2025-12-31", published = [[
    0:20211125 1:20211216 2:20220120 3:20220217 4:20220317 5:20220414 6:20220512 7:20220609 8:20220707
    9:20220804 10:20220901 11:20220929 12:20221027 13:20221124 14:20230105 15:20230202 16:20230214
    17:20230316 18:20230413 19:20230511 20:20230608 21:20230706 22:20230803 23:20230831 24:20230928
    25:20231026 26:20231123 27:20231221 28:20240411 29:20240606 30:20240926 31:20241121 32:20250313
    33:20250703 34:20251218
  ]] },
  ["8.2"] = { end_date = "2026-12-31", published = [[
    0:20221208 1:20230105 2:20230202 3:20230214 4:20230316 5:20230413 6:20230511 7:20230608 8:20230706
    9:20230803 10:20230831 11:20230928 12:20231026 13:20231123 14:20231221 15:20240118 16:20240215
    17:20240314 18:20240411 19:20240509 20:20240606 21:20240704 22:20240801 23:20240829 24:20240926
    25:20241024 26:20241121 27:20241219 28:20250313 29:20250703 30:20251218 31:20260507 32:20260702
    33:20260730 34:20260924 35:20261021 36:20261119
  ]] },
  ["8.3"] = { end_date = "2027-12-31", published = [[
    0:20231123 1:20231221 2:20240118 3:20240215 4:20240314 6:20240411 7:20240509 8:20240606 9:20240704
    10:20240801 11:20240829 12:20240926 13:20241024 14:20241121 15:20241219 16:20250116 17:20250213
    19:20250313 20:20250410 21:20250508 22:20250605 23:20250703 24:20250731 25:20250828 26:20250925
    27:20251023 28:20251120 29:20251218 30:20260115 31:20260507 32:20260702 33:20260730 35:20260924
    36:20261021 37:20261119
  ]] },
  ["8.4"] = { end_date = "2028-12-31", published = [[
    1:20241121 2:20241219 3:20250116 4:20250213 5:20250313 6:20250410 7:20250508 8:20250605 10:20250703
    11:20250731 12:20250828 13:20250925 14:20251023 15:20251120 16:20251218 17:20260115 18:20260212
    19:20260312 20:20260409 21:20260507 22:20260604 23:20260702 24:20260730 25:20260827 26:20260924
    27:20261021 28:20261119
  ]] },
  ["8.5"] = { end_date = "2029-12-31", published = [[
    0:20251120 1:20251218 2:20260115 3:20260212 4:20260312 5:20260409 6:20260507 7:20260604 8:20260702
    9:20260730 10:20260827 11:20260924 12:20261021 13:20261119
  ]] },
  ["8.6"] = { end_date = "2030-12-31", published = [[
    0:20261119
  ]] },
}
local NODE_SUPPORT = {
  ["0.8"] = { end_date = "2014-07-31", published = [[
    0:20120622 1:20120629 2:20120709 3:20120717 4:20120724 5:20120802 6:20120806 7:20120815 8:20120822
    9:20120911 10:20120925 11:20120927 12:20121011 13:20121025 14:20121025 15:20121126 16:20121212
    17:20130110 18:20130118 19:20130206 20:20130215 21:20130225 22:20130306 23:20130409 24:20130603
    25:20130613 26:20131018 27:20140609 28:20140731
  ]] },
  ["0.10"] = { end_date = "2016-10-31", published = [[
    0:20130311 1:20130321 2:20130328 3:20130403 4:20130411 5:20130423 6:20130514 7:20130517 8:20130524
    9:20130530 10:20130604 11:20130613 12:20130618 13:20130709 14:20130725 15:20130725 16:20130816
    17:20130821 18:20130904 19:20130924 20:20130930 21:20131018 22:20131112 23:20131212 24:20131219
    25:20140123 26:20140218 27:20140501 28:20140502 29:20140609 30:20140731 31:20140819 32:20140916
    33:20141021 34:20141217 35:20141222 36:20150126 37:20150311 38:20150323 39:20150619 40:20150709
    41:20151203 42:20160209 43:20160303 44:20160331 45:20160506 46:20160623 47:20160927 48:20161018
  ]] },
  ["0.12"] = { end_date = "2016-12-31", published = [[
    0:20150206 1:20150324 2:20150331 3:20150514 4:20150523 5:20150622 6:20150704 7:20150709 8:20151124
    9:20151203 10:20160209 11:20160303 12:20160308 13:20160331 14:20160506 15:20160623 16:20160927
    17:20161018 18:20170222
  ]] },
  ["4"] = { end_date = "2018-04-30", published = [[
    0.0:20150908 1.0:20150917 1.1:20150923 1.2:20151005 2.0:20151012 2.1:20151013 2.2:20151103
    2.3:20151203 2.4:20151223 2.5:20160120 2.6:20160121 3.0:20160209 3.1:20160216 3.2:20160302
    4.0:20160308 4.1:20160322 4.2:20160401 4.3:20160412 4.4:20160505 4.5:20160524 4.6:20160623
    4.7:20160628 5.0:20160816 6.0:20160927 6.1:20161018 6.2:20161108 7.0:20161206 7.1:20170105
    7.2:20170105 7.3:20170131 8.0:20170221 8.1:20170321 8.2:20170404 8.3:20170502 8.4:20170711
    8.5:20171024 8.6:20171106 8.7:20171207 9.0:20180328 9.1:20180329
  ]] },
  ["5"] = { end_date = "2016-06-30", published = [[
    0.0:20151029 1.0:20151117 1.1:20151203 2.0:20151209 3.0:20151215 4.0:20160106 4.1:20160112
    5.0:20160121 6.0:20160209 7.0:20160223 7.1:20160302 8.0:20160309 9.0:20160316 9.1:20160322
    10.0:20160401 10.1:20160405 11.0:20160421 11.1:20160505 12.0:20160623
  ]] },
  ["6"] = { end_date = "2019-04-30", published = [[
    0.0:20160426 1.0:20160505 2.0:20160517 2.1:20160602 2.2:20160616 3.0:20160706 3.1:20160721
    4.0:20160812 5.0:20160826 6.0:20160914 7.0:20160927 8.0:20161012 8.1:20161014 9.0:20161018
    9.1:20161019 9.2:20161206 9.3:20170105 9.4:20170105 9.5:20170131 10.0:20170221 10.1:20170321
    10.2:20170404 10.3:20170502 11.0:20170606 11.1:20170710 11.2:20170801 11.3:20170905 11.4:20171003
    11.5:20171024 12.0:20171106 12.1:20171205 12.2:20171207 12.3:20180102 13.0:20180210 13.1:20180306
    14.0:20180328 14.1:20180329 14.2:20180430 14.3:20180612 14.4:20180815 15.0:20181127 15.1:20181203
    16.0:20181226 17.0:20190228 17.1:20190403
  ]] },
  ["7"] = { end_date = "2017-06-30", published = [[
    0.0:20161025 1.0:20161108 2.0:20161122 2.1:20161206 3.0:20161220 4.0:20170104 5.0:20170131
    6.0:20170221 7.0:20170228 7.1:20170302 7.2:20170308 7.3:20170314 7.4:20170321 8.0:20170329
    9.0:20170411 10.0:20170502 10.1:20170711
  ]] },
  ["8"] = { end_date = "2019-12-31", published = [[
    0.0:20170530 1.0:20170608 1.1:20170613 1.2:20170615 1.3:20170629 1.4:20170711 2.0:20170719
    2.1:20170720 3.0:20170808 4.0:20170815 5.0:20170912 6.0:20170926 7.0:20171011 8.0:20171024
    8.1:20171025 9.0:20171031 9.1:20171107 9.2:20171205 9.3:20171207 9.4:20180102 10.0:20180306
    11.0:20180328 11.1:20180329 11.2:20180515 11.3:20180612 11.4:20180815 12.0:20180910 13.0:20181120
    14.0:20181127 14.1:20181218 15.0:20181226 15.1:20190228 16.0:20190416 16.1:20190815 16.2:20191009
    17.0:20191217
  ]] },
  ["9"] = { end_date = "2018-06-30", published = [[
    0.0:20171031 1.0:20171107 2.0:20171114 2.1:20171208 3.0:20171212 4.0:20180110 5.0:20180131
    6.0:20180221 6.1:20180223 7.0:20180301 7.1:20180302 8.0:20180307 9.0:20180321 10.0:20180328
    10.1:20180329 11.0:20180404 11.1:20180405 11.2:20180612
  ]] },
  ["10"] = { end_date = "2021-04-30", published = [[
    0.0:20180424 1.0:20180508 2.0:20180523 2.1:20180524 3.0:20180529 4.0:20180606 4.1:20180612
    5.0:20180620 6.0:20180704 7.0:20180718 8.0:20180801 9.0:20180815 10.0:20180906 11.0:20180919
    12.0:20181010 13.0:20181030 14.0:20181127 14.1:20181129 14.2:20181210 15.0:20181226 15.1:20190129
    15.2:20190228 15.3:20190305 16.0:20190528 16.1:20190731 16.2:20190806 16.3:20190815 17.0:20191022
    18.0:20191217 18.1:20200109 19.0:20200205 20.0:20200326 20.1:20200412 21.0:20200602 22.0:20200721
    22.1:20200915 23.0:20201027 23.1:20210104 23.2:20210126 23.3:20210209 24.0:20210223 24.1:20210406
  ]] },
  ["11"] = { end_date = "2019-06-01", published = [[
    0.0:20181023 1.0:20181030 2.0:20181115 3.0:20181127 4.0:20181207 5.0:20181218 6.0:20181226
    7.0:20190117 8.0:20190124 9.0:20190130 10.0:20190214 10.1:20190228 11.0:20190305 12.0:20190314
    13.0:20190328 14.0:20190410 15.0:20190430
  ]] },
  ["12"] = { end_date = "2022-04-30", published = [[
    0.0:20190423 1.0:20190429 2.0:20190507 3.0:20190521 3.1:20190522 4.0:20190604 5.0:20190626
    6.0:20190703 7.0:20190723 8.0:20190806 8.1:20190815 9.0:20190820 9.1:20190826 10.0:20190904
    11.0:20190925 11.1:20191001 12.0:20191011 13.0:20191021 13.1:20191119 14.0:20191217 14.1:20200107
    15.0:20200205 16.0:20200211 16.1:20200218 16.2:20200408 16.3:20200428 17.0:20200526 18.0:20200602
    18.1:20200617 18.2:20200630 18.3:20200722 18.4:20200915 19.0:20201006 19.1:20201116 20.0:20201124
    20.1:20210104 20.2:20210210 21.0:20210223 22.0:20210330 22.1:20210406 22.2:20210701 22.3:20210705
    22.4:20210729 22.5:20210811 22.6:20210830 22.7:20211012 22.8:20211216 22.9:20220110 22.10:20220201
    22.11:20220317 22.12:20220405
  ]] },
  ["13"] = { end_date = "2020-06-01", published = [[
    0.0:20191022 0.1:20191023 1.0:20191105 2.0:20191121 3.0:20191203 4.0:20191217 5.0:20191218
    6.0:20200107 7.0:20200121 8.0:20200205 9.0:20200218 10.0:20200304 10.1:20200304 11.0:20200312
    12.0:20200326 13.0:20200414 14.0:20200429
  ]] },
  ["14"] = { end_date = "2023-04-30", published = [[
    0.0:20200421 1.0:20200429 2.0:20200505 3.0:20200519 4.0:20200602 5.0:20200630 6.0:20200720
    7.0:20200729 8.0:20200811 9.0:20200827 10.0:20200908 10.1:20200910 11.0:20200915 12.0:20200922
    13.0:20200929 13.1:20201007 14.0:20201015 15.0:20201027 15.1:20201116 15.2:20201215 15.3:20201217
    15.4:20210104 15.5:20210209 16.0:20210223 16.1:20210406 17.0:20210511 17.1:20210615 17.2:20210701
    17.3:20210705 17.4:20210729 17.5:20210811 17.6:20210830 18.0:20210928 18.1:20211012 18.2:20211130
    18.3:20220110 19.0:20220201 19.1:20220317 19.2:20220504 19.3:20220517 20.0:20220707 20.1:20220923
    21.0:20221101 21.1:20221104 21.2:20221213 21.3:20230216
  ]] },
  ["15"] = { end_date = "2021-06-01", published = [[
    0.0:20201020 0.1:20201021 1.0:20201104 2.0:20201110 2.1:20201116 3.0:20201124 4.0:20201209
    5.0:20201222 5.1:20210104 6.0:20210114 7.0:20210125 8.0:20210202 9.0:20210218 10.0:20210223
    11.0:20210303 12.0:20210317 13.0:20210331 14.0:20210406
  ]] },
  ["16"] = { end_date = "2023-09-11", published = [[
    0.0:20210420 1.0:20210504 2.0:20210519 3.0:20210603 4.0:20210623 4.1:20210701 4.2:20210705
    5.0:20210714 6.0:20210729 6.1:20210803 6.2:20210811 7.0:20210818 8.0:20210825 9.0:20210907
    9.1:20210910 10.0:20210922 11.0:20211008 11.1:20211012 12.0:20211020 13.0:20211026 13.1:20211201
    13.2:20220110 14.0:20220208 14.1:20220316 14.2:20220317 15.0:20220426 15.1:20220601 16.0:20220707
    17.0:20220816 17.1:20220923 18.0:20221012 18.1:20221104 19.0:20221213 19.1:20230216 20.0:20230328
    20.1:20230620 20.2:20230808
  ]] },
  ["17"] = { end_date = "2022-06-01", published = [[
    0.0:20211019 0.1:20211020 1.0:20211109 2.0:20211130 3.0:20211217 3.1:20220110 4.0:20220118
    5.0:20220210 6.0:20220222 7.0:20220309 7.1:20220310 7.2:20220317 8.0:20220322 9.0:20220407
    9.1:20220601
  ]] },
  ["18"] = { end_date = "2025-04-30", published = [[
    0.0:20220418 1.0:20220503 2.0:20220517 3.0:20220602 4.0:20220616 5.0:20220706 6.0:20220713
    7.0:20220726 8.0:20220824 9.0:20220907 9.1:20220923 10.0:20220928 11.0:20221013 12.0:20221025
    12.1:20221104 13.0:20230105 14.0:20230201 14.1:20230216 14.2:20230221 15.0:20230305 16.0:20230412
    16.1:20230620 17.0:20230718 17.1:20230808 18.0:20230918 18.1:20231010 18.2:20231013 19.0:20231129
    19.1:20240213 20.0:20240326 20.1:20240402 20.2:20240410 20.3:20240520 20.4:20240708 20.5:20241111
    20.6:20250121 20.7:20250220 20.8:20250327
  ]] },
  ["19"] = { end_date = "2023-06-01", published = [[
    0.0:20221017 0.1:20221104 1.0:20221114 2.0:20221129 3.0:20221214 4.0:20230105 5.0:20230124
    6.0:20230201 6.1:20230216 7.0:20230221 8.0:20230314 8.1:20230315 9.0:20230410
  ]] },
  ["20"] = { end_date = "2026-04-30", published = [[
    0.0:20230417 1.0:20230503 2.0:20230516 3.0:20230608 3.1:20230620 4.0:20230704 5.0:20230719
    5.1:20230809 6.0:20230823 6.1:20230907 7.0:20230918 8.0:20230928 8.1:20231013 9.0:20231024
    10.0:20231122 11.0:20240109 11.1:20240213 12.0:20240326 12.1:20240403 12.2:20240410 13.0:20240507
    13.1:20240509 14.0:20240528 15.0:20240620 15.1:20240708 16.0:20240724 17.0:20240821 18.0:20241003
    18.1:20241120 18.2:20250121 18.3:20250210 19.0:20250313 19.1:20250422 19.2:20250514 19.3:20250623
    19.4:20250715 19.5:20250903 19.6:20251125 20.0:20260112 20.1:20260304 20.2:20260324
  ]] },
  ["21"] = { end_date = "2024-06-01", published = [[
    0.0:20231017 1.0:20231024 2.0:20231114 3.0:20231130 4.0:20231205 5.0:20231219 6.0:20240114
    6.1:20240122 6.2:20240213 7.0:20240306 7.1:20240308 7.2:20240403 7.3:20240410
  ]] },
  ["22"] = { end_date = "2027-04-30", published = [[
    0.0:20240424 1.0:20240502 2.0:20240515 3.0:20240611 4.0:20240702 4.1:20240708 5.0:20240717
    5.1:20240719 6.0:20240806 7.0:20240821 8.0:20240903 9.0:20240917 10.0:20241016 11.0:20241029
    12.0:20241202 13.0:20250106 13.1:20250121 14.0:20250211 15.0:20250422 15.1:20250514 16.0:20250520
    17.0:20250624 17.1:20250715 18.0:20250731 19.0:20250828 20.0:20250924 21.0:20251020 21.1:20251028
    22.0:20260112 22.1:20260304 22.2:20260324 22.3:20260513 23.0:20260617 23.1:20260622 23.2:20260728
    23.3:20260923 23.4:20261020 23.5:20261111 24.0:20261207
  ]] },
  ["23"] = { end_date = "2025-06-01", published = [[
    0.0:20241016 1.0:20241024 2.0:20241111 3.0:20241120 4.0:20241210 5.0:20241219 6.0:20250107
    6.1:20250121 7.0:20250130 8.0:20250213 9.0:20250226 10.0:20250313 11.0:20250401 11.1:20250514
  ]] },
  ["24"] = { end_date = "2028-04-30", published = [[
    0.0:20250506 0.1:20250508 0.2:20250514 1.0:20250520 2.0:20250609 3.0:20250624 4.0:20250709
    4.1:20250715 5.0:20250731 6.0:20250814 7.0:20250827 8.0:20250910 9.0:20250925 10.0:20251008
    11.0:20251028 11.1:20251111 12.0:20251210 13.0:20260112 13.1:20260209 14.0:20260224 14.1:20260324
    15.0:20260415 16.0:20260521 17.0:20260617 18.0:20260623 18.1:20260728 19.0:20260803 20.0:20260826
    21.0:20260907 22.0:20261014 22.1:20261020 22.2:20261027 22.3:20261110 23.0:20261130 24.0:20261207
  ]] },
  ["25"] = { end_date = "2026-06-01", published = [[
    0.0:20251015 1.0:20251028 2.0:20251111 2.1:20251116 3.0:20260112 4.0:20260119 5.0:20260126
    6.0:20260202 6.1:20260209 7.0:20260224 8.0:20260303 8.1:20260310 8.2:20260324 9.0:20260331
  ]] },
  ["26"] = { end_date = "2029-04-30", published = [[
    0.0:20260505 1.0:20260506 2.0:20260520 3.0:20260601 3.1:20260617 4.0:20260624 5.0:20260708
    5.1:20260728 6.0:20260803 7.0:20260805 8.0:20260825 8.1:20260826 8.2:20260909 9.0:20260916
    10.0:20260921 11.0:20261007 11.1:20261007 12.0:20261014 12.1:20261021 13.0:20261028 13.1:20261110
    14.0:20261130 15.0:20261207
  ]] },
}

local PRODUCTS = {
  ["php-application"] = {
    product = "PHP runtime",
    id = "php-runtime-eol",
    header = "x-powered-by",
    pattern = "^PHP/([0-9.]+)$",
    source_kind = "php_runtime_response_header",
    support = PHP_SUPPORT,
    references = { "https://www.php.net/eol.php", "https://www.php.net/supported-versions.php" },
  },
  ["nodejs-application"] = {
    product = "Node.js",
    id = "node-js-eol",
    header = "x-nodejs-runtime",
    pattern = "^Node%.js/v([0-9.]+)$",
    source_kind = "nodejs_runtime_response_header",
    support = NODE_SUPPORT,
    references = { "https://github.com/nodejs/Release/blob/main/schedule.json" },
  },
}

local function assessment(outcome, summary, observations, findings)
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = (outcome == "matched" or outcome == "not_matched") and "high" or "none",
      summary = summary,
      observations = observations,
    },
    findings = findings,
  }
end

local function observe(ctx)
  local product = PRODUCTS[ctx.args.runtime_role]
  local resp = ctx.http_get_selected_origin(ctx.args.path)
  if not resp.ok then
    return assessment("unavailable", "The selected application resource yielded no HTTP response.")
  end
  if not resp.headers_complete or not resp.origin_scheme or resp.status < 200 or resp.status >= 300
      or resp.has_header("via") or resp.has_header("age") then
    return assessment("inconclusive", "A complete, direct successful response is required.")
  end

  local values = resp.header_values(product.header)
  local version = #values == 1 and not resp.header_truncated(product.header)
    and values[1]:match(product.pattern)
  if not version or #version > 32 or not version:match("^%d+%.%d+%.%d+$") then
    return assessment("inconclusive", "The selected application lacked a single exact upstream runtime declaration.")
  end
  if type(release) ~= "table" or type(release.parse) ~= "function" then
    return assessment("unavailable", "The shared release parser is unavailable.")
  end
  local parsed = release.parse(version, "numeric")
  if not parsed or parsed.canonical ~= version or parsed.backport_risk
      or version:match("^0%d") or version:match("%.0%d") then
    return assessment("inconclusive", "The declared runtime version is ambiguous.")
  end

  local major, minor, patch = table.unpack(parsed.components)
  local branch = tostring(major)
  local suffix = tostring(minor) .. "." .. tostring(patch)
  if product == PRODUCTS["php-application"] or major == 0 then
    branch = branch .. "." .. tostring(minor)
    suffix = tostring(patch)
  end
  local support = product.support[branch]
  local publication = support and support.published:match("%s" .. suffix:gsub("%.", "%%.") .. ":(%d+)")
  local evaluated_at = resp.observed_at
  local date = evaluated_at and evaluated_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%d[.%d]*Z$")
  if not publication or not date or date:gsub("-", "") < publication then
    return assessment("inconclusive", "The release publication or trusted response time could not be established.")
  end

  local obs = {
    evidence_class = "lifecycle",
    product = product.product,
    release = version,
    branch = branch,
    release_published_date = publication:gsub("^(%d%d%d%d)(%d%d)(%d%d)$", "%1-%2-%3"),
    source_kind = product.source_kind,
    edition = "upstream",
    patch_state = "unknown",
    prerequisites_verified = false,
    support_tier = "upstream_security",
    deployment_support_state = "unknown",
    end_of_support_date = support.end_date,
    evaluated_at = evaluated_at,
    lifecycle_verified_on = CALENDAR_AS_OF,
    response_status = resp.status,
    response_scheme = resp.origin_scheme,
  }
  if date < support.end_date then
    return assessment("not_matched", "The observation predates the published upstream security support cutoff.", obs)
  end
  if date == support.end_date or support.end_date >= CALENDAR_AS_OF then
    return assessment("inconclusive", "The upstream cutoff has no verified elapsed support day.", obs)
  end
  obs.upstream_eol = true
  local summary = product.product .. " " .. version .. " is on a branch past upstream security support."
  return assessment("matched", summary, obs, {{
    id = product.id,
    title = product.product .. " release has reached upstream end of security support",
    severity = "medium",
    evidence = summary,
    metadata = obs,
    references = product.references,
  }})
end

local MODULE_SPEC = {
  id = "http-runtime-release",
  name = "HTTP application runtime lifecycle",
  transport = "tcp",
  identity = { services = { "http", "https", "ssl/http" } },
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_read_bytes = 1024, max_path_bytes = 1024 },
  validate_args = function(args)
    local path = args.path
    if type(path) ~= "string" or #path > 1024 or path:sub(1, 1) ~= "/"
        or path:sub(1, 2) == "//" or path:find("[?#\\%s%c]") then
      return false, "path must select one origin-form HTTP resource"
    end
    if not PRODUCTS[args.runtime_role] then
      return false, "runtime_role must select an upstream application runtime declaration"
    end
    return true
  end,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
