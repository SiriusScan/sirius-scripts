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
  ["tls.certificate_chain"] = "tcp",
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
  -- Matches the 512 KiB scan bound of release review rules; the host HTTP
  -- client still caps bytes read from the network.
  max_read_bytes = 524288,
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
    headers_complete = type(response.headers) == "table" and origin.headers_complete == true,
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

  local function do_http(cap_name, path, headers, selected_origin, json_body)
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
      return {
        ok = false,
        error_code = "request_budget_exceeded",
        error = "Invocation exceeded max_requests (" .. tostring(limits.max_requests) .. ").",
      }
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
    http_post_selected_json = function(path)
      if not cfg.read_only_json_query then error("a fixed read-only JSON query is required") end
      return do_http("http.post", path, nil, nil, cfg.read_only_json_query)
    end,
    http_head = function(path, headers)
      return do_http("http.head", path, headers)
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
-- Dated upstream EOL branches only. The release lists contain final public
-- artifacts from the vendors' Maven Central metadata, joined to the observed
-- branch by exact equality. There are no ordered version ranges to compare.
local LIFECYCLE_VERIFIED_ON = "2026-12-11"
local TOMCAT = {
  ["7.0"] = {
    date = "2021-03-31",
    notice = "https://tomcat.apache.org/tomcat-70-eol.html",
    releases = [[
      0 2 4 5 6 8 11 12 14 16 19 20 21 22 23 25 26 27 28 29
      30 32 33 34 35 37 39 40 41 42 47 50 52 53 54 55 56 57 59 61
      62 63 64 65 67 68 69 70 72 73 75 76 77 78 79 81 82 84 85 86
      88 90 91 92 93 94 96 99 100 103 104 105 106 107 108 109
    ]],
  },
  ["8.0"] = {
    date = "2018-06-30",
    notice = "https://tomcat.apache.org/tomcat-80-eol.html",
    releases = [[
      1 3 5 8 9 11 12 14 15 17 18 20 21 22 23 24 26 27 28 29
      30 32 33 35 36 37 38 39 41 42 43 44 45 46 47 48 49 50 51 52
      53
    ]],
  },
  ["8.5"] = {
    date = "2024-03-31",
    notice = "https://tomcat.apache.org/tomcat-85-eol.html",
    releases = [[
      0 2 3 4 5 6 8 9 11 12 13 14 15 16 19 20 21 23 24 27
      28 29 30 31 32 33 34 35 37 38 39 40 41 42 43 45 46 47 49 50
      51 53 54 55 56 57 58 59 60 61 63 64 65 66 68 69 70 71 72 73
      75 76 77 78 79 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95
      96 97 98 99 100
    ]],
  },
  ["10.0"] = {
    date = "2022-10-31",
    notice = "https://tomcat.apache.org/tomcat-10.0-eol.html",
    releases = [[
      0 2 4 5 6 7 8 10 11 12 13 14 16 17 18 20 21 22 23 26
      27
    ]],
  },
}

local JETTY = {
  ["9.4"] = {
    date = "2025-01",
    notice = "https://github.com/jetty/jetty.project/issues/7958",
    releases = [[
      0.v20161208 0.v20180619 1.v20170120 1.v20180619 2.v20170220 2.v20180619 3.v20170317 3.v20180619 4.v20170414 4.v20180619
      5.v20170502 5.v20180619 6.v20170531 6.v20180619 7.v20170914 7.v20180619 8.v20171121 8.v20180619 9.v20180320 10.v20180503
      11.v20180605 12.v20180830 13.v20181111 14.v20181114 15.v20190215 16.v20190411 17.v20190418 18.v20190429 19.v20190610 20.v20190813
      21.v20190926 22.v20191022 23.v20191118 24.v20191120 25.v20191220 26.v20200117 27.v20200227 28.v20200408 29.v20200521 30.v20200611
      31.v20200723 32.v20200930 33.v20201020 34.v20201102 35.v20201120 36.v20210114 37.v20210219 38.v20210224 39.v20210325 40.v20210413
      41.v20210516 42.v20210604 43.v20210629 44.v20210927 45.v20220203 46.v20220331 47.v20220610 48.v20220622 49.v20220914 50.v20221201
      51.v20230217 52.v20230823 53.v20231009 54.v20240208 55.v20240627 56.v20240826 57.v20241219 58.v20250814
    ]],
  },
  ["10.0"] = {
    date = "2025-01-01",
    notice = "https://github.com/jetty/jetty.project/issues/10485",
    releases = [[
      0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19
      20 21 22 23 24 25 26
    ]],
  },
  ["11.0"] = {
    date = "2025-01-01",
    notice = "https://github.com/jetty/jetty.project/issues/10485",
    releases = [[
      0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19
      20 21 22 23 24 25 26
    ]],
  },
}

local TOMCAT_RULE = {
  id = "apache-tomcat-eol",
  product = "Apache Tomcat",
  source_kind = "tomcat_welcome_page",
  branches = TOMCAT,
}
local JETTY_RULE = {
  id = "eclipse-jetty-eol",
  product = "Eclipse Jetty",
  source_kind = "jetty_server_header",
  branches = JETTY,
}

for _, rule in ipairs({ TOMCAT_RULE, JETTY_RULE }) do
  for _, branch in pairs(rule.branches) do
    local listed = {}
    for patch in branch.releases:gmatch("%S+") do listed[patch] = true end
    branch.releases = listed
  end
end

local function tomcat_release(resp)
  if not resp.body_available or resp.body_truncated or resp.has_header("content-encoding")
      or resp.has_header("content-disposition") or resp.header_truncated("content-type") then
    return nil
  end
  local types = resp.header_values("content-type")
  local content_type = #types == 1 and types[1]:lower()
  if not content_type or (content_type ~= "text/html"
      and not content_type:match("^text/html[ \t]*;[ \t]*charset=utf%-8$")) then
    return nil
  end

  -- Apache's ROOT/index.jsp renders ServletContext.getServerInfo() in both
  -- places. Generic app titles, error reports and user-controlled labels are
  -- insufficient evidence. The stock page uses this exact container markup.
  local body = resp.body_slice
  local title = body:match("<title>Apache Tomcat/([0-9.]+)</title>")
  local heading = body:match('<div id="asf%-box">%s*<h1>Apache Tomcat/([0-9.]+)</h1>%s*</div>')
  if title and title == heading and body:match("^%s*<!DOCTYPE html>%s*<html lang=\"en\">")
      and body:find("you've successfully installed Tomcat. Congratulations!", 1, true) then
    return title
  end
end

local function observed_release(resp)
  if not resp.ok or not resp.headers_complete or not resp.origin_scheme or resp.status ~= 200
      or resp.header_truncated("server") or resp.has_header("via") then
    return nil
  end
  local servers = resp.header_values("server")
  if #servers > 1 then return nil end

  local server = servers[1]
  local tomcat = tomcat_release(resp)
  if tomcat and (not server or server == "Apache Tomcat/" .. tomcat) then
    return TOMCAT_RULE, tomcat
  end
  -- Jetty's HttpGenerator emits this single product token. An intermediary
  -- banner, combined product tokens, and vendor-suffixed versions stay unknown.
  local jetty = server and server:match("^Jetty%(([0-9.]+v?[0-9]*)%)$")
  if jetty and not tomcat then return JETTY_RULE, jetty end
end

-- Opt-in Apache Tomcat affected-release review (review_affected_releases).
-- It reads the same selected-origin response as the lifecycle rules and makes
-- no extra request. Attribution needs an explicit upstream
-- "Apache Tomcat/<major>.<minor>.<patch>" token in the Server header or body.
-- Distribution backports, prereleases, conflicting or malformed tokens and
-- truncated responses stay unknown. Caller-supplied product, version and CPE
-- facts are never used. Matching uses the engine's release.match_rules
-- helper; without it the module fails closed before any request.
local REVIEW_PLATFORMS = {
  windows = true,
  linux = true,
  unknown = true,
}

local DISTRO_SUBSTRINGS = {
  "ubuntu",
  "debian",
  "+deb",
  "~deb",
  "~bpo",
  "dfsg",
  "red hat",
  "redhat",
  "rhel",
  "centos",
  "fedora",
  "rocky",
  "almalinux",
  "oracle linux",
  "alpine",
  "amzn",
  "opensuse",
  "suse",
  "sles",
}

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function valid_port(value)
  return type(value) == "number"
    and value >= 1
    and value <= 65535
    and value == math.floor(value)
end

local function valid_review_path(value)
  if type(value) ~= "string" or #value == 0 or #value > 256 then
    return false
  end
  if value:sub(1, 1) ~= "/" or value:sub(1, 2) == "//" then
    return false
  end
  if value:find("[?#\\]") then
    return false
  end
  for i = 1, #value do
    local b = value:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function is_ident_byte(b)
  return (b >= 97 and b <= 122) or (b >= 48 and b <= 57) or b == 95
end

local function has_distro_marker(lower_text, token_only)
  if type(lower_text) ~= "string" or lower_text == "" then
    return false
  end
  for i = 1, #DISTRO_SUBSTRINGS do
    if find_plain(lower_text, DISTRO_SUBSTRINGS[i], 1) then
      return true
    end
  end
  if lower_text:match("[%.%-_+~%(%s]el%d+") or lower_text:match("^el%d+") then
    return true
  end
  if lower_text:match("[%.%-_+~%(%s]fc%d+") or lower_text:match("^fc%d+") then
    return true
  end
  if lower_text:match("[%.%-_+~%(%s]lp%d+") then
    return true
  end
  if token_only and lower_text:match("^%d+%.%d+%.%d+%-r%d+$") then
    return true
  end
  return false
end

local function is_prerelease_token(lower_tok)
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]?m%d+$") then return true end
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]?rc%d*$") then return true end
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]alpha") then return true end
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]beta") then return true end
  if lower_tok:match("^%d+%.%d+%.%d+[%.%-_~]dev") then return true end
  if find_plain(lower_tok, "snapshot", 1) then return true end
  if find_plain(lower_tok, "milestone", 1) then return true end
  return false
end

local function valid_component(part)
  if type(part) ~= "string" or #part == 0 or #part > 4 then
    return false
  end
  if #part > 1 and part:sub(1, 1) == "0" then
    return false
  end
  return part:match("^%d+$") ~= nil
end

local function strict_upstream_triplet(tok)
  local maj, min_p, pat = tok:match("^(%d+)%.(%d+)%.(%d+)$")
  if not maj then return nil end
  if not (valid_component(maj) and valid_component(min_p) and valid_component(pat)) then
    return nil
  end
  return maj .. "." .. min_p .. "." .. pat
end

local function extract_context_line(lower_s, start_pos)
  local stop = math.min(#lower_s, start_pos + 96)
  local slice = lower_s:sub(start_pos, stop)
  local cut = slice:find("[\r\n<]")
  if cut then
    slice = slice:sub(1, cut - 1)
  end
  return slice
end

local function scan_tomcat_mentions(text, state)
  if type(text) ~= "string" or text == "" then return end
  local lower_s = text:lower()
  if find_plain(lower_s, "apache-coyote", 1) then
    state.saw_coyote = true
  end

  local prefix = "apache tomcat/"
  local cursor = 1
  local seen = 0
  while seen < 64 do
    local pos, end_pos = find_plain(lower_s, prefix, cursor)
    if not pos then break end
    cursor = end_pos + 1

    local boundary_ok = (pos == 1) or (not is_ident_byte(lower_s:byte(pos - 1)))
    if boundary_ok then
      seen = seen + 1
      local rest = lower_s:sub(end_pos + 1, math.min(#lower_s, end_pos + 96))
      local tok = rest:match("^([a-z0-9%.%-%+_~]+)") or ""
      local ctx = extract_context_line(lower_s, pos)

      if has_distro_marker(tok, true) or has_distro_marker(ctx, false) then
        state.backport_risk = true
        return
      end

      if tok == "" then
        state.ambiguous = true
      elseif is_prerelease_token(tok) then
        state.prerelease = true
      else
        local ver = strict_upstream_triplet(tok)
        if not ver then
          state.ambiguous = true
        else
          state.versions[ver] = true
          state.sources[#state.sources + 1] = ver
        end
      end
    end
  end
end

-- resp is the core's bounded view of the selected-origin response. A body
-- beyond the module read limit, or a Server or X-Powered-By field beyond the
-- core's header bounds, counts as truncated and stays unknown.
local function parse_tomcat_response(resp)
  if not resp.ok then
    return {
      ok = false,
      reason = "http_request_failed",
      summary = "HTTP GET request failed before an Apache Tomcat version could be observed.",
    }
  end
  if resp.body_truncated or resp.header_truncated("server") or resp.header_truncated("x-powered-by") then
    return { ok = false, reason = "response_truncated", summary = "HTTP response body was truncated before version verification." }
  end

  local server_vals = resp.header_values("server")
  local powered_vals = resp.header_values("x-powered-by")

  local header_state = { backport_risk = false, prerelease = false, ambiguous = false, saw_coyote = false, versions = {}, sources = {} }
  for i = 1, #server_vals do
    local lv = server_vals[i]:lower()
    if has_distro_marker(lv, false) then
      header_state.backport_risk = true
    end
    scan_tomcat_mentions(server_vals[i], header_state)
  end
  for i = 1, #powered_vals do
    if has_distro_marker(powered_vals[i]:lower(), false) then
      header_state.backport_risk = true
    end
  end

  local body_state = { backport_risk = false, prerelease = false, ambiguous = false, saw_coyote = false, versions = {}, sources = {} }
  if type(resp.body_slice) == "string" and resp.body_slice ~= "" then
    scan_tomcat_mentions(resp.body_slice, body_state)
  end

  if header_state.backport_risk or body_state.backport_risk then
    return {
      ok = false,
      backport_risk = true,
      reason = "distro_backport_risk",
      summary = "Distro-packaged Apache Tomcat build detected; vendor backports cannot be ruled out from banner alone.",
    }
  end

  local all_versions = {}
  local distinct = {}
  for v in pairs(header_state.versions) do
    if not all_versions[v] then
      all_versions[v] = true
      distinct[#distinct + 1] = v
    end
  end
  for v in pairs(body_state.versions) do
    if not all_versions[v] then
      all_versions[v] = true
      distinct[#distinct + 1] = v
    end
  end

  if #distinct > 1 then
    return {
      ok = false,
      reason = "conflicting_versions",
      summary = "Multiple distinct Apache Tomcat version tokens were observed in the HTTP response.",
    }
  end
  if header_state.prerelease or body_state.prerelease then
    return {
      ok = false,
      reason = "prerelease_version",
      summary = "Prerelease or milestone Apache Tomcat build observed; milestone builds are not evaluated as GA releases.",
    }
  end
  if header_state.ambiguous or body_state.ambiguous then
    return {
      ok = false,
      reason = "ambiguous_version",
      summary = "Malformed or incomplete Apache Tomcat version token observed in the HTTP response.",
    }
  end
  if #distinct == 0 then
    if header_state.saw_coyote or body_state.saw_coyote then
      return {
        ok = false,
        reason = "ambiguous_coyote_banner",
        summary = "Apache-Coyote connector banner alone does not identify an Apache Tomcat release.",
      }
    end
    return {
      ok = false,
      reason = "tomcat_version_not_observed",
      summary = "No explicit upstream Apache Tomcat release token was observed in the HTTP response.",
    }
  end

  local source_kind = "http_body"
  local in_header = #header_state.sources > 0
  local in_body = #body_state.sources > 0
  if in_header and in_body then
    source_kind = "http_header_and_body"
  elseif in_header then
    source_kind = "http_server_header"
  end

  return {
    ok = true,
    version = distinct[1],
    source_kind = source_kind,
  }
end

-- Complete 73-rule Wave 3 catalog for (http-container-release, Apache Tomcat),
-- ordered strictly by catalog rank. Every optional-component or config-gated
-- advisory sets has_unverified_prerequisites = true; Windows-only advisories
-- additionally set require_platform = "windows".
-- Range exclusion flags (min_exclusive / max_exclusive) are booleans paired
-- with string min / max bounds as required by release.match_rules.
local TOMCAT_ADVISORIES = {
  {
    rank = 182,
    cve = "CVE-2020-1938",
    title = "Tomcat AJP request handling affected release (Ghostcat)",
    range_summary = "7.0.0..<7.0.100, 8.5.0..<8.5.51, 9.0.0..<9.0.31",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.100", max_exclusive = true },
      { min = "8.5.0", max = "8.5.51", max_exclusive = true },
      { min = "9.0.0", max = "9.0.31", max_exclusive = true },
    },
    source_url = "https://tomcat.apache.org/security-9.html",
    additional_source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-1938",
  },
  {
    rank = 213,
    cve = "CVE-2026-24733",
    title = "Apache Tomcat: Security constraint bypass with HTTP/0.9",
    range_summary = "9.0.0..<9.0.113, 10.1.0..<10.1.50, 11.0.0..<11.0.15",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.113", max_exclusive = true },
      { min = "10.1.0", max = "10.1.50", max_exclusive = true },
      { min = "11.0.0", max = "11.0.15", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-24733",
    additional_source_url = "https://lists.apache.org/thread/6xk3t65qpn1myp618krtfotbjn1qt90f",
  },
  {
    rank = 216,
    cve = "CVE-2026-24734",
    title = "Apache Tomcat Native, Apache Tomcat: OCSP revocation bypass",
    range_summary = "9.0.83..<9.0.115, 10.1.0..<10.1.52, 11.0.0..<11.0.18",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.83", max = "9.0.115", max_exclusive = true },
      { min = "10.1.0", max = "10.1.52", max_exclusive = true },
      { min = "11.0.0", max = "11.0.18", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-24734",
    additional_source_url = "https://lists.apache.org/thread/292dlmx3fz1888v6v16221kpozq56gml",
  },
  {
    rank = 220,
    cve = "CVE-2026-24880",
    title = "Apache Tomcat: Request smuggling via invalid chunk extension",
    range_summary = "9.0.0..<9.0.116, 10.1.0..<10.1.53, 11.0.0..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.116", max_exclusive = true },
      { min = "10.1.0", max = "10.1.53", max_exclusive = true },
      { min = "11.0.0", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-24880",
    additional_source_url = "https://lists.apache.org/thread/2c682qnlg2tv4o5knlggqbl9yc2gb5sn",
  },
  {
    rank = 224,
    cve = "CVE-2026-29129",
    title = "Apache Tomcat: TLS cipher order is not preserved",
    range_summary = "9.0.114..<9.0.116, 10.1.51..<10.1.53, 11.0.16..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.114", max = "9.0.116", max_exclusive = true },
      { min = "10.1.51", max = "10.1.53", max_exclusive = true },
      { min = "11.0.16", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-29129",
    additional_source_url = "https://lists.apache.org/thread/r4h1t6f8xhxsxfm6c2z5cprolsosho3f",
  },
  {
    rank = 229,
    cve = "CVE-2026-29145",
    title = "Apache Tomcat, Apache Tomcat Native: OCSP checks sometimes soft-fail even when soft-fail is disabled",
    range_summary = "9.0.83..<9.0.116, 10.1.0..<10.1.53, 11.0.0..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.83", max = "9.0.116", max_exclusive = true },
      { min = "10.1.0", max = "10.1.53", max_exclusive = true },
      { min = "11.0.0", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-29145",
    additional_source_url = "https://lists.apache.org/thread/yz5fxmhd2j43wgqykssdo7kltws57jfz",
  },
  {
    rank = 232,
    cve = "CVE-2026-29146",
    title = "Apache Tomcat: EncryptInterceptor vulnerable to padding oracle attack by default",
    range_summary = "7.0.100..7.0.109, 8.5.38..8.5.100, 9.0.13..<9.0.116, 10.0.0..<10.1.53, 11.0.0..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.100", max = "7.0.109" },
      { min = "8.5.38", max = "8.5.100" },
      { min = "9.0.13", max = "9.0.116", max_exclusive = true },
      { min = "10.0.0", max = "10.1.53", max_exclusive = true },
      { min = "11.0.0", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-29146",
    additional_source_url = "https://lists.apache.org/thread/lzt04z2pb3dc5tk85obn80xygw3z1p0w",
  },
  {
    rank = 237,
    cve = "CVE-2026-32990",
    title = "Apache Tomcat: Fix for CVE-2025-66614 is incomplete",
    range_summary = "9.0.113..<9.0.116, 10.1.50..<10.1.53, 11.0.15..<11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.113", max = "9.0.116", max_exclusive = true },
      { min = "10.1.50", max = "10.1.53", max_exclusive = true },
      { min = "11.0.15", max = "11.0.20", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-32990",
    additional_source_url = "https://lists.apache.org/thread/1nl9zqft0ksqlhlkd3j4obyjz1ghoyn7",
  },
  {
    rank = 241,
    cve = "CVE-2026-34483",
    title = "Apache Tomcat: Incomplete escaping of JSON access logs",
    range_summary = "9.0.40..<9.0.117, 10.1.0..<10.1.54, 11.0.0..<11.0.21",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.40", max = "9.0.117", max_exclusive = true },
      { min = "10.1.0", max = "10.1.54", max_exclusive = true },
      { min = "11.0.0", max = "11.0.21", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-34483",
    additional_source_url = "https://lists.apache.org/thread/j1w7304yonlr8vo1tkb5nfs7od1y228b",
  },
  {
    rank = 246,
    cve = "CVE-2026-34486",
    title = "Apache Tomcat: Fix for CVE-2026-29146 allowed bypass of EncryptInterceptor",
    range_summary = "9.0.116, 10.1.53, 11.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { exact = "9.0.116" },
      { exact = "10.1.53" },
      { exact = "11.0.20" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-34486",
    additional_source_url = "https://lists.apache.org/thread/9510k5p5zdvt9pkkgtyp85mvwxo2qrly",
  },
  {
    rank = 251,
    cve = "CVE-2026-34487",
    title = "Apache Tomcat: Cloud membership for clustering component exposed the Kubernetes bearer token",
    range_summary = "9.0.13..<9.0.117, 10.1.0..<10.1.54, 11.0.0..<11.0.21",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.13", max = "9.0.117", max_exclusive = true },
      { min = "10.1.0", max = "10.1.54", max_exclusive = true },
      { min = "11.0.0", max = "11.0.21", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-34487",
    additional_source_url = "https://lists.apache.org/thread/4xpkwolpkrj8v5xzp5nyovtlqp3y850h",
  },
  {
    rank = 255,
    cve = "CVE-2026-34500",
    title = "Apache Tomcat: OCSP checks sometimes soft-fail with FFM even when soft-fail is disabled",
    range_summary = "9.0.92..<9.0.117, 10.1.22..<10.1.54, 11.0.0..<11.0.21",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.92", max = "9.0.117", max_exclusive = true },
      { min = "10.1.22", max = "10.1.54", max_exclusive = true },
      { min = "11.0.0", max = "11.0.21", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-34500",
    additional_source_url = "https://lists.apache.org/thread/7rcl4zdxryc8hy3htyfyxkbqpxjtfdl2",
  },
  {
    rank = 259,
    cve = "CVE-2026-41284",
    title = "Apache Tomcat: Unbounded read in WebDAV LOCK and PROPFIND handling",
    range_summary = "4.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.0.0..10.0.27, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "4.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.0.0", max = "10.0.27" },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-41284",
    additional_source_url = "https://lists.apache.org/thread/2nvqjr7ovjmvx2vbhb7s61ycd5msc8qc",
  },
  {
    rank = 264,
    cve = "CVE-2026-41293",
    title = "Apache Tomcat: HTTP/2 request headers not validated",
    range_summary = "8.5.0..8.5.100, 9.0.0..<9.0.118, 10.0.0..10.0.27, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.0.0", max = "10.0.27" },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-41293",
    additional_source_url = "https://lists.apache.org/thread/qwg0q16z7xkb2qrr853wdll5531mvl1r",
  },
  {
    rank = 271,
    cve = "CVE-2026-42498",
    title = "Apache Tomcat: WebSocket authentication header exposure",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-42498",
    additional_source_url = "https://lists.apache.org/thread/n61zwf75jrv09rz90j4jssncm244bwdb",
  },
  {
    rank = 277,
    cve = "CVE-2026-43512",
    title = "Apache Tomcat: Digest authenticator will authenticate any unknown user",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-43512",
    additional_source_url = "https://lists.apache.org/thread/7x09x7o12solvclslw3sz0288xc8wx73",
  },
  {
    rank = 283,
    cve = "CVE-2026-43513",
    title = "Apache Tomcat: LockOutRealm treats user names as case-sensitive",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-43513",
    additional_source_url = "https://lists.apache.org/thread/ytjcgldshj73lcnd1sh95od5hrghwogp",
  },
  {
    rank = 288,
    cve = "CVE-2026-43514",
    title = "Apache Tomcat: AJP secret compared in non-constant time",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-43514",
    additional_source_url = "https://lists.apache.org/thread/2k654v5cq123npfsd1b2kk1y30owqb1m",
  },
  {
    rank = 292,
    cve = "CVE-2026-43515",
    title = "Apache Tomcat: Security constraints not correctly applied",
    range_summary = "7.0.0..7.0.109, 8.5.0..8.5.100, 9.0.0..<9.0.118, 10.1.0..<10.1.55, 11.0.0..<11.0.22",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.118", max_exclusive = true },
      { min = "10.1.0", max = "10.1.55", max_exclusive = true },
      { min = "11.0.0", max = "11.0.22", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-43515",
    additional_source_url = "https://lists.apache.org/thread/746nxfxod0wsocxtmv8pb8nkgmwpc6bb",
  },
  {
    rank = 300,
    cve = "CVE-2026-53404",
    title = "Apache Tomcat: Bad ornext processing in RewriteValve",
    range_summary = "8.5.0..8.5.100, 9.0.0..<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-53404",
    additional_source_url = "https://lists.apache.org/thread/rdhpghgfskrdmw9hqzjgjrtw538smpmz",
  },
  {
    rank = 306,
    cve = "CVE-2026-53434",
    title = "Apache Tomcat: Invalid CRL configuration doesn't trigger failure for FFM Connector",
    range_summary = "9.0.83..<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.83", max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-53434",
    additional_source_url = "https://lists.apache.org/thread/x510lbq0sfrd1qyo7q3r1mpllgpdcosk",
  },
  {
    rank = 313,
    cve = "CVE-2026-55276",
    title = "Apache Tomcat: Logged effective web.xml is incomplete",
    range_summary = "<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-55276",
    additional_source_url = "https://lists.apache.org/thread/jy09xjlzn6r2qwvqoph8vcmf959yq68v",
  },
  {
    rank = 320,
    cve = "CVE-2026-55955",
    title = "Apache Tomcat: EncryptInterceptor not protected against replay attacks",
    range_summary = "<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-55955",
    additional_source_url = "https://lists.apache.org/thread/g4p5sf45p3f9r011pwqs9r54yd64s106",
  },
  {
    rank = 328,
    cve = "CVE-2026-55956",
    title = "Apache Tomcat: Security constraints for default servlet ignored method",
    range_summary = "<9.0.119, 10.1.0..<10.1.56, 11.0.0..<11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.119", max_exclusive = true },
      { min = "10.1.0", max = "10.1.56", max_exclusive = true },
      { min = "11.0.0", max = "11.0.23", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-55956",
    additional_source_url = "https://lists.apache.org/thread/dcjdcnnnww9hhdm016hr0l7hpw1bzjfp",
  },
  {
    rank = 336,
    cve = "CVE-2026-55957",
    title = "Apache Tomcat: Authentication bypass with JNDIRealm and GSSAPI authenticated bind",
    range_summary = "<9.0.101, 10.1.0..<10.1.37, 11.0.0..<11.0.5",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.101", max_exclusive = true },
      { min = "10.1.0", max = "10.1.37", max_exclusive = true },
      { min = "11.0.0", max = "11.0.5", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-55957",
    additional_source_url = "https://lists.apache.org/thread/7fk339o5jvd4mcgsf0chbrn4o525ccjh",
  },
  {
    rank = 341,
    cve = "CVE-2026-59083",
    title = "Apache Tomcat: Incorrect URL decoding in RewriteValve may allow security control bypass",
    range_summary = "<=8.0.0, 8.5.0..8.5.100, 9.0.0..9.0.119, 10.1.0..10.1.56, 11.0.0..11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "8.0.0" },
      { min = "8.5.0", max = "8.5.100" },
      { min = "9.0.0", max = "9.0.119" },
      { min = "10.1.0", max = "10.1.56" },
      { min = "11.0.0", max = "11.0.23" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-59083",
    additional_source_url = "https://lists.apache.org/thread/3g63zos2gkjo5vgnrk8kxmosv47w6wbq",
  },
  {
    rank = 350,
    cve = "CVE-2026-59084",
    title = "Apache Tomcat: EncryptInterceptor requirements not clearly documented",
    range_summary = "7.0.100..7.0.109, 8.5.38..8.5.100, 9.0.13..9.0.119, 10.1.0..10.1.56, 11.0.0..11.0.23",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.100", max = "7.0.109" },
      { min = "8.5.38", max = "8.5.100" },
      { min = "9.0.13", max = "9.0.119" },
      { min = "10.1.0", max = "10.1.56" },
      { min = "11.0.0", max = "11.0.23" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-59084",
    additional_source_url = "https://lists.apache.org/thread/7w9746ootcxo0gvx26xjpw80l31f1qw7",
  },
  {
    rank = 359,
    cve = "CVE-2026-65182",
    title = "Apache Tomcat: Bypass longest prefix security constraint",
    range_summary = "7.0.0..7.0.109, 8.5.0..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-65182",
    additional_source_url = "https://lists.apache.org/thread/joosxvzc9b49ttj8lj0jw9mqt0ml767m",
  },
  {
    rank = 369,
    cve = "CVE-2026-65637",
    title = "Apache Tomcat: HTTP/2 no-authority bypass of strict SNI validation - CVE-2026-32990 fix incomplete",
    range_summary = "9.0.115..<9.0.121, 10.1.53..<10.1.58, 11.0.20..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.115", max = "9.0.121", max_exclusive = true },
      { min = "10.1.53", max = "10.1.58", max_exclusive = true },
      { min = "11.0.20", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-65637",
    additional_source_url = "https://lists.apache.org/thread/djog953z1ohsyt25bdvhfzbmsy22vgcj",
  },
  {
    rank = 375,
    cve = "CVE-2026-65905",
    title = "Apache Tomcat: Limited replay attack possible with DIGEST authentication",
    range_summary = "7.0.30..7.0.109, 8.5.0..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.30", max = "7.0.109" },
      { min = "8.5.0", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-65905",
    additional_source_url = "https://lists.apache.org/thread/9v114xlpgbzrrbzz5vf9f6r2q4wnxwwj",
  },
  {
    rank = 385,
    cve = "CVE-2026-65927",
    title = "Apache Tomcat: RewriteValve [N] restarts at the second rule and may bypass access control",
    range_summary = "8.5.0..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-65927",
    additional_source_url = "https://lists.apache.org/thread/st1dx1zyn5y7ny2s0sscmh6lrv3worr4",
  },
  {
    rank = 393,
    cve = "CVE-2026-66299",
    title = "Apache Tomcat: DoS via WebSocket chat example",
    range_summary = "9.0.89..<9.0.121, 10.1.24..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.89", max = "9.0.121", max_exclusive = true },
      { min = "10.1.24", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-66299",
    additional_source_url = "https://lists.apache.org/thread/8owczcc1o8qw1rxmg9gvfk4w2jnh4l5k",
  },
  {
    rank = 401,
    cve = "CVE-2026-68525",
    title = "Apache Tomcat: Redirect after FORM auth may bypass method specific constraints",
    range_summary = "7.0.0..7.0.109, 8.5.0..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109" },
      { min = "8.5.0", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-68525",
    additional_source_url = "https://lists.apache.org/thread/x1y2lfsgzxwzc456f8954vbvgn03zhd7",
  },
  {
    rank = 411,
    cve = "CVE-2026-68763",
    title = "Apache Tomcat: DoS via allocation leak in HTTP/2 backlog tracking when a stream is reset",
    range_summary = "8.5.59..<9.0.121, 10.1.0..<10.1.58, 11.0.0..<11.0.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.59", max = "9.0.121", max_exclusive = true },
      { min = "10.1.0", max = "10.1.58", max_exclusive = true },
      { min = "11.0.0", max = "11.0.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-68763",
    additional_source_url = "https://lists.apache.org/thread/tv51ty39ppv41v04hdtkp9dp7tg02nzl",
  },
  {
    rank = 439,
    cve = "CVE-2025-24813",
    title = "Apache Tomcat: Potential RCE and/or information disclosure and/or information corruption with partial PUT",
    range_summary = "<9.0.99, 10.1.0..<10.1.35, 11.0.0..<11.0.3",
    has_unverified_prerequisites = true,
    ranges = {
      { max = "9.0.99", max_exclusive = true },
      { min = "10.1.0", max = "10.1.35", max_exclusive = true },
      { min = "11.0.0", max = "11.0.3", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-24813",
    additional_source_url = "https://lists.apache.org/thread/j5fkjv2k477os90nczf2v9l61fb0kkgq",
  },
  {
    rank = 452,
    cve = "CVE-2025-31650",
    title = "Apache Tomcat: DoS via malformed HTTP/2 PRIORITY_UPDATE frame",
    range_summary = "9.0.76..<9.0.104, 10.1.10..<10.1.40, 11.0.0..<11.0.6",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.76", max = "9.0.104", max_exclusive = true },
      { min = "10.1.10", max = "10.1.40", max_exclusive = true },
      { min = "11.0.0", max = "11.0.6", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-31650",
    additional_source_url = "https://lists.apache.org/thread/j6zzk0y3yym9pzfzkq5vcyxzz0yzh826",
  },
  {
    rank = 464,
    cve = "CVE-2025-31651",
    title = "Apache Tomcat: Bypass of rules in Rewrite Valve",
    range_summary = "9.0.0..<9.0.104, 10.1.0..<10.1.40, 11.0.0..<11.0.6",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.104", max_exclusive = true },
      { min = "10.1.0", max = "10.1.40", max_exclusive = true },
      { min = "11.0.0", max = "11.0.6", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-31651",
    additional_source_url = "https://lists.apache.org/list.html?announce@tomcat.apache.org",
  },
  {
    rank = 475,
    cve = "CVE-2025-46701",
    title = "Apache Tomcat: Security constraint bypass for CGI scripts",
    range_summary = "9.0.0..<9.0.105, 10.1.0..<10.1.41, 11.0.0..<11.0.7",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.105", max_exclusive = true },
      { min = "10.1.0", max = "10.1.41", max_exclusive = true },
      { min = "11.0.0", max = "11.0.7", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-46701",
    additional_source_url = "https://lists.apache.org/thread/xhqqk9w5q45srcdqhogdk04lhdscv30j",
  },
  {
    rank = 486,
    cve = "CVE-2025-48988",
    title = "Apache Tomcat: FileUpload large number of parts with headers DoS",
    range_summary = "9.0.0..<9.0.106, 10.1.0..<10.1.42, 11.0.0..<11.0.8",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.106", max_exclusive = true },
      { min = "10.1.0", max = "10.1.42", max_exclusive = true },
      { min = "11.0.0", max = "11.0.8", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-48988",
    additional_source_url = "https://lists.apache.org/thread/nzkqsok8t42qofgqfmck536mtyzygp18",
  },
  {
    rank = 498,
    cve = "CVE-2025-48989",
    title = "Apache Tomcat: h2 DoS - Made You Reset",
    range_summary = "9.0.0..<9.0.108, 10.0.0..<10.1.44, 11.0.0..<11.0.10",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.108", max_exclusive = true },
      { min = "10.0.0", max = "10.1.44", max_exclusive = true },
      { min = "11.0.0", max = "11.0.10", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-48989",
    additional_source_url = "https://lists.apache.org/thread/9ydfg0xr0tchmglcprhxgwhj0hfwxlyf",
  },
  {
    rank = 509,
    cve = "CVE-2025-49125",
    title = "Apache Tomcat: Security constraint bypass for pre/post-resources",
    range_summary = "9.0.0..<9.0.106, 10.1.0..<10.1.42, 11.0.0..<11.0.8",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.106", max_exclusive = true },
      { min = "10.1.0", max = "10.1.42", max_exclusive = true },
      { min = "11.0.0", max = "11.0.8", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-49125",
    additional_source_url = "https://lists.apache.org/thread/m66cytbfrty9k7dc4cg6tl1czhsnbywk",
  },
  {
    rank = 523,
    cve = "CVE-2025-52434",
    title = "Apache Tomcat: APR/Native Connector crash leading to DoS",
    range_summary = "9.0.0..<9.0.107",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.107", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-52434",
    additional_source_url = "https://lists.apache.org/thread/gxgh65004f25y8519coth6w7vchww030",
  },
  {
    rank = 536,
    cve = "CVE-2025-52520",
    title = "Apache Tomcat: DoS via integer overflow in multipart file upload",
    range_summary = "9.0.0..<9.0.107, 10.1.0..<10.1.43, 11.0.0..<11.0.9",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.107", max_exclusive = true },
      { min = "10.1.0", max = "10.1.43", max_exclusive = true },
      { min = "11.0.0", max = "11.0.9", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-52520",
    additional_source_url = "https://lists.apache.org/thread/trqq01bbxw6c92zx69kx2mw2qgmfy0o5",
  },
  {
    rank = 551,
    cve = "CVE-2025-53506",
    title = "Apache Tomcat: DoS via excessive h2 streams at connection start",
    range_summary = "9.0.0..9.0.106, 10.1.0..10.1.42, 11.0.0..11.0.8",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.106" },
      { min = "10.1.0", max = "10.1.42" },
      { min = "11.0.0", max = "11.0.8" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2025-53506",
    additional_source_url = "https://lists.apache.org/thread/p09775q0rd185m6zz98krg0fp45j8kr0",
  },
  {
    rank = 577,
    cve = "CVE-2024-21733",
    title = "Apache Tomcat: Leaking of unrelated request bodies in default error page",
    range_summary = "8.5.7..<8.5.64, 9.0.0..<9.0.44",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "8.5.7", max = "8.5.64", max_exclusive = true },
      { min = "9.0.0", max = "9.0.44", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-21733",
    additional_source_url = "https://lists.apache.org/thread/h9bjqdd0odj6lhs2o96qgowcc6hb0cfz",
  },
  {
    rank = 592,
    cve = "CVE-2024-24549",
    title = "Apache Tomcat: HTTP/2 header handling DoS",
    range_summary = "8.5.0..<8.5.99, 9.0.0..<9.0.86, 10.1.0..<10.1.19",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.99", max_exclusive = true },
      { min = "9.0.0", max = "9.0.86", max_exclusive = true },
      { min = "10.1.0", max = "10.1.19", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-24549",
    additional_source_url = "https://lists.apache.org/thread/4c50rmomhbbsdgfjsgwlb51xdwfjdcvg",
  },
  {
    rank = 612,
    cve = "CVE-2024-34750",
    title = "Apache Tomcat: HTTP/2 excess header handling DoS",
    range_summary = "9.0.0..<9.0.90, 10.1.0..<10.1.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.90", max_exclusive = true },
      { min = "10.1.0", max = "10.1.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-34750",
    additional_source_url = "https://lists.apache.org/thread/4kqf0bc9gxymjc2x7v3p7dvplnl77y8l",
  },
  {
    rank = 628,
    cve = "CVE-2024-38286",
    title = "Apache Tomcat: Denial of Service",
    range_summary = "9.0.13..<9.0.90, 10.1.0..<10.1.25",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.13", max = "9.0.90", max_exclusive = true },
      { min = "10.1.0", max = "10.1.25", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-38286",
    additional_source_url = "https://www.cve.org/CVERecord?id=CVE-2024-38286",
  },
  {
    rank = 647,
    cve = "CVE-2024-50379",
    title = "Apache Tomcat: RCE due to TOCTOU issue in JSP compilation",
    range_summary = "9.0.0..<9.0.98, 10.1.0..<10.1.34, 11.0.0..<11.0.2",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.98", max_exclusive = true },
      { min = "10.1.0", max = "10.1.34", max_exclusive = true },
      { min = "11.0.0", max = "11.0.2", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-50379",
    additional_source_url = "https://lists.apache.org/thread/y6lj6q1xnp822g6ro70tn19sgtjmr80r",
  },
  {
    rank = 660,
    cve = "CVE-2024-52316",
    title = "Apache Tomcat: Authentication bypass when using Jakarta Authentication API",
    range_summary = "9.0.0..<9.0.96, 10.1.0..<10.1.31",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.96", max_exclusive = true },
      { min = "10.1.0", max = "10.1.31", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-52316",
    additional_source_url = "https://lists.apache.org/thread/lopzlqh91jj9n334g02om08sbysdb928",
  },
  {
    rank = 670,
    cve = "CVE-2024-52317",
    title = "Apache Tomcat: Request/response mix-up with HTTP/2",
    range_summary = "9.0.92..<9.0.96, 10.1.27..<10.1.31",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.92", max = "9.0.96", max_exclusive = true },
      { min = "10.1.27", max = "10.1.31", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-52317",
    additional_source_url = "https://lists.apache.org/thread/ty376mrxy1mmxtw3ogo53nc9l3co3dfs",
  },
  {
    rank = 683,
    cve = "CVE-2024-54677",
    title = "Apache Tomcat: DoS in examples web application",
    range_summary = "9.0.0..<9.0.98, 10.1.0..<10.1.34, 11.0.0..<11.0.2",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.98", max_exclusive = true },
      { min = "10.1.0", max = "10.1.34", max_exclusive = true },
      { min = "11.0.0", max = "11.0.2", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-54677",
    additional_source_url = "https://lists.apache.org/thread/tdtbbxpg5trdwc2wnopcth9ccvdftq2n",
  },
  {
    rank = 698,
    cve = "CVE-2024-56337",
    title = "Apache Tomcat: RCE due to TOCTOU issue in JSP compilation - CVE-2024-50379 mitigation was incomplete",
    range_summary = "9.0.0..<9.0.98, 10.1.0..<10.1.34, 11.0.0..<11.0.2",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "9.0.0", max = "9.0.98", max_exclusive = true },
      { min = "10.1.0", max = "10.1.34", max_exclusive = true },
      { min = "11.0.0", max = "11.0.2", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2024-56337",
    additional_source_url = "https://lists.apache.org/thread/b2b9qrgjrz1kvo4ym8y2wkfdvwoq6qbp",
  },
  {
    rank = 729,
    cve = "CVE-2022-45143",
    title = "Apache Tomcat: JsonErrorReportValve escaping",
    range_summary = "8.5.83, 9.0.40..<9.0.69, 10.1.0..10.1.1",
    has_unverified_prerequisites = true,
    ranges = {
      { exact = "8.5.83" },
      { min = "9.0.40", max = "9.0.69", max_exclusive = true },
      { min = "10.1.0", max = "10.1.1" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-45143",
    additional_source_url = "https://lists.apache.org/thread/yqkd183xrw3wqvnpcg3osbcryq85fkzj",
  },
  {
    rank = 741,
    cve = "CVE-2023-28709",
    title = "Apache Tomcat: Fix for CVE-2023-24998 is incomplete",
    range_summary = "8.5.85..8.5.87, 9.0.71..9.0.73, 10.1.5..10.1.7",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.85", max = "8.5.87" },
      { min = "9.0.71", max = "9.0.73" },
      { min = "10.1.5", max = "10.1.7" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-28709",
    additional_source_url = "https://lists.apache.org/thread/7wvxonzwb7k9hx9jt3q33cmy7j97jo3j",
  },
  {
    rank = 758,
    cve = "CVE-2023-34981",
    title = "Apache Tomcat: AJP response header mix-up",
    range_summary = "8.5.88, 9.0.74, 10.1.8",
    has_unverified_prerequisites = true,
    ranges = {
      { exact = "8.5.88" },
      { exact = "9.0.74" },
      { exact = "10.1.8" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-34981",
    additional_source_url = "https://lists.apache.org/thread/j1ksjh9m9gx1q60rtk1sbzmxhvj5h5qz",
  },
  {
    rank = 773,
    cve = "CVE-2023-42794",
    title = "Apache Tomcat: FileUpload: DoS due to accumulation of temporary files on Windows",
    range_summary = "8.5.85..<8.5.94, 9.0.70..<9.0.81",
    require_platform = "windows",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.85", max = "8.5.94", max_exclusive = true },
      { min = "9.0.70", max = "9.0.81", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-42794",
    additional_source_url = "https://lists.apache.org/thread/vvbr2ms7lockj1hlhz5q3wmxb2mwcw82",
  },
  {
    rank = 789,
    cve = "CVE-2023-42795",
    title = "Apache Tomcat: Failure during request clean-up leads to sensitive data leaking to subsequent requests",
    range_summary = "8.5.0..<8.5.94, 9.0.0..<9.0.81, 10.1.0..<10.1.14",
    has_unverified_prerequisites = false,
    ranges = {
      { min = "8.5.0", max = "8.5.94", max_exclusive = true },
      { min = "9.0.0", max = "9.0.81", max_exclusive = true },
      { min = "10.1.0", max = "10.1.14", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-42795",
    additional_source_url = "https://lists.apache.org/thread/065jfyo583490r9j2v73nhpyxdob56lw",
  },
  {
    rank = 804,
    cve = "CVE-2023-45648",
    title = "Apache Tomcat: Trailer header parsing too lenient",
    range_summary = "8.5.0..<8.5.94, 9.0.0..<9.0.81, 10.1.0..<10.1.14",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.94", max_exclusive = true },
      { min = "9.0.0", max = "9.0.81", max_exclusive = true },
      { min = "10.1.0", max = "10.1.14", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-45648",
    additional_source_url = "https://lists.apache.org/thread/2pv8yz1pyp088tsxfb7ogltk9msk0jdp",
  },
  {
    rank = 817,
    cve = "CVE-2023-46589",
    title = "Apache Tomcat: HTTP request smuggling via malformed trailer headers",
    range_summary = "8.5.0..<8.5.96, 9.0.0..<9.0.83, 10.1.0..<10.1.16",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.96", max_exclusive = true },
      { min = "9.0.0", max = "9.0.83", max_exclusive = true },
      { min = "10.1.0", max = "10.1.16", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2023-46589",
    additional_source_url = "https://lists.apache.org/thread/0rqq6ktozqc42ro8hhxdmmdjm1k1tpxr",
  },
  {
    rank = 842,
    cve = "CVE-2021-43980",
    title = "Apache Tomcat: Information disclosure",
    range_summary = "8.5.0..8.5.77, 9.0.0..9.0.60, 10.0.0..10.0.18",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.77" },
      { min = "9.0.0", max = "9.0.60" },
      { min = "10.0.0", max = "10.0.18" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-43980",
    additional_source_url = "https://lists.apache.org/thread/3jjqbsp6j88b198x5rmg99b1qr8ht3g3",
  },
  {
    rank = 857,
    cve = "CVE-2022-25762",
    title = "Apache Tomcat — Response mix-up with WebSocket concurrent send and close",
    range_summary = "8.5.0..<8.5.76, 9.0.0..<9.0.21",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.76", max_exclusive = true },
      { min = "9.0.0", max = "9.0.21", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-25762",
    additional_source_url = "https://lists.apache.org/thread/6ckmjfb1k61dyzkto9vm2k5jvt4o7w7c",
  },
  {
    rank = 867,
    cve = "CVE-2022-29885",
    title = "Apache Tomcat — EncryptInterceptor does not provide complete protection on insecure networks",
    range_summary = "8.5.38..8.5.78, 9.0.13..9.0.62, 10.0.0..10.0.20",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.38", max = "8.5.78" },
      { min = "9.0.13", max = "9.0.62" },
      { min = "10.0.0", max = "10.0.20" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-29885",
    additional_source_url = "https://lists.apache.org/thread/2b4qmhbcyqvc7dyfpjyx54c03x65vhcv",
  },
  {
    rank = 878,
    cve = "CVE-2022-42252",
    title = "Apache Tomcat request smuggling via malformed content-length",
    range_summary = "8.5.0..<8.5.83, 9.0.0..<9.0.68, 10.0.0..<10.0.27, 10.1.0..<10.1.1",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.83", max_exclusive = true },
      { min = "9.0.0", max = "9.0.68", max_exclusive = true },
      { min = "10.0.0", max = "10.0.27", max_exclusive = true },
      { min = "10.1.0", max = "10.1.1", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2022-42252",
    additional_source_url = "https://lists.apache.org/thread/zzcxzvqfdqn515zfs3dxb7n8gty589sq",
  },
  {
    rank = 897,
    cve = "CVE-2021-24122",
    title = "Apache Tomcat information disclosure",
    range_summary = "7.0.0..7.0.106, 8.5.0..8.5.59, 9.0.0..9.0.39",
    require_platform = "windows",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.106" },
      { min = "8.5.0", max = "8.5.59" },
      { min = "9.0.0", max = "9.0.39" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-24122",
    additional_source_url = "https://lists.apache.org/thread.html/r1595889b083e05986f42b944dc43060d6b083022260b6ea64d2cec52%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 909,
    cve = "CVE-2021-25122",
    title = "Apache Tomcat h2c request mix-up",
    range_summary = "8.5.0..8.5.61, 9.0.0..9.0.41, 10.0.0",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.61" },
      { min = "9.0.0", max = "9.0.41" },
      { exact = "10.0.0" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-25122",
    additional_source_url = "https://lists.apache.org/thread.html/r7b95bc248603360501f18c8eb03bb6001ec0ee3296205b34b07105b7%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 920,
    cve = "CVE-2021-30639",
    title = "Apache Tomcat — DoS after non-blocking IO error",
    range_summary = "8.5.64, 9.0.44, 10.0.3, 10.0.4",
    has_unverified_prerequisites = true,
    ranges = {
      { exact = "8.5.64" },
      { exact = "9.0.44" },
      { exact = "10.0.3" },
      { exact = "10.0.4" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-30639",
    additional_source_url = "https://lists.apache.org/thread.html/rd84fae1f474597bdf358f5bdc0a5c453c507bd527b83e8be6b5ea3f4%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 928,
    cve = "CVE-2021-30640",
    title = "Apache Tomcat — Auth weakness in JNDIRealm",
    range_summary = "7.0.0..<7.0.109, 8.5.0..<8.5.66, 9.0.0..<9.0.46, 10.0.0..<10.0.6",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.0", max = "7.0.109", max_exclusive = true },
      { min = "8.5.0", max = "8.5.66", max_exclusive = true },
      { min = "9.0.0", max = "9.0.46", max_exclusive = true },
      { min = "10.0.0", max = "10.0.6", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-30640",
    additional_source_url = "https://lists.apache.org/thread.html/r59f9ef03929d32120f91f4ea7e6e79edd5688d75d0a9b65fd26d1fe8%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 938,
    cve = "CVE-2021-33037",
    title = "Apache Tomcat — Incorrect Transfer-Encoding handling with HTTP/1.0",
    range_summary = "8.5.0..8.5.66, >9.0.0..9.0.46, >10.0.0..10.0.6",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.66" },
      { min = "9.0.0", min_exclusive = true, max = "9.0.46" },
      { min = "10.0.0", min_exclusive = true, max = "10.0.6" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-33037",
    additional_source_url = "https://lists.apache.org/thread.html/r612a79269b0d5e5780c62dfd34286a8037232fec0bc6f1a7e60c9381%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 948,
    cve = "CVE-2021-41079",
    title = "Apache Tomcat DoS with unexpected TLS packet",
    range_summary = "8.5.0..<8.5.64, 9.0.0..<9.0.44, 10.0.0..10.0.2",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.64", max_exclusive = true },
      { min = "9.0.0", max = "9.0.44", max_exclusive = true },
      { min = "10.0.0", max = "10.0.2" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-41079",
    additional_source_url = "https://lists.apache.org/thread.html/rccdef0349fdf4fb73a4e4403095446d7fe6264e0a58e2df5c6799434%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 955,
    cve = "CVE-2021-42340",
    title = "Apache Tomcat — DoS via memory leak with WebSocket connections",
    range_summary = "8.5.60..<8.5.72, 9.0.40..<9.0.54, 10.0.1..<10.0.12",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.60", max = "8.5.72", max_exclusive = true },
      { min = "9.0.40", max = "9.0.54", max_exclusive = true },
      { min = "10.0.1", max = "10.0.12", max_exclusive = true },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2021-42340",
    additional_source_url = "https://lists.apache.org/thread.html/r83a35be60f06aca2065f188ee542b9099695d57ced2e70e0885f905c%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 967,
    cve = "CVE-2020-17527",
    title = "Apache Tomcat: Request header mix-up between HTTP/2 streams",
    range_summary = "8.5.0..8.5.59, 9.0.0..9.0.39",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "8.5.0", max = "8.5.59" },
      { min = "9.0.0", max = "9.0.39" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2020-17527",
    additional_source_url = "https://lists.apache.org/thread.html/rce5ac9a40173651d540babce59f6f3825f12c6d4e886ba00823b11e5%40%3Cannounce.tomcat.apache.org%3E",
  },
  {
    rank = 997,
    cve = "CVE-2019-17569",
    title = "Apache Tomcat — HTTP request smuggling in HTTP (CVE-2019-17569)",
    range_summary = "7.0.98..7.0.99, 8.5.48..8.5.50, 9.0.28..9.0.30",
    has_unverified_prerequisites = true,
    ranges = {
      { min = "7.0.98", max = "7.0.99" },
      { min = "8.5.48", max = "8.5.50" },
      { min = "9.0.28", max = "9.0.30" },
    },
    source_url = "https://nvd.nist.gov/vuln/detail/CVE-2019-17569",
    additional_source_url = "https://lists.apache.org/thread.html/r88def002c5c78534674ca67472e035099fbe088813d50062094a1390%40%3Cannounce.tomcat.apache.org%3E",
  },
}

local RULE_SPECS = {}
local RULE_META = {}
for i = 1, #TOMCAT_ADVISORIES do
  local entry = TOMCAT_ADVISORIES[i]
  local spec = {
    id = entry.cve,
    ranges = entry.ranges,
    has_unverified_prerequisites = entry.has_unverified_prerequisites,
  }
  if entry.require_platform ~= nil then
    spec.require_platform = entry.require_platform
  end
  RULE_SPECS[i] = spec
  RULE_META[entry.cve] = entry
end

local function build_references(meta)
  local refs = {}
  if type(meta.source_url) == "string" and meta.source_url ~= "" then
    refs[#refs + 1] = meta.source_url
  end
  if type(meta.additional_source_url) == "string" and meta.additional_source_url ~= "" and meta.additional_source_url ~= meta.source_url then
    refs[#refs + 1] = meta.additional_source_url
  end
  return refs
end

-- The scanner exposes the shared helper as the `release` global (the same
-- table `require("release")` returns) only when it is pinned.
local function load_release_helper()
  if type(release) ~= "table" or type(release.match_rules) ~= "function" then
    return nil
  end
  return release
end

-- Returns the review findings and a compact summary for
-- assessment.observations.release_review. Each finding keeps the upstream
-- review contract: id review-<cve>, metadata.evidence_class affected_release
-- and review = true, so Community records it as SIRIUS-REVIEW-<CVE>.
local function review_tomcat_releases(resp, release, req_path, plat)
  local summary = {
    product = "Apache Tomcat",
    platform = plat,
    backport_risk = false,
    total_rules = #RULE_SPECS,
    matched_count = 0,
  }
  local parsed = parse_tomcat_response(resp)
  if not parsed.ok then
    summary.outcome = "inconclusive"
    summary.reason = parsed.reason
    summary.backport_risk = parsed.backport_risk == true
    return {}, summary
  end
  summary.observed_release = parsed.version
  summary.source = parsed.source_kind

  local ok_match, batch, match_err = pcall(release.match_rules, parsed.version, RULE_SPECS, {
    scheme = "numeric",
    platform = plat,
    backport_risk = false,
  })
  if not ok_match or type(batch) ~= "table" or type(batch.results) ~= "table" or match_err ~= nil then
    summary.outcome = "inconclusive"
    summary.reason = "release_match_failed"
    return {}, summary
  end
  if type(batch.release) == "table" and type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "" then
    summary.outcome = "inconclusive"
    summary.reason = "prerelease_version"
    summary.observed_release = nil
    summary.source = nil
    return {}, summary
  end

  local canonical = parsed.version
  if type(batch.release) == "table" and type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
    canonical = batch.release.canonical
  end
  summary.observed_release = canonical

  local findings = {}
  local matched_count = 0
  for i = 1, #batch.results do
    local r = batch.results[i]
    if type(r) == "table"
      and r.in_range == true
      and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
      local meta = RULE_META[r.id]
      if meta then
        matched_count = matched_count + 1
        if #findings < 256 then
          local prereq_verified = not (meta.has_unverified_prerequisites == true or r.reason == "prerequisites_unverified")
          findings[#findings + 1] = {
            id = "review-" .. meta.cve:lower(),
            title = meta.title,
            severity = "info",
            evidence = string.format(
              "HTTP GET %s observed Apache Tomcat/%s via %s; release %s matches advisory affected range (%s; outcome=%s, reason=%s). Optional configuration prerequisites and exploitation remain unverified.",
              req_path,
              canonical,
              parsed.source_kind,
              canonical,
              meta.range_summary,
              tostring(r.outcome),
              tostring(r.reason)
            ),
            references = build_references(meta),
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = meta.cve,
              advisory_id = meta.cve,
              product = "Apache Tomcat",
              observed_release = canonical,
              match_outcome = r.outcome,
              match_reason = r.reason,
              release_in_range = true,
              prerequisites_verified = prereq_verified,
              exploitation_verified = false,
              backport_risk = false,
              source_kind = parsed.source_kind,
              catalog_rank = meta.rank,
            },
          }
        end
      end
    end
  end

  summary.matched_count = matched_count
  if #findings == 0 then
    summary.outcome = "not_matched"
    summary.reason = "no_affected_release_matched"
  else
    summary.outcome = "review"
    summary.reason = "affected_release_matched"
  end
  return findings, summary
end

-- Review findings produced during the current action. observe() fills it and
-- the descriptor wrapper below drains it after the core has built the output.
local pending_review_findings

local function observe(ctx)
  local review = ctx.args.review_affected_releases == true
  local release
  if review then
    -- Fail closed before any request when the engine lacks release matching.
    release = load_release_helper()
    if not release then
      return {
        identity = { confidence = "none" },
        assessment = {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = "Scribe release matching helper is unavailable; failing closed with zero findings.",
          observations = {
            lifecycle_state = "unknown",
            release_review = { outcome = "inconclusive", reason = "release_helper_unavailable" },
          },
        },
        reason = {
          code = "release_helper_unavailable",
          detail = "Affected-release review requires the engine release helper; no request was sent.",
        },
      }
    end
  end

  local path = ctx.args.path or "/"
  local resp = ctx.http_get_selected_origin(path)
  local rule, release_label = observed_release(resp)
  local branch, patch
  if release_label then branch, patch = release_label:match("^([0-9]+%.[0-9]+)%.(.+)$") end
  local schedule = rule and rule.branches[branch]
  local matched = schedule ~= nil and schedule.releases[patch] == true
  local findings = {}
  if matched then
    findings[1] = {
      id = rule.id,
      title = rule.product .. " release has reached upstream end of security support",
      severity = "medium",
      evidence = "The selected HTTP resource reported " .. rule.product .. " " .. release_label
        .. ". The project lists upstream security EOL as " .. schedule.date
        .. ". Commercial and distribution maintenance were not assessed.",
      metadata = {
        product = rule.product,
        release = release_label,
        branch = branch,
        source_kind = rule.source_kind,
        support_tier = "upstream",
        end_of_support_date = schedule.date,
        support_date_precision = #schedule.date == 7 and "month" or "day",
        lifecycle_verified_on = LIFECYCLE_VERIFIED_ON,
        deployment_support = "unknown",
        upstream_eol = true,
        response_status = resp.status,
        response_scheme = resp.origin_scheme,
      },
      references = { schedule.notice },
    }
  end
  local result = {
    identity = {
      service = resp.origin_scheme,
      product = matched and rule.product or nil,
      version = matched and release_label or nil,
      confidence = matched and "high" or "none",
    },
    assessment = {
      verdict = "unknown",
      outcome = matched and "matched" or "inconclusive",
      confidence = matched and "high" or "none",
      summary = matched and "Observed a public container release on an upstream EOL branch."
        or "Upstream EOL was not established from the selected resource.",
      observations = { lifecycle_state = matched and "upstream_eol" or "unknown" },
    },
    findings = findings,
  }
  if review then
    local review_findings, review_summary = review_tomcat_releases(resp, release, path, ctx.args.platform or "unknown")
    result.assessment.observations.release_review = review_summary
    pending_review_findings = review_findings
  end
  return result
end

local MODULE_SPEC = {
  id = "http-container-release",
  name = "HTTP Container Release",
  transport = "tcp",
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_read_bytes = 16384, max_path_bytes = 1024 },
  validate_args = function(args)
    local path = args.path
    if path ~= nil and (type(path) ~= "string" or #path > 1024 or path:sub(1, 1) ~= "/"
        or path:sub(1, 2) == "//" or path:find("[?#\\%s%c]")) then
      return false, "path must select one origin-form HTTP resource"
    end
    local review = args.review_affected_releases
    if review ~= nil and type(review) ~= "boolean" then
      return false, "review_affected_releases must be a boolean"
    end
    if review ~= true then
      if args.endpoint_ip ~= nil or args.endpoint_port ~= nil or args.platform ~= nil then
        return false, "endpoint_ip, endpoint_port and platform apply only with review_affected_releases"
      end
      return true
    end
    -- Affected-release review is pinned to one operator-selected endpoint.
    if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == "" or not valid_port(args.endpoint_port) then
      return false, "review_affected_releases requires endpoint_ip and endpoint_port"
    end
    if path ~= nil and not valid_review_path(path) then
      return false, "review path must be printable ASCII of at most 256 bytes"
    end
    if args.platform ~= nil and not REVIEW_PLATFORMS[args.platform] then
      return false, "platform must be windows, linux or unknown"
    end
    return true
  end,
  guard = function(target, args)
    if args.review_affected_releases == true
        and (target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port) then
      return false, "endpoint_not_selected",
        "Affected-release review runs only on the pinned endpoint_ip and endpoint_port."
    end
    return true
  end,
  observe = observe,
}

-- The core caps a result at 32 findings and redacts credential-like words in
-- titles; one Tomcat release can match up to 54 advisories with fixed catalog
-- titles. Review findings are therefore built only from the static catalog and
-- the validated release token and appended after the core has normalized the
-- lifecycle result. Without review_affected_releases nothing is appended.
local function with_release_review(descriptor)
  return {
    api_version = descriptor.api_version,
    rule = descriptor.rule,
    action = function(target, args)
      pending_review_findings = nil
      local output = descriptor.action(target, args)
      local review_findings = pending_review_findings
      pending_review_findings = nil
      if type(output) == "table" and review_findings and #review_findings > 0 then
        local findings = output.findings or {}
        for i = 1, #review_findings do
          findings[#findings + 1] = review_findings[i]
        end
        output.findings = findings
      end
      return output
    end,
  }
end

return with_release_review(ObservationCore.compose(MODULE_SPEC))
-- === END MODULE HOOK SPEC ===
