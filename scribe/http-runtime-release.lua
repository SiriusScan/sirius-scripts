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
local function assessment(outcome, summary, observations, findings)
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = (outcome == "matched" or outcome == "not_matched") and "medium" or "none",
      summary = summary,
      observations = observations,
    },
    findings = findings,
  }
end

-- Opt-in affected-release review (review_affected_releases = true). It reads the
-- same selected-origin response as the lifecycle check, so it sends no extra
-- request. Each finding is a zero-risk review record mapped by the scanner to
-- SIRIUS-REVIEW-<CVE>; extension, SAPI, platform and vendor backport state stay
-- unverified. Without the shared release helper the guard skips the endpoint
-- before any request is sent.
local PhpAffectedRelease = (function()
  -- The scanner exposes the shared helper as the `release` global (the same
  -- table `require("release")` returns) only when it is pinned.
  local function available()
    return type(release) == "table" and type(release.parse) == "function"
      and type(release.match_rules) == "function"
  end

  local function find_plain(s, needle)
    return s:find(needle, 1, true)
  end

  local function strip(s)
    if type(s) ~= "string" then return "" end
    return s:match("^%s*(.-)%s*$") or ""
  end

  local BACKPORT_SUBSTRINGS = {
    "ubuntu",
    "debian",
    "red hat",
    "redhat",
    "centos",
    "fedora",
    "alpine",
    "opensuse",
    "sles",
    "amazon linux",
    "oracle linux",
    "rocky",
    "almalinux",
    "mageia",
    "gentoo",
    "cloudlinux",
    "raspbian",
    "backport",
    "dfsg",
  }

  local BACKPORT_PATTERNS = {
    "[%+%-~%.]deb%d",
    "[%+%-~%.]el%d",
    "[%+%-~%.]fc%d",
    "[%+%-~%.]mga%d",
    "[%+%-~%.]lp%d",
    "[%+%-~%.]amzn%d",
    "[%s%(%+%-%.,;/]remi[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]rhel[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]suse[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]kali[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]el[6789][%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]el10[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]amzn%d*[%s%)%+%-%.,;/]",
  }

  local function has_backport_marker(lower_text)
    for _, sub in ipairs(BACKPORT_SUBSTRINGS) do
      if find_plain(lower_text, sub) then
        return true
      end
    end
    local padded = " " .. lower_text .. " "
    for _, pat in ipairs(BACKPORT_PATTERNS) do
      if padded:find(pat) then
        return true
      end
    end
    return false
  end

  local function parse_strict_triplet(ver_str)
    local a, b, c = ver_str:match("^(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    if (#a > 1 and a:sub(1, 1) == "0")
      or (#b > 1 and b:sub(1, 1) == "0")
      or (#c > 1 and c:sub(1, 1) == "0") then
      return nil
    end
    return a .. "." .. b .. "." .. c
  end

  local PHP_RULES = {
    {
      id = "CVE-2026-7262",
      ranges = {
        { min = "8.2.0", max = "8.2.31", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-14355",
      ranges = {
        { min = "8.2.0", max = "8.2.32", max_exclusive = true },
        { min = "8.3.0", max = "8.3.32", max_exclusive = true },
        { min = "8.4.0", max = "8.4.23", max_exclusive = true },
        { min = "8.5.0", max = "8.5.8", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-17543",
      ranges = {
        { min = "8.2.0", max = "8.2.33", max_exclusive = true },
        { min = "8.3.0", max = "8.3.33", max_exclusive = true },
        { min = "8.4.0", max = "8.4.24", max_exclusive = true },
        { min = "8.5.0", max = "8.5.9", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-17544",
      ranges = {
        { min = "8.4.0", max = "8.4.24", max_exclusive = true },
        { min = "8.5.0", max = "8.5.9", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-17545",
      require_platform = "windows",
      ranges = {
        { min = "8.2.0", max = "8.2.34", max_exclusive = true },
        { min = "8.3.0", max = "8.3.35", max_exclusive = true },
        { min = "8.4.0", max = "8.4.26", max_exclusive = true },
        { min = "8.5.0", max = "8.5.11", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-6104",
      ranges = {
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-6722",
      ranges = {
        { min = "8.2.0", max = "8.2.31", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-7258",
      require_platform = "netbsd",
      ranges = {
        { min = "8.2.0", max = "8.2.21", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-7261",
      ranges = {
        { min = "8.2.0", max = "8.2.31", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-7263",
      ranges = {
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-7568",
      ranges = {
        { min = "8.2.0", max = "8.2.31", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2022-31631",
      ranges = {
        { min = "8.0.0", max = "8.0.27", max_exclusive = true },
        { min = "8.1.0", max = "8.1.15", max_exclusive = true },
        { min = "8.2.0", max = "8.2.2", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-11235",
      ranges = {
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = false,
    },
    {
      id = "CVE-2025-1217",
      ranges = {
        { min = "8.1.0", max = "8.1.32", max_exclusive = true },
        { min = "8.2.0", max = "8.2.28", max_exclusive = true },
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1219",
      ranges = {
        { min = "8.1.0", max = "8.1.32", max_exclusive = true },
        { min = "8.2.0", max = "8.2.28", max_exclusive = true },
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1220",
      ranges = {
        { min = "8.1.0", max = "8.1.33", max_exclusive = true },
        { min = "8.2.0", max = "8.2.29", max_exclusive = true },
        { min = "8.3.0", max = "8.3.23", max_exclusive = true },
        { min = "8.4.0", max = "8.4.10", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-14177",
      ranges = {
        { min = "8.1.0", max = "8.1.34", max_exclusive = true },
        { min = "8.2.0", max = "8.2.30", max_exclusive = true },
        { min = "8.3.0", max = "8.3.29", max_exclusive = true },
        { min = "8.4.0", max = "8.4.16", max_exclusive = true },
        { exact = "8.5.0" },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-14178",
      ranges = {
        { min = "8.1.0", max = "8.1.34", max_exclusive = true },
        { min = "8.2.0", max = "8.2.30", max_exclusive = true },
        { min = "8.3.0", max = "8.3.29", max_exclusive = true },
        { min = "8.4.0", max = "8.4.16", max_exclusive = true },
        { min = "8.5.0", max = "8.5.1", max_exclusive = true },
      },
      has_unverified_prerequisites = false,
    },
    {
      id = "CVE-2025-14180",
      ranges = {
        { min = "8.1.0", max = "8.1.34", max_exclusive = true },
        { min = "8.2.0", max = "8.2.30", max_exclusive = true },
        { min = "8.3.0", max = "8.3.29", max_exclusive = true },
        { min = "8.4.0", max = "8.4.16", max_exclusive = true },
        { min = "8.5.0", max = "8.5.1", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1734",
      ranges = {
        { min = "8.1.0", max = "8.1.32", max_exclusive = true },
        { min = "8.2.0", max = "8.2.28", max_exclusive = true },
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1735",
      ranges = {
        { min = "8.1.0", max = "8.1.33", max_exclusive = true },
        { min = "8.2.0", max = "8.2.29", max_exclusive = true },
        { min = "8.3.0", max = "8.3.23", max_exclusive = true },
        { min = "8.4.0", max = "8.4.10", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1736",
      ranges = {
        { min = "8.1.0", max = "8.1.32", max_exclusive = true },
        { min = "8.2.0", max = "8.2.28", max_exclusive = true },
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1861",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-6491",
      ranges = {
        { min = "8.1.0", max = "8.1.33", max_exclusive = true },
        { min = "8.2.0", max = "8.2.29", max_exclusive = true },
        { min = "8.3.0", max = "8.3.23", max_exclusive = true },
        { min = "8.4.0", max = "8.4.10", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-11233",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-11234",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-11236",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-1874",
      ranges = {
        { min = "8.1.0", max = "8.1.28", max_exclusive = true },
        { min = "8.2.0", max = "8.2.18", max_exclusive = true },
        { min = "8.3.0", max = "8.3.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-2757",
      ranges = {
        { min = "8.3.0", max = "8.3.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-4577",
      ranges = {
        { min = "8.1.0", max = "8.1.29", max_exclusive = true },
        { min = "8.2.0", max = "8.2.20", max_exclusive = true },
        { min = "8.3.0", max = "8.3.8", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-5458",
      ranges = {
        { min = "7.3.27", max = "7.3.33" },
        { min = "7.4.15", max = "7.4.33" },
        { min = "8.0.2", max = "8.0.30" },
        { min = "8.1.0", max = "8.1.29", max_exclusive = true },
        { min = "8.2.0", max = "8.2.20", max_exclusive = true },
        { min = "8.3.0", max = "8.3.8", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-8927",
      ranges = {
        { min = "8.1.0", max = "8.1.30", max_exclusive = true },
        { min = "8.2.0", max = "8.2.24", max_exclusive = true },
        { min = "8.3.0", max = "8.3.12", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-8932",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2023-0662",
      ranges = {
        { min = "8.0.0", max = "8.0.28", max_exclusive = true },
        { min = "8.1.0", max = "8.1.16", max_exclusive = true },
        { min = "8.2.0", max = "8.2.3", max_exclusive = true },
      },
      has_unverified_prerequisites = false,
    },
    {
      id = "CVE-2023-3823",
      ranges = {
        { min = "8.0.0", max = "8.0.30", max_exclusive = true },
        { min = "8.1.0", max = "8.1.22", max_exclusive = true },
        { min = "8.2.0", max = "8.2.9", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2023-3824",
      ranges = {
        { min = "8.0.0", max = "8.0.30", max_exclusive = true },
        { min = "8.1.0", max = "8.1.22", max_exclusive = true },
        { min = "8.2.0", max = "8.2.9", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2021-21708",
      ranges = {
        { min = "7.4.0", max = "7.4.28", max_exclusive = true },
        { min = "8.0.0", max = "8.0.16", max_exclusive = true },
        { min = "8.1.0", max = "8.1.3", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2022-31625",
      ranges = {
        { min = "7.4.0", max = "7.4.30", max_exclusive = true },
        { min = "8.0.0", max = "8.0.20", max_exclusive = true },
        { min = "8.1.0", max = "8.1.7", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
  }

  local RULE_META = {
    ["CVE-2026-7262"] = {
      title = "PHP SOAP apache:Map decoder NULL pointer dereference (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7262",
        "https://github.com/php/php-src/security/advisories/GHSA-hmxp-6pc4-f3vv",
      },
    },
    ["CVE-2026-14355"] = {
      title = "PHP ext/openssl AES-WRAP-PAD memory corruption (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-14355",
        "https://github.com/php/php-src/security/advisories/GHSA-7jrw-539f-x6vr",
      },
    },
    ["CVE-2026-17543"] = {
      title = "PHP ext-pgsql SQL injection via backslash breakout (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-17543",
        "https://github.com/php/php-src/security/advisories/GHSA-7qpv-r5mr-78m4",
      },
    },
    ["CVE-2026-17544"] = {
      title = "PHP bccomp() out-of-bounds write (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-17544",
        "https://github.com/php/php-src/security/advisories/GHSA-x692-q9x7-8c3f",
      },
    },
    ["CVE-2026-17545"] = {
      title = "PHP on Windows reserved device names DoS (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-17545",
        "https://github.com/php/php-src/security/advisories/GHSA-9f67-6fw4-hpfp",
      },
    },
    ["CVE-2026-6104"] = {
      title = "PHP mb_convert_encoding() global buffer over-read (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-6104",
        "https://github.com/php/php-src/security/advisories/GHSA-74r9-qxhc-fx53",
      },
    },
    ["CVE-2026-6722"] = {
      title = "PHP SOAP Apache map use-after-free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-6722",
        "https://github.com/php/php-src/security/advisories/GHSA-85c2-q967-79q5",
      },
    },
    ["CVE-2026-7258"] = {
      title = "PHP urldecode() out-of-bounds read on NetBSD (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7258",
        "https://github.com/php/php-src/security/advisories/GHSA-m8rr-4c36-8gq4",
      },
    },
    ["CVE-2026-7261"] = {
      title = "PHP SoapServer session-persisted object use-after-free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7261",
        "https://github.com/php/php-src/security/advisories/GHSA-m33r-qmcv-p97q",
      },
    },
    ["CVE-2026-7263"] = {
      title = "PHP DOMNode::C14N() DoS (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7263",
        "https://github.com/php/php-src/security/advisories/GHSA-4jhr-8w89-j733",
      },
    },
    ["CVE-2026-7568"] = {
      title = "PHP metaphone() signed integer overflow (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7568",
        "https://github.com/php/php-src/security/advisories/GHSA-96wq-48vp-hh57",
      },
    },
    ["CVE-2022-31631"] = {
      title = "PHP PDO::quote() unquoted string return (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2022-31631",
        "https://bugs.php.net/bug.php?id=81740",
      },
    },
    ["CVE-2024-11235"] = {
      title = "PHP php_request_shutdown reference counting use-after-free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-11235",
        "https://github.com/php/php-src/security/advisories/GHSA-rwp7-7vc6-8477",
      },
    },
    ["CVE-2025-1217"] = {
      title = "PHP HTTP stream wrapper folded header parser issue (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1217",
        "https://github.com/php/php-src/security/advisories/GHSA-v8xr-gpvj-cx9g",
      },
    },
    ["CVE-2025-1219"] = {
      title = "PHP libxml streams redirect content-type confusion (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1219",
        "https://github.com/php/php-src/security/advisories/GHSA-p3x9-6h7p-cgfc",
      },
    },
    ["CVE-2025-1220"] = {
      title = "PHP null byte termination in hostnames (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1220",
        "https://github.com/php/php-src/security/advisories/GHSA-3cr5-j632-f35r",
      },
    },
    ["CVE-2025-14177"] = {
      title = "PHP getimagesize memory information leak (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-14177",
        "https://www.cve.org/CVERecord?id=CVE-2025-14177",
      },
    },
    ["CVE-2025-14178"] = {
      title = "PHP array_merge() heap buffer overflow (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-14178",
        "https://github.com/php/php-src/security/advisories/GHSA-h96m-rvf9-jgm2",
      },
    },
    ["CVE-2025-14180"] = {
      title = "PHP PDO quoting NULL pointer dereference (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-14180",
        "https://github.com/php/php-src/security/advisories/GHSA-8xr5-qppj-gvwj",
      },
    },
    ["CVE-2025-1734"] = {
      title = "PHP HTTP stream wrapper invalid header name acceptance (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1734",
        "https://github.com/php/php-src/security/advisories/GHSA-pcmh-g36c-qc44",
      },
    },
    ["CVE-2025-1735"] = {
      title = "PHP pgsql extension missing escape error check (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1735",
        "https://github.com/php/php-src/security/advisories/GHSA-hrwm-9436-5mv3",
      },
    },
    ["CVE-2025-1736"] = {
      -- "basic-auth": the shared output redaction rewrites "basic <token>".
      title = "PHP HTTP stream wrapper basic-auth header check issue (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1736",
        "https://github.com/php/php-src/security/advisories/GHSA-hgf5-96fm-v528",
      },
    },
    ["CVE-2025-1861"] = {
      title = "PHP HTTP stream wrapper redirect location truncation (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1861",
        "https://github.com/php/php-src/security/advisories/GHSA-52jp-hrpf-2jff",
      },
    },
    ["CVE-2025-6491"] = {
      title = "PHP SOAP extension XML namespace prefix NULL pointer dereference (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-6491",
        "https://github.com/php/php-src/security/advisories/GHSA-453j-q27h-5p8x",
      },
    },
    ["CVE-2024-11233"] = {
      title = "PHP convert.quoted-printable-decode filter overread (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-11233",
        "https://github.com/php/php-src/security/advisories/GHSA-r977-prxv-hc43",
      },
    },
    ["CVE-2024-11234"] = {
      title = "PHP stream context proxy URI CRLF injection (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-11234",
        "https://www.cve.org/CVERecord?id=CVE-2024-11234",
      },
    },
    ["CVE-2024-11236"] = {
      title = "PHP firebird and dblib quoter integer overflow (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-11236",
        "https://www.cve.org/CVERecord?id=CVE-2024-11236",
      },
    },
    ["CVE-2024-1874"] = {
      title = "PHP proc_open() command injection via array parameter (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-1874",
        "https://github.com/php/php-src/security/advisories/GHSA-pc52-254m-w9w7",
      },
    },
    ["CVE-2024-2757"] = {
      title = "PHP mb_encode_mimeheader infinite loop DoS (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-2757",
        "https://github.com/php/php-src/security/advisories/GHSA-fjp9-9hwx-59fq",
      },
    },
    ["CVE-2024-4577"] = {
      title = "PHP-CGI argument injection (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
        "https://www.cve.org/CVERecord?id=CVE-2024-4577",
      },
    },
    ["CVE-2024-5458"] = {
      title = "PHP filter_var FILTER_VALIDATE_URL bypass (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-5458",
        "https://github.com/php/php-src/security/advisories/GHSA-w8qr-v226-r27w",
      },
    },
    ["CVE-2024-8927"] = {
      title = "PHP-CGI cgi.force_redirect bypass (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-8927",
        "https://github.com/php/php-src/security/advisories/GHSA-94p6-54jq-9mwp",
      },
    },
    ["CVE-2024-8932"] = {
      title = "PHP ldap_escape out-of-bounds access (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-8932",
        "https://github.com/php/php-src/security/advisories/GHSA-g665-fm4p-vhff",
      },
    },
    ["CVE-2023-0662"] = {
      title = "PHP multipart request body parsing DoS (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2023-0662",
        "https://www.cve.org/CVERecord?id=CVE-2023-0662",
      },
    },
    ["CVE-2023-3823"] = {
      title = "PHP XML external entity loading issue (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2023-3823",
        "https://www.cve.org/CVERecord?id=CVE-2023-3823",
      },
    },
    ["CVE-2023-3824"] = {
      title = "PHP phar_dir_read() buffer overflow and overread (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2023-3824",
        "https://www.cve.org/CVERecord?id=CVE-2023-3824",
      },
    },
    ["CVE-2021-21708"] = {
      title = "PHP php_filter_float() use-after-free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-21708",
        "https://bugs.php.net/bug.php?id=81708",
      },
    },
    ["CVE-2022-31625"] = {
      title = "PHP php_pgsql_free_params() invalid free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2022-31625",
        "https://bugs.php.net/bug.php?id=81720",
      },
    },
  }


  -- Platform hints come only from the same response's Server and X-Powered-By
  -- fields; conflicting or absent hints leave the platform unknown.
  local function detect_platform(headers)
    local saw_windows = false
    local saw_netbsd = false
    local saw_other = false
    for _, hname in ipairs({ "server", "x-powered-by" }) do
      for _, raw in ipairs(headers[hname]) do
        local lower = raw:lower()
        if find_plain(lower, "microsoft-iis")
          or find_plain(lower, "win32")
          or find_plain(lower, "win64")
          or find_plain(lower, "(windows)") then
          saw_windows = true
        elseif find_plain(lower, "netbsd") then
          saw_netbsd = true
        elseif find_plain(lower, "(unix)")
          or find_plain(lower, "(linux)")
          or find_plain(lower, "freebsd")
          or find_plain(lower, "openbsd")
          or find_plain(lower, "darwin") then
          saw_other = true
        end
      end
    end
    if saw_windows and not saw_netbsd and not saw_other then
      return "windows"
    end
    if saw_netbsd and not saw_windows and not saw_other then
      return "netbsd"
    end
    if saw_other and not saw_windows and not saw_netbsd then
      return "unix"
    end
    return nil
  end

  -- A release is attributed only from exact PHP/<major>.<minor>.<patch> tokens.
  -- Distribution or backport markers, prereleases, incomplete tokens and
  -- conflicting versions across both fields leave the review inconclusive.
  local function extract_php(headers)
    local observed_versions = {}
    local backport_candidate = nil
    local saw_backport = false
    local saw_prerelease = false
    local saw_incomplete = false
    local source_kind = nil

    local sources = {
      { name = "x-powered-by", kind = "http_x_powered_by" },
      { name = "server", kind = "http_server_header" },
    }

    for _, src in ipairs(sources) do
      for _, raw in ipairs(headers[src.name]) do
        local trimmed = strip(raw)
        if trimmed ~= "" then
          local lower = trimmed:lower()
          if has_backport_marker(lower) then
            saw_backport = true
          end
          for tok in trimmed:gmatch("[^%s,;]+") do
            local tlower = tok:lower()
            if tlower == "php" and src.name == "x-powered-by" then
              saw_incomplete = true
            elseif tlower:sub(1, 4) == "php/" then
              local ver_part = tok:sub(5)
              local ver_lower = ver_part:lower()
              if has_backport_marker(ver_lower) then
                saw_backport = true
              end
              local strict = parse_strict_triplet(ver_part)
              if strict then
                observed_versions[strict] = true
                if not source_kind then
                  source_kind = src.kind
                end
              else
                local prefix = ver_part:match("^(%d+%.%d+%.%d+)")
                if prefix then
                  local clean_prefix = parse_strict_triplet(prefix)
                  if clean_prefix then
                    backport_candidate = clean_prefix
                  end
                end
                if ver_lower:match("rc%d*$")
                  or ver_lower:match("alpha%d*$")
                  or ver_lower:match("beta%d*$")
                  or ver_lower:match("%-dev$") then
                  saw_prerelease = true
                elseif ver_part:match("[%+%-~]") then
                  saw_backport = true
                else
                  saw_incomplete = true
                end
              end
            end
          end
        end
      end
    end

    local distinct = {}
    for v in pairs(observed_versions) do
      distinct[#distinct + 1] = v
    end

    if saw_backport then
      return {
        version = (#distinct == 1) and distinct[1] or backport_candidate,
        source_kind = source_kind or "http_header",
        backport_risk = true,
        reason = "backport_risk",
      }
    end
    if saw_prerelease then
      return { reason = "prerelease_ambiguous", backport_risk = false }
    end
    if #distinct > 1 then
      return { reason = "ambiguous_php_release", backport_risk = false }
    end
    if #distinct == 1 then
      if saw_incomplete then
        return { reason = "ambiguous_php_release", backport_risk = false }
      end
      return {
        version = distinct[1],
        source_kind = source_kind,
        backport_risk = false,
        platform = detect_platform(headers),
      }
    end
    if saw_incomplete then
      return { reason = "incomplete_release", backport_risk = false }
    end
    return { reason = "php_release_not_observed", backport_risk = false }
  end

  local function inconclusive(reason, extra)
    local out = { outcome = "inconclusive", reason = reason, product = "php" }
    for k, v in pairs(extra or {}) do out[k] = v end
    return out, {}
  end

  local function evaluate(parsed_hdr)
    local ver_str = parsed_hdr.version
    local backport_risk = parsed_hdr.backport_risk == true

    local ok_p, parsed, parse_err = pcall(release.parse, ver_str, "numeric")
    if not ok_p or type(parsed) ~= "table" or (parse_err ~= nil and parse_err ~= "") then
      return inconclusive("release_parse_failed", { backport_risk = backport_risk })
    end
    if parsed.prerelease ~= nil and parsed.prerelease ~= "" then
      return inconclusive("prerelease_ambiguous", { backport_risk = backport_risk })
    end

    local canonical = ver_str
    if type(parsed.canonical) == "string" and parsed.canonical ~= "" then
      canonical = parsed.canonical
    end

    local opts = { scheme = "numeric", backport_risk = backport_risk }
    if type(parsed_hdr.platform) == "string" and parsed_hdr.platform ~= "" then
      opts.platform = parsed_hdr.platform
    end

    local ok_m, batch, match_err = pcall(release.match_rules, ver_str, PHP_RULES, opts)
    if not ok_m or type(batch) ~= "table" or (match_err ~= nil and match_err ~= "") then
      return inconclusive("release_match_failed", { observed_release = canonical, backport_risk = backport_risk })
    end

    if type(batch.release) == "table" then
      if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
        canonical = batch.release.canonical
      end
      if batch.release.prerelease ~= nil and batch.release.prerelease ~= "" then
        return inconclusive("prerelease_ambiguous", { observed_release = canonical, backport_risk = backport_risk })
      end
    end

    local rule_results = batch.results
    if type(rule_results) ~= "table" then
      return inconclusive("release_match_invalid_result", { observed_release = canonical, backport_risk = backport_risk })
    end

    if backport_risk or (type(batch.release) == "table" and batch.release.backport_risk == true) then
      return inconclusive("backport_risk", { observed_release = canonical, backport_risk = true })
    end

    local findings = {}
    local saw_unknown = false
    local unknown_reason = nil
    for _, r in ipairs(rule_results) do
      if type(r) == "table" then
        local cve = r.id
        if r.in_range == true and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
          local meta = RULE_META[cve]
          if meta then
            local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "unknown"
            local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or match_outcome
            findings[#findings + 1] = {
              id = "review-" .. string.lower(cve),
              title = meta.title,
              severity = "info",
              evidence = string.format(
                "HTTP response exposed PHP/%s within affected range for %s; extension, SAPI, platform, and vendor backport state remain unverified.",
                canonical,
                cve
              ),
              references = meta.references,
              metadata = {
                evidence_class = "affected_release",
                review = true,
                related_cve = cve,
                advisory_id = cve,
                product = "php",
                observed_release = canonical,
                match_outcome = match_outcome,
                match_reason = match_reason,
                exploitation_verified = false,
                backport_risk = false,
              },
            }
          end
        elseif r.outcome == "unknown" then
          saw_unknown = true
          if not unknown_reason and type(r.reason) == "string" and r.reason ~= "" then
            unknown_reason = r.reason
          end
        end
      end
    end

    local summary = {
      product = "php",
      observed_release = canonical,
      source_kind = parsed_hdr.source_kind,
      evaluated_rules = #PHP_RULES,
      matched_count = #findings,
      backport_risk = false,
    }
    if #findings > 0 then
      summary.outcome = "matched"
    elseif saw_unknown then
      summary.outcome = "inconclusive"
      summary.reason = unknown_reason or "unknown"
    else
      summary.outcome = "not_matched"
    end
    return summary, findings
  end

  -- Returns a bounded summary for assessment.observations and the review findings.
  local function review(resp)
    if not available() then
      return { outcome = "unavailable", reason = "release_helper_unavailable" }, {}
    end
    if resp.header_truncated("x-powered-by") or resp.header_truncated("server") then
      return inconclusive("header_truncated")
    end
    local headers = {
      ["x-powered-by"] = resp.header_values("x-powered-by"),
      server = resp.header_values("server"),
    }
    local parsed_hdr = extract_php(headers)
    if parsed_hdr.backport_risk then
      if parsed_hdr.version then
        return evaluate(parsed_hdr)
      end
      return inconclusive("backport_risk", { backport_risk = true })
    end
    if not parsed_hdr.version then
      return {
        outcome = (parsed_hdr.reason == "php_release_not_observed") and "not_matched" or "inconclusive",
        reason = parsed_hdr.reason or "incomplete_release",
        product = "php",
        backport_risk = false,
      }, {}
    end
    return evaluate(parsed_hdr)
  end

  return { available = available, review = review }
end)()

-- Adds the review to a lifecycle result without altering the lifecycle finding.
local function with_affected_release_review(result, resp)
  local summary, review_findings = PhpAffectedRelease.review(resp)
  local observations = {}
  if type(result.assessment.observations) == "table" then
    for k, v in pairs(result.assessment.observations) do observations[k] = v end
  end
  observations.affected_release_review = summary
  result.assessment.observations = observations
  if #review_findings > 0 then
    local merged = {}
    for _, finding in ipairs(result.findings or {}) do merged[#merged + 1] = finding end
    for _, finding in ipairs(review_findings) do merged[#merged + 1] = finding end
    result.findings = merged
  end
  return result
end


local function lifecycle_assessment(resp)
  local values = resp.header_values("x-powered-by")
  local version = #values == 1 and not resp.header_truncated("x-powered-by")
    and values[1]:match("^PHP/([0-9.]+)$")
  if not version or #version > 32 or not version:match("^%d+%.%d+%.%d+$") then
    return assessment("inconclusive", "The selected response lacked a single exact PHP version declaration.")
  end
  if type(release) ~= "table" or type(release.parse) ~= "function" then
    return assessment("unavailable", "The shared release parser is unavailable.")
  end
  local parsed = release.parse(version, "numeric")
  if not parsed or parsed.canonical ~= version or parsed.backport_risk
      or version:match("^0%d") or version:match("%.0%d") then
    return assessment("inconclusive", "The declared PHP version is ambiguous.")
  end

  local major, minor, patch = table.unpack(parsed.components)
  local branch = tostring(major) .. "." .. tostring(minor)
  local support = PHP_SUPPORT[branch]
  local publication = support and support.published:match("%s" .. tostring(patch) .. ":(%d+)")
  local evaluated_at = resp.observed_at
  local date = evaluated_at and evaluated_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%d[.%d]*Z$")
  if not publication or not date or date:gsub("-", "") < publication then
    return assessment("inconclusive", "The release publication or trusted response time could not be established.")
  end

  local obs = {
    evidence_class = "lifecycle",
    product = "PHP runtime",
    release = version,
    branch = branch,
    release_published_date = publication:gsub("^(%d%d%d%d)(%d%d)(%d%d)$", "%1-%2-%3"),
    source_kind = "php_version_declaration_header",
    release_scope = "declared_version",
    edition = "unknown",
    packaging = "unknown",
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
    return assessment("not_matched", "The declared PHP release is within its published upstream security support window at observation time.", obs)
  end
  if date == support.end_date or support.end_date >= CALENDAR_AS_OF then
    return assessment("inconclusive", "The upstream cutoff has no verified elapsed support day.", obs)
  end
  obs.upstream_eol = true
  local summary = "The response declares PHP " .. version .. ". The published upstream security support cutoff for this release has passed. Deployment support and patch status are unknown."
  return assessment("matched", summary, obs, {{
    id = "php-runtime-eol",
    title = "Declared PHP release is past its upstream security support cutoff",
    severity = "medium",
    evidence = summary,
    metadata = obs,
    references = { "https://www.php.net/eol.php", "https://www.php.net/supported-versions.php" },
  }})
end

local function observe(ctx)
  local resp = ctx.http_get_selected_origin(ctx.args.path)
  if not resp.ok then
    return assessment("unavailable", "The selected application resource yielded no HTTP response.")
  end
  if not resp.headers_complete or not resp.origin_scheme or resp.status < 200 or resp.status >= 300
      or resp.has_header("via") or resp.has_header("age") then
    return assessment("inconclusive", "A complete, direct successful response is required.")
  end

  if ctx.args.runtime_role == "nodejs-application" then
    return assessment("inconclusive", "The selected response cannot establish a Node.js runtime release.")
  end

  local result = lifecycle_assessment(resp)
  if ctx.args.review_affected_releases == true then
    return with_affected_release_review(result, resp)
  end
  return result
end

local MODULE_SPEC = {
  id = "http-runtime-release",
  name = "HTTP runtime release declarations and lifecycle",
  transport = "tcp",
  identity = { services = { "http", "https", "ssl/http" } },
  capabilities = { "http.get" },
  -- One request in every mode. The finding and output ceilings admit the largest
  -- affected-release review (30 records) beside one lifecycle finding.
  limits = {
    max_requests = 1, max_read_bytes = 1024, max_path_bytes = 1024,
    max_findings = 32, max_output_nodes = 512, max_output_bytes = 16384,
  },
  validate_args = function(args)
    local path = args.path
    if type(path) ~= "string" or #path > 1024 or path:sub(1, 1) ~= "/"
        or path:sub(1, 2) == "//" or path:find("[?#\\%s%c]") then
      return false, "path must select one origin-form HTTP resource"
    end
    if args.runtime_role ~= "php-application" and args.runtime_role ~= "nodejs-application" then
      return false, "runtime_role must select an application runtime role"
    end
    local review = args.review_affected_releases
    if review ~= nil and type(review) ~= "boolean" then
      return false, "review_affected_releases must be a boolean"
    end
    if review == true and args.runtime_role ~= "php-application" then
      return false, "review_affected_releases requires runtime_role php-application"
    end
    if (args.endpoint_ip == nil) ~= (args.endpoint_port == nil) then
      return false, "endpoint_ip and endpoint_port must be supplied together"
    end
    if args.endpoint_ip ~= nil and (type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
        or math.type(args.endpoint_port) ~= "integer" or args.endpoint_port < 1 or args.endpoint_port > 65535) then
      return false, "endpoint_ip and endpoint_port must name one TCP endpoint"
    end
    return true
  end,
  -- An optional endpoint binding skips every other endpoint, and a selected
  -- review fails closed on a scanner without the shared release helper. Both
  -- decisions are made before any request.
  guard = function(target, args)
    if args.endpoint_ip ~= nil and (target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port) then
      return false, "endpoint_not_selected", "The profile binds this module to another endpoint; no request was sent."
    end
    if args.review_affected_releases == true and not PhpAffectedRelease.available() then
      return false, "release_helper_unavailable",
        "Affected-release review requires the shared release helper; no request was sent."
    end
    return true
  end,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
