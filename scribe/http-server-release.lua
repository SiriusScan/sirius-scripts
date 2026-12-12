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
-- Read-only native Sirius observation spec for HTTP server release advisory
-- and upstream lifecycle evaluation across the Apache HTTP Server and
-- NGINX Open Source product families.
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Makes exactly ONE ordinary bounded HTTP HEAD (or GET by explicit policy)
-- request to the single selected service on EVERY assessment, derives live
-- identity and release exclusively from that response, and evaluates vendor-
-- sourced release rules locally via Scribe's shared pure Go `release` library
-- (failing closed to unknown when that runtime library is unavailable; no
-- duplicate Lua version matcher).
--
-- Apache HTTP Server slice:
--   - Affected-release advisory signals are emitted as distinct zero-risk
--     review findings (`review = true`, `evidence_class = "affected_release"`,
--     `related_cve = "CVE-..."`) that Community maps to `SIRIUS-REVIEW-CVE-*`
--     Needs-review records rather than canonical CVE rows.
--   - Upstream EOL branches emit `SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL`.
--
-- NGINX Open Source slice (catalog rank 160 — lifecycle; NGINX CVE review only via
-- the opt-in scope below):
--   - Evaluates live unqualified NGINX Open Source releases against the
--     first-party `nginx.org` mainline/stable/historical branch calendar using
--     the scanner-local UTC receipt clock (`res.observed_at`, never remote
--     HTTP `Date`) and Scribe's shared pure Go `release` matcher.
--   - Active mainline (`1.31.x`) and active stable (`1.30.x`) are supported
--     regardless of patch level; EOL is never inferred from a newer patch alone.
--   - Superseded historical branches emit `SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL`
--     only when the UTC observation date is strictly after the branch cutoff,
--     reporting declared release and precise upstream tier while leaving
--     deployment source, edition, build, patch state, and vendor entitlement
--     explicitly `unknown`.
--   - Missing/invalid clock, exact cutoff boundary day, NGINX Plus/commercial
--     markers, distro/build qualifiers, forks (`openresty`, `tengine`, `angie`,
--     `freenginx`), redacted/truncated versions, and unpublished patch numbers
--     yield `unknown` or `not_matched` with zero findings.
--
-- Opt-in NGINX Open Source / lighttpd affected-release review
-- (`affected_release_review = "all"`; default `"apache"` leaves all of the
-- above unchanged):
--   - Folded from the former standalone `nginx-lighttpd-release` module so one
--     module per product family reads the endpoint once. Reuses the SAME single
--     response; no additional request is made.
--   - 21 NGINX Open Source (`nginx-oss`) and 4 lighttpd (`numeric`) advisory
--     rules emit zero-risk `review-cve-*` findings (Community
--     `SIRIUS-REVIEW-CVE-*`) only for strict upstream `nginx/x.y.z` or
--     `lighttpd/x.y.z` banners; distro/backport tokens, non-OSS NGINX
--     derivatives, bare/two-component/prerelease releases, and conflicting
--     headers yield zero review findings.
--   - Without the pure Go `release` library the opt-in path fails closed
--     before any dial (zero requests, zero findings).
--
-- Never uses target.product, target.version, inventory, saved scan data, or
-- caller-supplied version args as evidence. Never claims exploitation or
-- verified runtime impact.

local DEFAULT_PATH = "/"
local MAX_PATH_BYTES = 256
local APACHE_SEC_24_URL = "https://httpd.apache.org/security/vulnerabilities_24.html"
local APACHE_RELEASE_URL = "https://httpd.apache.org/dev/release.html"
local APACHE_EOL_REF_URL = "https://endoflife.date/apache-http-server"
local NGINX_DOWNLOAD_URL = "https://nginx.org/en/download.html"
local NGINX_CHANGES_URL = "https://nginx.org/en/CHANGES"
local NGINX_VERSIONING_URL = "https://web.archive.org/web/20240404205903/https://www.nginx.com/blog/nginx-1-18-1-19-released/#NGINX-Versioning-Explained"

local ALLOWED_ARG_KEYS = {
  path = true,
  method = true,
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  affected_release_review = true,
  enabled = true,
  disabled = true,
  skip = true,
}

-- Upstream EOL branches verified against httpd.apache.org/dev/release.html
-- and endoflife.date/apache-http-server.
local APACHE_EOL_DATES = {
  ["2.2"] = "2017-07-11",
  ["2.0"] = "2013-07-10",
  ["1.3"] = "2010-02-03",
}

-- First-party NGINX Open Source 1.x upstream support calendar reconciled
-- directly against https://nginx.org/en/download.html, https://nginx.org/en/CHANGES,
-- and https://nginx.org/en/CHANGES-1.* (verified 2026-12-11).
--
-- Upstream policy:
--   - 1.<even>.x = Stable branch (supported until next stable branch 1.<even+2>.0
--     releases; conservative later date used where a final patch landed after,
--     e.g. 1.2.9 on 2013-05-13).
--   - 1.<odd>.x  = Mainline branch (supported until next mainline branch
--     1.<odd+2>.0 starts).
--   - Active branches as of 2026-12-11: 1.31 (active_mainline) and 1.30
--     (active_stable). Neither has a dated end_of_support_date; older patches
--     on active branches are NOT EOL.
--   - Pre-1.0 branches (0.x) and future/unlisted branches have no dated policy
--     in this snapshot and return unknown.
local NGINX_SUPPORT_CHECKED_THROUGH = "2026-12-11"
local NGINX_OSS_BRANCHES = {
  ["1.31"] = { tier = "active_mainline", max_patch = 11, end_of_support_date = nil, published = " 0:2026-05-13 1:2026-05-22 2:2026-06-17 3:2026-07-15 4:2026-08-19 5:2026-09-02 6:2026-09-15 7:2026-10-14 8:2026-10-21 9:2026-11-18 10:2026-11-23 11:2026-12-09 " },
  ["1.30"] = { tier = "active_stable", max_patch = 9, end_of_support_date = nil, published = " 0:2026-04-14 1:2026-05-13 2:2026-05-22 3:2026-06-17 4:2026-07-15 5:2026-09-15 6:2026-10-14 7:2026-11-18 8:2026-11-23 9:2026-12-09 " },
  ["1.29"] = { tier = "historical_mainline_eol", max_patch = 8, end_of_support_date = "2026-05-13", published = " 0:2025-06-24 1:2025-08-13 2:2025-10-07 3:2025-10-28 4:2025-12-09 5:2026-02-04 6:2026-03-10 7:2026-03-24 8:2026-04-07 " },
  ["1.28"] = { tier = "historical_stable_eol", max_patch = 3, end_of_support_date = "2026-04-14", published = " 0:2025-04-23 1:2025-12-23 2:2026-02-04 3:2026-03-24 " },
  ["1.27"] = { tier = "historical_mainline_eol", max_patch = 5, end_of_support_date = "2025-06-24", published = " 0:2024-05-29 1:2024-08-14 2:2024-10-02 3:2024-11-26 4:2025-02-05 5:2025-04-16 " },
  ["1.26"] = { tier = "historical_stable_eol", max_patch = 3, end_of_support_date = "2025-04-23", published = " 0:2024-04-23 1:2024-05-29 2:2024-08-14 3:2025-02-05 " },
  ["1.25"] = { tier = "historical_mainline_eol", max_patch = 5, end_of_support_date = "2024-05-29", published = " 0:2023-05-23 1:2023-06-13 2:2023-08-15 3:2023-10-24 4:2024-02-14 5:2024-04-16 " },
  ["1.24"] = { tier = "historical_stable_eol", max_patch = 0, end_of_support_date = "2024-04-23", published = " 0:2023-04-11 " },
  ["1.23"] = { tier = "historical_mainline_eol", max_patch = 4, end_of_support_date = "2023-05-23", published = " 0:2022-06-21 1:2022-07-19 2:2022-10-19 3:2022-12-13 4:2023-03-28 " },
  ["1.22"] = { tier = "historical_stable_eol", max_patch = 1, end_of_support_date = "2023-04-11", published = " 0:2022-05-24 1:2022-10-19 " },
  ["1.21"] = { tier = "historical_mainline_eol", max_patch = 6, end_of_support_date = "2022-06-21", published = " 0:2021-05-25 1:2021-07-06 2:2021-08-31 3:2021-09-07 4:2021-11-02 5:2021-12-28 6:2022-01-25 " },
  ["1.20"] = { tier = "historical_stable_eol", max_patch = 2, end_of_support_date = "2022-05-24", published = " 0:2021-04-20 1:2021-05-25 2:2021-11-16 " },
  ["1.19"] = { tier = "historical_mainline_eol", max_patch = 10, end_of_support_date = "2021-05-25", published = " 0:2020-05-26 1:2020-07-07 2:2020-08-11 3:2020-09-29 4:2020-10-27 5:2020-11-24 6:2020-12-15 7:2021-02-16 8:2021-03-09 9:2021-03-30 10:2021-04-13 " },
  ["1.18"] = { tier = "historical_stable_eol", max_patch = 0, end_of_support_date = "2021-04-20", published = " 0:2020-04-21 " },
  ["1.17"] = { tier = "historical_mainline_eol", max_patch = 10, end_of_support_date = "2020-05-26", published = " 0:2019-05-21 1:2019-06-25 2:2019-07-23 3:2019-08-13 4:2019-09-24 5:2019-10-22 6:2019-11-19 7:2019-12-24 8:2020-01-21 9:2020-03-03 10:2020-04-14 " },
  ["1.16"] = { tier = "historical_stable_eol", max_patch = 1, end_of_support_date = "2020-04-21", published = " 0:2019-04-23 1:2019-08-13 " },
  ["1.15"] = { tier = "historical_mainline_eol", max_patch = 12, end_of_support_date = "2019-05-21", published = " 0:2018-06-05 1:2018-07-03 2:2018-07-24 3:2018-08-28 4:2018-09-25 5:2018-10-02 6:2018-11-06 7:2018-11-27 8:2018-12-25 9:2019-02-26 10:2019-03-26 11:2019-04-09 12:2019-04-16 " },
  ["1.14"] = { tier = "historical_stable_eol", max_patch = 2, end_of_support_date = "2019-04-23", published = " 0:2018-04-17 1:2018-11-06 2:2018-12-04 " },
  ["1.13"] = { tier = "historical_mainline_eol", max_patch = 12, end_of_support_date = "2018-06-05", published = " 0:2017-04-25 1:2017-05-30 2:2017-06-27 3:2017-07-11 4:2017-08-08 5:2017-09-05 6:2017-10-10 7:2017-11-21 8:2017-12-26 9:2018-02-20 10:2018-03-20 11:2018-04-03 12:2018-04-10 " },
  ["1.12"] = { tier = "historical_stable_eol", max_patch = 2, end_of_support_date = "2018-04-17", published = " 0:2017-04-12 1:2017-07-11 2:2017-10-17 " },
  ["1.11"] = { tier = "historical_mainline_eol", max_patch = 13, end_of_support_date = "2017-04-25", published = " 0:2016-05-24 1:2016-05-31 2:2016-07-05 3:2016-07-26 4:2016-09-13 5:2016-10-11 6:2016-11-15 7:2016-12-13 8:2016-12-27 9:2017-01-24 10:2017-02-14 11:2017-03-21 12:2017-03-24 13:2017-04-04 " },
  ["1.10"] = { tier = "historical_stable_eol", max_patch = 3, end_of_support_date = "2017-04-12", published = " 0:2016-04-26 1:2016-05-31 2:2016-10-18 3:2017-01-31 " },
  ["1.9"] = { tier = "historical_mainline_eol", max_patch = 15, end_of_support_date = "2016-05-24", published = " 0:2015-04-28 1:2015-05-26 2:2015-06-16 3:2015-07-14 4:2015-08-18 5:2015-09-22 6:2015-10-27 7:2015-11-17 8:2015-12-08 9:2015-12-09 10:2016-01-26 11:2016-02-09 12:2016-02-24 13:2016-03-29 14:2016-04-05 15:2016-04-19 " },
  ["1.8"] = { tier = "historical_stable_eol", max_patch = 1, end_of_support_date = "2016-04-26", published = " 0:2015-04-21 1:2016-01-26 " },
  ["1.7"] = { tier = "historical_mainline_eol", max_patch = 12, end_of_support_date = "2015-04-28", published = " 0:2014-04-24 1:2014-05-27 2:2014-06-17 3:2014-07-08 4:2014-08-05 5:2014-09-16 6:2014-09-30 7:2014-10-28 8:2014-12-02 9:2014-12-23 10:2015-02-10 11:2015-03-24 12:2015-04-07 " },
  ["1.6"] = { tier = "historical_stable_eol", max_patch = 3, end_of_support_date = "2015-04-21", published = " 0:2014-04-24 1:2014-08-05 2:2014-09-16 3:2015-04-07 " },
  ["1.5"] = { tier = "historical_mainline_eol", max_patch = 13, end_of_support_date = "2014-04-24", published = " 0:2013-05-07 1:2013-06-04 2:2013-07-02 3:2013-07-30 4:2013-08-27 5:2013-09-17 6:2013-10-01 7:2013-11-19 8:2013-12-17 9:2014-01-22 10:2014-02-04 11:2014-03-04 12:2014-03-18 13:2014-04-08 " },
  ["1.4"] = { tier = "historical_stable_eol", max_patch = 7, end_of_support_date = "2014-04-24", published = " 0:2013-04-24 1:2013-05-07 2:2013-07-17 3:2013-10-08 4:2013-11-19 5:2014-02-11 6:2014-03-04 7:2014-03-18 " },
  ["1.3"] = { tier = "historical_mainline_eol", max_patch = 16, end_of_support_date = "2013-05-07", published = " 0:2012-05-15 1:2012-06-05 2:2012-06-26 3:2012-07-10 4:2012-07-31 5:2012-08-21 6:2012-09-12 7:2012-10-02 8:2012-10-30 9:2012-11-27 10:2012-12-25 11:2013-01-10 12:2013-02-05 13:2013-02-19 14:2013-03-05 15:2013-03-26 16:2013-04-16 " },
  ["1.2"] = { tier = "historical_stable_eol", max_patch = 9, end_of_support_date = "2013-05-13", published = " 0:2012-04-23 1:2012-06-05 2:2012-07-03 3:2012-08-07 4:2012-09-25 5:2012-11-13 6:2012-12-11 7:2013-02-12 8:2013-04-02 9:2013-05-13 " },
  ["1.1"] = { tier = "historical_mainline_eol", max_patch = 19, end_of_support_date = "2012-05-15", published = " 0:2011-08-01 1:2011-08-22 2:2011-09-05 3:2011-09-14 4:2011-09-20 5:2011-10-05 6:2011-10-17 7:2011-10-31 8:2011-11-14 9:2011-11-28 10:2011-11-30 11:2011-12-12 12:2011-12-26 13:2012-01-16 14:2012-01-30 15:2012-02-15 16:2012-02-29 17:2012-03-15 18:2012-03-28 19:2012-04-12 " },
  ["1.0"] = { tier = "historical_stable_eol", max_patch = 15, end_of_support_date = "2012-04-23", published = " 0:2011-04-12 1:2011-05-03 2:2011-05-10 3:2011-05-25 4:2011-06-01 5:2011-07-19 6:2011-08-29 7:2011-09-30 8:2011-10-01 9:2011-11-01 10:2011-11-15 11:2011-12-15 12:2012-02-06 13:2012-03-05 14:2012-03-15 15:2012-04-12 " },
}

-- Deterministic ordered list of historical NGINX Open Source EOL rules for
-- Scribe's shared pure Go `release.match_rules` (scheme = "nginx-oss").
local NGINX_EOL_MATCH_RULES = {}
local NGINX_EOL_BRANCH_ORDER = {
  "1.29", "1.28", "1.27", "1.26", "1.25", "1.24", "1.23", "1.22",
  "1.21", "1.20", "1.19", "1.18", "1.17", "1.16", "1.15", "1.14",
  "1.13", "1.12", "1.11", "1.10", "1.9", "1.8", "1.7", "1.6",
  "1.5", "1.4", "1.3", "1.2", "1.1", "1.0",
}
for i = 1, #NGINX_EOL_BRANCH_ORDER do
  local br = NGINX_EOL_BRANCH_ORDER[i]
  local info = NGINX_OSS_BRANCHES[br]
  NGINX_EOL_MATCH_RULES[i] = {
    id = "nginx-eol-" .. br,
    branch = br,
    ranges = { { min = br .. ".0", max = br .. "." .. tostring(info.max_patch) } },
    end_of_support_date = info.end_of_support_date,
  }
end

-- Vendor-verified Apache HTTP Server release rules (from conditions.csv rows
-- reconciled against https://httpd.apache.org/security/vulnerabilities_24.html
-- and https://httpd.apache.org/dev/release.html).
--
-- Rules with has_unverified_prerequisites = true require optional modules or
-- directives that cannot be verified from one ordinary HTTP HEAD/GET; they are
-- evaluated locally for truthful unknown/inconclusive accounting and NEVER emit
-- affirmative CVE findings.
local APACHE_RULES = {
  -- Lifecycle rule (conditions.csv rank 159)
  {
    id = "apache-http-server-eol",
    kind = "lifecycle",
    catalog_condition_id = "SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL",
    title = "Apache HTTP Server release has reached upstream end of security support",
    severity = "medium",
    vendor_severity = "eol",
    ranges = {
      { min = "2.2.0", max = "2.3.0", max_exclusive = true },
      { min = "2.0.0", max = "2.1.0", max_exclusive = true },
      { min = "1.3.0", max = "1.4.0", max_exclusive = true },
    },
    range_label = "2.2.x | 2.0.x | 1.3.x",
    fixed_in = "2.4.x",
    impact_note = "upstream_lifecycle_only_downstream_support_unverified",
    cisa_kev = false,
  },
  -- Core Apache HTTP Server 2.4.x affected-release rules (affirmative-capable
  -- when exact upstream 2.4.x release is observed with no vendor backport)
  {
    id = "CVE-2021-41773",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server 2.4.49 affected release (CVE-2021-41773 path normalization)",
    severity = "critical",
    vendor_severity = "critical",
    ranges = { { exact = "2.4.49" } },
    range_label = "== 2.4.49",
    fixed_in = "2.4.50",
    impact_note = "alias_directory_and_cgi_config_unverified",
    cisa_kev = true,
  },
  {
    id = "CVE-2021-42013",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server 2.4.49-2.4.50 affected release (CVE-2021-42013 path normalization)",
    severity = "critical",
    vendor_severity = "critical",
    ranges = { { exact = "2.4.49" }, { exact = "2.4.50" } },
    range_label = "2.4.49 | 2.4.50",
    fixed_in = "2.4.51",
    impact_note = "alias_directory_and_cgi_config_unverified",
    cisa_kev = true,
  },
  {
    id = "CVE-2022-22720",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.52 affected release (CVE-2022-22720 HTTP request smuggling)",
    severity = "high",
    vendor_severity = "important",
    ranges = { { min = "2.4.0", max = "2.4.53", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.53",
    fixed_in = "2.4.53",
    impact_note = "core_connection_handling_exploitation_unverified",
    cisa_kev = false,
  },
  {
    id = "CVE-2023-38709",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.58 affected release (CVE-2023-38709 HTTP response splitting)",
    severity = "medium",
    vendor_severity = "moderate",
    ranges = { { min = "2.4.0", max = "2.4.59", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.59",
    fixed_in = "2.4.59",
    impact_note = "backend_content_type_control_unverified",
    cisa_kev = false,
  },
  {
    id = "CVE-2024-38476",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.59 affected release (CVE-2024-38476 internal redirect handler)",
    severity = "high",
    vendor_severity = "important",
    ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.60",
    fixed_in = "2.4.60",
    impact_note = "backend_application_header_output_unverified",
    cisa_kev = false,
  },
  {
    id = "CVE-2024-40725",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server 2.4.60-2.4.61 affected release (CVE-2024-40725 AddType handler disclosure)",
    severity = "high",
    vendor_severity = "important",
    ranges = { { min = "2.4.60", max = "2.4.61" } },
    range_label = "2.4.60 | 2.4.61",
    fixed_in = "2.4.62",
    impact_note = "legacy_addtype_handler_config_unverified",
    cisa_kev = false,
  },
  {
    id = "CVE-2024-42516",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.63 affected release (CVE-2024-42516 HTTP response splitting)",
    severity = "medium",
    vendor_severity = "moderate",
    ranges = { { min = "2.4.0", max = "2.4.64", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.64",
    fixed_in = "2.4.64",
    impact_note = "backend_content_type_control_unverified",
    cisa_kev = false,
  },
  -- Windows-OS-token-gated core rule (requires live Windows OS token in Server)
  {
    id = "CVE-2026-59685",
    kind = "cve",
    branch = "2.4",
    title = "Apache HTTP Server <= 2.4.68 on Windows affected release (CVE-2026-59685 ap_directory_walk)",
    severity = "medium",
    vendor_severity = "moderate",
    ranges = { { min = "2.4.0", max = "2.4.69", max_exclusive = true } },
    range_label = ">= 2.4.0 and < 2.4.69 (Windows)",
    fixed_in = "2.4.69",
    require_platform = "windows",
    impact_note = "windows_8_3_path_expansion_unverified",
    cisa_kev = false,
  },
  -- Prerequisite-gated rules reconciled with vendor advisories: evaluated
  -- locally as unknown_prerequisites (NEVER emit affirmative CVE findings).
  {
    id = "CVE-2024-38475",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_rewrite_server_context",
  },
  {
    id = "CVE-2026-119618",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.55", max = "2.4.71", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_http2",
  },
  {
    id = "CVE-2024-38477",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_proxy",
  },
  {
    id = "CVE-2023-25690",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.56", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_rewrite_and_mod_proxy",
  },
  {
    id = "CVE-2025-23048",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.35", max = "2.4.64", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_ssl_multi_vhost_mtls",
  },
  {
    id = "CVE-2025-53020",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.17", max = "2.4.64", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_http2",
  },
  {
    id = "CVE-2026-42356",
    kind = "cve",
    branch = "2.4",
    -- Reconciled against vendor advisory: 2.4.60 through 2.4.68 (not >= 2.4.0).
    ranges = { { min = "2.4.60", max = "2.4.69", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_cgi_directory_internal_redirect",
  },
  {
    id = "CVE-2026-56449",
    kind = "cve",
    branch = "2.4",
    -- Reconciled against vendor advisory: affects 2.4.68 only.
    ranges = { { exact = "2.4.68" } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_proxy_html",
  },
  {
    id = "CVE-2026-57941",
    kind = "cve",
    branch = "2.4",
    -- Reconciled against vendor advisory: 2.4.17 through 2.4.68.
    ranges = { { min = "2.4.17", max = "2.4.69", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_http2",
  },
  {
    id = "CVE-2026-47360",
    kind = "cve",
    branch = "2.4",
    -- Reconciled against vendor advisory: 2.4.0 through 2.4.68.
    ranges = { { min = "2.4.0", max = "2.4.69", max_exclusive = true } },
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_mod_session_cookie",
  },
  {
    id = "CVE-2024-38472",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } },
    require_platform = "windows",
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_windows_unc_rewrite_config",
  },
  {
    id = "CVE-2024-40898",
    kind = "cve",
    branch = "2.4",
    ranges = { { min = "2.4.0", max = "2.4.62", max_exclusive = true } },
    require_platform = "windows",
    has_unverified_prerequisites = true,
    prerequisite_reason = "requires_windows_mod_rewrite_vhost_context",
  },
}

local APACHE_RULE_BY_ID = {}
local ENGINE_MATCH_RULES = {}
for i = 1, #APACHE_RULES do
  local r = APACHE_RULES[i]
  APACHE_RULE_BY_ID[r.id] = r
  local spec = {
    id = r.id,
    ranges = r.ranges,
  }
  if r.branch then
    spec.branch = r.branch
  end
  if r.require_platform then
    spec.require_platform = r.require_platform
  end
  if r.has_unverified_prerequisites then
    spec.has_unverified_prerequisites = true
  end
  ENGINE_MATCH_RULES[i] = spec
end

local UPSTREAM_OS_TOKENS = {
  unix = "unix",
  win64 = "windows",
  win32 = "windows",
}

local KNOWN_DOWNSTREAM_LABELS = {
  { pattern = "ubuntu", label = "Ubuntu" },
  { pattern = "debian", label = "Debian" },
  { pattern = "red%s*hat", label = "Red Hat" },
  { pattern = "rhel", label = "RHEL" },
  { pattern = "centos", label = "CentOS" },
  { pattern = "almalinux", label = "AlmaLinux" },
  { pattern = "alma", label = "AlmaLinux" },
  { pattern = "rocky", label = "Rocky Linux" },
  { pattern = "fedora", label = "Fedora" },
  { pattern = "opensuse", label = "openSUSE" },
  { pattern = "sles", label = "SLES" },
  { pattern = "suse", label = "SUSE" },
  { pattern = "amazon", label = "Amazon Linux" },
  { pattern = "amzn", label = "Amazon Linux" },
  { pattern = "oracle", label = "Oracle Linux" },
  { pattern = "alpine", label = "Alpine" },
  { pattern = "freebsd", label = "FreeBSD" },
  { pattern = "openbsd", label = "OpenBSD" },
  { pattern = "netbsd", label = "NetBSD" },
  { pattern = "gentoo", label = "Gentoo" },
  { pattern = "arch", label = "Arch Linux" },
  { pattern = "raspbian", label = "Raspbian" },
  { pattern = "cloudlinux", label = "CloudLinux" },
  { pattern = "cpanel", label = "cPanel" },
  { pattern = "plesk", label = "Plesk" },
  { pattern = "bitnami", label = "Bitnami" },
  { pattern = "pkgsrc", label = "pkgsrc" },
  { pattern = "slackware", label = "Slackware" },
  { pattern = "mageia", label = "Mageia" },
  { pattern = "kali", label = "Kali" },
  { pattern = "euleros", label = "EulerOS" },
  { pattern = "photon", label = "Photon OS" },
}

local DOWNSTREAM_TOKEN_PATTERNS = {
  "%-deb%d",
  "%+deb%d",
  "~deb%d",
  "%.el%d",
  "%-el%d",
  "ubuntu",
  "debian",
  "redhat",
  "rhel",
  "centos",
  "fedora",
  "almalinux",
  "rocky",
  "suse",
  "sles",
  "amzn",
  "alpine",
  "cpanel",
  "plesk",
  "bitnami",
  "backport",
  "patched",
  "custom",
  "ibm_http_server",
  "oracle%-http%-server",
}

local CONFLICTING_SERVER_TOKENS_APACHE = {
  "nginx",
  "microsoft%-iis",
  "envoy",
  "haproxy",
  "varnish",
  "caddy",
  "openresty",
  "tengine",
  "angie",
  "freenginx",
  "litespeed",
  "traefik",
  "cloudflare",
  "akamai",
  "tomcat",
  "coyote",
  "trafficserver",
  "traffic%s+server",
  "ibm_http_server",
  "oracle%-http%-server",
  "kong",
  "apisix",
}

local CONFLICTING_SERVER_TOKENS_NGINX = {
  "apache",
  "microsoft%-iis",
  "envoy",
  "haproxy",
  "varnish",
  "caddy",
  "openresty",
  "tengine",
  "angie",
  "freenginx",
  "litespeed",
  "traefik",
  "cloudflare",
  "akamai",
  "tomcat",
  "coyote",
  "trafficserver",
  "traffic%s+server",
  "ibm_http_server",
  "oracle%-http%-server",
  "kong",
  "apisix",
}

local NGINX_COMMERCIAL_PATTERNS = {
  "nginx%-plus",
  "nginx%s+plus",
  "nginx%+",
  "plus%-r%d",
  "%f[%w]plus%f[%W]",
  "%f[%w]r%d+%f[%W]",
  "%f[%w]enterprise%f[%W]",
  "%f[%w]commercial%f[%W]",
  "%f[%w]f5%f[%W]",
}

local function trim_ws(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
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

local function detect_known_distro_label(text)
  local lower = text:lower()
  for i = 1, #KNOWN_DOWNSTREAM_LABELS do
    if lower:find(KNOWN_DOWNSTREAM_LABELS[i].pattern) then
      return KNOWN_DOWNSTREAM_LABELS[i].label
    end
  end
  return nil
end

local function matches_any_pattern(lower_text, patterns)
  for i = 1, #patterns do
    if lower_text:find(patterns[i]) then
      return true
    end
  end
  return false
end

local function has_leading_zero(num_str)
  return #num_str > 1 and num_str:sub(1, 1) == "0"
end

local MONTH_MAX_DAYS = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }

-- Extract the canonical UTC calendar date YYYY-MM-DD from an RFC3339Nano Z
-- timestamp produced by the scanner's local receipt clock.
local function parse_utc_date(raw)
  if type(raw) ~= "string" then
    return nil
  end
  local y, m, d, hh, mm, ss = raw:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)T(%d%d):(%d%d):(%d%d)[.%d]*Z$")
  if not y then
    return nil
  end
  local yi, mi, di = tonumber(y), tonumber(m), tonumber(d)
  local hhi, mmi, ssi = tonumber(hh), tonumber(mm), tonumber(ss)
  if not yi or not mi or not di or mi < 1 or mi > 12 or di < 1 then
    return nil
  end
  if not hhi or not mmi or not ssi or hhi > 23 or mmi > 59 or ssi > 59 then
    return nil
  end
  local max_d = MONTH_MAX_DAYS[mi]
  if mi == 2 and ((yi % 4 == 0 and yi % 100 ~= 0) or (yi % 400 == 0)) then
    max_d = 29
  end
  if di > max_d then
    return nil
  end
  return y .. "-" .. m .. "-" .. d
end

-- Parse a live HTTP Server header into an explicit product-family observation
-- (Apache HTTP Server or NGINX Open Source). Never trusts target facts or inventory.
local function parse_live_server_header(values)
  if #values == 0 then
    return { status = "missing_server_header" }
  end
  local canonical_raw = nil
  for i = 1, #values do
    local v = trim_ws(values[i])
    if v ~= "" then
      if canonical_raw == nil then
        canonical_raw = v
      elseif v ~= canonical_raw then
        return { status = "ambiguous_server_header", detail = "Multiple conflicting Server headers were returned." }
      end
    end
  end
  if not canonical_raw then
    return { status = "missing_server_header" }
  end

  local lower = canonical_raw:lower()

  -- Exclude non-covered Apache projects, NGINX forks, and other products early.
  if lower:match("^apache%-coyote")
    or lower:match("^apache%s+tomcat")
    or lower:match("^apache%s+traffic%s+server")
    or lower:match("^apachetrafficserver")
    or lower:match("^ibm_http_server")
    or lower:match("^oracle%-http%-server")
    or lower:match("^openresty")
    or lower:match("^tengine")
    or lower:match("^angie")
    or lower:match("^freenginx")
    or lower:match("^ingress%-nginx") then
    return { status = "unsupported_http_server_product" }
  end

  local first_token, rest = canonical_raw:match("^(%S+)(.*)$")
  if not first_token then
    return { status = "missing_server_header" }
  end
  local first_lower = first_token:lower()
  rest = trim_ws(rest or "")
  local rest_lower = rest:lower()

  -- NGINX Plus / commercial NGINX product prefixes (distinct support calendar).
  if first_lower == "nginx-plus" or first_lower == "nginx+" or first_lower:match("^nginx%-plus/") or first_lower:match("^nginx%+/") then
    return {
      status = "commercial_edition_not_oss",
      family = "nginx",
      product = "nginx",
      detail = "Server header advertises commercial NGINX Plus rather than NGINX Open Source.",
    }
  end

  -- ===== NGINX Open Source family =====
  if first_lower == "nginx" then
    if matches_any_pattern(rest_lower, CONFLICTING_SERVER_TOKENS_NGINX) then
      return { status = "ambiguous_server_header", detail = "Server header lists nginx alongside another HTTP server product." }
    end
    if matches_any_pattern(rest_lower, NGINX_COMMERCIAL_PATTERNS) then
      return {
        status = "commercial_edition_not_oss",
        family = "nginx",
        product = "nginx",
        detail = "Server header indicates commercial NGINX Plus rather than NGINX Open Source.",
      }
    end
    return { status = "release_redacted", family = "nginx", product = "nginx" }
  end

  local nginx_ver = first_token:match("^[Nn][Gg][Ii][Nn][Xx]/(%S+)$")
  if nginx_ver then
    if matches_any_pattern(rest_lower, CONFLICTING_SERVER_TOKENS_NGINX) then
      return { status = "ambiguous_server_header", detail = "Server header lists nginx alongside another HTTP server product." }
    end
    if matches_any_pattern(nginx_ver:lower(), NGINX_COMMERCIAL_PATTERNS)
      or matches_any_pattern(rest_lower, NGINX_COMMERCIAL_PATTERNS) then
      return {
        status = "commercial_edition_not_oss",
        family = "nginx",
        product = "nginx",
        detail = "Server header indicates commercial NGINX Plus rather than NGINX Open Source.",
      }
    end
    if nginx_ver:match("^%d+$") or nginx_ver:match("^%d+%.%d+$") then
      return { status = "release_incomplete", family = "nginx", product = "nginx" }
    end
    if nginx_ver:match("^%d+%.%d+%.%d+[%-%+]") then
      if matches_any_pattern(nginx_ver:lower(), DOWNSTREAM_TOKEN_PATTERNS)
        or detect_known_distro_label(nginx_ver) ~= nil then
        return {
          status = "vendor_backport_unverified",
          family = "nginx",
          product = "nginx",
          release = nginx_ver:match("^(%d+%.%d+%.%d+)"),
          vendor_qualifier = detect_known_distro_label(nginx_ver) or "downstream_version_suffix",
        }
      end
      return { status = "prerelease_or_custom_build", family = "nginx", product = "nginx" }
    end
    if not nginx_ver:match("^%d+%.%d+%.%d+$") then
      return { status = "malformed_release", family = "nginx", product = "nginx" }
    end

    local maj_s, min_s, pat_s = nginx_ver:match("^(%d+)%.(%d+)%.(%d+)$")
    if has_leading_zero(maj_s) or has_leading_zero(min_s) or has_leading_zero(pat_s) then
      return { status = "malformed_release", family = "nginx", product = "nginx" }
    end

    -- Upstream NGINX Open Source default `server_tokens on` emits ONLY
    -- `nginx/<major>.<minor>.<patch>`. Any parenthetical build comment (e.g.
    -- `(Ubuntu)`, `(Debian)`, custom `--build=...`) or trailing downstream
    -- token marks downstream/custom maintenance so we fail closed to unknown.
    local open_count = 0
    local close_count = 0
    for _ in rest:gmatch("%(") do open_count = open_count + 1 end
    for _ in rest:gmatch("%)") do close_count = close_count + 1 end
    if open_count ~= close_count or open_count > 1 then
      return { status = "ambiguous_server_header", detail = "Server header contains malformed or multiple parenthetical qualifiers." }
    end

    local backport_risk = false
    local vendor_qualifier = nil
    if rest ~= "" then
      local comment = rest:match("%(([^%)]*)%)")
      if comment ~= nil then
        local c_clean = trim_ws(comment)
        if c_clean == "" then
          return { status = "ambiguous_server_header", detail = "Server header contains an empty parenthetical qualifier." }
        end
        backport_risk = true
        vendor_qualifier = detect_known_distro_label(c_clean) or "downstream_build_qualifier"
      else
        backport_risk = true
        vendor_qualifier = detect_known_distro_label(rest) or "downstream_token"
      end
    end

    return {
      status = "parsed",
      family = "nginx",
      product = "nginx",
      release = nginx_ver,
      branch = maj_s .. "." .. min_s,
      patch = pat_s,
      platform = "unknown",
      backport_risk = backport_risk,
      vendor_qualifier = vendor_qualifier,
    }
  end

  -- ===== Apache HTTP Server family =====
  if first_lower == "apache" then
    if matches_any_pattern(rest_lower, CONFLICTING_SERVER_TOKENS_APACHE) then
      return { status = "ambiguous_server_header", detail = "Server header lists Apache alongside another HTTP server product." }
    end
    return { status = "release_redacted", family = "apache", product = "Apache HTTP Server" }
  end

  local ver_token = first_token:match("^[Aa][Pp][Aa][Cc][Hh][Ee]/(%S+)$")
  if not ver_token then
    return { status = "unsupported_http_server_product" }
  end

  if matches_any_pattern(rest_lower, CONFLICTING_SERVER_TOKENS_APACHE) then
    return { status = "ambiguous_server_header", detail = "Server header lists Apache alongside another HTTP server product." }
  end

  -- Truncated release tokens (ServerTokens Major / Minor) cannot be matched.
  if ver_token:match("^%d+$") or ver_token:match("^%d+%.%d+$") then
    return { status = "release_incomplete", family = "apache", product = "Apache HTTP Server" }
  end

  -- Prerelease / dev / custom build qualifiers on the version token itself.
  if ver_token:match("^%d+%.%d+%.%d+[%-%+]") then
    return { status = "prerelease_or_custom_build", family = "apache", product = "Apache HTTP Server" }
  end

  if not ver_token:match("^%d+%.%d+%.%d+$") then
    return { status = "malformed_release", family = "apache", product = "Apache HTTP Server" }
  end

  -- Validate leading zeros early and inspect branch class.
  local major_s, minor_s, patch_s = ver_token:match("^(%d+)%.(%d+)%.(%d+)$")
  if has_leading_zero(major_s) or has_leading_zero(minor_s) or has_leading_zero(patch_s) then
    return { status = "malformed_release", family = "apache", product = "Apache HTTP Server" }
  end

  -- Inspect parenthetical OS / distribution comment(s) and trailing tokens.
  -- Fail closed: only exact allowlisted upstream OS tokens (Unix, Win32, Win64)
  -- clear vendor-backport risk; any other parenthetical comment or downstream
  -- token marks backport_risk = true so no advisory signal is emitted.
  local platform = "unknown"
  local backport_risk = false
  local vendor_qualifier = nil

  local open_count = 0
  local close_count = 0
  for _ in rest:gmatch("%(") do open_count = open_count + 1 end
  for _ in rest:gmatch("%)") do close_count = close_count + 1 end
  if open_count ~= close_count or open_count > 1 then
    return { status = "ambiguous_server_header", detail = "Server header contains malformed or multiple parenthetical qualifiers." }
  end

  local comment = rest:match("%(([^%)]*)%)")
  local outside_comment = rest:gsub("%([^%)]*%)", " ")
  if comment ~= nil then
    local c_clean = trim_ws(comment)
    local c_lower = c_clean:lower()
    if c_clean == "" then
      return { status = "ambiguous_server_header", detail = "Server header contains an empty parenthetical qualifier." }
    end
    local upstream_plat = UPSTREAM_OS_TOKENS[c_lower]
    if upstream_plat then
      platform = upstream_plat
    else
      backport_risk = true
      vendor_qualifier = detect_known_distro_label(c_clean) or "downstream_qualifier"
    end
  end

  if not backport_risk and matches_any_pattern(outside_comment:lower(), DOWNSTREAM_TOKEN_PATTERNS) then
    backport_risk = true
    vendor_qualifier = detect_known_distro_label(outside_comment) or "downstream_token"
  end

  return {
    status = "parsed",
    family = "apache",
    product = "Apache HTTP Server",
    release = ver_token,
    branch = major_s .. "." .. minor_s,
    patch = patch_s,
    platform = platform,
    backport_risk = backport_risk,
    vendor_qualifier = vendor_qualifier,
  }
end

-- Requires Scribe's shared pure Go `release` built-in library (no duplicate
-- Lua matcher). Fails closed to unknown when the host runtime omits it.
local function evaluate_apache_rules(ver_token, opts)
  if type(release) ~= "table" or type(release.match_rules) ~= "function" then
    return nil, "release_matcher_unavailable", "unavailable"
  end
  local res, err = release.match_rules(ver_token, ENGINE_MATCH_RULES, {
    scheme = "apache-httpd",
    platform = opts.platform,
    backport_risk = opts.backport_risk,
  })
  return res, err, "scribe.release"
end

local function evaluate_nginx_eol_rules(ver_token, opts)
  if type(release) ~= "table" or type(release.match_rules) ~= "function" then
    return nil, "release_matcher_unavailable", "unavailable"
  end
  local match_opts = {
    scheme = "nginx-oss",
    backport_risk = opts.backport_risk == true,
  }
  if type(opts.evaluated_at) == "string" and opts.evaluated_at ~= "" then
    match_opts.evaluated_at = opts.evaluated_at
  end
  if type(opts.release_published_date) == "string" and opts.release_published_date ~= "" then
    match_opts.release_published_date = opts.release_published_date
  end
  local res, err = release.match_rules(ver_token, NGINX_EOL_MATCH_RULES, match_opts)
  return res, err, "scribe.release"
end

local function observe_nginx(parsed, res, service_name, path, method)
  local observed_identity = {
    service = service_name,
    product = "nginx",
    version = parsed.release,
    confidence = parsed.backport_risk and "medium" or "high",
    signals = {
      "http_status_" .. tostring(res.status),
      "server_header_nginx_release",
      parsed.backport_risk and "downstream_vendor_qualifier" or "unqualified_nginx_banner",
    },
    basis = "Observed nginx " .. parsed.release .. " in live HTTP Server header.",
  }

  -- Downstream distribution / custom build qualifier: cannot claim upstream EOL
  -- without knowing vendor maintenance or extended support entitlement.
  if parsed.backport_risk then
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header reported nginx " .. parsed.release .. " with a downstream distribution or build qualifier (" .. tostring(parsed.vendor_qualifier) .. "); distribution security maintenance and backports cannot be determined from the banner.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          product = "nginx",
          release = parsed.release,
          branch = parsed.branch,
          source_kind = "http_server_header",
          classification = "vendor_backport_unverified",
          vendor_qualifier = parsed.vendor_qualifier,
          backport_risk = true,
          deployment_source = "unknown",
          edition = "unknown",
          patch_state = "unknown",
          vendor_entitlement = "unknown",
        },
      },
      reason = {
        code = "vendor_backport_unverified",
        detail = "Downstream distribution or custom build qualifier present on nginx banner; upstream EOL status cannot be attributed to this deployment.",
      },
    }
  end

  local branch_info = NGINX_OSS_BRANCHES[parsed.branch]
  local pub_date = nil
  if branch_info then
    pub_date = branch_info.published:match(" " .. parsed.patch .. ":(%d%d%d%d%-%d%d%-%d%d) ")
  end

  local evaluated_at = type(res.observed_at) == "string" and res.observed_at or ""
  local eval_date = parse_utc_date(evaluated_at)

  -- Always evaluate through Scribe's shared pure Go `release` library so the
  -- fail-closed `release_matcher_unavailable` contract holds uniformly.
  local batch, merr, engine_used = evaluate_nginx_eol_rules(parsed.release, {
    backport_risk = false,
    evaluated_at = evaluated_at,
    release_published_date = pub_date,
  })
  if not batch then
    local unavailable = (merr == "release_matcher_unavailable")
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = unavailable and "unavailable" or "inconclusive",
        confidence = "none",
        summary = unavailable
          and "Live HTTP Server header reported nginx " .. parsed.release .. ", but this Scribe runtime does not expose the required pure Go 'release' matcher library."
          or "Observed nginx release could not be parsed under explicit NGINX Open Source semantics.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = unavailable and "release_matcher_unavailable" or "release_parse_failed",
          product = "nginx",
          release = parsed.release,
          source_kind = "http_server_header",
          matcher_engine = engine_used,
        },
      },
      reason = {
        code = unavailable and "release_matcher_unavailable" or "release_parse_failed",
        detail = unavailable
          and "Scribe runtime lacks the required pure Go 'release' built-in library (SiriusScan/scribe PR #29); failing closed to unknown with zero findings."
          or tostring(merr or "release parsing failed"),
      },
    }
  end

  local obs = {
    checked_path = path,
    http_method = method,
    http_status = res.status,
    product = "nginx",
    release = parsed.release,
    branch = batch.release.branch or parsed.branch,
    branch_class = batch.release.branch_class or "unknown",
    source_kind = "http_server_header",
    matcher_engine = engine_used,
    support_calendar_checked_through = NGINX_SUPPORT_CHECKED_THROUGH,
    rules_evaluated = #batch.results,
    backport_risk = false,
    deployment_source = "unknown",
    edition = "unknown",
    patch_state = "unknown",
    vendor_entitlement = "unknown",
  }
  if evaluated_at ~= "" then
    obs.evaluated_at = evaluated_at
  end

  -- Branch absent from the substantiated first-party 1.x support calendar
  -- (e.g. legacy 0.x or future branch 1.32/2.x): record evidence gap.
  if not branch_info then
    obs.classification = "unsupported_branch_policy_unverified"
    obs.support_tier = "unknown"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header declared nginx " .. parsed.release .. " (branch " .. obs.branch .. "), which has no dated, substantiated upstream NGINX Open Source lifecycle policy in this catalog snapshot.",
        observations = obs,
      },
      reason = {
        code = "unsupported_branch_policy_unverified",
        detail = "No dated first-party upstream support cutoff covers this nginx branch; failing closed to unknown.",
      },
    }
  end

  obs.support_tier = branch_info.end_of_support_date and branch_info.tier or "unknown"

  -- Patch version was never published upstream on this branch (e.g. 1.28.99).
  if not pub_date then
    obs.classification = "unpublished_release"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header declared nginx " .. parsed.release .. ", which does not match a published upstream NGINX Open Source release on branch " .. obs.branch .. ".",
        observations = obs,
      },
      reason = {
        code = "unpublished_release",
        detail = "Declared patch number is not present in the first-party nginx.org changelog for this branch.",
      },
    }
  end

  obs.release_published_date = pub_date

  -- Trusted scanner-local UTC receipt clock is mandatory for lifecycle date
  -- evaluation; never use remote HTTP Date headers.
  if evaluated_at == "" then
    obs.classification = "missing_clock"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header declared nginx " .. parsed.release .. ", but the scanner host did not supply a trusted local UTC receipt timestamp (observed_at); lifecycle comparison cannot proceed.",
        observations = obs,
      },
      reason = {
        code = "missing_clock",
        detail = "Trusted local UTC response-receipt clock (observed_at) is required to compare against upstream end-of-support dates.",
      },
    }
  end
  if not eval_date then
    obs.classification = "invalid_clock"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header declared nginx " .. parsed.release .. ", but the supplied response-receipt timestamp was not a valid UTC RFC3339 timestamp.",
        observations = obs,
      },
      reason = {
        code = "invalid_clock",
        detail = "Response-receipt timestamp must be a valid UTC RFC3339 string ending in 'Z'.",
      },
    }
  end
  if eval_date < pub_date then
    obs.classification = "clock_before_release"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Scanner local UTC date (" .. eval_date .. ") precedes the upstream publication date (" .. pub_date .. ") of nginx " .. parsed.release .. "; clock skew prevents lifecycle attribution.",
        observations = obs,
      },
      reason = {
        code = "clock_before_release",
        detail = "Observation date is earlier than the first-party release publication date.",
      },
    }
  end

  -- Active upstream branches (1.31 mainline, 1.30 stable) have no dated EOL
  -- cutoff; never infer EOL from the existence of a newer patch release alone.
  if not branch_info.end_of_support_date then
    if eval_date > NGINX_SUPPORT_CHECKED_THROUGH then
      obs.classification = "support_calendar_outdated"
      return {
        identity = observed_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "The endpoint declared nginx " .. parsed.release .. ". The upstream calendar covers branch " .. obs.branch .. " through " .. NGINX_SUPPORT_CHECKED_THROUGH .. ".",
          observations = obs,
        },
        reason = {
          code = obs.classification,
          detail = "The receipt date falls after the last verified support date for this open-ended branch.",
        },
      }
    end
    obs.support_tier = branch_info.tier
    obs.classification = "active_upstream_branch_supported"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "Live HTTP Server header declared nginx " .. parsed.release .. " on active upstream " .. branch_info.tier .. " branch " .. obs.branch .. "; this branch has not reached upstream end of security support.",
        observations = obs,
      },
      reason = {
        code = "active_upstream_branch_supported",
        detail = "Observed release belongs to an active upstream NGINX Open Source branch; a newer patch on an active branch does not establish branch EOL.",
      },
    }
  end

  obs.end_of_support_date = branch_info.end_of_support_date

  -- Locate the pure Go matcher result for this branch's lifecycle rule.
  local target_rule_id = "nginx-eol-" .. obs.branch
  local rm = nil
  for i = 1, #batch.results do
    if batch.results[i].id == target_rule_id then
      rm = batch.results[i]
      break
    end
  end
  if not rm then
    obs.classification = "lifecycle_rule_missing"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "No compiled lifecycle rule matched nginx branch " .. obs.branch .. ".",
        observations = obs,
      },
      reason = {
        code = "lifecycle_rule_missing",
        detail = "Internal lifecycle rule lookup failed closed.",
      },
    }
  end

  if rm.outcome == "not_matched" and rm.reason == "before_end_of_support" then
    obs.classification = "before_end_of_support"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "Live HTTP Server header declared nginx " .. parsed.release .. " (branch " .. obs.branch .. "), which remained within upstream security support on " .. eval_date .. " UTC (cutoff " .. branch_info.end_of_support_date .. ").",
        observations = obs,
      },
      reason = {
        code = "before_end_of_support",
        detail = "UTC observation date precedes the branch's upstream end-of-support date.",
      },
    }
  end

  if rm.outcome ~= "matched" then
    local reason_code = rm.reason or "lifecycle_inconclusive"
    obs.classification = reason_code
    local detail = "Upstream NGINX Open Source lifecycle evaluation was inconclusive."
    if reason_code == "on_end_of_support_boundary" then
      detail = "UTC observation date equals the exact upstream end-of-support boundary date (" .. branch_info.end_of_support_date .. "); boundary day is treated as inconclusive."
    elseif reason_code == "missing_clock" or reason_code == "invalid_clock" or reason_code == "clock_before_release" then
      detail = "Trusted UTC observation clock prevented lifecycle evaluation (" .. reason_code .. ")."
    end
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header declared nginx " .. parsed.release .. " (branch " .. obs.branch .. "), but upstream lifecycle status was inconclusive (" .. reason_code .. ").",
        observations = obs,
      },
      reason = {
        code = reason_code,
        detail = detail,
      },
    }
  end

  -- Strictly past upstream end-of-support cutoff -> emit catalog rank 160 fact
  -- (`SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL`). Keep deployment source, edition,
  -- build, patch state, and vendor entitlement explicitly `unknown`.
  obs.classification = "upstream_eol_observed"
  local findings = {
    {
      id = "nginx-eol",
      title = "nginx release has reached upstream end of security support",
      severity = "info",
      evidence = "Live HTTP " .. method .. " " .. path .. " declared nginx " .. parsed.release .. " (branch " .. obs.branch .. ", " .. branch_info.tier .. "), whose upstream NGINX Open Source security support ended on " .. branch_info.end_of_support_date .. " (evaluated " .. eval_date .. " UTC). Deployment source, edition, patch state, and vendor entitlement are unknown.",
      references = { NGINX_DOWNLOAD_URL, NGINX_VERSIONING_URL, NGINX_CHANGES_URL },
      metadata = {
        schema_version = 1,
        catalog_condition_id = "SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL",
        evidence_class = "lifecycle",
        decision_scope = "upstream_lifecycle_observation",
        product = "nginx",
        release = parsed.release,
        branch = obs.branch,
        branch_class = obs.branch_class,
        edition = "unknown",
        build = "unknown",
        deployment_source = "unknown",
        source_kind = "http_server_header",
        advisory_id = "SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL",
        patch_state = "unknown",
        vendor_entitlement = "unknown",
        deployment_support_state = "unknown",
        prerequisites_verified = false,
        support_tier = branch_info.tier,
        end_of_support_date = branch_info.end_of_support_date,
        release_published_date = pub_date,
        evaluated_at = evaluated_at,
        exploitation_verified = false,
        impact_verified = false,
      },
    },
  }

  return {
    identity = observed_identity,
    assessment = {
      verdict = "unknown",
      outcome = "matched",
      confidence = "medium",
      summary = "Live HTTP Server header declared nginx " .. parsed.release .. " (" .. branch_info.tier .. ", upstream support ended " .. branch_info.end_of_support_date .. "). Upstream lifecycle observation only; deployment source, patch state, and vendor entitlement are unknown.",
      observations = obs,
    },
    reason = {
      code = "upstream_eol_observed",
      detail = "Declared nginx release belongs to an upstream NGINX Open Source branch past its first-party end-of-support date; deployment source, patches, and commercial/distro entitlement were not verified.",
    },
    findings = findings,
  }
end

-- ===== Opt-in NGINX Open Source / lighttpd affected-release review =====
--
-- Folded from the former standalone `nginx-lighttpd-release` module so that one
-- module per product family reads the endpoint once. Evaluated ONLY when the
-- profile explicitly selects `affected_release_review = "all"`; the default
-- (`"apache"`) keeps this module's original Apache HTTP Server review and
-- Apache/NGINX lifecycle behaviour unchanged.
--
-- The review reuses the SAME single bounded HTTP response (`Server` header)
-- that the lifecycle evaluator already reads: no additional request is made.
-- The rule tables, strict upstream parser, backport/distro rejection, non-OSS
-- NGINX rejection, and emitted finding IDs (`review-cve-*`, mapped by Community
-- to `SIRIUS-REVIEW-CVE-*`) are carried over unchanged. When the pure Go
-- `release` library is unavailable the opt-in path fails closed BEFORE any dial
-- (zero requests, zero findings).

local REVIEW_SCOPE_DEFAULT = "apache"
local VALID_REVIEW_SCOPES = {
  apache = true,
  all = true,
}

-- Scribe exposes the pure Go `release` library as a global (the same binding
-- the lifecycle evaluators above use); older runtimes leave it nil.
local REVIEW_RELEASE = nil
if type(release) == "table" and type(release.parse) == "function" and type(release.match_rules) == "function" then
  REVIEW_RELEASE = release
end

local function review_find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local REVIEW_BACKPORT_SUBSTRINGS = {
  "ubuntu",
  "debian",
  "red hat",
  "redhat",
  "rhel",
  "centos",
  "fedora",
  "alpine",
  "suse",
  "opensuse",
  "sles",
  "amzn",
  "amazon linux",
  "oracle",
  "rocky",
  "almalinux",
  "mageia",
  "gentoo",
  "cloudlinux",
  "raspbian",
  "kali",
  "backport",
  "dfsg",
}

local REVIEW_BACKPORT_PATTERNS = {
  "[%+%-~%.]deb%d",
  "[%+%-~%.]el%d",
  "[%+%-~%.]fc%d",
  "[%+%-~%.]mga%d",
  "[%+%-~%.]lp%d",
  "[%+%-~%.]amzn%d",
}

local function review_has_backport_marker(lower_text)
  for _, sub in ipairs(REVIEW_BACKPORT_SUBSTRINGS) do
    if review_find_plain(lower_text, sub, 1) then
      return true
    end
  end
  for _, pat in ipairs(REVIEW_BACKPORT_PATTERNS) do
    if lower_text:find(pat) then
      return true
    end
  end
  return false
end

local REVIEW_NON_OSS_NGINX_TOKENS = {
  "openresty",
  "nginx-plus",
  "tengine",
  "angie",
  "cloudflare",
}

local function review_is_non_oss_nginx(lower_text)
  for _, tok in ipairs(REVIEW_NON_OSS_NGINX_TOKENS) do
    if review_find_plain(lower_text, tok, 1) then
      return true
    end
  end
  return false
end

local function review_parse_strict_triplet(ver_str)
  local a, b, c = ver_str:match("^(%d+)%.(%d+)%.(%d+)$")
  if not a then return nil end
  if (#a > 1 and a:sub(1, 1) == "0")
    or (#b > 1 and b:sub(1, 1) == "0")
    or (#c > 1 and c:sub(1, 1) == "0") then
    return nil
  end
  return a .. "." .. b .. "." .. c
end

local REVIEW_NGINX_RULES = {
  {
    id = "CVE-2026-113425",
    ranges = {
      { min = "0.5.33", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-15176",
    ranges = {
      { min = "0.1.29", max = "1.30.6", max_exclusive = true },
      { min = "1.31.0", max = "1.31.7", max_exclusive = true },
    },
    has_unverified_prerequisites = false,
  },
  {
    id = "CVE-2026-42055",
    ranges = {
      { min = "1.0.0", max = "1.30.2" },
      { min = "1.31.0", max = "1.31.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-42530",
    ranges = {
      { min = "1.31.0", max = "1.31.2", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-42533",
    ranges = {
      { min = "0.9.6", max = "1.30.4", max_exclusive = true },
      { min = "1.31.0", max = "1.31.3", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-42945",
    ranges = {
      { min = "0.6.27", max = "1.30.0" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-48142",
    ranges = {
      { min = "1.0.0", max = "1.30.2" },
      { min = "1.31.0", max = "1.31.1" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-56434",
    ranges = {
      { min = "0.8.11", max = "1.30.4", max_exclusive = true },
      { min = "1.31.0", max = "1.31.3", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-60005",
    ranges = {
      { min = "1.15.8", max = "1.30.4", max_exclusive = true },
      { min = "1.31.0", max = "1.31.3", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2025-53859",
    ranges = {
      { min = "0.7.22", max = "1.29.1", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-123007",
    ranges = {
      { min = "1.9.5", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-123633",
    ranges = {
      { min = "1.19.7", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-123634",
    ranges = {
      { min = "0.6.18", max = "0.8.55", max_exclusive = true },
      { min = "1.0.0", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-1642",
    ranges = {
      { min = "1.3.0", max = "1.28.2", max_exclusive = true },
      { min = "1.29.0", max = "1.29.5", max_exclusive = true },
    },
    has_unverified_prerequisites = false,
  },
  {
    id = "CVE-2026-121810",
    ranges = {
      { min = "1.25.0", max = "1.30.7", max_exclusive = true },
      { min = "1.31.0", max = "1.31.9", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-27651",
    ranges = {
      { min = "0.5.15", max = "0.9.7" },
      { min = "1.0.0", max = "1.28.3", max_exclusive = true },
      { min = "1.29.0", max = "1.29.7", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-27654",
    ranges = {
      { min = "0.5.13", max = "0.9.7" },
      { min = "1.0.0", max = "1.28.3", max_exclusive = true },
      { min = "1.29.0", max = "1.29.7", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2026-28753",
    ranges = {
      { min = "0.6.27", max = "0.9.7" },
      { min = "1.0.0", max = "1.28.3", max_exclusive = true },
      { min = "1.29.0", max = "1.29.7", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-24989",
    ranges = {
      { exact = "1.25.3" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2024-24990",
    ranges = {
      { min = "1.25.0", max = "1.25.4", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2021-23017",
    ranges = {
      { min = "0.6.18", max = "1.20.1", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
}

local REVIEW_LIGHTTPD_RULES = {
  {
    id = "CVE-2018-19052",
    ranges = {
      { max = "1.4.50", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2015-3200",
    ranges = {
      { max = "1.4.35" },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2014-2323",
    ranges = {
      { max = "1.4.35", max_exclusive = true },
    },
    has_unverified_prerequisites = true,
  },
  {
    id = "CVE-2013-4508",
    ranges = {
      { min = "1.4.24", max = "1.4.33" },
    },
    has_unverified_prerequisites = true,
  },
}

local REVIEW_RULE_META = {
  ["CVE-2026-113425"] = {
    title = "NGINX ngx_mail_proxy_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-113425",
      "https://my.f5.com/manage/s/article/K000163931",
    },
  },
  ["CVE-2026-15176"] = {
    title = "NGINX ngx_http_core_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-15176",
      "https://my.f5.com/manage/s/article/K000162416",
    },
  },
  ["CVE-2026-42055"] = {
    title = "NGINX ngx_http_proxy_v2_module and ngx_http_grpc_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-42055",
      "https://my.f5.com/manage/s/article/K000161584",
    },
  },
  ["CVE-2026-42530"] = {
    title = "NGINX Open-Source ngx_http_v3_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-42530",
      "https://my.f5.com/manage/s/article/K000161616",
    },
  },
  ["CVE-2026-42533"] = {
    title = "NGINX Map directive and Regex matching vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-42533",
      "https://my.f5.com/manage/s/article/K000162097",
    },
  },
  ["CVE-2026-42945"] = {
    title = "NGINX ngx_http_rewrite_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-42945",
      "https://my.f5.com/manage/s/article/K000161019",
    },
  },
  ["CVE-2026-48142"] = {
    title = "NGINX ngx_http_charset_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-48142",
      "https://my.f5.com/manage/s/article/K000161585",
    },
  },
  ["CVE-2026-56434"] = {
    title = "NGINX ngx_http_ssi_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-56434",
      "https://my.f5.com/manage/s/article/K000162098",
    },
  },
  ["CVE-2026-60005"] = {
    title = "NGINX ngx_http_slice_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-60005",
      "https://my.f5.com/manage/s/article/K000162100",
    },
  },
  ["CVE-2025-53859"] = {
    title = "NGINX ngx_mail_smtp_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2025-53859",
      "https://my.f5.com/manage/s/article/K000152786",
    },
  },
  ["CVE-2026-123007"] = {
    title = "NGINX ngx_http_v2_module vulnerability CVE-2026-123007 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-123007",
      "https://my.f5.com/manage/s/article/K000163926",
    },
  },
  ["CVE-2026-123633"] = {
    title = "NGINX ngx_http_v2_module vulnerability CVE-2026-123633 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-123633",
      "https://my.f5.com/manage/s/article/K000163928",
    },
  },
  ["CVE-2026-123634"] = {
    title = "NGINX resolver vulnerability CVE-2026-123634 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-123634",
      "https://my.f5.com/manage/s/article/K000163925",
    },
  },
  ["CVE-2026-1642"] = {
    title = "NGINX vulnerability CVE-2026-1642 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-1642",
      "https://my.f5.com/manage/s/article/K000159824",
    },
  },
  ["CVE-2026-121810"] = {
    title = "NGINX ngx_http_v3_module vulnerability CVE-2026-121810 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-121810",
      "https://my.f5.com/manage/s/article/K000163927",
    },
  },
  ["CVE-2026-27651"] = {
    title = "NGINX ngx_mail_auth_http_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-27651",
      "https://my.f5.com/manage/s/article/K000160383",
    },
  },
  ["CVE-2026-27654"] = {
    title = "NGINX ngx_http_dav_module vulnerability (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-27654",
      "https://my.f5.com/manage/s/article/K000160382",
    },
  },
  ["CVE-2026-28753"] = {
    title = "NGINX ngx_mail_proxy_module vulnerability CVE-2026-28753 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2026-28753",
      "https://my.f5.com/manage/s/article/K000160367",
    },
  },
  ["CVE-2024-24989"] = {
    title = "NGINX HTTP/3 QUIC vulnerability CVE-2024-24989 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-24989",
      "https://my.f5.com/manage/s/article/K000138444",
    },
  },
  ["CVE-2024-24990"] = {
    title = "NGINX HTTP/3 QUIC vulnerability CVE-2024-24990 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2024-24990",
      "https://my.f5.com/manage/s/article/K000138445",
    },
  },
  ["CVE-2021-23017"] = {
    title = "NGINX resolver vulnerability CVE-2021-23017 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2021-23017",
      "https://www.cve.org/CVERecord?id=CVE-2021-23017",
    },
  },
  ["CVE-2018-19052"] = {
    title = "lighttpd path traversal in mod_alias_physical_handler (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2018-19052",
      "https://github.com/lighttpd/lighttpd1.4/commit/2105dae0f9d7a964375ce681e53cb165375f84c1",
    },
  },
  ["CVE-2015-3200"] = {
    title = "lighttpd injection in mod_auth (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2015-3200",
      "https://h20566.www2.hpe.com/portal/site/hpsc/public/kb/docDisplay?docId=emr_na-c05247375",
    },
  },
  ["CVE-2014-2323"] = {
    title = "lighttpd SQL injection in mod_mysql_vhost (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2014-2323",
      "https://www.cve.org/CVERecord?id=CVE-2014-2323",
    },
  },
  ["CVE-2013-4508"] = {
    title = "lighttpd information disclosure CVE-2013-4508 (release review)",
    references = {
      "https://nvd.nist.gov/vuln/detail/CVE-2013-4508",
      "https://www.cve.org/CVERecord?id=CVE-2013-4508",
    },
  },
}


-- Strict upstream `nginx/<x.y.z>` / `lighttpd/<x.y.z>` parser carried over from
-- the former nginx-lighttpd-release module. `values` are the bounded live
-- Server header values from the single shared HTTP response.
local function review_parse_server_banner(values)
  if type(values) ~= "table" or #values == 0 or type(values[1]) ~= "string" then
    return nil, "missing_server_header", false
  end
  local raw = trim_ws(values[1])
  if raw == "" then
    return nil, "missing_server_header", false
  end
  for i = 2, #values do
    if type(values[i]) ~= "string" or trim_ws(values[i]) ~= raw then
      return nil, "ambiguous_server_header", false
    end
  end

  local lower = raw:lower()
  if review_is_non_oss_nginx(lower) then
    return nil, "non_oss_variant", false
  end

  local product = nil
  local prefix_len = 0
  if lower == "nginx" or lower:sub(1, 6) == "nginx/" or lower:sub(1, 6) == "nginx " then
    product = "nginx"
    prefix_len = 6
  elseif lower == "lighttpd" or lower:sub(1, 9) == "lighttpd/" or lower:sub(1, 9) == "lighttpd " then
    product = "lighttpd"
    prefix_len = 9
  else
    return nil, "target_product_not_observed", false
  end

  if review_has_backport_marker(lower) then
    local candidate = nil
    if #raw > prefix_len and raw:sub(prefix_len, prefix_len) == "/" then
      local ver_prefix = raw:sub(prefix_len + 1):match("^(%d+%.%d+%.%d+)")
      if ver_prefix then
        candidate = review_parse_strict_triplet(ver_prefix)
      end
    end
    return { product = product, version = candidate }, "backport_risk", true
  end

  if #raw <= prefix_len or raw:sub(prefix_len, prefix_len) ~= "/" then
    return { product = product }, "incomplete_release", false
  end

  local ver_raw = raw:sub(prefix_len + 1)
  local canonical = review_parse_strict_triplet(ver_raw)
  if not canonical then
    local ver_lower = ver_raw:lower()
    if ver_lower:match("%-rc%d*$") or ver_lower:match("%-alpha%d*$")
      or ver_lower:match("%-beta%d*$") or ver_lower:match("%-dev$") then
      return { product = product }, "prerelease_ambiguous", false
    end
    if ver_raw:match("[%+%-~%s%(%)]") then
      return { product = product }, "backport_risk", true
    end
    return { product = product }, "incomplete_or_unparseable_release", false
  end

  return { product = product, version = canonical }, nil, false
end

local function review_summary(reason, product, observed_release, evaluated_rules, matched_count, backport_risk)
  local s = {
    scope = "all",
    reason = reason,
    evaluated_rules = evaluated_rules or 0,
    matched_count = matched_count or 0,
    backport_risk = backport_risk == true,
  }
  if product then
    s.product = product
  end
  if observed_release then
    s.observed_release = observed_release
  end
  return s
end

-- Evaluate one strict upstream NGINX Open Source or lighttpd release against the
-- carried-over rule table via Scribe's pure Go `release` matcher. Returns
-- { summary = {...}, findings = {...}, product = ..., observed_release = ... }.
local function review_evaluate_rules(product, ver_str, backport_risk)
  local scheme = (product == "nginx") and "nginx-oss" or "numeric"
  local rules = (product == "nginx") and REVIEW_NGINX_RULES or REVIEW_LIGHTTPD_RULES
  local lib = REVIEW_RELEASE

  local ok_p, parsed, parse_err = pcall(lib.parse, ver_str, scheme)
  if not ok_p or type(parsed) ~= "table" or (parse_err ~= nil and parse_err ~= "") then
    return { summary = review_summary("release_parse_failed", product, nil, 0, 0, backport_risk), findings = {} }
  end
  if parsed.prerelease ~= nil and parsed.prerelease ~= "" then
    return { summary = review_summary("prerelease_ambiguous", product, nil, 0, 0, backport_risk), findings = {} }
  end

  local canonical = ver_str
  if type(parsed.canonical) == "string" and parsed.canonical ~= "" then
    canonical = parsed.canonical
  end

  local ok_m, batch, match_err = pcall(lib.match_rules, ver_str, rules, {
    scheme = scheme,
    backport_risk = backport_risk,
  })
  if not ok_m or type(batch) ~= "table" or (match_err ~= nil and match_err ~= "") then
    return { summary = review_summary("release_match_failed", product, canonical, 0, 0, backport_risk), findings = {} }
  end

  if type(batch.release) == "table" then
    if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
      canonical = batch.release.canonical
    end
    if batch.release.prerelease ~= nil and batch.release.prerelease ~= "" then
      return { summary = review_summary("prerelease_ambiguous", product, canonical, 0, 0, backport_risk), findings = {} }
    end
  end

  local rule_results = batch.results
  if type(rule_results) ~= "table" then
    return { summary = review_summary("release_match_invalid_result", product, canonical, 0, 0, backport_risk), findings = {} }
  end

  if backport_risk or (type(batch.release) == "table" and batch.release.backport_risk == true) then
    return { summary = review_summary("backport_risk", product, canonical, 0, 0, true), findings = {} }
  end

  local findings = {}
  local saw_unknown = false
  local unknown_reason = nil
  for _, r in ipairs(rule_results) do
    if type(r) == "table" then
      local cve = r.id
      if r.in_range == true and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
        local meta = REVIEW_RULE_META[cve]
        if meta then
          local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "unknown"
          local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or match_outcome
          findings[#findings + 1] = {
            id = "review-" .. string.lower(cve),
            title = meta.title,
            severity = "info",
            evidence = string.format(
              "HTTP Server header reported %s %s within affected range for %s; module configuration, edition, and vendor backports remain unverified.",
              product,
              canonical,
              cve
            ),
            references = meta.references,
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = cve,
              advisory_id = cve,
              product = product,
              observed_release = canonical,
              match_outcome = match_outcome,
              match_reason = match_reason,
              prerequisites_verified = false,
              exploitation_verified = false,
              impact_verified = false,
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

  local reason = "not_matched"
  if #findings > 0 then
    reason = "affected_release_review"
  elseif saw_unknown then
    reason = unknown_reason or "unknown"
  end
  return {
    summary = review_summary(reason, product, canonical, #rules, #findings, false),
    findings = findings,
    product = product,
    observed_release = canonical,
  }
end

-- Evaluate the opt-in NGINX/lighttpd review against the already-received
-- bounded Server header values. Never issues a request of its own.
local function evaluate_affected_release_review(values)
  local info, reason, backport_risk = review_parse_server_banner(values)
  if backport_risk then
    if info and info.product and info.version then
      return review_evaluate_rules(info.product, info.version, true)
    end
    return { summary = review_summary("backport_risk", info and info.product or nil, nil, 0, 0, true), findings = {} }
  end
  if not info or not info.version then
    return { summary = review_summary(reason or "incomplete_release", info and info.product or nil, nil, 0, 0, false), findings = {} }
  end
  return review_evaluate_rules(info.product, info.version, false)
end

-- Fold the opt-in review outcome into the lifecycle/Apache result produced from
-- the same response. Existing findings (e.g. `nginx-eol`) are preserved first.
local function merge_affected_release_review(result, review)
  if type(result) ~= "table" or type(review) ~= "table" then
    return result
  end
  local assessment = result.assessment
  if type(assessment) == "table" and type(assessment.observations) == "table" then
    assessment.observations.affected_release_review = review.summary
  end
  local review_findings = review.findings or {}
  if #review_findings == 0 then
    return result
  end

  local findings = result.findings or {}
  local had_findings = #findings > 0
  for i = 1, #review_findings do
    findings[#findings + 1] = review_findings[i]
  end
  result.findings = findings

  local identity = result.identity or {}
  if identity.product == nil then
    identity.product = review.product
    identity.version = review.observed_release
    identity.confidence = "medium"
    identity.basis = "Observed " .. tostring(review.product) .. " " .. tostring(review.observed_release) .. " in live HTTP Server header."
    local signals = identity.signals or {}
    signals[#signals + 1] = "server_header_" .. tostring(review.product) .. "_release"
    identity.signals = signals
  end
  result.identity = identity

  if type(assessment) ~= "table" then
    assessment = {}
    result.assessment = assessment
  end
  local review_note = tostring(#review_findings) .. " " .. tostring(review.product) .. " " .. tostring(review.observed_release)
    .. " affected-release review signal(s); module configuration, edition, and vendor backports remain unverified."
  assessment.verdict = "unknown"
  if had_findings then
    assessment.summary = tostring(assessment.summary or "") .. " Also " .. review_note
  else
    assessment.outcome = "matched"
    assessment.confidence = "medium"
    assessment.summary = "Live HTTP Server header matched " .. review_note
    result.reason = {
      code = "affected_release_observed",
      detail = "Affected upstream release observed on live HTTP response; runtime configuration and exploitation were not verified.",
    }
  end
  return result
end

-- Evaluate the single bounded HTTP response against the Apache HTTP Server
-- advisory/lifecycle rules and the NGINX Open Source lifecycle calendar.
local function observe_release_response(ctx, path, method, res)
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
        summary = "Single bounded HTTP " .. method .. " to " .. path .. " did not return a valid HTTP response.",
        observations = {
          checked_path = path,
          http_method = method,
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

  local service_name = ctx.target.tls and "https" or "http"
  local base_signals = { "http_status_" .. tostring(res.status) }

  if res.header_truncated("server") then
    return {
      identity = {
        service = service_name,
        confidence = "low",
        signals = base_signals,
        basis = "Observed an HTTP response, but the Server header was truncated.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP Server header was truncated; live release identity could not be verified.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = "server_header_truncated",
          source_kind = "http_server_header",
        },
      },
      reason = {
        code = "server_header_truncated",
        detail = "Truncated Server header prevents reliable product/release attribution.",
      },
    }
  end

  local parsed = parse_live_server_header(res.header_values("server"))

  if parsed.status == "missing_server_header" then
    return {
      identity = {
        service = service_name,
        confidence = "low",
        signals = base_signals,
        basis = "Observed an HTTP response with no Server header.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP response omitted the Server header; release rules cannot be evaluated.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = "missing_server_header",
          source_kind = "http_server_header",
        },
      },
      reason = {
        code = "missing_server_header",
        detail = "Server header absent from live HTTP response; target inventory is never used as evidence.",
      },
    }
  end

  if parsed.status == "unsupported_http_server_product" then
    return {
      identity = {
        service = service_name,
        confidence = "low",
        signals = base_signals,
        basis = "Observed a live HTTP Server header outside the covered Apache HTTP Server and NGINX Open Source families.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "Live HTTP Server header did not identify a covered Apache HTTP Server or NGINX Open Source product; release rules do not apply.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = "unsupported_http_server_product",
          product_family = "other",
          source_kind = "http_server_header",
        },
      },
      reason = {
        code = "unsupported_http_server_product",
        detail = "Live Server header does not match Apache HTTP Server or NGINX Open Source.",
      },
    }
  end

  if parsed.status == "ambiguous_server_header" then
    return {
      identity = {
        service = service_name,
        confidence = "low",
        signals = base_signals,
        basis = "Observed an ambiguous or multi-server HTTP Server header.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header was ambiguous; release rules were not applied.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = "ambiguous_server_header",
          source_kind = "http_server_header",
        },
      },
      reason = {
        code = "ambiguous_server_header",
        detail = parsed.detail or "Server header could not be unambiguously attributed to one HTTP server release.",
      },
    }
  end

  if parsed.status == "commercial_edition_not_oss" then
    return {
      identity = {
        service = service_name,
        product = parsed.product,
        confidence = "medium",
        signals = { "http_status_" .. tostring(res.status), "server_header_nginx_commercial" },
        basis = "Observed a commercial NGINX Plus or non-OSS NGINX edition marker in the live HTTP Server header.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header indicates commercial NGINX Plus rather than NGINX Open Source; upstream open-source lifecycle rules do not apply.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = "commercial_edition_not_oss",
          product = parsed.product,
          edition = "nginx_plus_or_commercial",
          source_kind = "http_server_header",
          vendor_entitlement = "unknown",
        },
      },
      reason = {
        code = "commercial_edition_not_oss",
        detail = parsed.detail or "Commercial NGINX Plus uses a separate F5 support lifecycle outside NGINX Open Source.",
      },
    }
  end

  if parsed.status == "vendor_backport_unverified" then
    return {
      identity = {
        service = service_name,
        product = parsed.product,
        version = parsed.release,
        confidence = "medium",
        signals = { "http_status_" .. tostring(res.status), "downstream_vendor_qualifier" },
        basis = "Observed " .. parsed.product .. " with a downstream distribution version suffix in live HTTP Server header.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header reported " .. parsed.product .. " with a downstream distribution version suffix (" .. tostring(parsed.vendor_qualifier) .. "); distribution security maintenance and backports cannot be determined from the banner.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = "vendor_backport_unverified",
          product = parsed.product,
          release = parsed.release,
          vendor_qualifier = parsed.vendor_qualifier,
          backport_risk = true,
          source_kind = "http_server_header",
          deployment_source = "unknown",
          patch_state = "unknown",
          vendor_entitlement = "unknown",
        },
      },
      reason = {
        code = "vendor_backport_unverified",
        detail = "Downstream distribution version suffix detected; upstream lifecycle/advisory status cannot be attributed to this deployment.",
      },
    }
  end

  if parsed.status == "release_redacted" or parsed.status == "release_incomplete"
    or parsed.status == "prerelease_or_custom_build" or parsed.status == "malformed_release" then
    local sig = parsed.family == "nginx" and "server_header_nginx_product" or "server_header_apache_product"
    return {
      identity = {
        service = service_name,
        product = parsed.product,
        confidence = "medium",
        signals = { "http_status_" .. tostring(res.status), sig },
        basis = "Observed " .. parsed.product .. " product token without a complete upstream GA major.minor.patch release.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = parsed.product .. " identified on live response, but release version is redacted, incomplete, prerelease, or malformed (" .. parsed.status .. ").",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = parsed.status,
          product = parsed.product,
          source_kind = "http_server_header",
        },
      },
      reason = {
        code = parsed.status,
        detail = "Complete upstream major.minor.patch " .. parsed.product .. " release was not published in the live Server header.",
      },
    }
  end

  -- Route NGINX Open Source releases to the rank-160 lifecycle evaluator.
  if parsed.family == "nginx" then
    return observe_nginx(parsed, res, service_name, path, method)
  end

  -- Evaluate ONE observed release against ALL Apache HTTP Server rules locally.
  local batch, merr, engine_used = evaluate_apache_rules(parsed.release, {
    platform = parsed.platform,
    backport_risk = parsed.backport_risk,
  })
  if not batch then
    local unavailable = (merr == "release_matcher_unavailable")
    return {
      identity = {
        service = service_name,
        product = "Apache HTTP Server",
        version = parsed.release,
        confidence = "medium",
        signals = { "http_status_" .. tostring(res.status), "server_header_apache_release" },
        basis = "Observed Apache HTTP Server " .. parsed.release .. " in live HTTP Server header.",
      },
      assessment = {
        verdict = "unknown",
        outcome = unavailable and "unavailable" or "inconclusive",
        confidence = "none",
        summary = unavailable
          and "Live HTTP Server header reported Apache HTTP Server " .. parsed.release .. ", but this Scribe runtime does not expose the required pure Go 'release' matcher library."
          or "Observed Apache HTTP Server release could not be parsed under explicit Apache HTTP Server semantics.",
        observations = {
          checked_path = path,
          http_method = method,
          http_status = res.status,
          classification = unavailable and "release_matcher_unavailable" or "release_parse_failed",
          product = "Apache HTTP Server",
          release = parsed.release,
          source_kind = "http_server_header",
          matcher_engine = engine_used,
        },
      },
      reason = {
        code = unavailable and "release_matcher_unavailable" or "release_parse_failed",
        detail = unavailable
          and "Scribe runtime lacks the required pure Go 'release' built-in library (SiriusScan/scribe PR #29); failing closed to unknown with zero findings."
          or tostring(merr or "release parsing failed"),
      },
    }
  end

  local observed_identity = {
    service = service_name,
    product = "Apache HTTP Server",
    version = parsed.release,
    confidence = parsed.backport_risk and "medium" or "high",
    signals = {
      "http_status_" .. tostring(res.status),
      "server_header_apache_release",
      parsed.backport_risk and "downstream_vendor_qualifier" or ("platform_" .. parsed.platform),
    },
    basis = "Observed Apache HTTP Server " .. parsed.release .. " in live HTTP Server header.",
  }

  local obs = {
    checked_path = path,
    http_method = method,
    http_status = res.status,
    product = "Apache HTTP Server",
    release = parsed.release,
    branch = batch.release.branch or parsed.branch,
    branch_class = batch.release.branch_class or "unknown",
    platform = parsed.platform,
    source_kind = "http_server_header",
    matcher_engine = engine_used,
    rules_evaluated = #batch.results,
    in_range_count = batch.in_range_count,
    matched_count = batch.matched_count,
    unknown_count = batch.unknown_count,
    backport_risk = parsed.backport_risk,
  }
  if parsed.vendor_qualifier then
    obs.vendor_qualifier = parsed.vendor_qualifier
  end

  -- Downstream distribution/vendor qualifier: backports cannot be ruled out.
  if parsed.backport_risk then
    obs.classification = "vendor_backport_unverified"
    obs.patch_state = "vendor_backport_unverified"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header reported Apache HTTP Server " .. parsed.release .. " with a downstream distribution/vendor qualifier (" .. tostring(parsed.vendor_qualifier) .. "); vendor backports and extended support cannot be determined from the banner.",
        observations = obs,
      },
      reason = {
        code = "vendor_backport_unverified",
        detail = "Downstream distribution packages routinely backport security fixes without changing the upstream base version; no affirmative CVE or EOL finding is emitted.",
      },
    }
  end

  -- Odd development branch (e.g. 2.1.x, 2.3.x).
  if batch.release.branch_class == "development" then
    obs.classification = "development_branch"
    obs.patch_state = "development_branch"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header reported an Apache HTTP Server odd-minor development branch (" .. parsed.release .. "); GA advisory and EOL rules are not applied.",
        observations = obs,
      },
      reason = {
        code = "development_branch",
        detail = "Apache HTTP Server odd-minor branches are alpha/beta development trees outside the GA release matrix.",
      },
    }
  end

  local findings = {}
  local prereq_gated_ids = {}
  for i = 1, #batch.results do
    local rm = batch.results[i]
    local rule = APACHE_RULE_BY_ID[rm.id]
    if rm.outcome == "matched" and rule then
      if rule.kind == "lifecycle" then
        local eol_date = APACHE_EOL_DATES[obs.branch] or "unknown"
        findings[#findings + 1] = {
          id = rule.id,
          title = rule.title,
          severity = "info",
          evidence = "Live HTTP " .. method .. " " .. path .. " reported upstream Apache HTTP Server " .. parsed.release .. " (branch " .. obs.branch .. "), which reached upstream end of security support on " .. eol_date .. ". Downstream or extended support is not evaluated.",
          references = { APACHE_RELEASE_URL, APACHE_EOL_REF_URL },
          metadata = {
            schema_version = 1,
            catalog_condition_id = rule.catalog_condition_id,
            evidence_class = "lifecycle",
            decision_scope = "upstream_lifecycle_observation",
            product = "Apache HTTP Server",
            release = parsed.release,
            branch = obs.branch,
            platform = parsed.platform,
            source_kind = "http_server_header",
            patch_state = "upstream_eol_branch",
            prerequisites_verified = false,
            release_in_range = true,
            applicability_state = "upstream_eol_observed",
            support_tier = "upstream_eol",
            end_of_support_date = eol_date,
            exploitation_verified = false,
            impact_verified = false,
          },
        }
      else
        -- Emit a distinct zero-risk review finding (never a canonical CVE ID):
        -- Community maps this to SIRIUS-REVIEW-<CVE> with review=true,
        -- risk_score=0, CVEID="", related_cve=<CVE>, tag "patch-review".
        findings[#findings + 1] = {
          id = "review-" .. rule.id:lower(),
          title = rule.title .. ": needs review",
          severity = "info",
          evidence = "Live HTTP " .. method .. " " .. path .. " reported Apache HTTP Server " .. parsed.release .. ", within vendor-affected range " .. rule.range_label .. " (fixed in " .. rule.fixed_in .. "). Needs review: banner alone cannot prove unbackported binary or deployment configuration; exploitation not tested.",
          references = { APACHE_SEC_24_URL, "https://nvd.nist.gov/vuln/detail/" .. rule.id },
          metadata = {
            schema_version = 1,
            evidence_class = "affected_release",
            review = true,
            related_cve = rule.id,
            advisory_id = rule.id,
            decision_scope = "affected_release_review_signal",
            product = "Apache HTTP Server",
            release = parsed.release,
            branch = obs.branch,
            platform = parsed.platform,
            source_kind = "http_server_header",
            vendor_severity = rule.vendor_severity,
            fixed_in = rule.fixed_in,
            affected_range = rule.range_label,
            patch_state = "upstream_release_observed_unverified",
            prerequisites_verified = false,
            release_in_range = true,
            applicability_state = "affected_release_review_candidate",
            exploitation_verified = false,
            impact_verified = false,
            impact_note = rule.impact_note,
            cisa_kev = rule.cisa_kev,
          },
        }
      end
    elseif rm.outcome == "unknown" and rm.in_range then
      prereq_gated_ids[#prereq_gated_ids + 1] = rm.id
    end
  end

  obs.prerequisite_gated_in_range = #prereq_gated_ids

  if #findings > 0 then
    obs.classification = "affected_release_observed"
    obs.patch_state = "upstream_release_observed"
    -- Keep verdict = "unknown" to distinguish affected-release / lifecycle
    -- observation from verified runtime impact or active exploitation.
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "matched",
        confidence = "medium",
        summary = "Live HTTP Server header reported upstream Apache HTTP Server " .. parsed.release .. ", matching " .. tostring(#findings) .. " applicable release rule(s) (" .. tostring(#prereq_gated_ids) .. " conditional rule(s) left unknown). Affected-release observation only; exploitation not verified.",
        observations = obs,
      },
      reason = {
        code = "affected_release_observed",
        detail = "Affected upstream release or EOL branch observed on live HTTP response; runtime configuration and exploitation were not verified.",
      },
      findings = findings,
    }
  end

  if #prereq_gated_ids > 0 then
    obs.classification = "prerequisites_unverified"
    obs.patch_state = "upstream_release_observed"
    return {
      identity = observed_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Live HTTP Server header reported upstream Apache HTTP Server " .. parsed.release .. "; " .. tostring(#prereq_gated_ids) .. " conditional advisory rule(s) are in range but require unverified module, platform, or configuration prerequisites.",
        observations = obs,
      },
      reason = {
        code = "prerequisites_unverified",
        detail = "No unconditional core advisory or EOL rule matched; conditional module/platform/configuration prerequisites cannot be verified from one ordinary HTTP response.",
      },
    }
  end

  obs.classification = "no_applicable_match"
  obs.patch_state = "upstream_release_observed"
  return {
    identity = observed_identity,
    assessment = {
      verdict = "unknown",
      outcome = "not_matched",
      confidence = "high",
      summary = "Live HTTP Server header reported upstream Apache HTTP Server " .. parsed.release .. "; no applicable Apache HTTP Server advisory or EOL rule in this catalog slice matched.",
      observations = obs,
    },
    reason = {
      code = "no_applicable_release_rule_matched",
      detail = "Observed upstream Apache HTTP Server release is outside all applicable advisory and EOL ranges in this catalog slice.",
    },
  }
end

local MODULE_SPEC = {
  id = "http-server-release",
  name = "HTTP Server Release Advisory and Lifecycle Observer",
  transport = "tcp",
  capabilities = { "http.head", "http.get" },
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
      "ssl/http",
      "ssl/https",
      "http-proxy",
      "https-proxy",
      "www",
    },
    products = {
      "apache",
      "apache httpd",
      "apache http server",
      "nginx",
    },
    advisory_ports = { 80, 443, 8080, 8443 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 1024,
    max_string_bytes = 512,
    max_list_items = 32,
    max_signals = 16,
    max_findings = 24,
    max_references = 4,
    max_output_nodes = 512,
    max_output_bytes = 16384,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if not ALLOWED_ARG_KEYS[k] then
        return false, "unsupported argument '" .. tostring(k) .. "': only routing and dispatch policy args are permitted"
      end
    end
    if args.path ~= nil and not is_valid_origin_path(args.path) then
      return false, "args.path must be a bounded origin-form HTTP path"
    end
    if args.method ~= nil then
      if type(args.method) ~= "string" then
        return false, "args.method must be 'HEAD' or 'GET'"
      end
      local m = trim_ws(args.method):upper()
      if m ~= "HEAD" and m ~= "GET" then
        return false, "args.method must be 'HEAD' or 'GET'"
      end
    end
    if args.affected_release_review ~= nil then
      if type(args.affected_release_review) ~= "string" or not VALID_REVIEW_SCOPES[args.affected_release_review] then
        return false, "args.affected_release_review must be 'apache' or 'all'"
      end
    end
    if args.enabled ~= nil and type(args.enabled) ~= "boolean" then
      return false, "args.enabled must be a boolean"
    end
    if args.disabled ~= nil and type(args.disabled) ~= "boolean" then
      return false, "args.disabled must be a boolean"
    end
    if args.skip ~= nil and type(args.skip) ~= "boolean" then
      return false, "args.skip must be a boolean"
    end
    return true
  end,
  guard = function(_target, args, _mode)
    if args.enabled == false then
      return false, "disabled_by_arg", "Module disabled by args.enabled=false."
    end
    if args.disabled == true then
      return false, "disabled_by_arg", "Module disabled by args.disabled=true."
    end
    if args.skip == true then
      return false, "skipped_by_arg", "Module skipped by args.skip=true."
    end
    return true
  end,
  observe = function(ctx)
    local path = (type(ctx.args.path) == "string" and ctx.args.path ~= "") and ctx.args.path or DEFAULT_PATH
    local method = (type(ctx.args.method) == "string" and trim_ws(ctx.args.method) ~= "")
      and trim_ws(ctx.args.method):upper() or "HEAD"
    local review_scope = type(ctx.args.affected_release_review) == "string"
      and ctx.args.affected_release_review or REVIEW_SCOPE_DEFAULT

    -- Opt-in NGINX/lighttpd affected-release review requires Scribe's pure Go
    -- `release` library; fail closed BEFORE any dial when it is unavailable.
    if review_scope == "all" and not REVIEW_RELEASE then
      return {
        identity = {
          confidence = "none",
          basis = "No request was sent: the required release matcher library is unavailable.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = "Affected-release review was selected, but this Scribe runtime does not expose the required pure Go 'release' matcher library; no request was sent.",
          observations = {
            checked_path = path,
            http_method = method,
            classification = "release_matcher_unavailable",
            matcher_engine = "unavailable",
            affected_release_review = review_summary("release_helper_unavailable", nil, nil, 0, 0, false),
          },
        },
        reason = {
          code = "release_matcher_unavailable",
          detail = "Scribe runtime lacks the required pure Go 'release' built-in library; failing closed with zero requests and zero findings.",
        },
      }
    end

    local res
    if method == "GET" then
      res = ctx.http_get(path)
    else
      res = ctx.http_head(path)
    end

    local result = observe_release_response(ctx, path, method, res)
    -- Reuse the same observation: the review reads the Server header from the
    -- response above and never issues a request of its own.
    if review_scope == "all" and res.ok and not res.header_truncated("server") then
      result = merge_affected_release_review(result, evaluate_affected_release_review(res.header_values("server")))
    end
    return result
  end,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
