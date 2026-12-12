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
-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT

local POLICY = "https://www.mediawiki.org/wiki/Version_lifecycle"
local ARCHIVE = "https://releases.wikimedia.org/mediawiki/"
local SITEINFO = "https://www.mediawiki.org/wiki/API:Siteinfo"
local QUERY = "?action=query&meta=siteinfo&siprop=general&format=json&formatversion=2"

-- Archive timestamps bound which exact stable releases can be recognized.
-- The lifecycle table gives end-of-life to day or month precision.
local CALENDAR = {
  ["1.42"] = { cutoff = "2025-06-30", published = { [0] = "2024-06-27",
    "2024-06-27", "2024-09-30", "2024-10-01", "2025-02-03", "2025-02-03",
    "2025-04-10", "2025-06-30",
  } },
  ["1.43"] = { cutoff = "2027-12", published = { [0] = "2024-12-21",
    "2025-04-10", "2025-06-30", "2025-07-01", "2025-10-02", "2025-10-03",
    "2025-12-10", "2026-03-31", "2026-04-01", "2026-06-29", "2026-10-01",
    "2026-10-02", "2026-11-19", "2026-11-30",
  } },
  ["1.44"] = { cutoff = "2026-07-31", published = { [0] = "2025-07-02",
    "2025-10-02", "2025-10-03", "2025-12-10", "2026-03-31", "2026-04-01",
    "2026-06-29",
  } },
  ["1.45"] = { cutoff = "2026-12", published = { [0] = "2025-12-04",
    "2025-12-10", "2026-03-31", "2026-04-01", "2026-06-29", "2026-10-01",
    "2026-10-02", "2026-11-19", "2026-11-30",
  } },
  ["1.46"] = { cutoff = "2027-07", published = { [0] = "2026-06-30",
    "2026-10-01", "2026-10-02", "2026-11-19", "2026-11-30",
  } },
  ["1.47"] = { cutoff = "2029-11", published = { [0] = "2026-11-30",
  } },
}

-- The HTTP response limit bounds the JSON document. Preserve string escapes as supplied so
-- escaped spellings cannot establish identity. Reject escaped or repeated keys
-- anywhere in the document to avoid ambiguous declarations.
local function decode_json_object(body)
  local cursor = 1
  local function take(pattern, adjacent)
    local prefix = adjacent and "^" or "^[ \t\r\n]*"
    local first, last, capture = body:find(prefix .. pattern, cursor)
    if first then
      cursor = last + 1
      return capture or true
    end
  end

  local function read_string()
    if not take('"') then return nil end
    local start = cursor
    while true do
      local stop = body:find('["\\%c]', cursor)
      if not stop then return nil end
      local char = body:sub(stop, stop)
      if char == '"' then
        cursor = stop + 1
        return body:sub(start, stop - 1)
      end
      if char ~= "\\" then return nil end
      local escaped = body:sub(stop + 1, stop + 1)
      if escaped == "u" and body:sub(stop + 2, stop + 5):match("^%x%x%x%x$") then
        cursor = stop + 6
      elseif escaped ~= "" and ('"\\/bfnrt'):find(escaped, 1, true) then
        cursor = stop + 2
      else
        return nil
      end
    end
  end

  local read_value
  local function read_container(depth, object)
    local result = {}
    local close = object and "}" or "%]"
    if take(close) then return result end
    repeat
      local key = #result + 1
      if object then
        key = read_string()
        if not key or key:find("\\", 1, true) or result[key] ~= nil or not take(":") then return nil end
      end
      local value = read_value(depth + 1)
      if value == nil then return nil end
      result[key] = value
      if take(close) then return result end
    until not take(",")
  end

  local null = {}
  function read_value(depth)
    if depth > 12 then return nil end
    if take("{") then return read_container(depth, true) end
    if take("%[") then return read_container(depth, false) end
    if take("true") then return true end
    if take("false") then return false end
    if take("null") then return null end
    local number = take("(%-?[1-9]%d*)") or take("(%-?0)")
    if number then
      local first = cursor - #number
      if take("%.", true) and not take("%d+", true) then return nil end
      if take("[eE]", true) and not take("[+%-]?%d+", true) then return nil end
      return tonumber(body:sub(first, cursor - 1))
    end
    return read_string()
  end

  if not take("{") then return nil end
  local document = read_container(1, true)
  if document and take("$") then return document end
end

local function single_header(resp, name)
  local values = resp.header_values(name)
  if #values == 1 and not resp.header_truncated(name) then return values[1] end
end

-- Lifecycle rules read at most this many body bytes. The module read window is
-- larger for the affected-release review, so enforce the lifecycle bound here.
local LIFECYCLE_READ_BYTES = 16384

local function direct_response(resp, media_type)
  if resp.status ~= 200 or not resp.origin_scheme or not resp.headers_complete
      or not resp.body_available or resp.body_truncated
      or resp.body_bytes > LIFECYCLE_READ_BYTES then return false end
  for _, header in ipairs({ "age", "via", "x-cache", "content-encoding", "content-disposition" }) do
    if resp.has_header(header) then return false end
  end
  local media = single_header(resp, "content-type")
  if not media then return false end
  local content_type = media:lower()
  return content_type == media_type
      or content_type:match("^" .. media_type .. "[ \t]*;[ \t]*charset[ \t]*=[ \t]*utf%-8$") ~= nil
end

local function mediawiki_release(resp)
  if not direct_response(resp, "application/json") or resp.has_header("mediawiki-api-error") then return nil end
  local doc = decode_json_object(resp.body_slice)
  if not doc or doc.batchcomplete ~= true or doc.error ~= nil or doc.errors ~= nil
      or doc.warnings ~= nil or doc.continue ~= nil or type(doc.query) ~= "table" then return nil end
  local general = doc.query.general
  if type(general) ~= "table" then return nil end
  for _, field in ipairs({ "mainpage", "sitename", "base", "generator", "lang",
      "server", "servername", "articlepath", "script", "wikiid" }) do
    if type(general[field]) ~= "string" or general[field] == "" then return nil end
  end
  if not general.base:match("^https?://") or general.script:sub(1, 1) ~= "/"
      or general.articlepath:sub(1, 1) ~= "/" or type(general.rtl) ~= "boolean"
      or type(general.timeoffset) ~= "number" or type(general.fallback) ~= "table" then return nil end
  return general.generator:match("^MediaWiki (%d+%.%d+%.%d+)$")
end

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

local function receipt_date(resp)
  local observed = resp.observed_at
  return observed and observed:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%d[.%d]*Z$")
end

local function observe_mediawiki(resp)

  local version = mediawiki_release(resp)
  local parsed = version and release and release.parse and release.parse(version, "numeric")
  if not parsed or parsed.canonical ~= version or parsed.backport_risk or #parsed.components ~= 3 then
    return assessment("inconclusive", "A complete MediaWiki Siteinfo runtime release could not be established.")
  end

  local major, minor, patch = table.unpack(parsed.components)
  local term = CALENDAR[major .. "." .. minor]
  local published = term and term.published[patch]
  local evaluated_at = resp.observed_at
  local date = receipt_date(resp)
  if not published or not date or date < published then
    return assessment("inconclusive", "The release publication or observation date is outside the known calendar.")
  end

  local cutoff = term.cutoff
  local evaluation_date = date:sub(1, #cutoff)
  if evaluation_date == cutoff then
    return assessment("inconclusive", "The observation falls within the published end-of-life day or month.")
  end
  local observations = { deployment_support = "unknown", end_of_support = cutoff }
  if evaluation_date < cutoff then
    return assessment("not_matched", "MediaWiki core is within its published upstream security-support term.", observations)
  end
  local summary = "MediaWiki core is past its published upstream security-support term."
  return assessment("matched", summary, observations, {{
    id = "mediawiki-eol",
    title = "MediaWiki release has reached upstream end of security support",
    severity = "medium",
    evidence = summary,
    references = { POLICY, ARCHIVE, SITEINFO },
    metadata = {
      product = "MediaWiki", release = version, component = "core",
      source_kind = "mediawiki_action_api_siteinfo", support_tier = "upstream_security_support",
      end_of_support = cutoff, evaluated_at = evaluated_at, response_status = resp.status,
      credentialless = true,
    },
  }})
end

local DRUPAL = {
  ["7"] = { cutoff = "2025-01-05", reference = "https://www.drupal.org/psa-2023-06-07", site = "http://drupal.org" },
  -- The original Drupal 8 announcement gave November 2. Upstream published
  -- 8.9.20 on November 17 and records that later date in its lifecycle history.
  ["8"] = {
    cutoff = "2021-11-17", reference = "https://www.drupal.org/project/drupal/releases/8.9.20",
    site = "https://www.drupal.org",
  },
  ["9"] = { cutoff = "2023-11-01", reference = "https://www.drupal.org/psa-2023-11-01", site = "https://www.drupal.org" },
}

local function observe_drupal(resp)
  local generator = direct_response(resp, "text/html") and single_header(resp, "x-generator")
  local major, site
  if generator then major, site = generator:match("^Drupal (%d+) %(([^()]+)%)$") end
  local term = DRUPAL[major]
  local date = receipt_date(resp)
  if not term or site ~= term.site or not date or date <= term.cutoff then
    return assessment("inconclusive", "The response did not establish a Drupal core major past its whole-major cutoff.")
  end
  local summary = "The declared Drupal core major is past its published upstream security-support term."
  return assessment("matched", summary, { deployment_support = "unknown" }, {{
    id = "drupal-core-eol",
    title = "Drupal core release has reached upstream end of security support",
    severity = "medium",
    evidence = summary,
    references = { term.reference, "https://www.drupal.org/about/core/policies/core-release-cycles/schedule#major-eol" },
    metadata = {
      product = "Drupal", component = "core", release_major = tonumber(major), release_precision = "major",
      source_kind = "drupal_core_x_generator", support_tier = "upstream_security_support",
      end_of_support = term.cutoff, evaluated_at = resp.observed_at, response_status = resp.status,
      credentialless = true,
    },
  }})
end

local ZABBIX_POLICY = "https://www.zabbix.com/life_cycle_and_release_policy"
local ZABBIX_QUERY = '{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}'
local ZABBIX = {
  ["6.0"] = { cutoff = "2027-02-28", published = {
    [0] = "2022-02-15", [1] = "2022-03-01", [2] = "2022-03-14", [3] = "2022-04-04",
    [4] = "2022-05-03", [5] = "2022-05-30", [6] = "2022-06-27", [7] = "2022-07-25",
    [8] = "2022-08-29", [9] = "2022-09-21", [10] = "2022-11-02", [11] = "2022-11-28",
    [12] = "2022-12-05", [13] = "2023-02-01", [14] = "2023-03-08", [15] = "2023-03-31",
    [16] = "2023-04-11", [17] = "2023-04-24", [18] = "2023-05-30", [19] = "2023-06-27",
    [20] = "2023-07-31", [21] = "2023-08-22", [22] = "2023-09-25", [23] = "2023-10-31",
    [24] = "2023-11-30", [25] = "2023-12-13", [26] = "2024-01-29", [27] = "2024-02-26",
    [28] = "2024-03-25", [29] = "2024-04-22", [30] = "2024-05-21", [31] = "2024-06-17",
    [32] = "2024-07-15", [33] = "2024-08-13", [34] = "2024-09-26", [35] = "2024-10-21",
    [36] = "2024-11-19", [37] = "2024-12-17", [38] = "2025-01-27", [39] = "2025-02-24",
    [40] = "2025-04-22", [41] = "2025-08-19", [42] = "2025-09-30", [43] = "2025-12-17",
    [44] = "2026-02-11", [45] = "2026-03-10", [46] = "2026-05-05", [47] = "2026-07-07",
    [48] = "2026-07-28", [49] = "2026-10-20",
  } },
  ["7.2"] = { unsupported_as_of = "2026-12-11", published = {
    [0] = "2024-12-10", [1] = "2024-12-20", [2] = "2025-01-06", [3] = "2025-01-28",
    [4] = "2025-02-25", [5] = "2025-03-27", [6] = "2025-04-23", [7] = "2025-05-20",
    [8] = "2025-06-18", [9] = "2025-06-20", [10] = "2025-06-27", [11] = "2025-07-22",
    [12] = "2025-08-19", [13] = "2025-10-01", [14] = "2025-10-28", [15] = "2025-12-17",
  } },
}

local function observe_zabbix(resp)
  local methods = single_header(resp, "access-control-allow-methods")
  local headers = (single_header(resp, "access-control-allow-headers") or ""):lower()
  local frontend_shape
  if methods == "POST" and headers == "content-type" then
    frontend_shape = "6.0"
  elseif methods == "POST,OPTIONS" and headers == "content-type,authorization" then
    frontend_shape = "7.2"
  end
  local response
  if frontend_shape and direct_response(resp, "application/json")
      and single_header(resp, "access-control-allow-origin") == "*"
      and single_header(resp, "access-control-max-age") == "1000" then
    response = decode_json_object(resp.body_slice)
  end
  local version
  if response and response.jsonrpc == "2.0" and math.type(response.id) == "integer" and response.id == 1
      and type(response.result) == "string" and response.result:match("^%d+%.%d+%.%d+$") then
    local count = 0
    for _ in pairs(response) do count = count + 1 end
    if count == 3 then version = response.result end
  end
  local parsed = version and release and release.parse and release.parse(version, "numeric")
  if not parsed or parsed.canonical ~= version or parsed.backport_risk or #parsed.components ~= 3 then
    return assessment("inconclusive", "The response did not establish an exact Zabbix frontend API release.")
  end
  local major, minor, patch = table.unpack(parsed.components)
  local branch = major .. "." .. minor
  local term = branch == frontend_shape and ZABBIX[branch]
  local date = receipt_date(resp)
  local publication = term and term.published[patch]
  if not publication or not date or date < publication then
    return assessment("inconclusive", "The Zabbix frontend API release is outside the verified upstream calendar.")
  end

  local observations = { deployment_support = "unknown", server_daemon_release = "unknown" }
  if term.cutoff and date < term.cutoff then
    return assessment("not_matched", "The Zabbix frontend API branch is within its published limited support term.", observations)
  end
  if (term.cutoff and date <= term.cutoff) or (term.unsupported_as_of and date < term.unsupported_as_of) then
    return assessment("inconclusive", "The observation does not establish that upstream limited support has ended.", observations)
  end

  local docs = "https://www.zabbix.com/documentation/" .. branch .. "/en/manual/api/reference/apiinfo/version"
  local summary = "The declared Zabbix web frontend API branch is outside upstream security support."
  return assessment("matched", summary, observations, {{
    id = "zabbix-eol",
    title = "Zabbix web frontend API release has reached upstream end of security support",
    severity = "medium",
    evidence = summary,
    references = { docs, ZABBIX_POLICY },
    metadata = {
      product = "Zabbix", component = "web_frontend_api", release = version, release_precision = "exact",
      source_kind = "zabbix_apiinfo_version", support_tier = "upstream_security_support",
      end_of_support = term.cutoff, unsupported_as_of = term.unsupported_as_of,
      evaluated_at = resp.observed_at, response_status = resp.status, credentialless = true,
    },
  }})
end

-- Affected-release review for WordPress, Drupal, Joomla and phpMyAdmin core.
-- Ported from cms-release (sirius-scripts PR #58) so one module reads each
-- product's selected resource once. The extractors, rule ranges and advisory
-- metadata below are unchanged from that module; each emitted finding still
-- maps to SIRIUS-REVIEW-<CVE> through metadata.evidence_class=affected_release.
local CmsReview = (function()
local PRODUCT_LABELS = {
  wordpress = "WordPress",
  drupal = "Drupal",
  joomla = "Joomla",
  phpmyadmin = "phpMyAdmin",
}

local MAX_SCAN_BYTES = 524288

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function trim(s)
  if type(s) ~= "string" then return "" end
  return s:match("^%s*(.-)%s*$") or ""
end

local function valid_path(value)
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

local function header_first(headers, name)
  if type(headers) ~= "table" then return nil end
  local values = headers[name]
  if type(values) ~= "table" or type(values[1]) ~= "string" then
    return nil
  end
  return values[1]
end

local function media_type(headers)
  local raw = header_first(headers, "content-type")
  if not raw then return nil end
  local semi = find_plain(raw, ";", 1)
  if semi then
    raw = raw:sub(1, semi - 1)
  end
  return trim(raw):lower()
end

local function strip_html_comments(s)
  local out = {}
  local pos = 1
  local len = #s
  local steps = 0
  while pos <= len and steps < 512 do
    steps = steps + 1
    local cs = find_plain(s, "<!--", pos)
    if not cs then
      out[#out + 1] = s:sub(pos)
      break
    end
    if cs > pos then
      out[#out + 1] = s:sub(pos, cs - 1)
    end
    local _, ce_e = find_plain(s, "-->", cs + 4)
    if not ce_e then
      break
    end
    out[#out + 1] = " "
    pos = ce_e + 1
  end
  if pos <= len and steps >= 512 then
    out[#out + 1] = s:sub(pos)
  end
  return table.concat(out)
end

local function is_ascii_ws(b)
  return b == 32 or b == 9 or b == 10 or b == 13
end

local function parse_tag_attrs(tag_text)
  local attrs = {}
  local len = #tag_text
  local pos = 1
  local first_ws = tag_text:find("%s")
  if not first_ws then return attrs end
  pos = first_ws + 1
  local iter = 0
  while pos <= len and iter < 32 do
    iter = iter + 1
    while pos <= len and (is_ascii_ws(tag_text:byte(pos)) or tag_text:byte(pos) == 47) do
      pos = pos + 1
    end
    if pos > len or tag_text:byte(pos) == 62 then
      break
    end
    local name_start = pos
    while pos <= len do
      local b = tag_text:byte(pos)
      if is_ascii_ws(b) or b == 61 or b == 62 or b == 47 then
        break
      end
      pos = pos + 1
    end
    local name = tag_text:sub(name_start, pos - 1):lower()
    while pos <= len and is_ascii_ws(tag_text:byte(pos)) do
      pos = pos + 1
    end
    local val = ""
    if pos <= len and tag_text:byte(pos) == 61 then
      pos = pos + 1
      while pos <= len and is_ascii_ws(tag_text:byte(pos)) do
        pos = pos + 1
      end
      if pos <= len then
        local q = tag_text:byte(pos)
        if q == 34 or q == 39 then
          pos = pos + 1
          local val_start = pos
          local close_q = find_plain(tag_text, string.char(q), pos)
          if close_q then
            val = tag_text:sub(val_start, close_q - 1)
            pos = close_q + 1
          else
            val = tag_text:sub(val_start)
            pos = len + 1
          end
        else
          local val_start = pos
          while pos <= len do
            local b = tag_text:byte(pos)
            if is_ascii_ws(b) or b == 62 then
              break
            end
            pos = pos + 1
          end
          val = tag_text:sub(val_start, pos - 1)
        end
      end
    end
    if name ~= "" and attrs[name] == nil then
      attrs[name] = trim(val)
    end
  end
  return attrs
end

local function has_prerelease_marker(low)
  if low:find("%-alpha") or low:find("%-beta") or low:find("%-rc")
    or low:find("%-dev") or low:find("%-pre") or low:find("%-snapshot")
    or low:find("%-nightly") or low:find("%.alpha") or low:find("%.beta")
    or low:find("%.rc") or low:find("~alpha") or low:find("~beta")
    or low:find("~rc") or low:find("^%d+%.%d+[%.%d]*[ab]%d+$")
    or low:find("^%d+%.%d+[%.%d]*rc%d*$")
    or low:find("^%d+%.%d+[%.%d]*dev$") then
    return true
  end
  if low:find("alpha", 1, true) or low:find("beta", 1, true)
    or low:find("rc%d") or low:find("%-rc") or low:find("dev", 1, true)
    or low:find("nightly", 1, true) or low:find("snapshot", 1, true) then
    return true
  end
  return false
end

local function has_distro_backport_marker(low)
  if low:find("%+deb") or low:find("%-deb") or low:find("~deb")
    or low:find("deb%d") or low:find("debian", 1, true)
    or low:find("ubuntu", 1, true) or low:find("bpo", 1, true)
    or low:find("dfsg", 1, true) or low:find("%+ds")
    or low:find("el%d") or low:find("rhel", 1, true)
    or low:find("centos", 1, true) or low:find("fedora", 1, true)
    or low:find("fc%d") or low:find("suse", 1, true)
    or low:find("alpine", 1, true) or low:find("amzn", 1, true)
    or low:find("backport", 1, true) or low:find("distro", 1, true)
    or low:find("bitnami", 1, true) or low:find("plesk", 1, true)
    or low:find("+", 1, true) or low:find("~", 1, true) then
    return true
  end
  return false
end

local function parse_numeric_parts(ver)
  if type(ver) ~= "string" or ver == "" or #ver > 32 then
    return nil
  end
  if not ver:match("^[%d%.]+$") or ver:sub(1, 1) == "." or ver:sub(-1) == "." or ver:find("..", 1, true) then
    return nil
  end
  local parts = {}
  local pos = 1
  local len = #ver
  while pos <= len do
    local dot = find_plain(ver, ".", pos)
    local seg
    if dot then
      seg = ver:sub(pos, dot - 1)
      pos = dot + 1
    else
      seg = ver:sub(pos)
      pos = len + 1
    end
    if seg == "" or (#seg > 1 and seg:sub(1, 1) == "0") then
      return nil
    end
    local n = tonumber(seg)
    if type(n) ~= "number" or n ~= n or n < 0 or n % 1 ~= 0 then
      return nil
    end
    parts[#parts + 1] = n
  end
  return parts
end

local function starts_with_token(s, prefix)
  if s:sub(1, #prefix) ~= prefix then
    return false
  end
  local nxt = s:sub(#prefix + 1, #prefix + 1)
  return nxt == "" or nxt:match("%W") ~= nil
end

-- Classifies a raw extracted version token against product precision,
-- prerelease, and distro/backport rules before release.match_rules is called.
local function validate_product_version(product, raw_token, trailing_context)
  local token = trim(raw_token)
  if token == "" then
    return nil, "missing_version", false
  end
  token = token:gsub("[,;:%)%]]+$", "")
  if token == "" then
    return nil, "missing_version", false
  end

  local low = token:lower()
  local trail_low = trim(trailing_context or ""):lower()

  if has_prerelease_marker(low)
    or trail_low:match("^%-?rc%d*")
    or trail_low:match("^%-?beta%d*")
    or trail_low:match("^%-?alpha%d*")
    or starts_with_token(trail_low, "-dev")
    or starts_with_token(trail_low, "dev") then
    return nil, "prerelease_ambiguous", false
  end

  if has_distro_backport_marker(low)
    or trail_low:match("^%(?ubuntu")
    or trail_low:match("^%(?debian")
    or trail_low:match("^%(?deb%d")
    or trail_low:match("^%(?el%d")
    or trail_low:match("^%(?rhel")
    or trail_low:match("^%(?centos")
    or trail_low:match("^%(?alpine")
    or trail_low:match("^%(?backport") then
    return nil, "backport_risk", true
  end

  if low:find("-", 1, true) then
    if low:match("^%d+%.%d+[%.%d]*%-%d+$") or low:match("^%d+%.%d+[%.%d]*%-[a-z]") then
      return nil, "backport_risk", true
    end
    return nil, "malformed_version", false
  end

  local parts = parse_numeric_parts(token)
  if not parts then
    return nil, "malformed_version", false
  end

  if product == "wordpress" then
    if #parts == 1 then
      return nil, "major_only_version", false
    end
    if #parts > 3 then
      return nil, "malformed_version", false
    end
    if #parts == 2 then
      return string.format("%d.%d.0", parts[1], parts[2]), nil, false
    end
    return string.format("%d.%d.%d", parts[1], parts[2], parts[3]), nil, false
  elseif product == "drupal" then
    if #parts == 1 then
      return nil, "major_only_version", false
    end
    if #parts == 2 then
      if parts[1] <= 7 then
        return string.format("%d.%d", parts[1], parts[2]), nil, false
      end
      return nil, "insufficient_version_precision", false
    end
    if #parts == 3 then
      return string.format("%d.%d.%d", parts[1], parts[2], parts[3]), nil, false
    end
    return nil, "malformed_version", false
  elseif product == "joomla" then
    if #parts == 1 then
      return nil, "major_only_version", false
    end
    if #parts ~= 3 then
      return nil, "insufficient_version_precision", false
    end
    return string.format("%d.%d.%d", parts[1], parts[2], parts[3]), nil, false
  elseif product == "phpmyadmin" then
    if #parts == 1 then
      return nil, "major_only_version", false
    end
    if #parts == 2 then
      return nil, "insufficient_version_precision", false
    end
    if #parts == 3 then
      return string.format("%d.%d.%d", parts[1], parts[2], parts[3]), nil, false
    elseif #parts == 4 then
      return string.format("%d.%d.%d.%d", parts[1], parts[2], parts[3], parts[4]), nil, false
    end
    return nil, "malformed_version", false
  end

  return nil, "unsupported_product", false
end

local function header_signals_other_cms(headers, own_product)
  local xgen = header_first(headers, "x-generator")
  if xgen then
    local low = xgen:lower()
    if own_product ~= "wordpress" and low:find("wordpress", 1, true) then return true end
    if own_product ~= "drupal" and low:find("drupal", 1, true) then return true end
    if own_product ~= "joomla" and low:find("joomla", 1, true) then return true end
    if own_product ~= "phpmyadmin" and low:find("phpmyadmin", 1, true) then return true end
  end
  return false
end

local function scan_html_meta_generators(body)
  local lower = body:lower()
  local entries = {}
  local pos = 1
  local count = 0
  while pos <= #lower and count < 128 do
    local s = find_plain(lower, "<meta", pos)
    if not s then break end
    local after = lower:byte(s + 5)
    if after and is_ascii_ws(after) then
      local gt = find_plain(body, ">", s + 5)
      if not gt then break end
      count = count + 1
      local attrs = parse_tag_attrs(body:sub(s, gt))
      if attrs.name and attrs.name:lower() == "generator" then
        entries[#entries + 1] = attrs.content or ""
      end
      pos = gt + 1
    else
      pos = s + 5
    end
  end
  return entries
end

local function meta_signals_other_cms(meta_entries, own_product)
  for _, content in ipairs(meta_entries) do
    local low = trim(content):lower()
    if own_product ~= "wordpress" and starts_with_token(low, "wordpress") then return true end
    if own_product ~= "drupal" and starts_with_token(low, "drupal") then return true end
    if own_product ~= "joomla" and (starts_with_token(low, "joomla") or starts_with_token(low, "joomla!")) then return true end
    if own_product ~= "phpmyadmin" and starts_with_token(low, "phpmyadmin") then return true end
  end
  return false
end

local function body_has_other_cms_markers(stripped, lower_stripped, own_product)
  if own_product ~= "joomla" and lower_stripped:find("<name>files_joomla</name>", 1, true) then
    return true
  end
  if own_product ~= "phpmyadmin" and lower_stripped:find("<title>phpmyadmin", 1, true) then
    return true
  end
  if own_product ~= "drupal" and stripped:match("Drupal%s+%d+%.%d+") then
    return true
  end
  return false
end

local function extract_wordpress(resp, body, lower_body)
  if header_signals_other_cms(resp.headers, "wordpress") then
    return nil, nil, "cross_product_mismatch", false
  end
  local meta_entries = scan_html_meta_generators(body)
  if meta_signals_other_cms(meta_entries, "wordpress")
    or body_has_other_cms_markers(body, lower_body, "wordpress") then
    return nil, nil, "cross_product_mismatch", false
  end

  local candidates = {}
  local saw_bare_wp = false
  local first_err_reason = nil
  local saw_backport = false

  for _, content in ipairs(meta_entries) do
    local cleaned = trim(content)
    local low = cleaned:lower()
    if starts_with_token(low, "wordpress") then
      local rest = trim(cleaned:sub(10))
      if rest == "" then
        saw_bare_wp = true
      else
        local tok, trail = rest:match("^([^%s]+)%s*(.*)$")
        if tok and tok:sub(1, 1):match("%d") then
          candidates[#candidates + 1] = { raw = tok, trail = trail, source = "html_meta_generator" }
        else
          saw_bare_wp = true
        end
      end
    end
  end

  -- Also support RSS/Atom <generator> declarations on WordPress feeds.
  local pos = 1
  local gen_count = 0
  while pos <= #lower_body and gen_count < 32 do
    local gs = find_plain(lower_body, "<generator", pos)
    if not gs then break end
    local after = lower_body:byte(gs + 10)
    if after and (is_ascii_ws(after) or after == 62) then
      local gt = find_plain(body, ">", gs + 10)
      if not gt then break end
      gen_count = gen_count + 1
      local attrs = parse_tag_attrs(body:sub(gs, gt))
      if attrs.uri and attrs.uri:lower():find("wordpress.org", 1, true) then
        if attrs.version and attrs.version ~= "" then
          candidates[#candidates + 1] = { raw = attrs.version, trail = "", source = "feed_generator" }
        else
          saw_bare_wp = true
        end
      end
      local _, end_e = find_plain(lower_body, "</generator>", gt + 1)
      if end_e then
        local inner = trim(body:sub(gt + 1, end_e - 12))
        local inner_low = inner:lower()
        local rss_v = inner:match("^[Hh][Tt][Tt][Pp][Ss]?://[Ww][Oo][Rr][Dd][Pp][Rr][Ee][Ss][Ss]%.[Oo][Rr][Gg]/%?[Vv]=([^%s<>\"]+)")
        if rss_v and rss_v ~= "" then
          candidates[#candidates + 1] = { raw = rss_v, trail = "", source = "rss_generator" }
        elseif starts_with_token(inner_low, "wordpress") then
          saw_bare_wp = true
        end
        pos = end_e + 1
      else
        pos = gt + 1
      end
    else
      pos = gs + 10
    end
  end

  if #candidates == 0 then
    if saw_bare_wp then
      return nil, nil, "missing_version", false
    end
    return nil, nil, "product_not_attributed", false
  end

  local resolved = nil
  local resolved_source = nil
  for _, cand in ipairs(candidates) do
    local norm, err_reason, is_bp = validate_product_version("wordpress", cand.raw, cand.trail)
    if is_bp then
      saw_backport = true
    end
    if not norm then
      first_err_reason = first_err_reason or err_reason
    else
      if resolved and resolved ~= norm then
        return nil, nil, "conflicting_version_signals", false
      end
      resolved = norm
      resolved_source = resolved_source or cand.source
    end
  end

  if saw_backport then
    return nil, nil, "backport_risk", true
  end
  if not resolved or first_err_reason ~= nil then
    return nil, nil, first_err_reason or "malformed_version", false
  end
  return resolved, resolved_source, nil, false
end

local function extract_drupal_token_from_text(text)
  local pos = 1
  local iter = 0
  local first_major_only = nil
  while pos <= #text and iter < 64 do
    iter = iter + 1
    local ds, de = find_plain(text, "Drupal", pos)
    if not ds then break end
    local prev = ds > 1 and text:sub(ds - 1, ds - 1) or ""
    if prev == "" or not prev:match("[%w_]") then
      local after_slice = text:sub(de + 1, de + 96)
      local sp, tok, trail = after_slice:match("^(%s+)([0-9][^%s,;<>\"'%)]*)%s*(.*)$")
      if sp and tok then
        local clean_tok = tok:gsub("[%.]+$", "")
        if clean_tok:match("^%d+$") then
          if not first_major_only then
            first_major_only = clean_tok
          end
        else
          return clean_tok, trail
        end
      end
    end
    pos = de + 1
  end
  if first_major_only then
    return first_major_only, ""
  end
  return nil, nil
end

local function extract_drupal(resp, body, lower_body)
  if header_signals_other_cms(resp.headers, "drupal") then
    return nil, nil, "cross_product_mismatch", false
  end
  local meta_entries = scan_html_meta_generators(body)
  if meta_signals_other_cms(meta_entries, "drupal") then
    return nil, nil, "cross_product_mismatch", false
  end
  if lower_body:find("<name>files_joomla</name>", 1, true)
    or lower_body:find("<title>phpmyadmin", 1, true) then
    return nil, nil, "cross_product_mismatch", false
  end

  local header_major = nil
  local exact_candidates = {}
  local saw_major_only = false

  local xgen = header_first(resp.headers, "x-generator")
  if xgen and starts_with_token(xgen:lower(), "drupal") then
    local rest = trim(xgen:sub(7))
    local tok, trail = rest:match("^([^%s%(%);,]+)%s*(.*)$")
    if tok and tok:match("^%d+$") then
      header_major = tonumber(tok)
      saw_major_only = true
    elseif tok and tok:sub(1, 1):match("%d") then
      exact_candidates[#exact_candidates + 1] = { raw = tok, trail = trail, source = "x_generator_header" }
    else
      saw_major_only = true
    end
  end

  for _, content in ipairs(meta_entries) do
    local cleaned = trim(content)
    if starts_with_token(cleaned:lower(), "drupal") then
      local rest = trim(cleaned:sub(7))
      local tok, trail = rest:match("^([^%s%(%);,]+)%s*(.*)$")
      if tok and tok:match("^%d+$") then
        local m = tonumber(tok)
        if header_major and m and header_major ~= m then
          return nil, nil, "conflicting_version_signals", false
        end
        header_major = header_major or m
        saw_major_only = true
      elseif tok and tok:sub(1, 1):match("%d") then
        exact_candidates[#exact_candidates + 1] = { raw = tok, trail = trail, source = "html_meta_generator" }
      else
        saw_major_only = true
      end
    end
  end

  local body_tok, body_trail = extract_drupal_token_from_text(body)
  if body_tok then
    if body_tok:match("^%d+$") then
      local m = tonumber(body_tok)
      if header_major and m and header_major ~= m then
        return nil, nil, "conflicting_version_signals", false
      end
      saw_major_only = true
    else
      local src = find_plain(lower_body, "<html", 1) and "published_version_string" or "changelog_txt"
      exact_candidates[#exact_candidates + 1] = { raw = body_tok, trail = body_trail, source = src }
    end
  end

  if #exact_candidates == 0 then
    if saw_major_only then
      return nil, nil, "major_only_version", false
    end
    return nil, nil, "product_not_attributed", false
  end

  local resolved = nil
  local resolved_source = nil
  local first_err = nil
  local saw_backport = false

  for _, cand in ipairs(exact_candidates) do
    local norm, err_reason, is_bp = validate_product_version("drupal", cand.raw, cand.trail)
    if is_bp then
      saw_backport = true
    end
    if not norm then
      first_err = first_err or err_reason
    else
      local major = tonumber(norm:match("^(%d+)"))
      if header_major and major and header_major ~= major then
        return nil, nil, "conflicting_version_signals", false
      end
      if resolved and resolved ~= norm then
        return nil, nil, "conflicting_version_signals", false
      end
      resolved = norm
      resolved_source = resolved_source or cand.source
    end
  end

  if saw_backport then
    return nil, nil, "backport_risk", true
  end
  if not resolved or first_err ~= nil then
    return nil, nil, first_err or "malformed_version", false
  end
  return resolved, resolved_source, nil, false
end

local function extract_xml_tag_values(body, lower_body, tag_name)
  local values = {}
  local open_needle = "<" .. tag_name
  local close_needle = "</" .. tag_name .. ">"
  local pos = 1
  local count = 0
  while pos <= #lower_body and count < 16 do
    local s = find_plain(lower_body, open_needle, pos)
    if not s then break end
    local after = lower_body:byte(s + #open_needle)
    if after and (after == 62 or is_ascii_ws(after)) then
      local gt = find_plain(body, ">", s + #open_needle)
      if not gt then break end
      local _, ce = find_plain(lower_body, close_needle, gt + 1)
      if not ce then
        return nil, "truncated_xml_element"
      end
      count = count + 1
      values[#values + 1] = trim(body:sub(gt + 1, ce - #close_needle))
      pos = ce + 1
    else
      pos = s + #open_needle
    end
  end
  return values, nil
end

local function extract_joomla(resp, body, lower_body)
  if header_signals_other_cms(resp.headers, "joomla") then
    return nil, nil, "cross_product_mismatch", false
  end
  local meta_entries = scan_html_meta_generators(body)
  if meta_signals_other_cms(meta_entries, "joomla")
    or body_has_other_cms_markers(body, lower_body, "joomla") then
    return nil, nil, "cross_product_mismatch", false
  end

  local names, name_err = extract_xml_tag_values(body, lower_body, "name")
  if name_err then
    return nil, nil, name_err, false
  end
  local has_files_joomla = false
  local has_non_core_name = false
  for _, n in ipairs(names) do
    local nl = n:lower()
    if nl == "files_joomla" or nl == "joomla" then
      has_files_joomla = true
    elseif nl ~= "" then
      has_non_core_name = true
    end
  end
  if has_non_core_name and not has_files_joomla then
    return nil, nil, "non_core_extension", false
  end

  local has_extension_tag = false
  local ext_pos = find_plain(lower_body, "<extension", 1)
  if ext_pos then
    local after = lower_body:byte(ext_pos + 10)
    if after and (is_ascii_ws(after) or after == 62) then
      local gt = find_plain(body, ">", ext_pos + 10)
      if gt then
        has_extension_tag = true
      end
    end
  end

  if not has_files_joomla and not has_extension_tag then
    return nil, nil, "product_not_attributed", false
  end

  local versions, ver_err = extract_xml_tag_values(body, lower_body, "version")
  if ver_err then
    return nil, nil, ver_err, false
  end
  if #versions == 0 then
    return nil, nil, "missing_version", false
  end

  local resolved = nil
  for _, raw_v in ipairs(versions) do
    local tok, trail = raw_v:match("^([^%s]+)%s*(.*)$")
    local norm, err_reason, is_bp = validate_product_version("joomla", tok or raw_v, trail)
    if is_bp then
      return nil, nil, "backport_risk", true
    end
    if not norm then
      return nil, nil, err_reason or "malformed_version", false
    end
    if resolved and resolved ~= norm then
      return nil, nil, "conflicting_version_signals", false
    end
    resolved = norm
  end

  return resolved, "joomla_manifest_xml", nil, false
end

local function extract_phpmyadmin(resp, body, lower_body)
  if header_signals_other_cms(resp.headers, "phpmyadmin") then
    return nil, nil, "cross_product_mismatch", false
  end
  local meta_entries = scan_html_meta_generators(body)
  if meta_signals_other_cms(meta_entries, "phpmyadmin")
    or body_has_other_cms_markers(body, lower_body, "phpmyadmin") then
    return nil, nil, "cross_product_mismatch", false
  end

  local has_attr = find_plain(lower_body, "phpmyadmin", 1) ~= nil
  if not has_attr then
    local xgen = header_first(resp.headers, "x-generator")
    if xgen and xgen:lower():find("phpmyadmin", 1, true) then
      has_attr = true
    end
  end
  if not has_attr then
    return nil, nil, "product_not_attributed", false
  end

  local candidates = {}

  -- 1. Direct "phpMyAdmin X.Y.Z[.W]" (or "- X.Y.Z", "/X.Y.Z") indicators.
  local pos = 1
  local steps = 0
  while pos <= #lower_body and steps < 32 do
    steps = steps + 1
    local ps, pe = find_plain(lower_body, "phpmyadmin", pos)
    if not ps then break end
    local after_slice = body:sub(pe + 1, pe + 80)
    local tok, trail = after_slice:match("^[%s/:%-]+v?(%d+%.[^%s<>\"'%;%)]*)%s*(.*)$")
    if tok then
      candidates[#candidates + 1] = { raw = tok, trail = trail, source = "phpmyadmin_banner" }
      break
    end
    local major_digits, after_digit = after_slice:match("^[%s/:%-]+(%d+)(.?)")
    if major_digits and #major_digits <= 2 and after_digit ~= "." then
      candidates[#candidates + 1] = { raw = major_digits, trail = "", source = "phpmyadmin_banner" }
    end
    pos = pe + 1
  end

  -- 2. Dedicated Version information / ChangeLog / JSON version fields when attributed.
  if #candidates == 0 then
    local vtok, vtrail = body:match("[Vv]ersion%s+[Ii]nformation%s*:%s*v?(%d+%.[^%s<>\"'%;%)]*)%s*([^\n<]*)")
    if vtok then
      candidates[#candidates + 1] = { raw = vtok, trail = vtrail, source = "phpmyadmin_version_info" }
    end
  end
  if #candidates == 0 then
    local vtok, vtrail = body:match("[Vv]ersion%s*[:=]%s*v?(%d+%.[^%s<>\"'%;%)]*)%s*([^\n<]*)")
    if vtok then
      candidates[#candidates + 1] = { raw = vtok, trail = vtrail, source = "phpmyadmin_version_label" }
    end
  end
  if #candidates == 0 then
    local ctok = body:match("^%s*(%d+%.%d+%.%d+[^%s%(<]*)%s*%(")
      or body:match("\n%s*(%d+%.%d+%.%d+[^%s%(<]*)%s*%(")
    if ctok then
      candidates[#candidates + 1] = { raw = ctok, trail = "", source = "phpmyadmin_changelog" }
    end
  end
  if #candidates == 0 then
    local jtok = body:match("\"version\"%s*:%s*\"(%d+%.%d+[^\"]*)\"")
    if jtok then
      candidates[#candidates + 1] = { raw = jtok, trail = "", source = "phpmyadmin_package_json" }
    end
  end

  if #candidates == 0 then
    return nil, nil, "missing_version", false
  end

  local resolved = nil
  local resolved_source = nil
  local first_err = nil
  local saw_backport = false

  for _, cand in ipairs(candidates) do
    local norm, err_reason, is_bp = validate_product_version("phpmyadmin", cand.raw, cand.trail)
    if is_bp then
      saw_backport = true
    end
    if not norm then
      first_err = first_err or err_reason
    else
      resolved = norm
      resolved_source = cand.source
      break
    end
  end

  if saw_backport then
    return nil, nil, "backport_risk", true
  end
  if not resolved then
    return nil, nil, first_err or "malformed_version", false
  end
  return resolved, resolved_source, nil, false
end

local EXTRACTORS = {
  wordpress = extract_wordpress,
  drupal = extract_drupal,
  joomla = extract_joomla,
  phpmyadmin = extract_phpmyadmin,
}

-- Cataloged Wave 4 CMS release rules (121/121 rows).
-- Rule tables strictly keep only release.match_rules-allowed keys:
-- id, ranges, and optional has_unverified_prerequisites.
local PRODUCT_RULES = {
  wordpress = {
    {
      id = "CVE-2023-5561",
      ranges = {
        { min = "4.7", max = "4.7.27", max_exclusive = true },
        { min = "4.8", max = "4.8.23", max_exclusive = true },
        { min = "4.9", max = "4.9.24", max_exclusive = true },
        { min = "5.0", max = "5.0.20", max_exclusive = true },
        { min = "5.1", max = "5.1.17", max_exclusive = true },
        { min = "5.2", max = "5.2.19", max_exclusive = true },
        { min = "5.3", max = "5.3.16", max_exclusive = true },
        { min = "5.4", max = "5.4.14", max_exclusive = true },
        { min = "5.5", max = "5.5.13", max_exclusive = true },
        { min = "5.6", max = "5.6.12", max_exclusive = true },
        { min = "5.7", max = "5.7.10", max_exclusive = true },
        { min = "5.8", max = "5.8.8", max_exclusive = true },
        { min = "5.9", max = "5.9.8", max_exclusive = true },
        { min = "6.0", max = "6.0.6", max_exclusive = true },
        { min = "6.1", max = "6.1.4", max_exclusive = true },
        { min = "6.2", max = "6.2.3", max_exclusive = true },
        { min = "6.3", max = "6.3.2", max_exclusive = true },
      },
    },
    { id = "CVE-2019-17671", ranges = { { max = "5.2.4", max_exclusive = true } } },
    { id = "CVE-2018-6389", ranges = { { max = "4.9.2" } } },
    { id = "CVE-2020-28032", ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2020-28033", has_unverified_prerequisites = true, ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2020-28035", ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2020-28036", has_unverified_prerequisites = true, ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2020-28037", ranges = { { max = "5.5.2", max_exclusive = true } } },
    { id = "CVE-2017-6514", ranges = { { exact = "4.7.2" } } },
    { id = "CVE-2018-20151", ranges = { { max = "4.9.9", max_exclusive = true }, { min = "5.0", max = "5.0.1", max_exclusive = true } } },
    { id = "CVE-2012-6707", ranges = { { max = "4.8.2" } } },
    { id = "CVE-2017-1001000", has_unverified_prerequisites = true, ranges = { { min = "4.7.0", max = "4.7.2", max_exclusive = true } } },
    {
      id = "CVE-2017-14719",
      ranges = {
        { min = "3.0", max = "3.0.6" },
        { min = "3.1", max = "3.1.4" },
        { min = "3.2", max = "3.2.1" },
        { min = "3.3", max = "3.3.3" },
        { min = "3.4", max = "3.4.2" },
        { min = "3.5", max = "3.5.2" },
        { min = "3.6", max = "3.6.1" },
        { min = "3.7", max = "3.7.22" },
        { min = "3.8", max = "3.8.22" },
        { min = "3.9", max = "3.9.20" },
        { min = "4.0", max = "4.0.19" },
        { min = "4.1", max = "4.1.19" },
        { min = "4.2", max = "4.2.16" },
        { min = "4.3", max = "4.3.12" },
        { min = "4.4", max = "4.4.11" },
        { min = "4.5", max = "4.5.10" },
        { min = "4.6", max = "4.6.7" },
        { min = "4.7", max = "4.7.5" },
        { min = "4.8", max = "4.8.1" },
      },
    },
    { id = "CVE-2017-14722", ranges = { { min = "4.7", max = "4.7.5" }, { min = "4.8", max = "4.8.1" } } },
    { id = "CVE-2017-14723", ranges = { { max = "4.8.1" } } },
    { id = "CVE-2017-16510", ranges = { { max = "4.8.2" } } },
    { id = "CVE-2017-5487", ranges = { { max = "4.7" } } },
    { id = "CVE-2017-5491", ranges = { { max = "4.7" } } },
    { id = "CVE-2017-5493", ranges = { { max = "4.7" } } },
    { id = "CVE-2017-5610", ranges = { { max = "4.7.1" } } },
    { id = "CVE-2017-5611", ranges = { { max = "4.7.1" } } },
    { id = "CVE-2017-8295", has_unverified_prerequisites = true, ranges = { { max = "4.7.4" } } },
    { id = "CVE-2017-9062", has_unverified_prerequisites = true, ranges = { { max = "4.7.4" } } },
    { id = "CVE-2017-9065", has_unverified_prerequisites = true, ranges = { { max = "4.7.4" } } },
    { id = "CVE-2017-9066", ranges = { { max = "4.7.4" } } },
    { id = "CVE-2016-2222", ranges = { { exact = "4.4.1" } } },
    { id = "CVE-2016-4029", ranges = { { max = "4.5", max_exclusive = true } } },
    { id = "CVE-2016-5832", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5835", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5836", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5837", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5838", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2016-5839", ranges = { { max = "4.5.2" } } },
    { id = "CVE-2005-1688", ranges = { { max = "1.5" } } },
  },
  drupal = {
    {
      id = "CVE-2018-7600",
      ranges = {
        { max = "7.57" },
        { min = "8.0.0", max = "8.3.9", max_exclusive = true },
        { min = "8.4.0", max = "8.4.6", max_exclusive = true },
        { min = "8.5.0", max = "8.5.1", max_exclusive = true },
      },
    },
    {
      id = "CVE-2026-132165",
      ranges = {
        { max = "10.6.22", max_exclusive = true },
        { min = "11.0.0", max = "11.3.22", max_exclusive = true },
        { min = "11.4.0", max = "11.4.13", max_exclusive = true },
      },
    },
    {
      id = "CVE-2026-136716",
      ranges = {
        { max = "10.6.23", max_exclusive = true },
        { min = "11.0.0", max = "11.3.23", max_exclusive = true },
        { min = "11.4.0", max = "11.4.14", max_exclusive = true },
      },
    },
    {
      id = "CVE-2026-55806",
      ranges = {
        { max = "10.5.12", max_exclusive = true },
        { min = "10.6.0", max = "10.6.11", max_exclusive = true },
        { min = "11.0.0", max = "11.2.14", max_exclusive = true },
        { min = "11.3.0", max = "11.3.12", max_exclusive = true },
      },
    },
    {
      id = "CVE-2026-9082",
      ranges = {
        { min = "8.9.0", max = "10.4.10", max_exclusive = true },
        { min = "10.5.0", max = "10.5.10", max_exclusive = true },
        { min = "10.6.0", max = "10.6.9", max_exclusive = true },
        { min = "11.0.0", max = "11.1.10", max_exclusive = true },
        { min = "11.2.0", max = "11.2.12", max_exclusive = true },
        { min = "11.3.0", max = "11.3.10", max_exclusive = true },
      },
    },
    {
      id = "CVE-2025-13080",
      ranges = {
        { min = "8.0.0", max = "10.4.9", max_exclusive = true },
        { min = "10.5.0", max = "10.5.6", max_exclusive = true },
        { min = "11.0.0", max = "11.1.9", max_exclusive = true },
        { min = "11.2.0", max = "11.2.8", max_exclusive = true },
      },
    },
    {
      id = "CVE-2025-13083",
      ranges = {
        { min = "8.0.0", max = "10.4.9", max_exclusive = true },
        { min = "10.5.0", max = "10.5.6", max_exclusive = true },
        { min = "11.0.0", max = "11.1.9", max_exclusive = true },
        { min = "11.2.0", max = "11.2.8", max_exclusive = true },
      },
    },
    { id = "CVE-2024-11942", ranges = { { min = "10.0.0", max = "10.2.10", max_exclusive = true } } },
    {
      id = "CVE-2024-55636",
      ranges = {
        { min = "8.0.0", max = "10.2.11", max_exclusive = true },
        { min = "10.3.0", max = "10.3.9", max_exclusive = true },
        { min = "11.0.0", max = "11.0.8", max_exclusive = true },
      },
    },
    {
      id = "CVE-2024-55637",
      ranges = {
        { min = "8.0.0", max = "10.2.11", max_exclusive = true },
        { min = "10.3.0", max = "10.3.9", max_exclusive = true },
        { min = "11.0.0", max = "11.0.8", max_exclusive = true },
      },
    },
    {
      id = "CVE-2024-55638",
      ranges = {
        { min = "7.0", max = "7.102", max_exclusive = true },
        { min = "8.0.0", max = "10.2.11", max_exclusive = true },
        { min = "10.3.0", max = "10.3.9", max_exclusive = true },
      },
    },
    { id = "CVE-2024-22362", ranges = { { exact = "9.3.6" } } },
    { id = "CVE-2019-6342", ranges = { { exact = "8.7.4" } } },
    {
      id = "CVE-2022-25275",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "7.0", max = "7.91", max_exclusive = true },
        { min = "8.0.0", max = "9.3.19", max_exclusive = true },
        { min = "9.4.0", max = "9.4.3", max_exclusive = true },
      },
    },
    { id = "CVE-2017-6921", has_unverified_prerequisites = true, ranges = { { min = "8.0.0", max = "8.3.4", max_exclusive = true } } },
    { id = "CVE-2017-6924", has_unverified_prerequisites = true, ranges = { { min = "8.0.0", max = "8.3.7", max_exclusive = true } } },
    {
      id = "CVE-2019-6339",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "7.0", max = "7.62", max_exclusive = true },
        { min = "8.5.0", max = "8.5.9", max_exclusive = true },
        { min = "8.6.0", max = "8.6.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2019-6340",
      ranges = {
        { min = "8.5.0", max = "8.5.11", max_exclusive = true },
        { min = "8.6.0", max = "8.6.10", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13670",
      ranges = {
        { min = "8.8.0", max = "8.8.10", max_exclusive = true },
        { min = "8.9.0", max = "8.9.6", max_exclusive = true },
        { min = "9.0.0", max = "9.0.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13675",
      ranges = {
        { min = "8.0.0", max = "8.9.19", max_exclusive = true },
        { min = "9.1.0", max = "9.1.13", max_exclusive = true },
        { min = "9.2.0", max = "9.2.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13677",
      ranges = {
        { min = "8.0.0", max = "8.9.19", max_exclusive = true },
        { min = "9.1.0", max = "9.1.13", max_exclusive = true },
        { min = "9.2.0", max = "9.2.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2022-25271",
      ranges = {
        { min = "7.0.0", max = "7.88", max_exclusive = true },
        { min = "9.2.0", max = "9.2.13", max_exclusive = true },
        { min = "9.3.0", max = "9.3.6", max_exclusive = true },
      },
    },
    {
      id = "CVE-2018-7602",
      ranges = {
        { min = "7.0", max = "7.59", max_exclusive = true },
        { min = "8.4.0", max = "8.4.8", max_exclusive = true },
        { min = "8.5.0", max = "8.5.3", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13665",
      ranges = {
        { min = "8.8.0", max = "8.8.8", max_exclusive = true },
        { min = "8.9.0", max = "8.9.1", max_exclusive = true },
        { min = "9.0.0", max = "9.0.1", max_exclusive = true },
      },
    },
    {
      id = "CVE-2020-13667",
      ranges = {
        { min = "8.8.0", max = "8.8.10", max_exclusive = true },
        { min = "8.9.0", max = "8.9.6", max_exclusive = true },
        { min = "9.0.0", max = "9.0.6", max_exclusive = true },
      },
    },
    { id = "CVE-2017-6925", ranges = { { min = "8.0.0", max = "8.3.7", max_exclusive = true } } },
    { id = "CVE-2017-6920", ranges = { { min = "8.0.0", max = "8.3.4", max_exclusive = true } } },
    { id = "CVE-2017-6930", has_unverified_prerequisites = true, ranges = { { min = "8.4.0", max = "8.4.5", max_exclusive = true } } },
    { id = "CVE-2017-6377", ranges = { { min = "8.2.0", max = "8.2.6" } } },
    {
      id = "CVE-2017-6381",
      ranges = {
        { min = "8.0.0", max = "8.0.6" },
        { min = "8.1.0", max = "8.1.10" },
        { min = "8.2.0", max = "8.2.1" },
      },
    },
    {
      id = "CVE-2016-3163",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "6.0", max = "6.8" },
        { min = "6.10", max = "6.37" },
        { min = "7.0", max = "7.38" },
        { min = "7.40", max = "7.42" },
      },
    },
    {
      id = "CVE-2016-3169",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "6.0", max = "6.37" },
        { min = "7.0", max = "7.38" },
        { min = "7.40", max = "7.42" },
      },
    },
    {
      id = "CVE-2016-9450",
      ranges = {
        { min = "8.0.0", max = "8.0.6" },
        { min = "8.1.0", max = "8.1.10" },
        { min = "8.2.0", max = "8.2.2" },
      },
    },
  },
  joomla = {
    { id = "CVE-2026-90907", ranges = { { min = "1.5.0", max = "5.4.8", max_exclusive = true }, { min = "6.0.0", max = "6.1.3", max_exclusive = true } } },
    { id = "CVE-2026-90917", ranges = { { min = "4.0.0", max = "5.4.8", max_exclusive = true }, { min = "6.0.0", max = "6.1.3", max_exclusive = true } } },
    { id = "CVE-2026-90918", ranges = { { min = "4.0.0", max = "5.4.8", max_exclusive = true }, { min = "6.0.0", max = "6.1.3", max_exclusive = true } } },
    { id = "CVE-2026-92227", has_unverified_prerequisites = true, ranges = { { min = "4.0.0", max = "5.4.8", max_exclusive = true }, { min = "6.0.0", max = "6.1.3", max_exclusive = true } } },
    { id = "CVE-2023-23752", ranges = { { min = "4.0.0", max = "4.2.8", max_exclusive = true } } },
    { id = "CVE-2023-23755", has_unverified_prerequisites = true, ranges = { { min = "4.2.0", max = "4.3.2", max_exclusive = true } } },
    { id = "CVE-2022-23793", ranges = { { min = "3.0.0", max = "3.10.6" }, { min = "4.0.0", max = "4.1.0" } } },
    { id = "CVE-2022-23794", ranges = { { min = "3.0.0", max = "3.10.6" }, { min = "4.0.0", max = "4.1.0" } } },
    { id = "CVE-2022-23797", ranges = { { min = "3.0.0", max = "3.10.6" }, { min = "4.0.0", max = "4.1.0" } } },
    { id = "CVE-2022-23799", ranges = { { min = "4.0.0", max = "4.1.0" } } },
    { id = "CVE-2022-27911", ranges = { { exact = "4.2.0" } } },
    { id = "CVE-2022-27912", has_unverified_prerequisites = true, ranges = { { min = "4.0.0", max = "4.2.3" } } },
    { id = "CVE-2021-23123", ranges = { { min = "3.0.0", max = "3.9.23" } } },
    { id = "CVE-2021-23126", has_unverified_prerequisites = true, ranges = { { min = "3.2.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-23127", has_unverified_prerequisites = true, ranges = { { min = "3.2.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-23128", ranges = { { min = "3.2.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-23131", ranges = { { min = "3.2.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-23132", ranges = { { min = "3.0.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-26027", ranges = { { min = "3.0.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-26029", ranges = { { min = "1.6.0", max = "3.9.25", max_exclusive = true } } },
    { id = "CVE-2021-26031", ranges = { { min = "3.0.0", max = "3.9.25" } } },
    { id = "CVE-2021-26036", ranges = { { min = "2.5.0", max = "3.9.27" } } },
    { id = "CVE-2021-26037", ranges = { { min = "2.5.0", max = "3.9.27" } } },
    { id = "CVE-2021-26038", ranges = { { min = "2.5.0", max = "3.9.27" } } },
    { id = "CVE-2021-26040", ranges = { { exact = "4.0.0" } } },
    { id = "CVE-2019-15028", ranges = { { min = "1.6.2", max = "3.9.11", max_exclusive = true } } },
    { id = "CVE-2020-10238", ranges = { { min = "2.5.0", max = "3.9.16", max_exclusive = true } } },
    { id = "CVE-2020-10240", ranges = { { min = "3.0.0", max = "3.9.16", max_exclusive = true } } },
    { id = "CVE-2020-10243", ranges = { { min = "1.7.0", max = "3.9.16", max_exclusive = true } } },
    { id = "CVE-2020-11889", ranges = { { min = "2.5.0", max = "3.9.17", max_exclusive = true } } },
    { id = "CVE-2020-11890", ranges = { { min = "2.5.0", max = "3.9.17", max_exclusive = true } } },
    { id = "CVE-2020-11891", ranges = { { min = "3.8.8", max = "3.9.17", max_exclusive = true } } },
    { id = "CVE-2020-13763", ranges = { { exact = "2.5.0" }, { min = "2.5.1", max = "3.9.19", max_exclusive = true } } },
    { id = "CVE-2020-15699", ranges = { { min = "2.5.0", max = "3.9.19" } } },
    { id = "CVE-2019-10945", ranges = { { min = "1.5.0", max = "3.9.4" } } },
    { id = "CVE-2019-12765", ranges = { { min = "3.9.0", max = "3.9.6" } } },
  },
  phpmyadmin = {
    { id = "CVE-2019-11768", ranges = { { max = "4.9.0.1", max_exclusive = true } } },
    { id = "CVE-2019-18622", ranges = { { max = "4.9.2", max_exclusive = true } } },
    { id = "CVE-2020-26935", ranges = { { min = "4.9.0", max = "4.9.6", max_exclusive = true }, { min = "5.0.0", max = "5.0.3", max_exclusive = true } } },
    { id = "CVE-2019-6798", ranges = { { min = "4.5.0", max = "4.8.4" } } },
    {
      id = "CVE-2016-2038",
      ranges = {
        { min = "4.0.0", max = "4.0.1" },
        { min = "4.0.10", max = "4.0.10.12" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.3" },
        { min = "4.5.0", max = "4.5.3" },
      },
    },
    {
      id = "CVE-2016-2039",
      ranges = {
        { min = "4.0.0", max = "4.0.1" },
        { min = "4.0.10", max = "4.0.10.12" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.3" },
        { min = "4.5.0", max = "4.5.3" },
      },
    },
    {
      id = "CVE-2016-2041",
      ranges = {
        { min = "4.0.0", max = "4.0.1" },
        { min = "4.0.10", max = "4.0.10.12" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.3" },
        { min = "4.5.0", max = "4.5.3" },
      },
    },
    {
      id = "CVE-2016-2042",
      ranges = {
        { min = "4.4.1", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.3" },
        { min = "4.5.0", max = "4.5.3" },
      },
    },
    { id = "CVE-2016-2044", ranges = { { min = "4.5.0", max = "4.5.3" } } },
    { id = "CVE-2016-2562", ranges = { { min = "4.5.0", max = "4.5.5" } } },
    { id = "CVE-2016-5702", has_unverified_prerequisites = true, ranges = { { min = "4.6.0", max = "4.6.2" } } },
    {
      id = "CVE-2016-5703",
      ranges = {
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-5706",
      ranges = {
        { min = "4.0.0", max = "4.0.10.15" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-5730",
      has_unverified_prerequisites = true,
      ranges = {
        { min = "4.0.0", max = "4.0.10.15" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-5734",
      ranges = {
        { min = "4.0.0", max = "4.0.10.15" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-5739",
      ranges = {
        { min = "4.0.0", max = "4.0.10.15" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.6" },
        { min = "4.6.0", max = "4.6.2" },
      },
    },
    {
      id = "CVE-2016-6606",
      ranges = {
        { min = "4.0.0", max = "4.0.10.16" },
        { min = "4.4.0", max = "4.4.15.7" },
        { min = "4.6.0", max = "4.6.3" },
      },
    },
    {
      id = "CVE-2016-6611",
      ranges = {
        { min = "4.0.0", max = "4.0.10.16" },
        { min = "4.4.0", max = "4.4.13.1" },
        { exact = "4.4.14.1" },
        { min = "4.4.15", max = "4.4.15.7" },
        { min = "4.6.0", max = "4.6.3" },
      },
    },
  },
}

local RULE_META = {
  -- WordPress (34)
  ["CVE-2023-5561"] = {
    title = "WordPress core post author email disclosure (CVE-2023-5561)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-5561", "https://www.cve.org/CVERecord?id=CVE-2023-5561" },
  },
  ["CVE-2019-17671"] = {
    title = "WordPress core information exposure (CVE-2019-17671)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-17671", "https://core.trac.wordpress.org/changeset/46474" },
  },
  ["CVE-2018-6389"] = {
    title = "WordPress core denial of service (CVE-2018-6389)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-6389", "https://www.cve.org/CVERecord?id=CVE-2018-6389" },
  },
  ["CVE-2020-28032"] = {
    title = "WordPress core unsafe deserialization (CVE-2020-28032)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28032", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2020-28033"] = {
    title = "WordPress core multisite disabled-site embed handling (CVE-2020-28033)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28033", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2020-28035"] = {
    title = "WordPress core privilege escalation (CVE-2020-28035)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28035", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2020-28036"] = {
    title = "WordPress core missing authorization in XML-RPC (CVE-2020-28036)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28036", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2020-28037"] = {
    title = "WordPress core code execution (CVE-2020-28037)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-28037", "https://wordpress.org/news/2020/10/wordpress-5-5-2-security-and-maintenance-release/" },
  },
  ["CVE-2017-6514"] = {
    title = "WordPress core information disclosure (CVE-2017-6514)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6514", "https://www.cve.org/CVERecord?id=CVE-2017-6514" },
  },
  ["CVE-2018-20151"] = {
    title = "WordPress core information exposure (CVE-2018-20151)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-20151", "https://codex.wordpress.org/Version_4.9.9" },
  },
  ["CVE-2012-6707"] = {
    title = "WordPress core weak MD5 password hashing (CVE-2012-6707)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2012-6707", "https://core.trac.wordpress.org/ticket/21022" },
  },
  ["CVE-2017-1001000"] = {
    title = "WordPress core REST API posts controller authorization bypass (CVE-2017-1001000)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-1001000", "https://www.cve.org/CVERecord?id=CVE-2017-1001000" },
  },
  ["CVE-2017-14719"] = {
    title = "WordPress core path traversal (CVE-2017-14719)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-14719", "https://core.trac.wordpress.org/changeset/41457" },
  },
  ["CVE-2017-14722"] = {
    title = "WordPress core path traversal (CVE-2017-14722)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-14722", "https://core.trac.wordpress.org/changeset/41397" },
  },
  ["CVE-2017-14723"] = {
    title = "WordPress core SQL injection (CVE-2017-14723)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-14723", "https://core.trac.wordpress.org/changeset/41470" },
  },
  ["CVE-2017-16510"] = {
    title = "WordPress core SQL injection in prepare() (CVE-2017-16510)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-16510", "https://codex.wordpress.org/Version_4.8.3" },
  },
  ["CVE-2017-5487"] = {
    title = "WordPress core information disclosure (CVE-2017-5487)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5487", "https://codex.wordpress.org/Version_4.7.1" },
  },
  ["CVE-2017-5491"] = {
    title = "WordPress core access-control weakness (CVE-2017-5491)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5491", "https://codex.wordpress.org/Version_4.7.1" },
  },
  ["CVE-2017-5493"] = {
    title = "WordPress core access-control weakness (CVE-2017-5493)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5493", "https://codex.wordpress.org/Version_4.7.1" },
  },
  ["CVE-2017-5610"] = {
    title = "WordPress core access-control weakness (CVE-2017-5610)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5610", "https://codex.wordpress.org/Version_4.7.2" },
  },
  ["CVE-2017-5611"] = {
    title = "WordPress core SQL injection (CVE-2017-5611)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-5611", "https://codex.wordpress.org/Version_4.7.2" },
  },
  ["CVE-2017-8295"] = {
    title = "WordPress core Host header password-reset weakness (CVE-2017-8295)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-8295", "https://www.cve.org/CVERecord?id=CVE-2017-8295" },
  },
  ["CVE-2017-9062"] = {
    title = "WordPress core cross-site scripting in XML (CVE-2017-9062)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-9062", "https://codex.wordpress.org/Version_4.7.5" },
  },
  ["CVE-2017-9065"] = {
    title = "WordPress core improper input validation in XML (CVE-2017-9065)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-9065", "https://codex.wordpress.org/Version_4.7.5" },
  },
  ["CVE-2017-9066"] = {
    title = "WordPress core SSRF in HTTP (CVE-2017-9066)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-9066", "https://wordpress.org/news/2017/05/wordpress-4-7-5/" },
  },
  ["CVE-2016-2222"] = {
    title = "WordPress core SSRF in HTTP (CVE-2016-2222)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2222", "https://wordpress.org/news/2016/02/wordpress-4-4-2-security-and-maintenance-release/" },
  },
  ["CVE-2016-4029"] = {
    title = "WordPress core server-side request forgery (CVE-2016-4029)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-4029", "https://www.cve.org/CVERecord?id=CVE-2016-4029" },
  },
  ["CVE-2016-5832"] = {
    title = "WordPress core access-control weakness (CVE-2016-5832)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5832", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5835"] = {
    title = "WordPress core information exposure (CVE-2016-5835)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5835", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5836"] = {
    title = "WordPress core denial of service (CVE-2016-5836)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5836", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5837"] = {
    title = "WordPress core access-control weakness (CVE-2016-5837)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5837", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5838"] = {
    title = "WordPress core access-control weakness (CVE-2016-5838)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5838", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2016-5839"] = {
    title = "WordPress core access-control weakness (CVE-2016-5839)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5839", "https://wordpress.org/news/2016/06/wordpress-4-5-3/" },
  },
  ["CVE-2005-1688"] = {
    title = "WordPress core information disclosure (CVE-2005-1688)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2005-1688", "https://www.cve.org/CVERecord?id=CVE-2005-1688" },
  },

  -- Drupal (33)
  ["CVE-2018-7600"] = {
    title = "Drupal core render API remote code execution (SA-CORE-2018-002 / CVE-2018-7600)",
    references = { "https://www.drupal.org/sa-core-2018-002", "https://nvd.nist.gov/vuln/detail/CVE-2018-7600" },
  },
  ["CVE-2026-132165"] = {
    title = "Drupal core remote code execution (SA-CORE-2026-017 / CVE-2026-132165)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-132165", "https://www.drupal.org/sa-core-2026-017" },
  },
  ["CVE-2026-136716"] = {
    title = "Drupal core access bypass (SA-CORE-2026-019 / CVE-2026-136716)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-136716", "https://www.drupal.org/sa-core-2026-019" },
  },
  ["CVE-2026-55806"] = {
    title = "Drupal core cache poisoning and open redirect (SA-CORE-2026-007 / CVE-2026-55806)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-55806", "https://www.drupal.org/sa-core-2026-007" },
  },
  ["CVE-2026-9082"] = {
    title = "Drupal core SQL injection (SA-CORE-2026-004 / CVE-2026-9082)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-9082", "https://www.drupal.org/sa-core-2026-004" },
  },
  ["CVE-2025-13080"] = {
    title = "Drupal core denial of service (SA-CORE-2025-005 / CVE-2025-13080)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2025-13080", "https://www.drupal.org/sa-core-2025-005" },
  },
  ["CVE-2025-13083"] = {
    title = "Drupal core information disclosure (SA-CORE-2025-008 / CVE-2025-13083)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2025-13083", "https://www.drupal.org/sa-core-2025-008" },
  },
  ["CVE-2024-11942"] = {
    title = "Drupal core improper error handling (SA-CORE-2024-002 / CVE-2024-11942)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-11942", "https://www.drupal.org/sa-core-2024-002" },
  },
  ["CVE-2024-55636"] = {
    title = "Drupal core gadget chain (SA-CORE-2024-006 / CVE-2024-55636)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-55636", "https://www.drupal.org/sa-core-2024-006" },
  },
  ["CVE-2024-55637"] = {
    title = "Drupal core gadget chain (SA-CORE-2024-007 / CVE-2024-55637)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-55637", "https://www.drupal.org/sa-core-2024-007" },
  },
  ["CVE-2024-55638"] = {
    title = "Drupal core gadget chain (SA-CORE-2024-008 / CVE-2024-55638)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-55638", "https://www.drupal.org/sa-core-2024-008" },
  },
  ["CVE-2024-22362"] = {
    title = "Drupal core denial of service (CVE-2024-22362)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2024-22362", "https://www.cve.org/CVERecord?id=CVE-2024-22362" },
  },
  ["CVE-2019-6342"] = {
    title = "Drupal core access bypass (SA-CORE-2019-008 / CVE-2019-6342)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6342", "https://www.drupal.org/sa-core-2019-008" },
  },
  ["CVE-2022-25275"] = {
    title = "Drupal core Image module file access check weakness (CVE-2022-25275)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-25275", "https://www.drupal.org/sa-core-2022-012" },
  },
  ["CVE-2017-6921"] = {
    title = "Drupal core File REST resource validation weakness (CVE-2017-6921)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6921", "https://www.drupal.org/forum/newsletters/security-advisories-for-drupal-core/2017-06-21/drupal-core-multiple" },
  },
  ["CVE-2017-6924"] = {
    title = "Drupal core REST API comment approval bypass (CVE-2017-6924)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6924", "https://www.drupal.org/forum/newsletters/security-advisories-for-drupal-core/2017-08-16/drupal-core-multiple" },
  },
  ["CVE-2019-6339"] = {
    title = "Drupal core PHAR stream wrapper code execution (SA-CORE-2019-002 / CVE-2019-6339)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6339", "https://www.drupal.org/sa-core-2019-002" },
  },
  ["CVE-2019-6340"] = {
    title = "Drupal core remote code execution (SA-CORE-2019-003 / CVE-2019-6340)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6340", "https://www.drupal.org/sa-core-2019-003" },
  },
  ["CVE-2020-13670"] = {
    title = "Drupal core information disclosure (SA-CORE-2020-011 / CVE-2020-13670)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13670", "https://www.drupal.org/sa-core-2020-011" },
  },
  ["CVE-2020-13675"] = {
    title = "Drupal core HTTP access-control weakness (SA-CORE-2021-008 / CVE-2020-13675)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13675", "https://www.drupal.org/sa-core-2021-008" },
  },
  ["CVE-2020-13677"] = {
    title = "Drupal core access-control weakness (SA-CORE-2021-010 / CVE-2020-13677)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13677", "https://www.drupal.org/sa-core-2021-010" },
  },
  ["CVE-2022-25271"] = {
    title = "Drupal core improper input validation (SA-CORE-2022-003 / CVE-2022-25271)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-25271", "https://www.drupal.org/sa-core-2022-003" },
  },
  ["CVE-2018-7602"] = {
    title = "Drupal core remote code execution (SA-CORE-2018-004 / CVE-2018-7602)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2018-7602", "https://www.drupal.org/sa-core-2018-004" },
  },
  ["CVE-2020-13665"] = {
    title = "Drupal core access-control weakness (SA-CORE-2020-006 / CVE-2020-13665)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13665", "https://www.drupal.org/sa-core-2020-006" },
  },
  ["CVE-2020-13667"] = {
    title = "Drupal core access-control weakness (SA-CORE-2020-008 / CVE-2020-13667)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13667", "https://www.drupal.org/sa-core-2020-008" },
  },
  ["CVE-2017-6925"] = {
    title = "Drupal core entity access weakness (CVE-2017-6925)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6925", "https://www.drupal.org/forum/newsletters/security-advisories-for-drupal-core/2017-08-16/drupal-core-multiple" },
  },
  ["CVE-2017-6920"] = {
    title = "Drupal core code execution (CVE-2017-6920)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6920", "https://www.drupal.org/forum/newsletters/security-advisories-for-drupal-core/2017-06-21/drupal-core-multiple" },
  },
  ["CVE-2017-6930"] = {
    title = "Drupal core hook_node_access_records weakness (SA-CORE-2018-001 / CVE-2017-6930)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6930", "https://www.drupal.org/sa-core-2018-001" },
  },
  ["CVE-2017-6377"] = {
    title = "Drupal core access-control weakness (SA-2017-001 / CVE-2017-6377)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6377", "https://www.drupal.org/SA-2017-001" },
  },
  ["CVE-2017-6381"] = {
    title = "Drupal core code execution (SA-2017-001 / CVE-2017-6381)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2017-6381", "https://www.drupal.org/SA-2017-001" },
  },
  ["CVE-2016-3163"] = {
    title = "Drupal core XML-RPC brute-force weakness (SA-CORE-2016-001 / CVE-2016-3163)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-3163", "https://www.drupal.org/SA-CORE-2016-001" },
  },
  ["CVE-2016-3169"] = {
    title = "Drupal core User module privilege escalation (SA-CORE-2016-001 / CVE-2016-3169)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-3169", "https://www.drupal.org/SA-CORE-2016-001" },
  },
  ["CVE-2016-9450"] = {
    title = "Drupal core password reset cache poisoning (SA-CORE-2016-005 / CVE-2016-9450)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-9450", "https://www.drupal.org/SA-CORE-2016-005" },
  },

  -- Joomla (36)
  ["CVE-2026-90907"] = {
    title = "Joomla core unauthorized account creation via profile.save (CVE-2026-90907)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-90907", "https://developer.joomla.org/security-centre/1082-20260902-core-unauthorized-user-account-creation-via-profile-save-controller.html" },
  },
  ["CVE-2026-90917"] = {
    title = "Joomla core improper ACL checks for tagged items (CVE-2026-90917)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-90917", "https://developer.joomla.org/security-centre/1087-20260907-core-improper-acl-checks-in-outputs-for-tagged-items.html" },
  },
  ["CVE-2026-90918"] = {
    title = "Joomla core XSS in HTML mail templates (CVE-2026-90918)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-90918", "https://developer.joomla.org/security-centre/1088-20260908-core-xss-in-html-mail-templates.html" },
  },
  ["CVE-2026-92227"] = {
    title = "Joomla core MFA bypass via rememberme cookies (CVE-2026-92227)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2026-92227", "https://developer.joomla.org/security-centre/1094-20260914-core-mfa-authentication-bypass-through-rememberme-cookies.html" },
  },
  ["CVE-2023-23752"] = {
    title = "Joomla core improper access check in webservice endpoints (CVE-2023-23752)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-23752", "https://developer.joomla.org/security-centre/894-20230201-core-improper-access-check-in-webservice-endpoints.html" },
  },
  ["CVE-2023-23755"] = {
    title = "Joomla core MFA screen bruteforce prevention bypass (CVE-2023-23755)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2023-23755", "https://developer.joomla.org/security-centre/900-20230502-core-bruteforce-prevention-within-the-mfa-screen.html" },
  },
  ["CVE-2022-23793"] = {
    title = "Joomla core Zip Slip within Tar extractor (CVE-2022-23793)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-23793", "https://developer.joomla.org/security-centre/870-20220301-core-zip-slip-within-the-tar-extractor.html" },
  },
  ["CVE-2022-23794"] = {
    title = "Joomla core path disclosure in filesystem errors (CVE-2022-23794)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-23794", "https://developer.joomla.org/security-centre/871-20220302-core-path-disclosure-within-filesystem-error-messages.html" },
  },
  ["CVE-2022-23797"] = {
    title = "Joomla core inadequate filtering on selected IDs (CVE-2022-23797)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-23797", "https://developer.joomla.org/security-centre/874-20220305-core-inadequate-filtering-on-the-selected-ids.html" },
  },
  ["CVE-2022-23799"] = {
    title = "Joomla core variable tampering on JInput REQUEST data (CVE-2022-23799)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-23799", "https://developer.joomla.org/security-centre/876-20220307-core-variable-tampering-on-jinput-request-data.html" },
  },
  ["CVE-2022-27911"] = {
    title = "Joomla core full path disclosure missing _JEXEC check (CVE-2022-27911)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-27911", "https://developer.joomla.org/security-centre/884-20220801-core-multiple-full-path-disclosures-because-of-missing-jexec-or-die-check.html" },
  },
  ["CVE-2022-27912"] = {
    title = "Joomla core Debug Mode request payload disclosure (CVE-2022-27912)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2022-27912", "https://developer.joomla.org/security-centre/885-20221001-core-disclosure-of-critical-information-in-debug-mode.html" },
  },
  ["CVE-2021-23123"] = {
    title = "Joomla core com_modules exposes module names (CVE-2021-23123)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23123", "https://developer.joomla.org/security-centre/836-20210101-core-com-modules-exposes-module-names.html" },
  },
  ["CVE-2021-23126"] = {
    title = "Joomla core insecure randomness in 2FA secret generation (CVE-2021-23126)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23126", "https://developer.joomla.org/security-centre/841-20210301-core-insecure-randomness-within-2fa-secret-generation.html" },
  },
  ["CVE-2021-23127"] = {
    title = "Joomla core insecure randomness in 2FA secret generation (CVE-2021-23127)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23127", "https://developer.joomla.org/security-centre/841-20210301-core-insecure-randomness-within-2fa-secret-generation.html" },
  },
  ["CVE-2021-23128"] = {
    title = "Joomla core potential insecure FOFEncryptRandval (CVE-2021-23128)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23128", "https://developer.joomla.org/security-centre/842-20210302-core-potential-insecure-fofencryptrandval.html" },
  },
  ["CVE-2021-23131"] = {
    title = "Joomla core template manager input validation (CVE-2021-23131)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23131", "https://developer.joomla.org/security-centre/845-20210305-core-input-validation-within-the-template-manager.html" },
  },
  ["CVE-2021-23132"] = {
    title = "Joomla core com_media allowed upload paths (CVE-2021-23132)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-23132", "https://developer.joomla.org/security-centre/846-20210306-core-com-media-allowed-paths-that-are-not-intended-for-image-uploads.html" },
  },
  ["CVE-2021-26027"] = {
    title = "Joomla core com_content frontend editing ACL violation (CVE-2021-26027)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26027", "https://developer.joomla.org/security-centre/847-20210307-core-acl-violation-within-com-content-frontend-editing.html" },
  },
  ["CVE-2021-26029"] = {
    title = "Joomla core form author field overwrite (CVE-2021-26029)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26029", "https://developer.joomla.org/security-centre/849-20210309-core-inadequate-filtering-of-form-contents-could-allow-to-overwrite-the-author-field.html" },
  },
  ["CVE-2021-26031"] = {
    title = "Joomla core module layout settings filtering (CVE-2021-26031)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26031", "https://developer.joomla.org/security-centre/851-20210402-core-inadequate-filters-on-module-layout-settings.html" },
  },
  ["CVE-2021-26036"] = {
    title = "Joomla core DoS via usergroup table manipulation (CVE-2021-26036)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26036", "https://developer.joomla.org/security-centre/857-20210702-core-dos-through-usergroup-table-manipulation.html" },
  },
  ["CVE-2021-26037"] = {
    title = "Joomla core lack of enforced session termination (CVE-2021-26037)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26037", "https://developer.joomla.org/security-centre/858-20210703-core-lack-of-enforced-session-termination.html" },
  },
  ["CVE-2021-26038"] = {
    title = "Joomla core privilege escalation through com_installer (CVE-2021-26038)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26038", "https://developer.joomla.org/security-centre/859-20210704-core-privilege-escalation-through-com-installer.html" },
  },
  ["CVE-2021-26040"] = {
    title = "Joomla core com_media deletion access control (CVE-2021-26040)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2021-26040", "https://developer.joomla.org/security-centre/861-20210801-core-insufficient-access-control-for-com-media-deletion-endpoint" },
  },
  ["CVE-2019-15028"] = {
    title = "Joomla core com_contact disabled forms mail submission (CVE-2019-15028)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-15028", "https://developer.joomla.org/security-centre/789-20190801-core-hardening-com-contact-contact-form" },
  },
  ["CVE-2020-10238"] = {
    title = "Joomla core incorrect access control in com_templates (CVE-2020-10238)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-10238", "https://developer.joomla.org/security-centre/804-20200303-core-incorrect-access-control-in-com-templates" },
  },
  ["CVE-2020-10240"] = {
    title = "Joomla core identifier collisions in com_users (CVE-2020-10240)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-10240", "https://developer.joomla.org/security-centre/805-20200304-core-identifier-collisions-in-com-users" },
  },
  ["CVE-2020-10243"] = {
    title = "Joomla core SQL injection in featured articles parameters (CVE-2020-10243)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-10243", "https://developer.joomla.org/security-centre/807-20200306-core-sql-injection-in-featured-articles-menu-parameters" },
  },
  ["CVE-2020-11889"] = {
    title = "Joomla core access-level deletion access control (CVE-2020-11889)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-11889", "https://developer.joomla.org/security-centre/811-20200403-core-incorrect-access-control-in-com-users-access-level-deletion-function" },
  },
  ["CVE-2020-11890"] = {
    title = "Joomla core missing checks for root usergroup (CVE-2020-11890)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-11890", "https://developer.joomla.org/security-centre/810-20200402-core-missing-checks-for-the-root-usergroup-in-usergroup-table.html" },
  },
  ["CVE-2020-11891"] = {
    title = "Joomla core access-level editing access control (CVE-2020-11891)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-11891", "https://developer.joomla.org/security-centre/809-20200401-core-incorrect-access-control-in-com-users-access-level-editing-function.html" },
  },
  ["CVE-2020-13763"] = {
    title = "Joomla core default global textfilter configuration (CVE-2020-13763)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-13763", "https://developer.joomla.org/security-centre/814-20200602-core-inconsistent-default-textfilter-settings" },
  },
  ["CVE-2020-15699"] = {
    title = "Joomla core usergroups table missing checks (CVE-2020-15699)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-15699", "https://developer.joomla.org/security-centre/819-20200702-core-missing-checks-can-lead-to-a-broken-usergroups-table-record.html" },
  },
  ["CVE-2019-10945"] = {
    title = "Joomla core directory traversal in com_media (CVE-2019-10945)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-10945", "https://developer.joomla.org/security-centre/777-20190401-core-directory-traversal-in-com-media" },
  },
  ["CVE-2019-12765"] = {
    title = "Joomla core CSV injection in com_actionlogs (CVE-2019-12765)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-12765", "https://developer.joomla.org/security-centre/783-20190601-core-csv-injection-in-com-actionlogs" },
  },

  -- phpMyAdmin (18)
  ["CVE-2019-11768"] = {
    title = "phpMyAdmin SQL injection (PMASA-2019-3 / CVE-2019-11768)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-11768", "https://www.phpmyadmin.net/security/PMASA-2019-3/" },
  },
  ["CVE-2019-18622"] = {
    title = "phpMyAdmin SQL injection (PMASA-2019-5 / CVE-2019-18622)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-18622", "https://www.phpmyadmin.net/security/PMASA-2019-5/" },
  },
  ["CVE-2020-26935"] = {
    title = "phpMyAdmin SQL injection (PMASA-2020-6 / CVE-2020-26935)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2020-26935", "https://www.phpmyadmin.net/security/PMASA-2020-6/" },
  },
  ["CVE-2019-6798"] = {
    title = "phpMyAdmin SQL injection (PMASA-2019-2 / CVE-2019-6798)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2019-6798", "https://www.phpmyadmin.net/security/PMASA-2019-2/" },
  },
  ["CVE-2016-2038"] = {
    title = "phpMyAdmin information disclosure (CVE-2016-2038)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2038", "https://www.cve.org/CVERecord?id=CVE-2016-2038" },
  },
  ["CVE-2016-2039"] = {
    title = "phpMyAdmin access-control weakness (CVE-2016-2039)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2039", "https://www.cve.org/CVERecord?id=CVE-2016-2039" },
  },
  ["CVE-2016-2041"] = {
    title = "phpMyAdmin access-control weakness (CVE-2016-2041)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2041", "https://www.cve.org/CVERecord?id=CVE-2016-2041" },
  },
  ["CVE-2016-2042"] = {
    title = "phpMyAdmin information disclosure (CVE-2016-2042)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2042", "https://www.cve.org/CVERecord?id=CVE-2016-2042" },
  },
  ["CVE-2016-2044"] = {
    title = "phpMyAdmin information disclosure (CVE-2016-2044)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2044", "https://www.cve.org/CVERecord?id=CVE-2016-2044" },
  },
  ["CVE-2016-2562"] = {
    title = "phpMyAdmin X.509 information disclosure (PMASA-2016-13 / CVE-2016-2562)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-2562", "https://www.phpmyadmin.net/security/PMASA-2016-13/" },
  },
  ["CVE-2016-5702"] = {
    title = "phpMyAdmin cookie-attribute injection when PHP_SELF absent (PMASA-2016-18 / CVE-2016-5702)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5702", "https://www.phpmyadmin.net/security/PMASA-2016-18/" },
  },
  ["CVE-2016-5703"] = {
    title = "phpMyAdmin SQL injection (PMASA-2016-19 / CVE-2016-5703)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5703", "https://www.phpmyadmin.net/security/PMASA-2016-19/" },
  },
  ["CVE-2016-5706"] = {
    title = "phpMyAdmin denial of service (PMASA-2016-22 / CVE-2016-5706)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5706", "https://www.phpmyadmin.net/security/PMASA-2016-22/" },
  },
  ["CVE-2016-5730"] = {
    title = "phpMyAdmin OpenID information disclosure (PMASA-2016-23 / CVE-2016-5730)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5730", "https://www.phpmyadmin.net/security/PMASA-2016-23/" },
  },
  ["CVE-2016-5734"] = {
    title = "phpMyAdmin code injection (PMASA-2016-27 / CVE-2016-5734)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5734", "https://www.phpmyadmin.net/security/PMASA-2016-27/" },
  },
  ["CVE-2016-5739"] = {
    title = "phpMyAdmin information exposure (PMASA-2016-28 / CVE-2016-5739)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-5739", "https://www.phpmyadmin.net/security/PMASA-2016-28/" },
  },
  ["CVE-2016-6606"] = {
    title = "phpMyAdmin information exposure (PMASA-2016-29 / CVE-2016-6606)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-6606", "https://www.phpmyadmin.net/security/PMASA-2016-29" },
  },
  ["CVE-2016-6611"] = {
    title = "phpMyAdmin SQL injection (PMASA-2016-34 / CVE-2016-6611)",
    references = { "https://nvd.nist.gov/vuln/detail/CVE-2016-6611", "https://www.phpmyadmin.net/security/PMASA-2016-34" },
  },
}

-- Adapted from cms-release action(): evaluate one already-received response view.
-- The caller has admitted the product, selected the resource and confirmed that
-- release.match_rules is present before any request. Only x-generator and
-- content-type are read from the response headers.
local function evaluate(product, resp, matcher)
  local result = { outcome = "inconclusive", product = product, backport_risk = false, findings = {} }
  local function inconclusive(reason, backport_risk)
    result.reason = reason
    result.backport_risk = backport_risk == true
    return result
  end
  if not resp.ok then
    return inconclusive("http_request_failed")
  end
  result.status = resp.status
  if resp.body_truncated then
    return inconclusive("response_truncated")
  end
  local body = resp.body_slice
  if resp.status ~= 200 or not resp.body_available or type(body) ~= "string" or body == "" then
    return inconclusive("non_200_or_empty_body")
  end
  if #body > MAX_SCAN_BYTES then
    return inconclusive("response_truncated")
  end

  local headers = {
    ["content-type"] = resp.header_values("content-type"),
    ["x-generator"] = resp.header_values("x-generator"),
  }
  local view = { headers = headers }
  local mt = media_type(headers)
  if product == "wordpress" or product == "phpmyadmin" then
    if mt == "application/octet-stream" or mt == "image/png" or mt == "image/jpeg" then
      return inconclusive("unexpected_media_type")
    end
  elseif product == "joomla" then
    if mt == "text/html" or mt == "application/xhtml+xml" then
      return inconclusive("unexpected_media_type")
    end
  end

  local stripped = strip_html_comments(body)
  local lower_stripped = stripped:lower()
  local observed_raw, version_source, ext_err, is_backport = EXTRACTORS[product](view, stripped, lower_stripped)
  if not observed_raw then
    return inconclusive(ext_err or "inconclusive", is_backport == true)
  end

  local rules = PRODUCT_RULES[product]
  local call_ok, batch, merr = pcall(matcher.match_rules, observed_raw, rules, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not call_ok or type(batch) ~= "table" or merr ~= nil then
    return inconclusive("release_match_failed")
  end
  if type(batch.release) ~= "table"
    or type(batch.release.canonical) ~= "string"
    or batch.release.canonical == ""
    or batch.release.backport_risk == true
    or (type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "") then
    return inconclusive("invalid_release_parse", batch.release and batch.release.backport_risk == true)
  end

  local canonical = batch.release.canonical
  local findings = result.findings
  local seen = {}
  local prereq_unverified_count = 0

  if type(batch.results) == "table" then
    for _, r in ipairs(batch.results) do
      if type(r) == "table"
        and type(r.id) == "string"
        and r.in_range == true
        and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
        local cve = r.id
        local meta_entry = RULE_META[cve]
        if meta_entry and not seen[cve] then
          seen[cve] = true
          if r.reason == "prerequisites_unverified" then
            prereq_unverified_count = prereq_unverified_count + 1
          end
          findings[#findings + 1] = {
            id = "review-" .. string.lower(cve),
            title = meta_entry.title,
            severity = "info",
            evidence = string.format(
              "Observed %s release %s (%s) matches %s affected range; runtime configuration, plugins, and backports are unverified.",
              PRODUCT_LABELS[product], canonical, version_source, cve
            ),
            references = meta_entry.references,
            metadata = {
              evidence_class = "affected_release",
              review = true,
              related_cve = cve,
              advisory_id = cve,
              product = product,
              observed_release = canonical,
              version_source = version_source,
              match_outcome = r.outcome,
              match_reason = r.reason,
              exploitation_verified = false,
              prerequisites_verified = false,
              backport_risk = false,
            },
          }
        end
      end
    end
  end

  result.outcome = #findings > 0 and "review_required" or "not_matched"
  result.observed_release = canonical
  result.version_source = version_source
  result.evaluated_rules = #rules
  result.matched_count = #findings
  result.prerequisites_unverified_count = prereq_unverified_count
  return result
end

return { evaluate = evaluate, labels = PRODUCT_LABELS }
end)()

local REVIEW_PATHS = {
  drupal_path = "drupal",
  wordpress_path = "wordpress",
  joomla_manifest_path = "joomla",
  phpmyadmin_path = "phpmyadmin",
}

-- Resolve the scanner's release comparator (the engine's global release
-- library) at call time. Hosts without it get no affected-release request.
local function release_matcher()
  local lib = release
  if type(lib) == "table" and type(lib.match_rules) == "function" then return lib end
end

local function review_observations(review)
  return {
    outcome = review.outcome,
    reason = review.reason,
    product = review.product,
    observed_release = review.observed_release,
    version_source = review.version_source,
    evaluated_rules = review.evaluated_rules,
    matched_count = review.matched_count,
    prerequisites_unverified_count = review.prerequisites_unverified_count,
    backport_risk = review.backport_risk,
    response_status = review.status,
  }
end

local function review_summary(review)
  local label = CmsReview.labels[review.product]
  if review.outcome == "review_required" then
    return "The selected " .. label .. " resource declares a core release inside cataloged affected ranges; configuration, plugins and backports are unverified."
  elseif review.outcome == "not_matched" then
    return "The selected " .. label .. " resource declares a core release outside every cataloged affected range."
  end
  return "The selected resource did not establish an attributable " .. label .. " core release."
end

-- Review-only invocation (WordPress, Joomla, phpMyAdmin). Every review record
-- carries evidence_class=affected_release and maps to SIRIUS-REVIEW-<CVE>.
local function review_result(review)
  local outcome = review.outcome == "review_required" and "matched"
    or review.outcome == "not_matched" and "not_matched" or "inconclusive"
  local result = {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = outcome == "inconclusive" and "none" or "medium",
      summary = review_summary(review),
      observations = { affected_release_review = review_observations(review) },
    },
    findings = #review.findings > 0 and review.findings or nil,
  }
  if outcome == "inconclusive" then
    result.reason = { code = review.reason or "insufficient_evidence", detail = result.assessment.summary }
  end
  return result
end

-- Drupal review reuses the lifecycle observation: the same selected response
-- feeds the whole-major X-Generator cutoff and the exact-release review.
local function combine_drupal(lifecycle, review)
  local base = lifecycle.assessment
  local observations = {}
  for key, value in pairs(base.observations or {}) do observations[key] = value end
  observations.affected_release_review = review_observations(review)
  local findings = {}
  for _, finding in ipairs(lifecycle.findings or {}) do findings[#findings + 1] = finding end
  for _, finding in ipairs(review.findings) do findings[#findings + 1] = finding end
  local outcome, confidence = base.outcome, base.confidence
  if outcome ~= "matched" and review.outcome == "review_required" then
    outcome, confidence = "matched", "medium"
  end
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = base.summary .. " " .. review_summary(review),
      observations = observations,
    },
    findings = #findings > 0 and findings or nil,
  }
end

local function observe(ctx)
  local args = ctx.args
  local review = args.review_affected_releases == true
  local matcher
  if review then
    matcher = release_matcher()
    if not matcher then
      local summary = "The scanner release comparator is unavailable, so the affected-release review sent no request."
      return {
        assessment = { outcome = "unavailable", confidence = "none", summary = summary },
        reason = { code = "release_comparator_unavailable", detail = summary },
      }
    end
  end

  local path, evaluate, product
  if args.zabbix_api_path then
    path, evaluate = args.zabbix_api_path, observe_zabbix
  elseif args.drupal_path then
    path, evaluate = args.drupal_path, observe_drupal
  elseif args.siteinfo_path then
    path, evaluate = args.siteinfo_path .. QUERY, observe_mediawiki
  else
    for key, name in pairs(REVIEW_PATHS) do
      if key ~= "drupal_path" and args[key] then path, product = args[key], name end
    end
    if not path then
      return assessment("inconclusive", "Select a public release resource in the scan profile.")
    end
  end
  local resp
  if args.zabbix_api_path then
    resp = ctx.http_post_selected_json(path)
  else
    resp = ctx.http_get_selected_origin(path)
  end
  if product then
    return review_result(CmsReview.evaluate(product, resp, matcher))
  end
  if not resp.ok then
    return assessment("unavailable", "The selected origin did not return an HTTP response.")
  end
  local lifecycle = evaluate(resp)
  if review and evaluate == observe_drupal then
    return combine_drupal(lifecycle, CmsReview.evaluate("drupal", resp, matcher))
  end
  return lifecycle
end

local function valid_endpoint_ip(value)
  return type(value) == "string" and #value > 0 and #value <= 253 and not value:find("[%s%c/]")
end

local function validate_args(args)
  local paths, review_paths = 0, 0
  for key, value in pairs(args) do
    if key == "siteinfo_path" or REVIEW_PATHS[key] or key == "zabbix_api_path" then
      paths = paths + 1
      if REVIEW_PATHS[key] and key ~= "drupal_path" then review_paths = review_paths + 1 end
      local max_path = key == "siteinfo_path" and 256 - #QUERY or 256
      if type(value) ~= "string" or #value > max_path or value:sub(1, 1) ~= "/"
          or value:sub(1, 2) == "//" or value:find("[%s%c?#\\]") then
        return false, key .. " must be an origin-form path without a query or fragment"
      end
      if REVIEW_PATHS[key] and key ~= "drupal_path" and value:find("[\128-\255]") then
        return false, key .. " must be an ASCII origin-form path"
      end
    elseif key == "review_affected_releases" then
      if type(value) ~= "boolean" then return false, "review_affected_releases must be a boolean" end
    elseif key == "endpoint_ip" then
      if not valid_endpoint_ip(value) then return false, "endpoint_ip must be a host address" end
    elseif key == "endpoint_port" then
      local port = math.tointeger(value)
      if not port or port < 1 or port > 65535 then return false, "endpoint_port must be an integer in 1..65535" end
    elseif key ~= "dispatch_mode" then
      return false, "unsupported web-published-release argument"
    end
  end
  if paths > 1 then return false, "select exactly one release resource path per invocation" end
  if review_paths > 0 and args.review_affected_releases ~= true then
    return false, "wordpress_path, joomla_manifest_path and phpmyadmin_path require review_affected_releases=true"
  end
  if args.review_affected_releases == true and (args.siteinfo_path or args.zabbix_api_path) then
    return false, "review_affected_releases applies to drupal_path, wordpress_path, joomla_manifest_path or phpmyadmin_path"
  end
  if (args.endpoint_ip == nil) ~= (args.endpoint_port == nil) then
    return false, "endpoint_ip and endpoint_port must be supplied together"
  end
  return true
end

-- Optional endpoint binding: when the profile names one endpoint, every other
-- endpoint is skipped before any request.
local function guard(target, args)
  if args.endpoint_ip == nil then return true end
  if target.ip ~= args.endpoint_ip or target.port ~= math.tointeger(args.endpoint_port) then
    return false, "endpoint_not_selected", "The profile binds this module to a different endpoint."
  end
  return true
end

local MODULE_SPEC = {
  id = "web-published-release",
  name = "Web-published release lifecycle",
  transport = "tcp",
  capabilities = { "http.get", "http.post" },
  read_only_json_query = ZABBIX_QUERY,
  -- One request per invocation. The read window covers the affected-release
  -- review's 512 KiB scan bound; lifecycle rules keep their 16 KiB window.
  limits = {
    max_requests = 1, max_read_bytes = 524288,
    max_findings = 32, max_output_nodes = 512, max_output_bytes = 16384,
  },
  validate_args = validate_args,
  guard = guard,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
-- === END MODULE HOOK SPEC ===
