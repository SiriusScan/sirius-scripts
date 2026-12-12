local TOKEN = "[!#$%%&'*+%-.%^_`|~%w]+"
local REFERENCES = {
  hsts = "https://www.rfc-editor.org/rfc/rfc6797.html",
  frame = "https://www.rfc-editor.org/rfc/rfc7034.html",
  nosniff = "https://fetch.spec.whatwg.org/#x-content-type-options-header",
  csp = "https://www.w3.org/TR/CSP3/",
  mixed = "https://www.w3.org/TR/mixed-content/",
  trace = "https://www.rfc-editor.org/rfc/rfc9110.html#name-trace",
  internal_ip = "https://www.rfc-editor.org/rfc/rfc1918.html",
}
local VANTAGES = { internal = true, external = true, loopback = true }

local function trim(value)
  return value:match("^[ \t]*(.-)[ \t]*$")
end

local function selected_policy(args)
  if type(args.policy_id) ~= "string" or #args.policy_id > 64
      or not args.policy_id:match("^[a-zA-Z0-9][a-zA-Z0-9_.%-]*$")
      or not VANTAGES[args.vantage_class] then
    return nil
  end
  return args
end

-- RFC 6797 permits quoted directive values and escaped characters. Read the
-- complete value before deciding whether the next semicolon is a separator.
local function directive_value(line, pos)
  if line:sub(pos, pos) ~= '"' then
    local value, next_pos = line:match("^(" .. TOKEN .. ")()", pos)
    return value, next_pos
  end
  local value = {}
  pos = pos + 1
  while pos <= #line do
    local ch = line:sub(pos, pos)
    if ch == '"' then return table.concat(value), pos + 1 end
    if ch == "\\" then
      pos = pos + 1
      ch = line:sub(pos, pos)
      if ch == "" or ch:byte() > 127 then return nil end
    end
    value[#value + 1] = ch
    pos = pos + 1
  end
end

local function hsts_state(resp)
  local header = "strict-transport-security"
  if resp.header_truncated(header) then return "unknown" end
  local values = resp.header_values(header)
  if #values == 0 then return "absent" end
  if #values ~= 1 then return "unknown" end

  local line = values[1]
  -- The HTTP host can replace invalid UTF-8, leaving the original field
  -- syntax uncertain. Classify ASCII fields only.
  if line:find("[^\t -~]") then return "unknown" end
  local seen, zero_age = {}, false
  local pos = 1
  while pos <= #line do
    pos = line:match("^[ \t]*()", pos)
    if pos > #line then break end
    if line:sub(pos, pos) ~= ";" then
      local name, after_name = line:match("^(" .. TOKEN .. ")[ \t]*()", pos)
      if not name then return "invalid" end
      name = name:lower()
      if seen[name] then return "invalid" end
      seen[name] = true
      pos = after_name
      local value
      if line:sub(pos, pos) == "=" then
        pos = line:match("^=[ \t]*()", pos)
        value, pos = directive_value(line, pos)
        if value == nil then return "invalid" end
        pos = line:match("^[ \t]*()", pos)
      end
      if name == "max-age" then
        if not value or not value:match("^[0-9]+$") then return "invalid" end
        zero_age = value:match("^0+$") ~= nil
      elseif name == "includesubdomains" and value ~= nil then
        return "invalid"
      end
    end
    if pos <= #line and line:sub(pos, pos) ~= ";" then return "invalid" end
    pos = pos + 1
  end
  if not seen["max-age"] then return "invalid" end
  return zero_age and "zero" or "positive"
end

local function read_tokens(resp, header)
  if resp.header_truncated(header) then return nil end
  local tokens = {}
  for _, value in ipairs(resp.header_values(header)) do
    if value:find("[^\t -~]") then return nil end
    for token in (value .. ","):gmatch("(.-),") do
      tokens[#tokens + 1] = trim(token):lower()
    end
  end
  return tokens
end

local function protection_state(resp, header, valid, legacy)
  local tokens = read_tokens(resp, header)
  if not tokens then return "unknown" end
  if #tokens == 0 then return "absent" end
  for _, token in ipairs(tokens) do
    if legacy and token:match("^allow%-from") then return "unknown" end
    if valid[token] then
      -- Multiple values may be interpreted differently by different browsers.
      return #tokens == 1 and "present" or "unknown"
    end
  end
  return "invalid"
end

local function csp_policies(resp, header)
  if resp.header_truncated(header) then return nil end
  local policies = {}
  for _, value in ipairs(resp.header_values(header)) do
    if value:find("[^\t -~]") then return nil end
    for policy in value:gmatch("[^,]+") do
      local directives = {}
      for part in policy:gmatch("[^;]+") do
        part = trim(part)
        if part ~= "" then
          local name, tail = part:match("^([a-zA-Z0-9%-]+)(.*)$")
          if not name or (tail ~= "" and not tail:match("^[ \t]")) then return nil end
          name = name:lower()
          if directives[name] == nil then directives[name] = trim(tail) end
        end
      end
      policies[#policies + 1] = directives
    end
  end
  return policies
end

local function html_response(resp)
  if resp.status ~= 200 or resp.has_header("content-disposition") or resp.header_truncated("content-type") then
    return false
  end
  local types = resp.header_values("content-type")
  if #types ~= 1 then return false end
  local value = trim(types[1]):lower()
  return value == "text/html"
    or value:match("^text/html[ \t]*;[ \t]*charset[ \t]*=[ \t]*utf%-8$") ~= nil
    or value:match('^text/html[ \t]*;[ \t]*charset[ \t]*=[ \t]*"utf%-8"$') ~= nil
end

local RESTRICTED_SOURCE = { ["'self'"] = true, ["'none'"] = true }

local function frame_state(resp, enforcing)
  local xfo = protection_state(resp, "x-frame-options", { deny = true, sameorigin = true }, true)
  if xfo == "present" then return "present" end
  if not enforcing or xfo == "unknown" then return "unknown" end
  for _, directives in ipairs(enforcing) do
    local ancestors = directives["frame-ancestors"]
    if ancestors ~= nil then return RESTRICTED_SOURCE[ancestors] and "present" or "unknown" end
  end
  return xfo
end

local SCRIPT_DIRECTIVES = {
  "default-src", "script-src", "script-src-elem", "script-src-attr", "worker-src", "child-src",
  "sandbox", "require-trusted-types-for", "trusted-types",
}

local function report_only_state(resp, enforcing)
  local reporting = csp_policies(resp, "content-security-policy-report-only")
  if not reporting or not enforcing then return "unknown" end
  local script_report = false
  for _, directives in ipairs(reporting) do
    local fallback = directives["script-src"] or directives["default-src"]
    local elements = directives["script-src-elem"] or fallback
    local attributes = directives["script-src-attr"] or fallback
    -- Confirm a script policy in a conservative subset of the source grammar.
    if RESTRICTED_SOURCE[elements] or RESTRICTED_SOURCE[attributes] then script_report = true end
  end
  if not script_report then
    return #reporting == 0 and "absent" or "unknown"
  end
  for _, directives in ipairs(enforcing) do
    for _, name in ipairs(SCRIPT_DIRECTIVES) do
      if directives[name] ~= nil then return "unknown" end
    end
  end

  -- A document can enforce CSP via a meta element. Establish its absence only
  -- for complete, unencoded ASCII documents with no possible meta tag.
  if not resp.body_available or resp.body_truncated or resp.has_header("content-encoding")
      or resp.body_slice:find("[^\t\r\n\f -~]") or resp.body_slice:lower():find("<meta", 1, true) then
    return "unknown"
  end
  return "report-only"
end

-- Server-generated fields that name a redirect target, the serving software or
-- an intermediary. Arbitrary application fields are outside this check.
local ADDRESS_HEADERS = {
  "location", "content-location", "server", "x-backend-server", "x-server-ip", "x-upstream",
  "x-forwarded-server", "via",
}

local function octet(text)
  if #text > 3 or (#text > 1 and text:sub(1, 1) == "0") then return nil end
  local value = tonumber(text)
  return value and value <= 255 and value or nil
end

local function private_block(a, b)
  if a == 10 then return "10.0.0.0/8" end
  if a == 172 and b >= 16 and b <= 31 then return "172.16.0.0/12" end
  if a == 192 and b == 168 then return "192.168.0.0/16" end
end

-- Dotted-quad literals delimited by characters outside [%w.]. In Server, a
-- product version such as nginx/10.0.0.1 is not an address.
local function ipv4_literals(text, product_field)
  local found, pos = {}, 1
  for _ = 1, 64 do
    local s, e, a, b, c, d = text:find("(%d+)%.(%d+)%.(%d+)%.(%d+)", pos)
    if not s then break end
    local before, after = text:sub(s - 1, s - 1), text:sub(e + 1, e + 1)
    local delimited = not before:match("[%w%.]") and not after:match("[%w%.]")
    local version = product_field and before == "/" and text:sub(s - 2, s - 2) ~= "/"
    a, b, c, d = octet(a), octet(b), octet(c), octet(d)
    if delimited and not version and a and b and c and d then
      found[#found + 1] = { ip = text:sub(s, e), a = a, b = b }
    end
    pos = e + 1
  end
  return found
end

-- Literals in the endpoint, the logical host and the requested path are
-- authority or client input, not a disclosure.
local function internal_ip_state(resp, target, path)
  local excluded = {}
  for _, source in ipairs({ target.ip, target.host, path }) do
    if type(source) == "string" and source ~= "" then
      excluded[source] = true
      for _, literal in ipairs(ipv4_literals(source, false)) do excluded[literal.ip] = true end
    end
  end
  local match, named, uncertain = nil, {}, false
  for _, name in ipairs(ADDRESS_HEADERS) do
    -- A cut field value could split a literal, so a truncated field is unknown.
    if resp.header_truncated(name) then
      uncertain = true
    else
      local hit = false
      for _, value in ipairs(resp.header_values(name)) do
        for _, literal in ipairs(ipv4_literals(value, name == "server")) do
          local block = private_block(literal.a, literal.b)
          if block and not excluded[literal.ip] then
            hit = true
            match = match or { header = name, ip = literal.ip, block = block }
          end
        end
      end
      if hit then named[#named + 1] = name end
    end
  end
  if match then return "disclosed", match, named end
  return uncertain and "unknown" or "absent"
end

local function message_http(resp)
  if resp.header_truncated("content-type") then return false end
  local types = resp.header_values("content-type")
  if #types ~= 1 then return false end
  local value = trim(types[1]):lower()
  return value == "message/http" or value:match("^message/http[ \t]*;") ~= nil
end

-- The echoed message must start with this request's TRACE line for the
-- selected path and carry the probe field in its header section.
local function echoes_trace(resp)
  local probe = resp.trace_probe
  local prefix = probe.request_line:match("^(TRACE [^ ]+ )")
  local request_line, probe_seen = nil, false
  local lines = 0
  for raw_line in (resp.body_slice .. "\n"):gmatch("([^\n]*)\n") do
    lines = lines + 1
    if lines > 256 then break end
    local line = raw_line:gsub("\r$", "")
    if request_line == nil then
      if trim(line) ~= "" then
        request_line = line
        if request_line ~= prefix:sub(1, -2) and request_line:sub(1, #prefix) ~= prefix then return false end
      end
    elseif line == "" then
      break
    else
      local name, value = line:match("^([^:]+):(.*)$")
      if name and trim(name):lower() == probe.header and trim(value):lower() == probe.value then
        probe_seen = true
      end
    end
  end
  return request_line ~= nil and probe_seen
end

local function trace_state(trace)
  if not trace.ok then return "unknown" end
  if (trace.http_version == "1.0" or trace.http_version == "1.1") and trace.status == 200
      and message_http(trace) and echoes_trace(trace) then
    return "echoed"
  end
  -- Only a complete reply without the affirmative echo is a negative.
  return trace.body_truncated and "unknown" or "not-echoed"
end

local function observe(ctx)
  local policy = selected_policy(ctx.args)
  local path = policy and policy.path or "/"
  if type(path) ~= "string" or #path > 256 or path:sub(1, 1) ~= "/"
      or path:sub(1, 2) == "//" or path:find("[?#\\%z\1-\32\127]") then
    return {
      assessment = { verdict = "unknown", outcome = "unavailable",
        summary = "The selected response policy route is invalid." },
      reason = { code = "invalid_policy_path" },
    }
  end
  local check_mixed = policy and policy.require_no_mixed_active == true
  -- Explicit opt-in checks. INTERNAL-IP reads the same response; TRACE adds
  -- one request and is sent only after the GET established an HTTP origin.
  local check_internal_ip = ctx.args.check_internal_ip == true
  local check_trace = ctx.args.check_trace == true
  local resp = check_mixed and ctx.http_get_mixed_active(path) or ctx.http_get_selected_origin(path)
  local findings, states = {}, {}
  local scope_known = resp.ok and resp.headers_complete and resp.origin_scheme and resp.origin_class
    and resp.status >= 200 and resp.status <= 599 and resp.status ~= 421

  local function add(id, title, state, directive, reference, required_policy)
    local metadata = {
      response_status = resp.status,
      origin_class = resp.origin_class,
      header_state = state,
      directive = directive,
      observation_complete = true,
    }
    if required_policy then
      metadata.policy_id = policy.policy_id
      metadata.vantage_class = policy.vantage_class
      metadata.policy_match = true
    end
    if state == "zero" then metadata.max_age_seconds = 0 end
    findings[#findings + 1] = {
      id = id, title = title, severity = "low", metadata = metadata, references = { reference },
    }
  end

  states.hsts = "unknown"
  states.frame = "unknown"
  states.nosniff = "unknown"
  states.csp_report_only = "unknown"
  states.mixed_active = "unknown"

  if scope_known and resp.origin_scheme == "https" and resp.origin_class == "dns" then
    local state = hsts_state(resp)
    if state == "absent" then
      add("hsts-absent", "HTTPS response lacks HSTS", state, "strict-transport-security", REFERENCES.hsts)
    elseif policy and policy.require_hsts == true then
      if state == "zero" then
        add("hsts-zero", "HTTPS response declares HSTS max-age zero", state, "max-age", REFERENCES.hsts, true)
      elseif state == "invalid" then
        add("hsts-invalid", "HTTPS response declares malformed HSTS", state, "strict-transport-security",
          REFERENCES.hsts, true)
      end
    end
    if state == "absent" or state == "positive" or (policy and policy.require_hsts == true) then
      states.hsts = state
    end
  end

  if scope_known and policy and resp.status == 200 then
    if check_mixed and resp.origin_scheme == "https" then
      local counts
      states.mixed_active, counts = resp.mixed_active()
      if states.mixed_active == "declared" then
        add("mixed-active", "HTTPS document declares active HTTP references",
          "declared", "mixed-active", REFERENCES.mixed, true)
        findings[#findings].metadata.reference_counts = counts
      end
    end
    if policy.require_nosniff == true then
      states.nosniff = protection_state(resp, "x-content-type-options", { nosniff = true })
      if states.nosniff == "absent" or states.nosniff == "invalid" then
        add("nosniff", "Response lacks required MIME sniffing protection", states.nosniff,
          "x-content-type-options", REFERENCES.nosniff, true)
      end
    end
    if html_response(resp) and (policy.require_frame_restriction == true or policy.require_script_enforcement == true) then
      local enforcing = csp_policies(resp, "content-security-policy")
      if policy.require_frame_restriction == true then
        states.frame = frame_state(resp, enforcing)
        if states.frame == "absent" or states.frame == "invalid" then
          add("frame", "HTML response lacks required framing protection", states.frame, "frame-ancestors",
            REFERENCES.frame, true)
        end
      end
      if policy.require_script_enforcement == true then
        states.csp_report_only = report_only_state(resp, enforcing)
        if states.csp_report_only == "report-only" then
          add("csp-report-only", "HTML response declares script policy in report-only mode", states.csp_report_only,
            "content-security-policy-report-only", REFERENCES.csp, true)
        end
      end
    end
  end

  if check_internal_ip then
    states.internal_ip = "unknown"
    if scope_known then
      local state, match, named = internal_ip_state(resp, ctx.target, path)
      states.internal_ip = state
      if state == "disclosed" then
        add("internal-ip", "HTTP response header discloses a private backend address", state, match.header,
          REFERENCES.internal_ip)
        local metadata = findings[#findings].metadata
        metadata.address_scope = "rfc1918"
        metadata.cidr_block = match.block
        metadata.disclosed_ip = match.ip
        metadata.matched_headers = named
      end
    end
  end

  if check_trace then
    states.trace = "unknown"
    if scope_known then
      local trace = ctx.http_trace(path)
      states.trace = trace_state(trace)
      if states.trace == "echoed" then
        add("trace", "HTTP TRACE echoes the request", "echoed", "TRACE", REFERENCES.trace)
        local metadata = findings[#findings].metadata
        metadata.response_status = trace.status
        metadata.http_version = trace.http_version
        metadata.content_type = "message/http"
        metadata.probe_header_echoed = true
      end
    end
  end

  return {
    identity = { service = resp.origin_scheme, confidence = scope_known and "high" or "none" },
    assessment = {
      verdict = "unknown",
      outcome = #findings > 0 and "matched" or "inconclusive",
      confidence = #findings > 0 and "high" or "none",
      summary = check_trace and (#findings > 0 and "Matched policy conditions on the selected GET and TRACE responses."
          or "No policy finding established on the selected GET and TRACE responses.")
        or #findings > 0 and "Matched policy conditions on the selected GET response."
        or "No policy finding established on the selected GET response.",
      observations = { conditions = states, response_status = resp.status, origin_class = resp.origin_class,
        response_scheme = resp.origin_scheme },
    },
    findings = findings,
  }
end

local MODULE_SPEC = {
  id = "http-response-policy",
  name = "HTTP Response Policy",
  transport = "tcp",
  capabilities = { "http.get", "tcp.exchange" },
  limits = { max_requests = 2, max_read_bytes = 16384 },
  -- One selected GET unless TRACE is selected.
  request_budget = function(args)
    return args.check_trace == true and 2 or 1
  end,
  observe = observe,
}
