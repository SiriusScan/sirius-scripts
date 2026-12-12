local BIGIP_PREFIX = "BIGipServer"
local TOKEN = "[!#$%%&'*+%-.%^_`|~a-zA-Z0-9]+"
local VANTAGES = { internal = true, external = true, loopback = true }
local SAME_SITE = { lax = "lax", strict = "strict", none = "none" }
local RFC6265 = "https://www.rfc-editor.org/rfc/rfc6265.html"
local SET_COOKIE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"
local F5_K6917 = "https://my.f5.com/manage/s/article/K6917"

local CONDITIONS = {
  { id = "secure", title = "Session cookie lacks Secure", reference = RFC6265 },
  { id = "httponly", title = "Session cookie lacks HttpOnly", reference = RFC6265 },
  { id = "bigip-topology", title = "BIG-IP persistence cookie discloses a backend address", reference = F5_K6917 },
  { id = "samesite-none", title = "Cookie uses SameSite=None without Secure", reference = SET_COOKIE, policy = true },
  { id = "host-prefix", title = "Cookie violates the __Host- prefix constraints", reference = SET_COOKIE, policy = true },
  { id = "secure-prefix", title = "Cookie violates the __Secure- prefix requirement", reference = SET_COOKIE, policy = true },
}

local function trim_ows(value)
  return value:match("^[ \t]*(.-)[ \t]*$")
end

-- scribe-include: bigip-ipv4.lua

local function selected_policy(args)
  if type(args.policy_id) ~= "string" or #args.policy_id > 64
      or not args.policy_id:match("^[a-zA-Z0-9][a-zA-Z0-9_.%-]*$")
      or not VANTAGES[args.vantage_class] then
    return nil
  end
  return args
end

local function cookie_octets(value)
  if value:sub(1, 1) == '"' and value:sub(-1) == '"' and #value >= 2 then
    value = value:sub(2, -2)
  end
  -- RFC 6265 cookie-octet, including the empty value.
  for i = 1, #value do
    local byte = value:byte(i)
    if byte <= 32 or byte == 34 or byte == 44 or byte == 59 or byte == 92 or byte >= 127 then
      return false
    end
  end
  return true
end

local function parse_set_cookie(line, session_name)
  if line:find("[^\t -~]") then return nil end
  -- A joined Set-Cookie field can put another cookie pair in an attribute.
  if line:find(",[ \t]*" .. TOKEN .. "[ \t]*=") then return nil end

  local pair, attributes = line:match("^([^;]*)(.*)$")
  local name, value = pair:match("^[ \t]*(" .. TOKEN .. ")[ \t]*=[ \t]*(.-)[ \t]*$")
  if not name or not cookie_octets(value) then return nil end
  local attrs = {}
  for raw_attribute in attributes:gmatch(";([^;]*)") do
    local attribute = trim_ows(raw_attribute)
    if attribute ~= "" then
      local key, tail = attribute:match("^(" .. TOKEN .. ")[ \t]*(.*)$")
      if not key or (tail ~= "" and tail:sub(1, 1) ~= "=") then return nil end
      key = key:lower()
      local attr_value = tail:sub(1, 1) == "=" and trim_ows(tail:sub(2)) or ""
      if key == "samesite" then attr_value = attr_value:lower() end
      -- Presence controls the two flags. Path and SameSite need a single
      -- unambiguous value to support a conclusion about that attribute.
      if (key == "path" or key == "samesite") and attrs[key] ~= nil and attrs[key] ~= attr_value then
        attrs[key] = false
      elseif attrs[key] == nil then
        attrs[key] = attr_value
      end
    end
  end

  local prefix = "none"
  local folded_name = name:lower()
  if folded_name:sub(1, 7) == "__host-" then prefix = "__Host-" end
  if folded_name:sub(1, 9) == "__secure-" then prefix = "__Secure-" end
  local bigip = name:sub(1, #BIGIP_PREFIX) == BIGIP_PREFIX
      and classify_bigip_value(value, false) or nil
  return {
    cookie_role = name == session_name and "session" or bigip and bigip.scope and "persistence" or "unspecified",
    secure = attrs.secure ~= nil,
    httponly = attrs.httponly ~= nil,
    same_site = attrs.samesite == nil and "absent"
      or attrs.samesite == false and "ambiguous"
      or SAME_SITE[attrs.samesite] or "unrecognized",
    prefix = prefix,
    domain_declared = attrs.domain ~= nil,
    path_is_root = attrs.path == "/",
    path_conflict = attrs.path == false,
    backend_scope = bigip and bigip.scope,
    bigip = bigip ~= nil,
  }
end

local function insecure_origin(resp, host)
  if resp.origin_scheme == "https" then return false end
  -- The selected-origin GET uses the target host as its authority. Browsers
  -- can treat local HTTP origins as trustworthy.
  if resp.origin_class == "dns" and type(host) == "string" then
    host = host:lower():gsub("%.$", "")
    return host ~= "localhost" and not host:match("%.localhost$")
  end
  if resp.origin_class == "ip" and type(host) == "string" then
    return not (host:match("^127%.") or host:match("^[0:]*:0*1$"))
  end
end

local function evaluate(cookie, policy, insecure)
  local states = {}
  local function test(id, violates)
    states[id] = violates and "matched" or "not_matched"
  end

  if cookie.cookie_role == "session" then
    test("secure", not cookie.secure)
    if policy.require_httponly == true then test("httponly", not cookie.httponly) end
  end
  if cookie.bigip then
    states["bigip-topology"] = cookie.backend_scope and "matched" or "unknown"
  end
  if policy then
    if cookie.same_site == "ambiguous" and not cookie.secure then
      states["samesite-none"] = "unknown"
    else
      test("samesite-none", cookie.same_site == "none" and not cookie.secure)
    end
    if cookie.prefix == "__Host-" then
      if cookie.path_conflict and cookie.secure and not cookie.domain_declared then
        states["host-prefix"] = "unknown"
      else
        test("host-prefix", not cookie.secure or cookie.domain_declared or not cookie.path_is_root)
      end
    elseif cookie.prefix == "__Secure-" then
      if cookie.secure and insecure == nil then
        states["secure-prefix"] = "unknown"
      else
        test("secure-prefix", not cookie.secure or insecure)
      end
    end
  end
  return states
end

local function observe(ctx)
  local resp = ctx.http_get_selected_origin("/")
  local policy = selected_policy(ctx.args)
  local cookies, findings, states = {}, {}, {}
  local available = resp.ok and resp.headers_complete and resp.origin_scheme ~= nil
      and resp.origin_class ~= nil and resp.status >= 200 and resp.status <= 599
      and resp.status ~= 407 and resp.status ~= 421
      and not resp.header_truncated("set-cookie")
  local malformed = false
  if available then
    local insecure = insecure_origin(resp, ctx.target.host)
    for _, line in ipairs(resp.header_values("set-cookie")) do
      local cookie = parse_set_cookie(line, policy and policy.session_cookie_name)
      if cookie then
        cookie.states = evaluate(cookie, policy, insecure)
        cookies[#cookies + 1] = cookie
      else
        malformed = true
      end
    end
  end

  local negative = false
  for _, condition in ipairs(CONDITIONS) do
    local matched, count, unknown, checked = nil, 0, malformed, false
    for _, cookie in ipairs(cookies) do
      local state = cookie.states[condition.id]
      if state == "matched" then
        matched = matched or cookie
        count = count + 1
      elseif state == "unknown" then
        unknown = true
      elseif state == "not_matched" then
        checked = true
      end
    end
    local state = "unknown"
    if matched then
      state = "matched"
      local topology = condition.id == "bigip-topology"
      local metadata = {
        schema_version = 1,
        evidence_class = condition.policy and "policy" or "observed",
        cookie_role = topology and "persistence" or matched.cookie_role,
        secure = matched.secure,
        httponly = matched.httponly,
        same_site = matched.same_site,
        prefix = matched.prefix,
        backend_scope = matched.backend_scope or "unavailable",
        observation_complete = true,
        response_scheme = resp.origin_scheme,
        response_status = resp.status,
        matched_cookie_count = count,
      }
      if topology then metadata.backend_family = "ipv4" end
      if condition.id == "host-prefix" then
        metadata.domain_declared = matched.domain_declared
        if not matched.path_conflict then metadata.path_is_root = matched.path_is_root end
      end
      if condition.policy or matched.cookie_role == "session" then
        metadata.policy_id = policy.policy_id
        metadata.vantage_class = policy.vantage_class
        metadata.policy_match = true
      end
      findings[#findings + 1] = {
        id = condition.id,
        title = condition.title,
        evidence = condition.title .. " on the selected GET response.",
        severity = "low",
        metadata = metadata,
        references = { condition.reference },
      }
    elseif checked and not unknown then
      negative = true
      state = "not_matched"
    end
    states[condition.id] = state
  end

  local outcome = "inconclusive"
  local summary = "The selected response did not establish a cookie policy condition."
  if #findings > 0 then
    outcome = "matched"
    summary = "The selected response matched cookie policy conditions."
  elseif negative then
    outcome = "not_matched"
    summary = "One or more observed cookie predicates did not match."
  end
  return {
    identity = { service = resp.origin_scheme, confidence = resp.origin_scheme and "high" or "none" },
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = (#findings > 0 or negative) and "high" or "none",
      summary = summary,
      observations = {
        conditions = states,
        response_scheme = resp.origin_scheme,
        response_status = resp.status,
        observation_complete = available and not malformed,
      },
    },
    findings = findings,
  }
end

local MODULE_SPEC = {
  id = "http-cookie-policy",
  name = "HTTP Cookie Policy",
  transport = "tcp",
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_findings = #CONDITIONS },
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
