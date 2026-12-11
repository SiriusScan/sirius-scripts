-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local SERVICE = "t3"
local PRODUCT = "Oracle WebLogic Server"

local STATUS_CODES = {
  LGIN = true, SERV = true, UNAV = true, LICN = true,
  RESC = true, CATA = true, CMND = true,
}

local REASONS = {
  observed = "Recognized a WebLogic T3 negotiation response.",
  transport_error = "The T3 negotiation exchange failed.",
  response_incomplete = "The T3 response line was incomplete or exceeded the inspection limit.",
  request_budget_exceeded = "The T3 negotiation exceeded the request budget.",
  signature_absent = "The response did not match a supported T3 negotiation signature.",
}

local function first_line(data)
  local lf = data:find("\n", 1, true)
  if not lf then
    return nil, "response_incomplete"
  end
  local line = data:sub(1, lf - 1):gsub("\r$", "")
  if line == "" or line:find("[^ -~]") then
    return nil, "signature_absent"
  end
  return line
end

local function full_version(version)
  if #version > 32 or version:sub(1, 1) == "." or version:sub(-1) == "."
      or version:find("..", 1, true) then
    return false
  end

  local count = 0
  for token in version:gmatch("[^.]+") do
    if #token > 5 or not token:match("^[0-9]+$") then
      return false
    end
    count = count + 1
  end
  return count == 4 or count == 5
end

local function helo_version(line, echo_check)
  local version, suffix = line:match("^HELO:(.*)%.([^.]*)$")
  if not version or (suffix ~= "" and suffix ~= "false" and suffix ~= "true") then
    return nil
  end
  if full_version(version) or version == "12.1.2" or (echo_check and version == "11.1.2") then
    return version
  end
end

local function incompatible_version(line)
  local version, remainder = line:match(
    "^VERS:Incompatible versions %- this server:([0-9]+%.[0-9]+%.[0-9]+%.[0-9]+[0-9.]*)(.*)$"
  )
  if version and full_version(version) and (remainder == "" or remainder:match("^[ ,;]")) then
    return version
  end
end

local function result(reason, confidence, code, identity, echoed)
  return {
    identity = identity,
    assessment = {
      verdict = "unknown",
      outcome = code and "observed" or "inconclusive",
      confidence = confidence,
      summary = REASONS[reason],
      observations = code and {
        t3_protocol_observed = true,
        response_code = code,
        version_echoed = echoed,
      } or nil,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local function identified(code, version, echoed)
  return result("observed", "high", code, {
    service = SERVICE,
    product = PRODUCT,
    version = version,
    confidence = "high",
  }, echoed)
end

local function observe(ctx)
  local response = ctx.weblogic_t3_handshake()
  if not response.ok then
    return result(response.error_code, "none")
  end

  local line, reason = first_line(response.data)
  if not line then
    return result(reason, "none")
  end

  local version = helo_version(line)
  if version then
    if version == "12.1.2" or version == "12.1.2.0" then
      -- A matching version may reflect the client greeting.
      local check = ctx.weblogic_t3_echo_check()
      local check_line = check.ok and first_line(check.data)
      version = check_line and helo_version(check_line, true) or nil
      if version == "11.1.2" or version == "11.1.2.0" then
        return identified("HELO", nil, true)
      end
    end
    return identified("HELO", version)
  end

  local code = line:match("^([A-Z][A-Z][A-Z][A-Z]):.+$")
  if code == "VERS" then
    version = incompatible_version(line)
    if version then
      return identified(code, version)
    end
    return result("observed", "low", code)
  end
  if STATUS_CODES[code] then
    return result("observed", "low", code)
  end
  return result("signature_absent", "none")
end

local MODULE_SPEC = {
  id = "weblogic-t3-info",
  name = "Oracle WebLogic T3 Protocol Negotiation",
  transport = "tcp",
  tls_policy = "forbidden",
  capabilities = { "tcp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { SERVICE, "http", "http-proxy" },
    products = { PRODUCT, "WebLogic application server", "WebLogic Server" },
    advisory_ports = { 7001, 7002, 7003 },
  },
  limits = { max_requests = 2, max_read_bytes = 256 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the WebLogic T3 observation."
      end
    end
    return true
  end,
  observe = observe,
}
