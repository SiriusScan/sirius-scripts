-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local SERVICE = "redis"
local SERVER_HEADER = "# Server\r\n"

local function declared_version(frame)
  local _, header_end, length = frame:find("^%$([1-9][0-9]*)\r\n")
  if not length or frame:sub(-4) ~= "\r\n\r\n"
      or length ~= tostring(#frame - header_end - 2)
      or frame:sub(header_end + 1, header_end + #SERVER_HEADER) ~= SERVER_HEADER then
    return nil
  end

  local version
  local start = header_end + #SERVER_HEADER + 1
  local bulk_end = #frame - 2
  while start <= bulk_end do
    local line_end = frame:find("\r\n", start)
    if not line_end or line_end >= bulk_end then return nil end
    local line = frame:sub(start, line_end - 1)
    local key, value = line:match("^([A-Za-z0-9_]+):(.*)$")
    if not key or value:find("%c") then return nil end
    if key == "redis_version" then
      if version or #value > 64 or not value:match("^[0-9]+%.[0-9]+%.[0-9]+$") then
        return nil
      end
      version = value
    end
    start = line_end + 2
  end
  return version
end

local REASONS = {
  observed = "Read the declared redis_version field from INFO Server.",
  transport_error = "The INFO Server exchange did not return a complete framed reply.",
  response_incomplete = "The INFO Server frame exceeded the inspection limit.",
  request_budget_exceeded = "The INFO Server exchange exceeded the request budget.",
  invalid_server_info = "The reply did not contain a valid INFO Server bulk frame with a unique numeric redis_version.",
}

local function observe(ctx)
  local response = ctx.redis_server_info()
  local version = response.ok and declared_version(response.data)
  local reason = version and "observed" or response.error_code or "invalid_server_info"
  return {
    identity = version and { service = SERVICE, confidence = "high" } or nil,
    assessment = {
      verdict = "unknown",
      outcome = version and "observed" or "inconclusive",
      confidence = version and "high" or "none",
      summary = REASONS[reason],
      observations = version and { redis_version = version } or nil,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "redis-info",
  name = "Redis Protocol Server Version Declaration",
  transport = "tcp",
  tls_policy = "forbidden",
  capabilities = { "tcp.exchange" },
  identity = { services = { SERVICE }, advisory_ports = { 6379 } },
  limits = { max_requests = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the INFO Server observation."
      end
    end
    return true
  end,
  observe = observe,
}
