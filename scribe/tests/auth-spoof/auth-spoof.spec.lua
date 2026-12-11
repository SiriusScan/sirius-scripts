-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT

local ERROR_TYPES = {
  ["NO-USER"] = true,
  ["HIDDEN-USER"] = true,
  ["UNKNOWN-ERROR"] = true,
}

-- RFC 1413 tokens use ASCII printables from this set. A comma in the
-- operating-system field separates the optional charset.
local TOKEN = [=[^[A-Za-z0-9.!@#$%%%^&*()_=+,<>/?"'~`{}%[%];%-]+$]=]

local function valid_token(value)
  return #value <= 64 and value:match(TOKEN) ~= nil
end

local function valid_port_pair(first, second)
  if first == "0" and second == "0" then
    return true -- Legacy unsolicited form shown in the original NSE.
  end
  local first_port, second_port = tonumber(first), tonumber(second)
  return first_port >= 1 and first_port <= 65535 and second_port >= 1 and second_port <= 65535
end

local function valid_userid(fields)
  local os_field, user_id = fields:match("^([^:]*):(.*)$")
  if not os_field or #user_id == 0 or #user_id > 512 then
    return false
  end
  local os, charset = os_field:match("^[ \t]*([^, \t]+)[ \t]*,[ \t]*([^, \t]+)[ \t]*$")
  if os then
    return valid_token(os) and valid_token(charset)
  end
  os = os_field:match("^[ \t]*([^, \t]+)[ \t]*$")
  return os ~= nil and valid_token(os)
end

local function valid_reply(line)
  if line:sub(-2) ~= "\r\n" then
    return false
  end
  local contents = line:sub(1, -3)
  if contents:find("[%z\r\n]") then
    return false
  end

  local first, second, kind, fields = contents:match(
    "^[ \t]*([0-9]+)[ \t]*,[ \t]*([0-9]+)[ \t]*:[ \t]*([A-Z]+)[ \t]*:(.*)$"
  )
  if not first or #first > 5 or #second > 5 then
    return false
  end
  if kind == "USERID" then
    return valid_port_pair(first, second) and valid_userid(fields)
  end
  if kind == "ERROR" then
    local code = fields:match("^[ \t]*([^ \t]+)[ \t]*$")
    if code == "INVALID-PORT" then
      return true
    end
    return code ~= nil and valid_port_pair(first, second) and (ERROR_TYPES[code] == true
      or (#code >= 2 and code:sub(1, 1) == "X" and valid_token(code)))
  end
  return false
end

local function observe(ctx)
  -- The shared accessor fixes the empty payload and first-LF receive framing.
  local response = ctx.gpsd_greeting()
  local observed = response.ok and valid_reply(response.data)
  local detail = observed and "Observed a valid pre-query Ident reply."
    or "No valid pre-query Ident reply was observed."
  return {
    assessment = {
      verdict = "unknown",
      outcome = observed and "observed" or "inconclusive",
      confidence = observed and "high" or "none",
      summary = detail,
      observations = observed and { pre_query_reply_observed = true } or nil,
    },
    reason = {
      code = observed and "observed" or "insufficient_evidence",
      detail = detail,
    },
  }
end

local MODULE_SPEC = {
  id = "auth-spoof",
  name = "Ident Pre-query Reply",
  transport = "tcp",
  tls_policy = "forbidden",
  capabilities = { "tcp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "auth", "ident" },
    products = { "identd", "pidentd", "oidentd" },
    advisory_ports = { 113 },
  },
  limits = { max_requests = 1, max_read_bytes = 1000 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the Ident pre-query observation."
      end
    end
    return true
  end,
  observe = observe,
}
