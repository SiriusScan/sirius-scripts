-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp","udp"]}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  check = true,
  vantage_class = true,
  policy_id = true,
  disallow_legacy_small_services = true,
}

local valid_checks = {
  echo = true,
  qotd = true,
}

local valid_vantages = {
  internal = true,
  external = true,
  loopback = true,
}

local ECHO_PROBE_1 = "sirius-rfc862-probe-alpha\r\n"
local ECHO_PROBE_2 = "sirius-rfc862-probe-bravo\r\n"

local function valid_policy_id(value)
  return type(value) == "string"
    and #value >= 1
    and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function is_valid_qotd(data)
  if type(data) ~= "string" or #data < 1 or #data > 512 then
    return false
  end
  for i = 1, #data do
    local b = data:byte(i)
    local ok_ws = (b == 9 or b == 10 or b == 13)
    if not ok_ws and (b < 32 or b > 126) then
      return false
    end
  end
  local non_ws = data:gsub("[%s%c]+", "")
  if #non_ws < 8 then
    return false
  end
  if data:match("^SSH%-")
    or data:match("^220[ %-]")
    or data:match("^HTTP/")
    or data:match("^%+OK")
    or data:match("^%* OK")
    or data:match("^@RSYNCD:")
    or data:match("^RFB ")
    or data:match("^AMQP") then
    return false
  end
  local lower = data:lower()
  if lower:match("^%s*<!doctype")
    or lower:match("^%s*<html")
    or lower:match("^%s*[{%[]") then
    return false
  end
  return true
end

local function check_echo(target, args)
  if args.disallow_legacy_small_services == false then
    return { verdict = "unknown", data = { outcome = "not_assessed", reason = "policy_disabled" } }
  end
  if target.protocol == "tcp" then
    local ok, response = pcall(sirius.call, "tcp.exchange", {
      { ECHO_PROBE_1, #ECHO_PROBE_1 },
      { ECHO_PROBE_2, #ECHO_PROBE_2 },
    })
    if not ok
      or type(response) ~= "table"
      or type(response.replies) ~= "table"
      or #response.replies ~= 2 then
      return { verdict = "unknown", data = { outcome = "inconclusive" } }
    end
    local r1, r2 = response.replies[1], response.replies[2]
    if type(r1) ~= "table" or type(r2) ~= "table" then
      return { verdict = "unknown", data = { outcome = "inconclusive" } }
    end
    if r1.data ~= ECHO_PROBE_1 or r2.data ~= ECHO_PROBE_2 then
      return {
        verdict = "not_vulnerable",
        data = {
          outcome = "not_matched",
          observation = {
            protocol = target.protocol,
            reply_class = "echo_mismatch",
            vantage_class = args.vantage_class,
          },
        },
      }
    end
  elseif target.protocol == "udp" then
    local ok, replies = pcall(sirius.call, "udp.exchange", { ECHO_PROBE_1, ECHO_PROBE_2 }, 128)
    if not ok or type(replies) ~= "table" or #replies ~= 2 then
      return { verdict = "unknown", data = { outcome = "inconclusive" } }
    end
    local r1, r2 = replies[1], replies[2]
    if type(r1) ~= "table" or type(r2) ~= "table" then
      return { verdict = "unknown", data = { outcome = "inconclusive" } }
    end
    if r1.data ~= ECHO_PROBE_1 or r2.data ~= ECHO_PROBE_2 then
      return {
        verdict = "not_vulnerable",
        data = {
          outcome = "not_matched",
          observation = {
            protocol = target.protocol,
            reply_class = "echo_mismatch",
            vantage_class = args.vantage_class,
          },
        },
      }
    end
  else
    return {}
  end

  local metadata = {
    protocol = target.protocol,
    reply_class = "exact_two_probe_echo",
    vantage_class = args.vantage_class,
    observation_complete = true,
  }

  return {
    verdict = "vulnerable",
    findings = {{
      id = "echo",
      title = "Legacy echo service reachable",
      severity = "low",
      evidence = "The cleartext endpoint echoed two distinct RFC 862 probe payloads verbatim.",
      metadata = metadata,
      references = {
        "https://www.rfc-editor.org/rfc/rfc862.html",
        "https://www.tenable.com/plugins/nessus/10061",
      },
    }},
  }
end

local function check_qotd(target, args)
  if args.disallow_legacy_small_services ~= true or not valid_policy_id(args.policy_id) then
    return {}
  end

  if target.protocol == "tcp" then
    for _ = 1, 2 do
      local ok, response = pcall(sirius.call, "tcp.exchange", "", -1)
      if not ok
        or type(response) ~= "table"
        or response.eof ~= true
        or response.truncated == true
        or not is_valid_qotd(response.data) then
        return { verdict = "unknown", data = { outcome = "inconclusive" } }
      end
    end
  elseif target.protocol == "udp" then
    local ok, replies = pcall(sirius.call, "udp.exchange", { "", "" }, 512)
    if not ok or type(replies) ~= "table" or #replies ~= 2 then
      return { verdict = "unknown", data = { outcome = "inconclusive" } }
    end
    for i = 1, 2 do
      local r = replies[i]
      if type(r) ~= "table" or not is_valid_qotd(r.data) then
        return { verdict = "unknown", data = { outcome = "inconclusive" } }
      end
    end
  else
    return {}
  end

  local metadata = {
    protocol = target.protocol,
    reply_class = "bounded_quote_reply",
    vantage_class = args.vantage_class,
    policy_id = args.policy_id,
    policy_match = true,
  }

  return {
    verdict = "vulnerable",
    findings = {{
      id = "qotd",
      title = "Legacy Quote of the Day service reachable",
      severity = "low",
      evidence = "Two independent RFC 865 cleartext QOTD probes returned bounded printable replies under a policy disallowing legacy small services; quote contents were omitted.",
      metadata = metadata,
      references = {
        "https://www.rfc-editor.org/rfc/rfc865.html",
        "https://www.tenable.com/plugins/nessus/10198",
      },
    }},
  }
end

local function action(target, args)
  if type(args) ~= "table" then return {} end
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if (target.protocol ~= "tcp" and target.protocol ~= "udp")
    or target.tls ~= false
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or target.port ~= args.endpoint_port
    or not valid_checks[args.check]
    or not valid_vantages[args.vantage_class] then
    return {}
  end
  if args.policy_id ~= nil and not valid_policy_id(args.policy_id) then
    return {}
  end
  if args.disallow_legacy_small_services ~= nil and type(args.disallow_legacy_small_services) ~= "boolean" then
    return {}
  end

  if args.check == "echo" then
    return check_echo(target, args)
  end
  return check_qotd(target, args)
end

return { api_version = 1, action = action }
