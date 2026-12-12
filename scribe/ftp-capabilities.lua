-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  check_cleartext_auth = true,
  probe_username = true,
}

local explicit_non_match_codes = {
  ["230"] = true,
  ["421"] = true,
  ["500"] = true,
  ["502"] = true,
  ["530"] = true,
  ["534"] = true,
  ["550"] = true,
}

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function valid_identifier(value, max_len)
  return type(value) == "string"
    and #value >= 1
    and #value <= max_len
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function parse_ftp_reply(raw)
  if type(raw) ~= "string" or #raw < 4 or raw:sub(-1) ~= "\n" then
    return nil
  end
  local lines = {}
  local pos = 1
  local len = #raw
  while pos <= len do
    local nl = find_plain(raw, "\n", pos)
    if not nl then
      return nil
    end
    local line = raw:sub(pos, nl - 1)
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    lines[#lines + 1] = line
    pos = nl + 1
  end
  if #lines == 0 then
    return nil
  end

  local first = lines[1]
  local code = first:match("^(%d%d%d)")
  if not code then
    return nil
  end
  local sep = first:sub(4, 4)
  if sep == "" or sep == " " then
    if #lines ~= 1 then
      return nil
    end
    return code
  end
  if sep ~= "-" then
    return nil
  end
  if #lines < 2 then
    return nil
  end

  local last = lines[#lines]
  local last_code = last:match("^(%d%d%d)")
  local last_sep = last:sub(4, 4)
  if last_code ~= code or (last_sep ~= "" and last_sep ~= " ") then
    return nil
  end
  for i = 2, #lines - 1 do
    local mid = lines[i]
    local mid_code = mid:match("^(%d%d%d)")
    local mid_sep = mid:sub(4, 4)
    if mid_code == code and (mid_sep == "" or mid_sep == " ") then
      return nil
    end
  end
  return code
end

local function action(target, args)
  if type(args) ~= "table" then return {} end
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if target.protocol ~= "tcp"
    or target.tls ~= false
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or target.port ~= args.endpoint_port
    or args.check_cleartext_auth ~= true
    or not valid_identifier(args.policy_id, 253) then
    return {}
  end

  local probe_user = "sirius_probe"
  if args.probe_username ~= nil then
    if not valid_identifier(args.probe_username, 64) then
      return {}
    end
    probe_user = args.probe_username
  end

  local ok, response = pcall(sirius.call, "tcp.exchange", {
    { "" },
    { "USER " .. probe_user .. "\r\n" },
    { "QUIT\r\n", 0 },
  })
  if not ok or type(response) ~= "table" or type(response.replies) ~= "table" or #response.replies < 2 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local r1 = response.replies[1]
  local r2 = response.replies[2]
  if type(r1) ~= "table" or type(r2) ~= "table" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local greeting_code = parse_ftp_reply(r1.data)
  if greeting_code ~= "220" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local user_code = parse_ftp_reply(r2.data)
  if not user_code then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  if user_code ~= "331" then
    if explicit_non_match_codes[user_code] then
      return {
        verdict = "not_vulnerable",
        data = {
          outcome = "not_matched",
          observation = {
            transport_encrypted = false,
            password_exchange_offered = false,
            evidence_origin = "user_command_" .. user_code,
            prerequisite_met = false,
            impact_demonstrated = false,
            policy_id = args.policy_id,
          },
        },
      }
    end
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local metadata = {
    transport_encrypted = false,
    password_exchange_offered = true,
    evidence_origin = "user_command_331",
    prerequisite_met = true,
    impact_demonstrated = false,
    policy_id = args.policy_id,
  }

  return {
    verdict = "vulnerable",
    findings = {{
      id = "ftp-clear-auth",
      title = "FTP explicitly permits cleartext password authentication",
      severity = "medium",
      evidence = "On a cleartext TCP FTP session after a 220 greeting, the USER probe received a complete 331 password-required reply without sending PASS.",
      metadata = metadata,
      references = {
        "https://www.rfc-editor.org/rfc/rfc4217.html",
        "https://www.tenable.com/plugins/nessus/34324",
      },
    }},
  }
end

return { api_version = 1, action = action }
