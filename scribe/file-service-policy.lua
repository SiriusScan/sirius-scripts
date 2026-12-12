-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  vantage_class = true,
  disallow_public_module_list = true,
}

local valid_vantages = {
  internal = true,
  external = true,
  loopback = true,
}

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function valid_policy_id(value)
  return type(value) == "string"
    and #value >= 1
    and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function split_lines(raw)
  local lines = {}
  local pos = 1
  local len = #raw
  while pos <= len do
    local nl = find_plain(raw, "\n", pos)
    if not nl then
      lines[#lines + 1] = raw:sub(pos)
      break
    end
    local line = raw:sub(pos, nl - 1)
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    lines[#lines + 1] = line
    pos = nl + 1
  end
  return lines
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
    or args.disallow_public_module_list ~= true
    or not valid_policy_id(args.policy_id)
    or not valid_vantages[args.vantage_class] then
    return {}
  end

  local ok, response = pcall(sirius.call, "tcp.exchange", {
    { "", "\n" },
    { "@RSYNCD: 31.0\n#list\n", -1 },
  })
  if not ok or type(response) ~= "table" or type(response.replies) ~= "table" or #response.replies ~= 2 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local greeting = response.replies[1]
  local listing = response.replies[2]
  if type(greeting) ~= "table" or type(greeting.data) ~= "string" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if not greeting.data:match("^@RSYNCD:%s*%d+%.?%d*[%w%s%-]*\r?\n$") then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  if type(listing) ~= "table" or listing.eof ~= true or listing.truncated == true or type(listing.data) ~= "string" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  local lines = split_lines(listing.data)
  local saw_exit = false
  local count = 0
  for _, line in ipairs(lines) do
    if line:match("^@ERROR:") or line == "@ERROR" then
      return {
        verdict = "not_vulnerable",
        data = {
          outcome = "not_matched",
          observation = {
            protocol = "rsync",
            resource_class = "module_list",
            visibility_scope = "denied",
            item_count = 0,
            policy_id = args.policy_id,
            vantage_class = args.vantage_class,
          },
        },
      }
    end
    if line == "@RSYNCD: EXIT" then
      saw_exit = true
      break
    end
    if line ~= "" and not line:match("^[ \t@]") and line:match("^[^%s@]+") then
      count = count + 1
    end
  end

  if not saw_exit then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  if count == 0 then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        observation = {
          protocol = "rsync",
          resource_class = "module_list",
          visibility_scope = "empty",
          item_count = 0,
          policy_id = args.policy_id,
          vantage_class = args.vantage_class,
        },
      },
    }
  end

  local metadata = {
    protocol = "rsync",
    resource_class = "module_list",
    visibility_scope = "unauthenticated",
    item_count = count,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
  }

  return {
    verdict = "vulnerable",
    findings = {{
      id = "rsync-modules",
      title = "rsync daemon exposes module inventory without authentication",
      severity = "low",
      evidence = "The cleartext rsync daemon answered #list with a complete @RSYNCD: EXIT-terminated listing containing public module entries; module names and comments were omitted.",
      metadata = metadata,
      references = {
        "https://download.samba.org/pub/rsync/rsyncd.conf.5",
      },
    }},
  }
end

return { api_version = 1, action = action }
