-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

-- Arguments shared by every check.
local common_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  vantage_class = true,
  check = true,
}

-- Arguments each check accepts in addition to common_args. A profile that omits
-- `check` selects rsync_modules, so saved profiles created before check
-- selection existed keep exactly their previous behaviour and request count.
local check_args = {
  rsync_modules = {
    disallow_public_module_list = true,
  },
  ipp_jobs = {
    disallow_public_jobs = true,
    ipp_path = true,
  },
}

local DEFAULT_CHECK = "rsync_modules"
local IPP_DEFAULT_PATH = "/printers/"
local IPP_MAX_CATEGORIES = 64
local IPP_MAX_CATEGORY_BYTES = 1536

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

local function check_rsync_modules(target, args)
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

local function is_int_in_range(v, min_v, max_v)
  return type(v) == "number"
    and v >= min_v
    and v <= max_v
    and math.floor(v) == v
end

local function valid_ipp_path(v)
  if type(v) ~= "string" or #v < 1 or #v > 1024 then
    return false
  end
  if v:sub(1, 1) ~= "/" or v:sub(1, 2) == "//" then
    return false
  end
  return v:find("[?#\\%s%c]") == nil
end

local function sanitize_ipp_categories(raw)
  if type(raw) ~= "table" then
    return {}
  end
  local out = {}
  local seen = {}
  local total_bytes = 0
  for i = 1, #raw do
    local cat = raw[i]
    if type(cat) == "string"
      and #cat >= 1
      and #cat <= 128
      and cat:match("^[A-Za-z0-9._-]+$") ~= nil
      and not seen[cat] then
      if #out >= IPP_MAX_CATEGORIES or (total_bytes + #cat) > IPP_MAX_CATEGORY_BYTES then
        break
      end
      seen[cat] = true
      out[#out + 1] = cat
      total_bytes = total_bytes + #cat
    end
  end
  return out
end

local function ipp_unknown(reason, proto_name, args, extra)
  local data = {
    outcome = "inconclusive",
    reason = reason,
    observation_complete = false,
    protocol = proto_name,
    resource_class = "print-job",
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
  }
  if type(extra) == "table" then
    for k, v in pairs(extra) do
      data[k] = v
    end
  end
  return { verdict = "unknown", data = data }
end

-- SCRIBE-FILE-SERVICE-POLICY-IPP-JOBS: one unauthenticated IPP Get-Jobs request
-- through net.legacy_probe. Only attribute category names and counts are kept;
-- job names, users and URIs are never retained.
local function check_ipp_jobs(target, args)
  if target.protocol ~= "tcp"
    or type(target.ip) ~= "string"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or target.port ~= args.endpoint_port
    or args.disallow_public_jobs ~= true
    or not valid_policy_id(args.policy_id)
    or not valid_vantages[args.vantage_class]
    or (args.ipp_path ~= nil and not valid_ipp_path(args.ipp_path)) then
    return {}
  end

  local proto_name = target.tls == true and "ipps" or "ipp"
  local ok, res = pcall(sirius.call, "net.legacy_probe", {
    protocol = "ipp_get_jobs",
    path = args.ipp_path or IPP_DEFAULT_PATH,
  })
  if not ok or type(res) ~= "table" then
    return ipp_unknown("ipp_probe_failed", proto_name, args)
  end
  if res.complete ~= true or res.recognized ~= true then
    return ipp_unknown("incomplete_or_unrecognized_ipp_reply", proto_name, args)
  end

  local status_code = res.status_code
  local job_count = res.job_count
  if not is_int_in_range(status_code, 0, 65535) or not is_int_in_range(job_count, 0, 1000000) then
    return ipp_unknown("invalid_ipp_fields", proto_name, args)
  end

  local categories = sanitize_ipp_categories(res.exposed_categories)
  local is_ok_status = status_code <= 0x00ff
  local is_denied_status = status_code == 0x0401 or status_code == 0x0402 or status_code == 0x0403

  if is_ok_status and job_count > 0 and #categories > 0 then
    local metadata = {
      condition_id = "SCRIBE-FILE-SERVICE-POLICY-IPP-JOBS",
      evidence_class = "policy",
      protocol = proto_name,
      resource_class = "print-job",
      resource_categories = categories,
      visibility_scope = "unauthenticated",
      item_count = job_count,
      status_code = status_code,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
      policy_match = true,
      observation_complete = true,
    }
    return {
      verdict = "vulnerable",
      data = {
        outcome = "matched",
        protocol = proto_name,
        resource_class = "print-job",
        resource_categories = categories,
        visibility_scope = "unauthenticated",
        item_count = job_count,
        status_code = status_code,
        policy_id = args.policy_id,
        vantage_class = args.vantage_class,
        policy_match = true,
        observation_complete = true,
      },
      findings = {{
        id = "ipp-jobs",
        title = "Print-job metadata exposed without authentication",
        severity = "medium",
        evidence = string.format(
          "Unauthenticated %s Get-Jobs returned status 0x%04x with %d job group(s) exposing %d attribute category name(s) from vantage %s under policy %s; attribute values were not retained.",
          proto_name:upper(), status_code, job_count, #categories, args.vantage_class, args.policy_id
        ),
        metadata = metadata,
        references = {
          "https://www.rfc-editor.org/rfc/rfc8011.html",
        },
      }},
    }
  end

  if is_denied_status or is_ok_status then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        protocol = proto_name,
        resource_class = "print-job",
        visibility_scope = is_denied_status and "restricted" or "none",
        item_count = job_count,
        status_code = status_code,
        policy_id = args.policy_id,
        vantage_class = args.vantage_class,
        policy_match = false,
        observation_complete = true,
      },
    }
  end

  return ipp_unknown("ipp_ambiguous_status", proto_name, args, {
    status_code = status_code,
    item_count = job_count,
  })
end

local function action(target, args)
  if type(args) ~= "table" then return {} end
  local check = args.check
  if check == nil then check = DEFAULT_CHECK end
  local scoped = check_args[check]
  if scoped == nil then return {} end
  for key in pairs(args) do
    if not common_args[key] and not scoped[key] then return {} end
  end
  if check == "ipp_jobs" then
    return check_ipp_jobs(target, args)
  end
  return check_rsync_modules(target, args)
end

return { api_version = 1, action = action }
