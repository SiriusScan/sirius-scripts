-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  vantage_class = true,
  disallow_public_jobs = true,
  path = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local ALLOWED_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local MAX_CATEGORIES = 64

local function is_tls(target)
  return target.tls == true or target.TLS == true
end

local function is_int_in_range(v, min_v, max_v)
  return type(v) == "number"
    and v >= min_v
    and v <= max_v
    and math.floor(v) == v
end

local function is_valid_identifier(v)
  return type(v) == "string"
    and #v >= 1
    and #v <= 253
    and v:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function is_valid_path(v)
  if type(v) ~= "string" or #v < 1 or #v > 1024 then
    return false
  end
  if v:sub(1, 1) ~= "/" or v:sub(1, 2) == "//" then
    return false
  end
  if v:find("[?#\\%s%c]") ~= nil then
    return false
  end
  return true
end

local function validate_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false
    end
  end
  if target.protocol ~= "tcp" then
    return false
  end
  local state = type(target.state) == "string" and target.state:lower() or ""
  if not ALLOWED_STATES[state] then
    return false
  end
  if type(target.ip) ~= "string" or target.ip == "" then
    return false
  end
  if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == "" or target.ip ~= args.endpoint_ip then
    return false
  end
  if not is_int_in_range(args.endpoint_port, 1, 65535) or target.port ~= args.endpoint_port then
    return false
  end
  if not is_valid_identifier(args.policy_id) then
    return false
  end
  if type(args.vantage_class) ~= "string" or not ALLOWED_VANTAGES[args.vantage_class] then
    return false
  end
  if type(args.disallow_public_jobs) ~= "boolean" then
    return false
  end
  if args.path ~= nil and not is_valid_path(args.path) then
    return false
  end
  return true
end

local function unknown_result(reason, extra)
  local data = {
    outcome = "inconclusive",
    reason = reason,
    observation_complete = false,
  }
  if type(extra) == "table" then
    for k, v in pairs(extra) do
      data[k] = v
    end
  end
  return {
    verdict = "unknown",
    data = data,
  }
end

local function sanitize_categories(raw)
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
      if #out >= MAX_CATEGORIES or (total_bytes + #cat) > 1536 then
        break
      end
      seen[cat] = true
      out[#out + 1] = cat
      total_bytes = total_bytes + #cat
    end
  end
  return out
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local proto_name = is_tls(target) and "ipps" or "ipp"
  local req_path = args.path or "/printers/"

  local ok, res = pcall(sirius.call, "net.legacy_probe", {
    protocol = "ipp_get_jobs",
    path = req_path,
  })
  if not ok or type(res) ~= "table" then
    return unknown_result("ipp_probe_failed", {
      protocol = proto_name,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  if res.complete ~= true or res.recognized ~= true then
    return unknown_result("incomplete_or_unrecognized_ipp_reply", {
      protocol = proto_name,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  local status_code = res.status_code
  local job_count = res.job_count
  if not is_int_in_range(status_code, 0, 65535) or not is_int_in_range(job_count, 0, 1000000) then
    return unknown_result("invalid_ipp_fields", {
      protocol = proto_name,
      policy_id = args.policy_id,
      vantage_class = args.vantage_class,
    })
  end

  local categories = sanitize_categories(res.exposed_categories)
  local is_ok_status = status_code >= 0 and status_code <= 255
  local is_denied_status = status_code == 0x0401 or status_code == 0x0402 or status_code == 0x0403

  if args.disallow_public_jobs == true and is_ok_status and job_count > 0 and #categories > 0 then
    local data = {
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
    }
    return {
      verdict = "vulnerable",
      data = data,
      findings = {{
        id = "ipp-jobs",
        title = "Print-job metadata exposed without authentication",
        severity = "medium",
        evidence = string.format(
          "Unauthenticated %s Get-Jobs returned status 0x%04x with %d job group(s) exposing %d attribute category name(s) from vantage %s under policy %s; attribute values were not retained.",
          proto_name:upper(), status_code, job_count, #categories, args.vantage_class, args.policy_id
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc8011.html",
        },
        metadata = {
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
        },
      }},
    }
  end

  if is_denied_status
    or (is_ok_status and (job_count == 0 or #categories == 0))
    or (args.disallow_public_jobs == false and is_ok_status) then
    local scope = is_denied_status and "restricted" or (job_count > 0 and #categories > 0 and "unauthenticated" or "none")
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        protocol = proto_name,
        resource_class = "print-job",
        visibility_scope = scope,
        item_count = job_count,
        status_code = status_code,
        policy_id = args.policy_id,
        vantage_class = args.vantage_class,
        policy_match = false,
        observation_complete = true,
      },
    }
  end

  return unknown_result("ipp_ambiguous_status", {
    protocol = proto_name,
    status_code = status_code,
    item_count = job_count,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
  })
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
