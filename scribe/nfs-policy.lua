-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp","udp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  vantage_class = true,
  disallow_world_export = true,
  mount_version = true,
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

local function is_tls(target)
  return target.tls == true or target.TLS == true
end

local function is_int_in_range(v, min_v, max_v)
  return type(v) == "number"
    and v >= min_v
    and v <= max_v
    and math.floor(v) == v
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
  if target.protocol ~= "tcp" and target.protocol ~= "udp" then
    return false
  end
  if is_tls(target) then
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
  if type(args.vantage_class) ~= "string" or not ALLOWED_VANTAGES[args.vantage_class] then
    return false
  end
  if args.disallow_world_export ~= nil and type(args.disallow_world_export) ~= "boolean" then
    return false
  end
  if args.mount_version ~= nil and not is_int_in_range(args.mount_version, 1, 3) then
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

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local mount_ver = args.mount_version or 3
  if mount_ver ~= 1 and mount_ver ~= 3 then
    return unknown_result("unsupported_mount_version", {
      mount_version = mount_ver,
      vantage_class = args.vantage_class,
    })
  end

  local ok, res = pcall(sirius.call, "net.legacy_probe", {
    protocol = "nfs_export",
    vers = mount_ver,
  })
  if not ok or type(res) ~= "table" then
    return unknown_result("nfs_probe_failed", {
      mount_version = mount_ver,
      vantage_class = args.vantage_class,
    })
  end

  if res.complete ~= true or res.recognized ~= true then
    return unknown_result("incomplete_or_unrecognized_nfs_reply", {
      mount_version = mount_ver,
      vantage_class = args.vantage_class,
    })
  end

  local export_count = res.export_count
  local world_count = res.world_export_count
  if not is_int_in_range(export_count, 0, 1000000)
    or not is_int_in_range(world_count, 0, export_count) then
    return unknown_result("invalid_nfs_counts", {
      mount_version = mount_ver,
      vantage_class = args.vantage_class,
    })
  end

  local observed_ver = mount_ver
  if is_int_in_range(res.mount_version, 1, 3) then
    observed_ver = res.mount_version
  end

  -- Empty or redacted export metadata alone is inconclusive per policy specification.
  if export_count == 0 then
    return unknown_result("empty_or_redacted_exports", {
      access_scope = "unknown",
      export_count = 0,
      world_export_count = 0,
      mount_version = observed_ver,
      vantage_class = args.vantage_class,
    })
  end

  local disallow_world = args.disallow_world_export ~= false
  local access_scope = world_count > 0 and "world" or "restricted"

  local data = {
    access_scope = access_scope,
    export_count = export_count,
    world_export_count = world_count,
    mount_version = observed_ver,
    vantage_class = args.vantage_class,
    observation_complete = true,
  }

  if world_count > 0 and disallow_world then
    data.outcome = "matched"
    return {
      verdict = "vulnerable",
      data = data,
      findings = {{
        id = "world-export",
        title = "NFS export advertises an unrestricted host access list",
        severity = "high",
        evidence = string.format(
          "ONC-RPC MOUNT v%d EXPORT over %s advertised %d world-accessible export(s) out of %d export(s) from vantage %s; export paths and client lists were not retained.",
          observed_ver, target.protocol, world_count, export_count, args.vantage_class
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc1813.html",
          "https://www.tenable.com/plugins/nessus/42256",
        },
        metadata = {
          condition_id = "SCRIBE-NFS-POLICY-WORLD-EXPORT",
          evidence_class = "observed",
          access_scope = "world",
          export_count = export_count,
          world_export_count = world_count,
          mount_version = observed_ver,
          vantage_class = args.vantage_class,
          observation_complete = true,
        },
      }},
    }
  end

  data.outcome = "not_matched"
  return {
    verdict = "not_vulnerable",
    data = data,
  }
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
