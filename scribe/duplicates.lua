-- scribe: {"match":{}}
-- Scan-only inventory port of the ARP/MAC branch in retained/nse/duplicates.nse.
local MAX_EXPECTED_HOSTS = 65536
local MAX_GROUP = 65536
local MAX_MEASURED_HOSTS = 256
local arg_fields = { dispatch_mode = true, mac_groups = true }
local measurement_fields = { expected_hosts = true, hosts = true }
local host_fields = { id = true, group = true }

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function integer_in_range(value, first, last)
  return type(value) == "number" and value >= first and value <= last and value % 1 == 0
end

local function summarize(measurement)
  if not has_only_fields(measurement, measurement_fields)
      or not integer_in_range(measurement.expected_hosts, 0, MAX_EXPECTED_HOSTS)
      or type(measurement.hosts) ~= "table" then
    return nil, "invalid_measurement"
  end

  local expected = measurement.expected_hosts
  local measured, last_index = 0, 0
  local seen_ids, group_sizes = {}, {}
  for index, host in pairs(measurement.hosts) do
    measured = measured + 1
    if measured > MAX_MEASURED_HOSTS then return nil, "input_limit" end
    if type(index) ~= "number" or index < 1 or index % 1 ~= 0
        or not has_only_fields(host, host_fields)
        or not integer_in_range(host.id, 1, expected)
        or not integer_in_range(host.group, 1, MAX_GROUP)
        or seen_ids[host.id] then
      return nil, "invalid_measurement"
    end
    last_index = math.max(last_index, index)
    seen_ids[host.id] = true
    group_sizes[host.group] = (group_sizes[host.group] or 0) + 1
  end
  if last_index ~= measured then return nil, "invalid_measurement" end
  if measured == 0 and expected > 0 then return nil, "missing_measurement" end

  local shared_groups, shared_hosts = 0, 0
  for _, size in pairs(group_sizes) do
    if size >= 2 then
      shared_groups = shared_groups + 1
      shared_hosts = shared_hosts + size
    end
  end
  return {
    expected_hosts = expected,
    measured_hosts = measured,
    coverage_complete = measured == expected,
    shared_group_count = shared_groups,
    hosts_in_shared_groups = shared_hosts,
  }
end

local function output(observations, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = observations or { coverage_complete = false },
      },
      reason = reason and { status = "unknown", code = reason } or nil,
    },
  }
end

return {
  api_version = 1,
  rule = function(target, args)
    return target.host == "scan" and target.port == 0 and target.protocol == ""
      and args.dispatch_mode ~= "disabled"
  end,
  action = function(_, args)
    if not has_only_fields(args, arg_fields)
        or (args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive") then
      return output(nil, "invalid_args")
    end
    if args.mac_groups == nil then return output(nil, "missing_measurement") end
    local measurement = args.mac_groups
    if has_only_fields(measurement, { input_limit = true }) and measurement.input_limit == true then
      return output(nil, "input_limit")
    end
    return output(summarize(args.mac_groups))
  end,
}
