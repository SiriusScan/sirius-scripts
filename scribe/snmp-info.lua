-- scribe: {"match":{}}
local arg_fields = { dispatch_mode = true, snmp_engine_boots = true }
local measurement_fields = { engine_boots = true }

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function output(boots, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = { engine_boots = boots },
      },
      reason = reason and { status = "unknown", code = reason } or nil,
    },
  }
end

return {
  api_version = 1,
  rule = function(target, args)
    return target.port == 0 and args.dispatch_mode ~= "disabled"
  end,
  action = function(_, args)
    if not has_only_fields(args, arg_fields)
        or (args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive") then
      return output(nil, "invalid_args")
    end

    local measurement = args.snmp_engine_boots
    if measurement == nil then return output(nil, "missing_measurement") end
    if not has_only_fields(measurement, measurement_fields) then
      return output(nil, "invalid_measurement")
    end
    local boots = measurement.engine_boots
    if type(boots) ~= "number" or boots < 0 or boots > 2147483647 or boots % 1 ~= 0 then
      return output(nil, "invalid_measurement")
    end
    return output(boots)
  end,
}
