-- scribe: {"match":{}}
local arg_fields = { dispatch_mode = true, dns_resolution = true }
local measurement_fields = { other_address_count = true }

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function output(count, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = { other_address_count = count },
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

    local measurement = args.dns_resolution
    if measurement == nil then return output(nil, "missing_measurement") end
    if not has_only_fields(measurement, measurement_fields) then
      return output(nil, "invalid_measurement")
    end
    local count = measurement.other_address_count
    if type(count) ~= "number" or count < 0 or count > 9007199254740991 or count % 1 ~= 0 then
      return output(nil, "invalid_measurement")
    end
    return output(count)
  end,
}
