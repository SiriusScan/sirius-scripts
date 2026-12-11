-- scribe: {"match":{}}
local arg_fields = { dispatch_mode = true, trace_hops = true }
local measurement_fields = { count = true, complete = true }
local MAX_TRACE_TTL = 30

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function output(observations, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = observations or {},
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

    local trace = args.trace_hops
    if trace == nil then return output(nil, "missing_measurement") end
    if not has_only_fields(trace, measurement_fields) or type(trace.complete) ~= "boolean"
        or math.type(trace.count) ~= "integer" or trace.count < 0
        or trace.count > (trace.complete and MAX_TRACE_TTL - 1 or MAX_TRACE_TTL) then
      return output(nil, "invalid_measurement")
    end
    return output({ responding_intermediate_ip_count = trace.count, trace_complete = trace.complete })
  end,
}
