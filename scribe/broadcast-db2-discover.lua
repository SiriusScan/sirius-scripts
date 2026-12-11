-- scribe: {"match":{}}
-- Host-only release observation from a measured Nmap service record.
local function output(release, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        source = reason == nil and "nmap_service_detection" or nil,
        observations = { release = release },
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
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "db2_discovery" then
        return output(nil, "invalid_args")
      end
    end
    if args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive" then
      return output(nil, "invalid_args")
    end

    local measurement = args.db2_discovery
    if measurement == nil then return output(nil, "missing_measurement") end
    if type(measurement) ~= "table" then return output(nil, "invalid_measurement") end
    for key in pairs(measurement) do
      if key ~= "release" then return output(nil, "invalid_measurement") end
    end
    local release = measurement.release
    if type(release) ~= "string" or #release > 78 or not release:match("^[0-9]%.[0-9][0-9]%.[0-9]+$") then
      return output(nil, "invalid_measurement")
    end
    return output(release)
  end,
}
