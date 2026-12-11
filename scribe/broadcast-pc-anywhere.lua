-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{}}
local function output(responder, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        source = reason == nil and "nmap_service_detection" or nil,
        observations = { pcanywhere_responder = responder },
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
      if key ~= "pcanywhere_discovery" and key ~= "dispatch_mode" then
        return output(nil, "invalid_args")
      end
    end
    if args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive" then
      return output(nil, "invalid_args")
    end

    local measurement = args.pcanywhere_discovery
    if measurement == nil then return output(nil, "missing_measurement") end
    if type(measurement) ~= "table" then return output(nil, "invalid_measurement") end
    for key in pairs(measurement) do
      if key ~= "pcanywhere_responder" then return output(nil, "invalid_measurement") end
    end
    if measurement.pcanywhere_responder ~= true then
      return output(nil, "invalid_measurement")
    end
    return output(true)
  end,
}
