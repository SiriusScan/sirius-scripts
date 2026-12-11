-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{}}
local function output(observations, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        source = reason == nil and "nmap_service_detection" or nil,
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
    for key in pairs(args) do
      if key ~= "pc_duo_discovery" and key ~= "dispatch_mode" then
        return output(nil, "invalid_args")
      end
    end
    if args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive" then
      return output(nil, "invalid_args")
    end

    local measurement = args.pc_duo_discovery
    if measurement == nil then return output(nil, "missing_measurement") end
    if type(measurement) ~= "table" or next(measurement) == nil then
      return output(nil, "invalid_measurement")
    end

    local observations = {}
    for key, value in pairs(measurement) do
      if (key ~= "pc_duo_host_responder" and key ~= "pc_duo_gateway_responder") or value ~= true then
        return output(nil, "invalid_measurement")
      end
      observations[key] = true
    end
    return output(observations)
  end,
}
