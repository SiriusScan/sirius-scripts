-- scribe: {"match":{}}
-- Count-only observation from a saved crt.sh response bound by the scanner.
local MAX_SUBDOMAIN_COUNT = 100000

local function output(count, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        source = reason == nil and "operator_saved_crtsh_response" or nil,
        observations = { subdomain_count = count },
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
      if key ~= "crtsh_snapshot" and key ~= "dispatch_mode" then
        return output(nil, "invalid_args")
      end
    end
    if args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive" then
      return output(nil, "invalid_args")
    end

    local snapshot = args.crtsh_snapshot
    if snapshot == nil then return output(nil, "missing_measurement") end
    if type(snapshot) ~= "table" then return output(nil, "invalid_measurement") end
    for key in pairs(snapshot) do
      if key ~= "subdomain_count" then return output(nil, "invalid_measurement") end
    end
    local count = snapshot.subdomain_count
    if type(count) ~= "number" or count < 0 or count > MAX_SUBDOMAIN_COUNT or count % 1 ~= 0 then
      return output(nil, "invalid_measurement")
    end
    return output(count)
  end,
}
