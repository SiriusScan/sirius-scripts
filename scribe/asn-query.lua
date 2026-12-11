-- scribe: {"match":{}}
-- Host-only ASN attribution supplied by the scanner's configured ASN database.

local function output(asn, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = { autonomous_system_number = asn },
      },
      reason = reason and { status = "unknown", code = reason } or nil,
    },
  }
end

return {
  api_version = 1,
  rule = function(target)
    return target.port == 0
  end,
  action = function(_, args)
    for key in pairs(args) do
      if key ~= "ip_asn" then return output(nil, "invalid_args") end
    end

    local attribution = args.ip_asn
    if attribution == nil then return output(nil, "missing_measurement") end
    if type(attribution) ~= "table" then return output(nil, "invalid_measurement") end
    for key in pairs(attribution) do
      if key ~= "autonomous_system_number" then return output(nil, "invalid_measurement") end
    end

    local asn = attribution.autonomous_system_number
    if type(asn) ~= "number" or asn < 1 or asn > 4294967294 or asn == 65535 or asn % 1 ~= 0 then
      return output(nil, "invalid_measurement")
    end
    return output(asn)
  end,
}
