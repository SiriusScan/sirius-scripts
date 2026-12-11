-- scribe: {"match":{}}
-- Host-only country attribution supplied by the scanner's configured MaxMind database.

local function output(code, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = { country_iso_code = code },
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
      if key ~= "ip_country" then return output(nil, "invalid_args") end
    end

    local country = args.ip_country
    if country == nil then return output(nil, "missing_measurement") end
    if type(country) ~= "table" then return output(nil, "invalid_measurement") end
    for key in pairs(country) do
      if key ~= "country_iso_code" then return output(nil, "invalid_measurement") end
    end

    local code = country.country_iso_code
    if type(code) ~= "string" or #code ~= 2 or not code:match("^[A-Z][A-Z]$") then
      return output(nil, "invalid_measurement")
    end
    return output(code)
  end,
}
