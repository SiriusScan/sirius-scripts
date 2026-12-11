-- scribe: {"match":{}}
-- Host-only registry attribution from an operator's dated delegated statistics snapshot.

local registries = { afrinic = true, apnic = true, arin = true, lacnic = true, ripencc = true }

local function valid_date(value)
  if type(value) ~= "string" then return false end
  local year, month, day = value:match("^([0-9][0-9][0-9][0-9])%-([0-9][0-9])%-([0-9][0-9])$")
  if year == nil then return false end
  year, month, day = tonumber(year), tonumber(month), tonumber(day)
  local days = ({ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 })[month]
  if month == 2 and year % 4 == 0 and (year % 100 ~= 0 or year % 400 == 0) then
    days = 29
  end
  return year > 0 and days ~= nil and day > 0 and day <= days
end

local function output(registry, date, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        source = reason == nil and "operator_rir_delegated_snapshot" or nil,
        observations = { registry = registry, snapshot_date = date },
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
      if key ~= "rir_allocation" then return output(nil, nil, "invalid_args") end
    end

    local snapshot = args.rir_allocation
    if snapshot == nil then return output(nil, nil, "missing_measurement") end
    if type(snapshot) ~= "table" then return output(nil, nil, "invalid_measurement") end
    for key in pairs(snapshot) do
      if key ~= "registry" and key ~= "snapshot_date" then
        return output(nil, nil, "invalid_measurement")
      end
    end
    if type(snapshot.registry) ~= "string" or not registries[snapshot.registry] or not valid_date(snapshot.snapshot_date) then
      return output(nil, nil, "invalid_measurement")
    end
    return output(snapshot.registry, snapshot.snapshot_date)
  end,
}
