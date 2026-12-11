-- scribe: {"match":{}}
-- Historical apex SOA timer observation from a scanner-validated saved capture.
local function output(observations, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        source = reason == nil and "operator_saved_soa_pcap" or nil,
        observations = observations or {},
      },
      reason = reason and { status = "unknown", code = reason } or nil,
    },
  }
end

local function valid_seconds(value)
  return type(value) == "number" and value >= 0 and value <= 4294967295 and value % 1 == 0
end

local function valid_timestamp(value)
  if type(value) ~= "string" or #value < 20 or #value > 30 then return false end
  local whole, fraction = value:match("^(.-)(%.[0-9]+)Z$")
  if whole == nil then whole = value:match("^(.-)Z$") end
  if whole == nil or (fraction and #fraction > 10) then return false end
  local year, month, day, hour, minute, second = whole:match(
    "^([0-9][0-9][0-9][0-9])%-([0-9][0-9])%-([0-9][0-9])T([0-9][0-9]):([0-9][0-9]):([0-9][0-9])$")
  if year == nil then return false end
  year, month, day = tonumber(year), tonumber(month), tonumber(day)
  local days = ({31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31})[month]
  if days == nil then return false end
  if month == 2 and year % 4 == 0 and (year % 100 ~= 0 or year % 400 == 0) then days = 29 end
  return day >= 1 and day <= days and tonumber(hour) < 24 and tonumber(minute) < 60 and tonumber(second) < 60
end

return {
  api_version = 1,
  rule = function(target, args)
    return target.port == 0 and args.dispatch_mode ~= "disabled"
  end,
  action = function(_, args)
    for key in pairs(args) do
      if key ~= "soa_timers" and key ~= "dispatch_mode" then
        return output(nil, "invalid_args")
      end
    end
    if args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive" then
      return output(nil, "invalid_args")
    end

    local timers = args.soa_timers
    if timers == nil then return output(nil, "missing_measurement") end
    if type(timers) ~= "table" then return output(nil, "invalid_measurement") end
    for key in pairs(timers) do
      if key ~= "refresh_seconds" and key ~= "retry_seconds" and key ~= "expire_seconds" and key ~= "observed_at" then
        return output(nil, "invalid_measurement")
      end
    end
    local refresh, retry, expire = timers.refresh_seconds, timers.retry_seconds, timers.expire_seconds
    if not valid_seconds(refresh) or not valid_seconds(retry) or not valid_seconds(expire)
      or (timers.observed_at ~= nil and not valid_timestamp(timers.observed_at)) then
      return output(nil, "invalid_measurement")
    end

    return output({
      refresh_seconds = refresh,
      retry_seconds = retry,
      expire_seconds = expire,
      refresh_meets_legacy_advisory = refresh >= 1200 and refresh <= 43200,
      retry_meets_legacy_advisory = retry >= 180,
      expire_meets_legacy_advisory = expire >= 1209600 and expire <= 2419200,
      observed_at = timers.observed_at,
    })
  end,
}
