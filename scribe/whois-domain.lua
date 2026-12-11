-- scribe: {"match":{}}
-- Host-only registration dates from an operator-saved RDAP domain object.

local DAYS_PER_MONTH = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }
-- Historical positive UTC leap seconds published by IERS.
local LEAP_SECOND_DATES = [[
1972-06-30 1972-12-31 1973-12-31 1974-12-31 1975-12-31 1976-12-31 1977-12-31
1978-12-31 1979-12-31 1981-06-30 1982-06-30 1983-06-30 1985-06-30 1987-12-31
1989-12-31 1990-12-31 1992-06-30 1993-06-30 1994-06-30 1995-12-31 1997-06-30
1998-12-31 2005-12-31 2008-12-31 2012-06-30 2015-06-30 2016-12-31
]]

local function valid_date(value)
  if type(value) ~= "string" or #value > 256 then return false end
  local yyyy, mm, dd, hh, min, sec, fraction =
    value:match("^([0-9][0-9][0-9][0-9])%-([0-9][0-9])%-([0-9][0-9])T([0-9][0-9]):([0-9][0-9]):([0-9][0-9])(.*)Z$")
  if yyyy == nil then return false end
  if fraction ~= "" and not fraction:match("^%.[0-9]*[1-9]$") then return false end

  local year, month, day = tonumber(yyyy), tonumber(mm), tonumber(dd)
  local hour, minute, second = tonumber(hh), tonumber(min), tonumber(sec)
  local days = DAYS_PER_MONTH[month]
  if month == 2 and year % 4 == 0 and (year % 100 ~= 0 or year % 400 == 0) then
    days = 29
  end
  if days == nil or day == 0 or day > days or hour > 23 or minute > 59 or second > 60 then
    return false
  end
  if second == 60 then
    return hour == 23 and minute == 59 and LEAP_SECOND_DATES:find(value:sub(1, 10), 1, true) ~= nil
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
        source = reason == nil and "operator_saved_rdap_domain" or nil,
        observations = observations,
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
      if key ~= "rdap_domain" and key ~= "dispatch_mode" then
        return output({}, "invalid_args")
      end
    end
    if args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive" then
      return output({}, "invalid_args")
    end

    local snapshot = args.rdap_domain
    if snapshot == nil then return output({}, "missing_measurement") end
    if type(snapshot) ~= "table" then return output({}, "invalid_measurement") end

    local observations = {}
    for key, value in pairs(snapshot) do
      if key ~= "registration_date" and key ~= "registry_expiration_date" then
        return output({}, "invalid_measurement")
      end
      if valid_date(value) then observations[key] = value end
    end
    if next(observations) == nil then return output({}, "invalid_measurement") end
    return output(observations)
  end,
}
