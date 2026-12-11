-- scribe: {"match":{}}
local arg_fields = { dispatch_mode = true, smb_uptime = true }
local pair_fields = { current_unix_s = true, boot_unix_s = true }

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function is_timestamp(value)
  -- Exclude the FILETIME epoch (raw zero rounds to it) and require a
  -- whole second representable by Nmap's four-digit UTC format.
  return type(value) == "number" and value > -11644473600
      and value <= 253402300799 and value % 1 == 0
end

local function output(uptime, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = { uptime_seconds = uptime },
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

    local pair = args.smb_uptime
    if pair == nil then return output(nil, "missing_measurement") end
    if not has_only_fields(pair, pair_fields) or not is_timestamp(pair.current_unix_s)
        or not is_timestamp(pair.boot_unix_s) or pair.boot_unix_s == 0
        or pair.current_unix_s < pair.boot_unix_s then
      return output(nil, "invalid_measurement")
    end
    return output(pair.current_unix_s - pair.boot_unix_s)
  end,
}
