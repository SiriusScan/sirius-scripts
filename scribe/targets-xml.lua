-- scribe: {"match":{}}
-- Scan-scoped inventory from the no-newtargets branch of retained/nse/targets-xml.nse.
-- The startup loader supplies only counts from one saved report. Duplicate
-- address rows are counted separately.
local MAX_ADDRESS_COUNT = 100000

local arg_fields = { dispatch_mode = true, xml_address_counts = true }
local count_fields = { ipv4 = true, ipv6 = true }

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function valid_count(value)
  return type(value) == "number" and value >= 0 and value <= MAX_ADDRESS_COUNT and value % 1 == 0
end

local function output(counts, reason)
  local observations = { source = "saved_nmap_xml", report_complete = counts ~= nil }
  if counts then
    observations.ipv4 = counts.ipv4
    observations.ipv6 = counts.ipv6
  end
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = observations,
      },
      reason = reason and { status = "unknown", code = reason } or nil,
    },
  }
end

return {
  api_version = 1,
  rule = function(target, args)
    return target.host == "scan" and target.port == 0 and target.protocol == ""
        and args.dispatch_mode ~= "disabled"
  end,
  action = function(_, args)
    if not has_only_fields(args, arg_fields)
        or (args.dispatch_mode ~= nil and args.dispatch_mode ~= "permissive") then
      return output(nil, "invalid_args")
    end
    local counts = args.xml_address_counts
    if counts == nil then return output(nil, "missing_measurement") end
    if not has_only_fields(counts, count_fields)
        or not valid_count(counts.ipv4) or not valid_count(counts.ipv6)
        or counts.ipv4 + counts.ipv6 > MAX_ADDRESS_COUNT then
      return output(nil, "invalid_measurement")
    end
    return output(counts)
  end,
}
