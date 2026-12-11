-- scribe: {"match":{}}
-- Scan-end inventory port of retained/nse/reverse-index.nse.
local protocols = { tcp = true, udp = true }
local arg_fields = { dispatch_mode = true, port_index = true }
local index_fields = { expected_hosts = true, hosts = true }
local host_fields = { id = true, complete = true, rows = true }
local row_fields = { protocol = true, ports = true }

local MAX_EXPECTED_HOSTS = 65536
local MAX_HOSTS = 256
local MAX_MEMBERSHIPS = 8192
local MAX_KEYS = 1024
local MAX_INPUT_BYTES = 64 * 1024

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function is_integer(value, low, high)
  return type(value) == "number" and value >= low and value <= high and value % 1 == 0
end

local function array_size(value, limit)
  if type(value) ~= "table" then return nil, "invalid_measurement" end
  local count, last = 0, 0
  for index in pairs(value) do
    if not is_integer(index, 1, math.huge) then return nil, "invalid_measurement" end
    count = count + 1
    if count > limit then return nil, "input_limit" end
    last = math.max(last, index)
  end
  if count ~= last then return nil, "invalid_measurement" end
  return count
end

local function port_number(digits)
  if #digits > 5 or (#digits > 1 and digits:sub(1, 1) == "0") then return nil end
  local port = tonumber(digits)
  if port <= 65535 then return port end
end

local function add_row(index, id, row)
  if not has_only_fields(row, row_fields) or not protocols[row.protocol]
      or type(row.ports) ~= "string" or #row.ports == 0 then
    return "invalid_measurement"
  end

  local protocol, csv = row.protocol, row.ports
  index.bytes = index.bytes + #protocol + #csv
  if index.bytes > MAX_INPUT_BYTES then return "input_limit" end

  local seen = index.seen[protocol]
  local counts = index.counts[protocol]
  if not counts then
    counts = {}
    index.counts[protocol] = counts
  end

  local start = 1
  while true do
    -- Pattern mode returns absolute offsets on both Scribe builds.
    local comma = csv:find(",", start)
    local finish = comma and comma - 1 or #csv
    if finish - start + 1 > 11 then return "invalid_measurement" end
    local token = csv:sub(start, finish)
    local first, last = token:match("^([0-9]+)%-([0-9]+)$")
    if not first then first = token:match("^([0-9]+)$") end
    if not first then return "invalid_measurement" end
    local low, high = port_number(first), port_number(last or first)
    if not low or not high or low > high then return "invalid_measurement" end

    index.memberships = index.memberships + high - low + 1
    if index.memberships > MAX_MEMBERSHIPS then return "input_limit" end
    for port = low, high do
      if seen[port] ~= id then
        if seen[port] == nil then
          index.keys = index.keys + 1
          if index.keys > MAX_KEYS then return "output_limit" end
        end
        seen[port] = id
        local key = tostring(port)
        counts[key] = (counts[key] or 0) + 1
      end
    end

    if not comma then return nil end
    start = comma + 1
  end
end

local function reduce(measurement, arg_bytes)
  if not has_only_fields(measurement, index_fields)
      or not is_integer(measurement.expected_hosts, 0, MAX_EXPECTED_HOSTS) then
    return nil, "invalid_measurement"
  end
  local expected = measurement.expected_hosts
  local measured, reason = array_size(measurement.hosts, MAX_HOSTS)
  if not measured then return nil, reason end
  if expected > 0 and measured == 0 then return nil, "missing_measurement" end

  local observations = {
    expected_hosts = expected,
    measured_hosts = measured,
    coverage_complete = measured == expected,
    counts = {},
  }
  local index = {
    memberships = 0,
    keys = 0,
    bytes = arg_bytes,
    counts = observations.counts,
    seen = { tcp = {}, udp = {} },
  }
  local host_ids = {}
  for _, host in ipairs(measurement.hosts) do
    if not has_only_fields(host, host_fields) or not is_integer(host.id, 1, expected)
        or type(host.complete) ~= "boolean" then
      return nil, "invalid_measurement"
    end
    if host_ids[host.id] then return nil, "duplicate_host" end
    host_ids[host.id] = true
    observations.coverage_complete = observations.coverage_complete and host.complete

    -- Each row contributes at least one membership before deduplication.
    local row_count, row_reason = array_size(host.rows, MAX_MEMBERSHIPS - index.memberships)
    if not row_count then return nil, row_reason end
    for _, row in ipairs(host.rows) do
      local row_error = add_row(index, host.id, row)
      if row_error then return nil, row_error end
    end
  end
  return observations
end

local function output(observations, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = observations or { coverage_complete = false },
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
    if args.port_index == nil then return output(nil, "missing_measurement") end
    local measurement = args.port_index
    if has_only_fields(measurement, { input_limit = true }) and measurement.input_limit == true then
      return output(nil, "input_limit")
    end
    return output(reduce(args.port_index, #(args.dispatch_mode or "")))
  end,
}
