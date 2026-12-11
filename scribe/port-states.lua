-- scribe: {"match":{}}
-- Host-only inventory port of retained/nse/port-states.nse.
-- Scribe's host task uses target.port = 0. Measured port zero comes from args.
local protocols = { tcp = true, udp = true, sctp = true }
local states = {
  open = true,
  closed = true,
  filtered = true,
  unfiltered = true,
  ["open|filtered"] = true,
  ["closed|filtered"] = true,
}

local arg_fields = { dispatch_mode = true, port_states = true }
local measurement_fields = { complete = true, rows = true }
local row_fields = { protocol = true, state = true, ports = true }

-- Bound work below the native conversion and normal VM limits. These limits
-- apply to named intervals, so a single range can cover all 65,536 ports.
local MAX_ROWS = 512
local MAX_INPUT_BYTES = 64 * 1024
local MAX_INTERVALS = 4096
local MAX_OUTPUT_CSV_BYTES = 16 * 1024

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function port_number(digits)
  if #digits > 5 or (#digits > 1 and digits:sub(1, 1) == "0") then return nil end
  local port = tonumber(digits)
  if port <= 65535 then return port end
end

local function parse_measurement(measurement)
  if not has_only_fields(measurement, measurement_fields)
      or type(measurement.complete) ~= "boolean" or type(measurement.rows) ~= "table" then
    return nil, "invalid_measurement"
  end

  local rows = measurement.rows
  local count, last_index = 0, 0
  for index in pairs(rows) do
    if type(index) ~= "number" or index < 1 or index % 1 ~= 0 then
      return nil, "invalid_measurement"
    end
    count = count + 1
    if count > MAX_ROWS then return nil, "input_limit" end
    last_index = math.max(last_index, index)
  end
  if count ~= last_index then return nil, "invalid_measurement" end

  local by_protocol = {}
  local input_bytes, interval_count = 0, 0
  for _, row in ipairs(rows) do
    if not has_only_fields(row, row_fields)
        or not protocols[row.protocol] or not states[row.state]
        or type(row.ports) ~= "string" or #row.ports == 0 then
      return nil, "invalid_measurement"
    end

    local csv = row.ports
    input_bytes = input_bytes + #csv
    if input_bytes > MAX_INPUT_BYTES then return nil, "input_limit" end
    local intervals = by_protocol[row.protocol]
    if not intervals then
      intervals = {}
      by_protocol[row.protocol] = intervals
    end

    local start = 1
    while true do
      interval_count = interval_count + 1
      if interval_count > MAX_INTERVALS then return nil, "input_limit" end
      -- Pattern mode returns absolute offsets on both Scribe builds.
      local comma = csv:find(",", start)
      local finish = comma and (comma - 1) or #csv
      if finish - start + 1 > 11 then return nil, "invalid_measurement" end
      local token = csv:sub(start, finish)
      local first, last = token:match("^([0-9]+)%-([0-9]+)$")
      if not first then first = token:match("^([0-9]+)$") end
      if not first then return nil, "invalid_measurement" end

      local low, high = port_number(first), port_number(last or first)
      if not low or not high or low > high then return nil, "invalid_measurement" end
      intervals[#intervals + 1] = { low = low, high = high, state = row.state }
      if not comma then break end
      start = comma + 1
    end
  end
  return by_protocol
end

local function starts_before(a, b)
  return a.low < b.low
end

local function canonical_states(by_protocol)
  local result = {}
  local output_bytes = 0
  for protocol, intervals in pairs(by_protocol) do
    table.sort(intervals, starts_before)
    local merged = {}
    for _, current in ipairs(intervals) do
      local previous = merged[#merged]
      if previous and current.low <= previous.high then
        if previous.state ~= current.state then return nil, "conflicting_states" end
        previous.high = math.max(previous.high, current.high)
      elseif previous and current.low == previous.high + 1 and previous.state == current.state then
        previous.high = current.high
      else
        merged[#merged + 1] = current
      end
    end

    local groups = {}
    for _, interval in ipairs(merged) do
      local ranges = groups[interval.state]
      if not ranges then
        ranges = {}
        groups[interval.state] = ranges
      end
      local range = tostring(interval.low)
      if interval.low ~= interval.high then
        range = range .. "-" .. tostring(interval.high)
      end
      output_bytes = output_bytes + #range + (#ranges > 0 and 1 or 0)
      ranges[#ranges + 1] = range
    end
    result[protocol] = groups
  end

  -- Withhold the frame as a whole if it exceeds the output budget.
  if output_bytes > MAX_OUTPUT_CSV_BYTES then return nil, "output_limit" end
  for _, groups in pairs(result) do
    for state, ranges in pairs(groups) do
      groups[state] = table.concat(ranges, ",")
    end
  end
  return result
end

local function output(complete, groups, reason)
  local outcome = reason and "inconclusive" or "observed"
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = outcome,
        observations = {
          membership_complete = complete,
          states = groups,
        },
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
      return output(false, {}, "invalid_args")
    end

    local measurement = args.port_states
    if measurement == nil then return output(false, {}, "missing_measurement") end
    local intervals, reason = parse_measurement(measurement)
    if not intervals then return output(false, {}, reason) end
    if not measurement.complete and next(intervals) == nil then
      return output(false, {}, "missing_measurement")
    end

    local groups, merge_reason = canonical_states(intervals)
    if not groups then return output(false, {}, merge_reason) end
    return output(measurement.complete, groups)
  end,
}
