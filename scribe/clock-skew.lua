-- scribe: {"match":{}}
-- Host-only reduction of structured samples from retained/nse/clock-skew.nse contributors.
local sources = { ["http-date"] = 1, ["ssl-date"] = 2 }
local arg_fields = { dispatch_mode = true, clock_samples = true }
local measurement_fields = { samples = true, srtt_us = true }
local sample_fields = { source = true, port = true, delta_seconds = true }

local MAX_SAMPLES = 256
local MAX_DELTA = 315537897599
local MAX_SRTT = 2147483647
local HALF_SRTT_DIVISOR = 2000000

local function has_only_fields(value, fields)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not fields[key] then return false end
  end
  return true
end

local function integer_in_range(value, low, high)
  return math.type(value) == "integer" and value >= low and value <= high
end

local function parse_measurement(measurement)
  if not has_only_fields(measurement, measurement_fields)
      or type(measurement.samples) ~= "table"
      or (measurement.srtt_us ~= nil and not integer_in_range(measurement.srtt_us, 0, MAX_SRTT)) then
    return nil, "invalid_measurement"
  end

  local count, last_index = 0, 0
  for index in pairs(measurement.samples) do
    if math.type(index) ~= "integer" or index < 1 then return nil, "invalid_measurement" end
    count = count + 1
    if count > MAX_SAMPLES then return nil, "input_limit" end
    last_index = math.max(last_index, index)
  end
  if count ~= last_index then return nil, "invalid_measurement" end
  if count == 0 then return nil, "missing_measurement" end

  local deltas, seen = {}, {}
  for index, sample in ipairs(measurement.samples) do
    if not has_only_fields(sample, sample_fields) or not sources[sample.source]
        or not integer_in_range(sample.port, 1, 65535)
        or not integer_in_range(sample.delta_seconds, -MAX_DELTA, MAX_DELTA) then
      return nil, "invalid_measurement"
    end
    local key = 2 * sample.port + sources[sample.source]
    if seen[key] then return nil, "invalid_measurement" end
    seen[key] = true
    deltas[index] = sample.delta_seconds
  end
  return deltas
end

local function corrected_seconds(total, count, srtt_us)
  -- Keep the correction and fractional mean exact even at the timestamp bounds.
  local divisor = count * HALF_SRTT_DIVISOR
  local remainder = (total % count) * HALF_SRTT_DIVISOR - srtt_us * count
  local seconds = total // count + remainder // divisor
  if seconds < 0 and remainder % divisor ~= 0 then return seconds + 1 end
  return seconds
end

local LIMB = 16777216 -- 2^24
local WORD = LIMB * LIMB

local function scaled_square(value, factor)
  -- Return two words of factor * value^2. The input bounds keep each
  -- intermediate and the sum of up to MAX_SAMPLES words within int64.
  local low, high = value % LIMB, value // LIMB
  local low_product = low * low
  local middle_product = 2 * low * high + low_product // LIMB
  local low_scaled = (low_product % LIMB) * factor
  local middle_scaled = (middle_product % LIMB) * factor + low_scaled // LIMB
  local high_word = (high * high + middle_product // LIMB) * factor + middle_scaled // LIMB
  local low_word = (middle_scaled % LIMB) * LIMB + low_scaled % LIMB
  return high_word, low_word
end

local function sample_stddev(deltas, total)
  local count = #deltas
  if count == 1 then return 0 end

  -- Half-SRTT shifts every sample equally, so the deviation is unchanged.
  -- Center around the exact mean scaled by count before squaring.
  local high, low = 0, 0
  for _, delta in ipairs(deltas) do
    local square_high, square_low = scaled_square(math.abs(count * delta - total), 1)
    high, low = high + square_high, low + square_low
  end
  high, low = high + low // WORD, low % WORD

  local dof = count - 1
  local estimate = math.floor(math.sqrt((high * (WORD + 0.0) + low) / (count * count * dof)))
  -- The floating-point estimate can round across an integer boundary. Compare
  -- its square and the next square against the exact numerator before truncation.
  local boundary_high, boundary_low = scaled_square(estimate * count, dof)
  if high < boundary_high or (high == boundary_high and low < boundary_low) then return estimate - 1 end
  boundary_high, boundary_low = scaled_square((estimate + 1) * count, dof)
  if high > boundary_high or (high == boundary_high and low >= boundary_low) then return estimate + 1 end
  return estimate
end

local function output(observations, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        observations = observations or {},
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

    local measurement = args.clock_samples
    if measurement == nil then return output(nil, "missing_measurement") end
    local deltas, reason = parse_measurement(measurement)
    if not deltas then return output(nil, reason) end

    local total = 0
    for _, delta in ipairs(deltas) do total = total + delta end
    table.sort(deltas)
    local count, srtt = #deltas, measurement.srtt_us
    return output({
      count = count,
      mean_seconds = corrected_seconds(total, count, srtt or 0),
      stddev_seconds = sample_stddev(deltas, total),
      median_seconds = corrected_seconds(deltas[(count + 1) // 2], 1, srtt or 0),
      srtt_basis = srtt and "reported_host_srtt" or "unavailable",
    })
  end,
}
