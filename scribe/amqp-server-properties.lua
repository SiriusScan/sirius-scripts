-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"],"services":["amqp","amqps","ssl/amqp"]}}

local SOURCE = "https://www.rabbitmq.com/release-information"
local CALENDAR_REVIEWED_ON = "2026-12-24"
local CALENDAR_VALID_THROUGH = "2027-06-30" -- last day a still-supported answer is trusted
local SUPPORT_TIER = "upstream-community"

-- RabbitMQ Release Information, 2026-12-24 snapshot. Record the public release
-- dates to guard against future-dated labels and the published Community end date
-- for each series. Exact keys preserve holes and exclude unknown builds.
local POLICY = {
  { ends_on = "2027-07-31", released_on = {
    ["4.4.2"] = "2026-12-07",
    ["4.4.1"] = "2026-11-16",
    ["4.4.0"] = "2026-10-20",
  }},
  { ends_on = "2027-01-31", released_on = {
    ["4.3.9"] = "2026-12-07",
    ["4.3.8"] = "2026-11-16",
    ["4.3.7"] = "2026-10-20",
    ["4.3.6"] = "2026-09-16",
    ["4.3.5"] = "2026-08-17",
    ["4.3.4"] = "2026-07-23",
    ["4.3.3"] = "2026-07-20",
    ["4.3.2"] = "2026-06-15",
    ["4.3.1"] = "2026-05-20",
    ["4.3.0"] = "2026-04-23",
  }},
  { ends_on = "2026-07-31", released_on = {
    ["4.2.9"] = "2026-07-20",
    ["4.2.8"] = "2026-06-20",
    ["4.2.7"] = "2026-05-21",
    ["4.2.6"] = "2026-05-20",
    ["4.2.5"] = "2026-03-16",
    ["4.2.4"] = "2026-02-17",
    ["4.2.3"] = "2026-01-22",
    ["4.2.2"] = "2025-12-15",
    ["4.2.1"] = "2025-11-18",
    ["4.2.0"] = "2025-10-28",
  }},
  { ends_on = "2026-01-31", released_on = {
    ["4.1.8"] = "2026-01-22",
    ["4.1.7"] = "2025-12-16",
    ["4.1.6"] = "2025-11-18",
    ["4.1.5"] = "2025-10-28",
    ["4.1.4"] = "2025-09-02",
    ["4.1.3"] = "2025-08-05",
    ["4.1.2"] = "2025-07-08",
    ["4.1.1"] = "2025-06-04",
    ["4.1.0"] = "2025-04-15",
  }},
  { ends_on = "2025-04-30", released_on = {
    ["4.0.9"] = "2025-04-14",
    ["4.0.8"] = "2025-04-03",
    ["4.0.7"] = "2025-02-26",
    ["4.0.6"] = "2025-02-11",
    ["4.0.5"] = "2024-12-15",
    ["4.0.4"] = "2024-11-21",
    ["4.0.3"] = "2024-10-28",
    ["4.0.2"] = "2024-09-21",
    ["4.0.1"] = "2024-09-18",
  }},
  { ends_on = "2024-09-30", released_on = {
    ["3.13.7"] = "2024-08-26",
    ["3.13.6"] = "2024-07-23",
    ["3.13.5"] = "2024-07-19",
    ["3.13.4"] = "2024-07-03",
    ["3.13.3"] = "2024-05-31",
    ["3.13.2"] = "2024-04-30",
    ["3.13.1"] = "2024-03-29",
    ["3.13.0"] = "2024-02-22",
  }},
  { ends_on = "2024-02-29", released_on = {
    ["3.12.14"] = "2024-05-06",
    ["3.12.13"] = "2024-02-16",
    ["3.12.12"] = "2024-01-09",
    ["3.12.11"] = "2023-12-22",
    ["3.12.10"] = "2023-11-21",
    ["3.12.9"] = "2023-11-17",
    ["3.12.8"] = "2023-11-01",
    ["3.12.7"] = "2023-10-18",
    ["3.12.6"] = "2023-09-22",
    ["3.12.5"] = "2023-09-20",
    ["3.12.4"] = "2023-08-24",
    ["3.12.3"] = "2023-08-18",
    ["3.12.2"] = "2023-07-18",
    ["3.12.1"] = "2023-06-26",
    ["3.12.0"] = "2023-06-02",
  }},
}

local function evaluate(reply)
  if type(reply) ~= "table" or reply.observation_complete ~= true or reply.protocol_version ~= "0-9-1"
    or reply.product ~= "RabbitMQ" or type(reply.release) ~= "string" then
    return { verdict = "unknown", data = { lifecycle_status = "release_unverified" } }
  end
  local observed_on = reply.observed_on
  if type(observed_on) ~= "string" or not observed_on:match("^%d%d%d%d%-%d%d%-%d%d$") then
    return { verdict = "unknown", data = { lifecycle_status = "observation_date_unavailable" } }
  end

  for _, policy in ipairs(POLICY) do
    local released_on = policy.released_on[reply.release]
    if released_on and observed_on >= released_on then
      -- The upstream table provides a date without a cutoff time. Treat its
      -- final UTC calendar day as covered.
      local ended = observed_on > policy.ends_on
      -- An old calendar still proves an ended series, never a supported one.
      local outdated = not ended and observed_on > CALENDAR_VALID_THROUGH
      local metadata = {
        schema_version = 1,
        product = "RabbitMQ",
        release = reply.release,
        source_kind = "amqp-connection-start",
        support_tier = SUPPORT_TIER,
        end_of_support_date = policy.ends_on,
        evaluated_at = observed_on,
        policy_reviewed_on = CALENDAR_REVIEWED_ON,
        upstream_support_ended = ended,
      }
      if outdated then metadata.upstream_support_ended = nil end
      local result = {
        verdict = "unknown",
        data = { lifecycle_status = ended and "ended" or outdated and "support_calendar_outdated" or "supported" },
      }
      if ended then
        result.findings = {{
          id = "rabbitmq-eol",
          title = "RabbitMQ release has reached upstream Community end of support",
          severity = "info",
          evidence = "AMQP Connection.Start reported RabbitMQ " .. reply.release
            .. ". Upstream Community security updates ended on " .. policy.ends_on
            .. ". Support calendar reviewed on " .. CALENDAR_REVIEWED_ON .. ".",
          references = { SOURCE },
          metadata = metadata,
        }}
      else
        result.data.lifecycle = metadata
      end
      return result
    end
  end

  return { verdict = "unknown", data = { lifecycle_status = "policy_unavailable" } }
end

return {
  api_version = 1,
  action = function()
    local ok, reply = pcall(sirius.call, "amqp.negotiate")
    if not ok then
      return { verdict = "unknown", data = { lifecycle_status = "observation_unavailable" } }
    end
    return evaluate(reply)
  end,
}
