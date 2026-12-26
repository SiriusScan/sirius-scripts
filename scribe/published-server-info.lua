-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"],"ports":[6379]}}

local hello = "https://redis.io/docs/latest/commands/hello/"
local policy = "https://github.com/redis/redis/blob/7a89999232676fe7d661ddc1d2cd122d9cbade3a/SECURITY.md"
local policy_at = "2026-08-18T03:15:58Z"
-- Every listed train had already ended at policy_at, so the table does not go
-- out of date and needs no CALENDAR_VALID_THROUGH.
local CALENDAR_REVIEWED_ON = "2026-12-24"
-- Only GA patch ranges evidenced by the upstream release tags are covered.
local ended = { ["6.0"] = 20, ["7.0"] = 15, ["8.0"] = 6 }

local function selected(target)
  return target.protocol == "tcp" and target.port == 6379 and target.state == "open"
    and (target.service or ""):lower() == "redis"
end

local function unknown(reason)
  return { verdict = "unknown", data = { outcome = "inconclusive", reason = reason } }
end

return {
  api_version = 1,
  rule = selected,
  action = function(target)
    if not selected(target) then
      return unknown("endpoint_not_selected")
    end
    local ok, greeting = pcall(sirius.call, "tcp.exchange", { frame = "redis_hello" })
    if not ok or type(greeting) ~= "table" then
      return unknown("greeting_unavailable")
    end
    if greeting.server ~= "redis" then
      return unknown("different_declared_product")
    end
    if greeting.standard_fields ~= true then
      return unknown("unrecognized_redis_greeting")
    end
    local version = greeting.version
    if type(version) ~= "string" then
      return unknown("release_outside_policy")
    end
    local train, patch_text = version:match("^(%d+%.%d+)%.(%d+)$")
    local patch = tonumber(patch_text)
    if not train or not ended[train] or not patch or patch > ended[train]
        or version ~= train .. "." .. tostring(patch) then
      return unknown("release_outside_policy")
    end
    local observed_at = greeting.observed_at
    if type(observed_at) ~= "string"
        or not observed_at:match("^%d%d%d%d%-%d%d%-%d%dT%d%d:%d%d:%d%dZ$")
        or observed_at < policy_at then
      return unknown("policy_snapshot_outside_scan_time")
    end
    if observed_at >= "2038-01-01" then
      return unknown("unsupported_clock")
    end

    local evidence = {
      schema_version = 1,
      catalog_condition_id = "SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL",
      evidence_class = "lifecycle",
      decision_scope = "declared_product_upstream_lifecycle",
      source_kind = "redis_hello_resp3",
      declared_product = "redis",
      upstream_product = "Redis Open Source",
      release = version,
      release_train = train,
      support_tier = "redis_open_source_upstream_security_fixes",
      upstream_unsupported_by = policy_at,
      evaluated_at = observed_at,
      end_of_support_reached = true,
      running_product_verified = false,
      deployment_support_verified = false,
      policy_reviewed_on = CALENDAR_REVIEWED_ON,
    }
    return {
      verdict = "unknown",
      data = { outcome = "matched", observations = evidence },
      findings = {{
        id = "redis-eol",
        title = "Declared Redis release is outside upstream security support",
        severity = "info",
        evidence = "HELLO declared redis " .. version .. ". Redis Open Source upstream security policy listed "
          .. train .. ".x as unsupported by " .. policy_at .. ". "
          .. "The running product and any hosted, commercial or downstream support are unverified. "
          .. "Support calendar reviewed on " .. CALENDAR_REVIEWED_ON .. ".",
        references = { policy, hello },
        metadata = evidence,
      }},
    }
  end,
}
