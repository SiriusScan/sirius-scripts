-- Offline authoring fixture. The caller supplies a synthetic retention report.
local minimum_days = 30

local MODULE_SPEC = {
  id = "retention-policy",
  name = "Retention policy fixture",
  transport = "any",
  capabilities = {},
  limits = { max_requests = 0, max_findings = 1 },
  dispatch = { default_mode = "permissive" },

  validate_args = function(args)
    local days = args.retention_days
    if days ~= nil and (math.type(days) ~= "integer" or days < 0 or days > 36500) then
      return false, "retention_days must be an integer from 0 through 36500"
    end
    return true
  end,

  observe = function(ctx)
    local days = ctx.args.retention_days
    if days == nil then
      return {
        assessment = { verdict = "unknown", outcome = "inconclusive" },
        reason = { code = "missing_measurement", detail = "Supply a synthetic retention_days value." },
      }
    end
    if days >= minimum_days then
      return {
        assessment = {
          verdict = "unknown", outcome = "not_matched", confidence = "high",
          observations = { retention_days = days },
        },
        reason = { code = "meets_minimum", detail = "The supplied report meets this retention policy." },
      }
    end
    return {
      assessment = {
        verdict = "vulnerable", outcome = "matched", confidence = "high",
        summary = "The fixture retention period is below the policy minimum.",
        observations = { input_kind = "synthetic_report" },
      },
      findings = {{
        id = "below-minimum",
        title = "Retention period below policy minimum",
        severity = "low",
        evidence = "The reported retention period is shorter than the policy requires.",
        metadata = {
          schema_version = 1, below_minimum = true, retention_days = days,
          policy = { minimum_days = minimum_days },
          controls = { "backup", "retention" },
        },
      }},
    }
  end,
}

return ObservationCore.compose(MODULE_SPEC)
