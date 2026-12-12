-- Offline capacity fixture. A synthetic family of 179 neutral predicates; the
-- caller chooses how many matched. It makes no requests and is not registered.
local conditions = 179

local MODULE_SPEC = {
  id = "condition-family",
  name = "Condition family fixture",
  transport = "any",
  capabilities = {},
  limits = { max_requests = 0, max_findings = conditions, max_output_nodes = 1024, max_output_bytes = 32768 },
  dispatch = { default_mode = "permissive" },

  validate_args = function(args)
    local matched = args.matched
    if math.type(matched) ~= "integer" or matched < 0 or matched > 4096 then
      return false, "matched must be an integer from 0 through 4096"
    end
    local field = args.field_bytes
    if field ~= nil and (math.type(field) ~= "integer" or field < 1 or field > 1048576) then
      return false, "field_bytes must be an integer from 1 through 1048576"
    end
    return true
  end,

  observe = function(ctx)
    local matched, field = ctx.args.matched, ctx.args.field_bytes
    local findings = {}
    for i = 1, matched do
      findings[i] = {
        id = string.format("predicate-%03d", i),
        title = field and string.rep("t", field) or ("Synthetic predicate " .. i),
        severity = "low",
        evidence = "Predicate " .. i .. " matched the supplied fixture.",
        metadata = { predicate = i, matched = true },
      }
    end
    if ctx.args.repeat_last and matched > 1 then
      findings[matched].id = findings[1].id
    end
    return {
      assessment = {
        verdict = matched > 0 and "vulnerable" or "unknown",
        outcome = "observed",
        confidence = "high",
        observations = { evaluated = conditions, matched = matched },
      },
      findings = findings,
    }
  end,
}

return ObservationCore.compose(MODULE_SPEC)
