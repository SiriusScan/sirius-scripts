-- Inventory port of nse/smtp-strangeport.nse. The original compared the
-- supplied smtp label on open TCP endpoints against ports 25, 465 and 587.
-- This port accepts equivalent mail labels and drops the malware inference.
-- scribe: {"match":{"protocols":["tcp"]}}

local MAIL_LABELS = { "smtp", "smtps", "submission", "submissions", "ssl/smtp" }
local MAIL_LABEL_SET = {}
for _, label in ipairs(MAIL_LABELS) do
  MAIL_LABEL_SET[label] = true
end

local STANDARD_PORTS = { [25] = true, [465] = true, [587] = true }

local function normalized_label(value)
  return type(value) == "string" and trim(value):lower() or ""
end

local function observe(ctx)
  local port = ctx.target.port
  local label = normalized_label(ctx.target.service)
  local comparison, outcome, confidence, explanation
  local reason_code

  if not MAIL_LABEL_SET[label] then
    local missing = label == "" or label == "unknown"
    comparison = "inconclusive"
    outcome = "inconclusive"
    confidence = "none"
    explanation = missing and "no supplied mail label is available." or
      "the supplied service label is outside the recognized mail labels."
    reason_code = missing and "service_missing" or "service_unrecognized"
  elseif STANDARD_PORTS[port] then
    comparison = "standard_port"
    reason_code = "standard_mail_port"
    outcome = "not_matched"
    confidence = "high"
    explanation = "the supplied mail label uses one of TCP ports 25, 465 or 587."
  else
    comparison = "nonstandard_port"
    reason_code = "nonstandard_mail_port"
    outcome = "observed"
    confidence = "high"
    explanation = "the supplied mail label uses a TCP port outside 25, 465 and 587."
  end

  local summary = "Supplied-label comparison: " .. explanation
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = summary,
      observations = {
        evidence_kind = "supplied_label_comparison",
        port = port,
        comparison = comparison,
      },
    },
    reason = { code = reason_code, detail = summary },
  }
end

local MODULE_SPEC = {
  id = "smtp-strangeport",
  name = "SMTP Supplied-Label Port Comparison",
  transport = "tcp",
  capabilities = {},
  dispatch = { default_mode = "permissive" },
  identity = { services = MAIL_LABELS, require_service = true },
  limits = { max_requests = 0 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported argument for supplied-label comparison"
      end
    end
    return true
  end,
  guard = function(target)
    if normalized_label(target.state) ~= "open" then
      return false, "endpoint_not_open", "SMTP supplied-label comparison requires a supplied open state."
    end
    return true
  end,
  observe = observe,
}
