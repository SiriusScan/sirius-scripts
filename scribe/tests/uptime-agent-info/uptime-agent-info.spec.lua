-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local SERVICE = "uptime-agent"
local PRODUCT = "Idera Uptime Infrastructure Monitor"

local function version_from_line(data)
  local version, suffix = data:match("^up%.time agent ([0-9]+%.[0-9][0-9.]*)([^\r\n]*)\r?\n$")
  if not version or #version > 64
      or version:find("..", 1, true) or version:sub(-1) == "." then
    return nil
  end

  -- The public OpenVMS implementation advertises the literal "linux" suffix.
  if suffix == "" or suffix == " linux" or suffix == "  linux" then
    return version
  end
end

local REASONS = {
  observed = "Recognized the public Uptime Agent version line.",
  transport_error = "The version exchange failed.",
  response_incomplete = "The version line was incomplete or exceeded the inspection limit.",
  request_budget_exceeded = "The version exchange exceeded the request budget.",
  signature_absent = "The response did not match the supported Uptime Agent version line.",
}

local function observe(ctx)
  local response = ctx.uptime_agent_version()
  local version = response.ok and version_from_line(response.data)
  local reason = version and "observed" or response.error_code or "signature_absent"
  return {
    identity = version and {
      service = SERVICE,
      product = PRODUCT,
      version = version,
      confidence = "high",
    } or nil,
    assessment = {
      verdict = "unknown",
      outcome = version and "observed" or "inconclusive",
      confidence = version and "high" or "none",
      summary = REASONS[reason],
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "uptime-agent-info",
  name = "Idera Uptime Infrastructure Monitor Agent Version",
  transport = "tcp",
  tls_policy = "forbidden",
  capabilities = { "tcp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { SERVICE },
    products = { PRODUCT },
    advisory_ports = { 9998 },
  },
  limits = { max_requests = 1, max_read_bytes = 256 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the Uptime Agent version observation."
      end
    end
    return true
  end,
  observe = observe,
}
