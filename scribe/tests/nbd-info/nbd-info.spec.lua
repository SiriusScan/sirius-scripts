-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local SERVICE = "nbd"
local GREETING_MAGIC = "NBDMAGICIHAVEOPT"

-- Upstream doc/proto.md at d4204109d63d298e89a134e4b664a4bdc4189434
-- defines bit 0 (FIXED_NEWSTYLE) and bit 1 (NO_ZEROES) independently.
-- Accept only combinations of these two bits.
local NEGOTIATION_VARIANTS = {
  [0x0000] = "newstyle",
  [0x0001] = "fixed newstyle",
  [0x0002] = "newstyle",
  [0x0003] = "fixed newstyle",
}

local function advertised_flags(data)
  if data:sub(1, 16) ~= GREETING_MAGIC then
    return nil
  end
  local high, low = data:byte(17, 18)
  return high * 256 + low
end

local REASONS = {
  observed = "Recognized an NBD newstyle server greeting.",
  transport_error = "The NBD greeting read failed.",
  response_incomplete = "The NBD greeting did not match the required framing length.",
  request_budget_exceeded = "The NBD greeting read exceeded the request budget.",
  signature_absent = "The response did not contain a supported NBD newstyle greeting.",
}

local function observe(ctx)
  local response = ctx.nbd_greeting()
  local flags = response.ok and advertised_flags(response.data)
  local variant = NEGOTIATION_VARIANTS[flags]
  local reason = variant and "observed" or response.error_code or "signature_absent"
  return {
    identity = variant and { service = SERVICE, confidence = "high" } or nil,
    assessment = {
      verdict = "unknown",
      outcome = variant and "observed" or "inconclusive",
      confidence = variant and "high" or "none",
      summary = REASONS[reason],
      observations = variant and {
        negotiation = variant,
        no_zeroes = (flags & 0x0002) ~= 0,
      } or nil,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "nbd-info",
  name = "NBD Newstyle Greeting",
  transport = "tcp",
  tls_policy = "forbidden",
  capabilities = { "tcp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { SERVICE },
    products = { SERVICE },
    advisory_ports = { 10809 },
  },
  limits = { max_requests = 1, max_read_bytes = 18 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the NBD greeting observation."
      end
    end
    return true
  end,
  observe = observe,
}
