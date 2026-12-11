-- Inventory the negotiated parameters of a single ordinary HTTPS session.

local TLS_VERSIONS = {
  [0x0301] = "TLS 1.0",
  [0x0302] = "TLS 1.1",
  [0x0303] = "TLS 1.2",
  [0x0304] = "TLS 1.3",
}

-- Exact Go crypto/tls suite names and their earliest supported TLS versions.
-- Suites through TLS 1.2 are valid up to TLS 1.2; TLS 1.3 has its own suites.
local SUITE_MIN_VERSION = {
  TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA = 0x0301,
  TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA = 0x0301,
  TLS_ECDHE_ECDSA_WITH_RC4_128_SHA = 0x0301,
  TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA = 0x0301,
  TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA = 0x0301,
  TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA = 0x0301,
  TLS_ECDHE_RSA_WITH_RC4_128_SHA = 0x0301,
  TLS_RSA_WITH_3DES_EDE_CBC_SHA = 0x0301,
  TLS_RSA_WITH_AES_128_CBC_SHA = 0x0301,
  TLS_RSA_WITH_AES_256_CBC_SHA = 0x0301,
  TLS_RSA_WITH_RC4_128_SHA = 0x0301,

  TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 = 0x0303,
  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0x0303,
  TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0x0303,
  TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0x0303,
  TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 = 0x0303,
  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0x0303,
  TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0x0303,
  TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0x0303,
  TLS_RSA_WITH_AES_128_CBC_SHA256 = 0x0303,
  TLS_RSA_WITH_AES_128_GCM_SHA256 = 0x0303,
  TLS_RSA_WITH_AES_256_GCM_SHA384 = 0x0303,

  TLS_AES_128_GCM_SHA256 = 0x0304,
  TLS_AES_256_GCM_SHA384 = 0x0304,
  TLS_CHACHA20_POLY1305_SHA256 = 0x0304,
}

local function observe(ctx)
  local response = ctx.http_head("/")
  local assessment = {
    verdict = "unknown",
    outcome = "inconclusive",
    confidence = "none",
    summary = "The HTTP request failed before negotiated TLS parameters could be observed.",
  }
  local result = {
    assessment = assessment,
    reason = { code = "transport_error" },
  }
  if not response.ok then return result end

  local version, suite = response.tls_parameters()
  local version_name = TLS_VERSIONS[version]
  local suite_min = SUITE_MIN_VERSION[suite]
  if not version_name or not suite_min or version < suite_min
    or (version == 0x0304 and suite_min ~= 0x0304) then
    assessment.summary = "A recognized TLS version and cipher suite pair was unavailable."
    result.reason.code = "tls_parameters_unavailable"
    return result
  end

  assessment.outcome = "observed"
  assessment.confidence = "high"
  assessment.summary = "Observed the TLS version and cipher suite negotiated for one HTTPS session."
  assessment.observations = {
    scope = "single_negotiated_session",
    tls_version = version_name,
    cipher_suite = suite,
  }
  result.reason.code = "tls_parameters_observed"
  return result
end

local MODULE_SPEC = {
  id = "ssl-enum-ciphers",
  name = "Negotiated HTTPS TLS Parameters",
  transport = "tcp",
  capabilities = { "http.head" },
  dispatch = { default_mode = "permissive" },
  identity = {
    services = { "https", "ssl/http", "ssl/https", "https-alt", "http", "http-alt" },
    advisory_ports = { 443, 8443 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 1,
    max_read_bytes = 1,
  },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported argument for negotiated TLS parameter observation"
      end
    end
    return true
  end,
  observe = observe,
}
