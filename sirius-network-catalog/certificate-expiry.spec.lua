-- Offline example. All values describe a synthetic leaf observed on an owned endpoint.
-- The embedder supplies UTC Unix seconds. No network capability is registered here.
local MODULE_SPEC = {
  id = "certificate-chain",
  name = "Certificate validity evidence fixture",
  transport = "any",
  capabilities = {},
  limits = { max_requests = 0, max_findings = 1 },
  dispatch = { default_mode = "permissive" },

  validate_args = function(args)
    local cert = args.certificate
    if cert == nil then return true end
    if type(cert) ~= "table" then return false, "certificate must be an object" end
    for _, name in ipairs({"not_before_unix", "not_after_unix", "observed_at_unix"}) do
      local value = cert[name]
      if math.type(value) ~= "integer" or value < 0 or value > 253402300799 then
        return false, "invalid certificate timestamp"
      end
    end
    if cert.not_after_unix < cert.not_before_unix then return false, "invalid validity interval" end
    if type(cert.issuer_dn) ~= "string" or #cert.issuer_dn < 1 or #cert.issuer_dn > 160 or cert.issuer_dn:find("%c") then
      return false, "invalid issuer name"
    end
    if type(cert.leaf_sha256) ~= "string" or #cert.leaf_sha256 ~= 64 or cert.leaf_sha256:find("[^0-9a-f]") then
      return false, "invalid certificate fingerprint"
    end
    return true
  end,

  observe = function(ctx)
    local cert = ctx.args.certificate
    if not cert then
      return { assessment = { verdict = "unknown", outcome = "inconclusive" },
               reason = {code = "missing_certificate", detail = "Certificate facts unavailable."} }
    end
    if cert.observed_at_unix <= cert.not_after_unix then
      return { assessment = { verdict = "unknown", outcome = "not_matched" },
               reason = {code = "not_expired", detail = "Leaf expiry was not exceeded at observation time."} }
    end
    return {
      assessment = { verdict = "vulnerable", outcome = "matched", confidence = "high",
                     observations = { evidence_source = "offline_fixture" } },
      findings = {{
        id = "expired",
        title = "Expired TLS leaf certificate",
        severity = "medium",
        evidence = "The observation time exceeds the leaf certificate validity end.",
        metadata = {
          schema_version = 1, evidence_class = "observed", expired = true,
          observed_at_unix = cert.observed_at_unix,
          leaf = { issuer_dn = cert.issuer_dn, sha256 = cert.leaf_sha256,
                   not_before_unix = cert.not_before_unix, not_after_unix = cert.not_after_unix },
          policy = { check = "leaf_validity_end", chain_trust = "not_evaluated" },
        },
      }},
    }
  end,
}
return ObservationCore.compose(MODULE_SPEC)
