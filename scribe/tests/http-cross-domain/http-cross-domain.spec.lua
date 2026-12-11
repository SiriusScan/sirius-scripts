-- Native Sirius-dialect HTTP Cross-Domain Policy Assessment (http-cross-domain).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py. The bounded XML/policy parser is shared with the
-- inventory collector scribe/http-cross-domain-policy.lua and is reused at
-- authoring time through scribe/authoring/fragments/http-cross-domain-parser.lua;
-- it is not duplicated in this spec.
--
-- Collection is identical to the inventory collector: at most two read-only GET
-- requests on the caller-supplied TCP endpoint (/crossdomain.xml and
-- /clientaccesspolicy.xml), no redirects, no credentials, no external DNS and
-- no other hosts. Both documents are fetched and parsed live in this run; no
-- earlier result or inventory record is consulted.
--
-- Assessment is policy-gated. Without an explicit applicable restrictive
-- policy this module retains the inventory-only behavior of
-- http-cross-domain-policy (verdict "unknown", no findings). When the caller
-- supplies args.policy = { id = ..., vantage_class = ..., 
-- require_no_wildcard_origins = true }, a valid effective wildcard grant emits
-- one finding per document kind:
--   * id "flash-wildcard"       -> SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD
--   * id "silverlight-wildcard" -> SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD
-- under the Community scanner mapper (SCRIBE-<MODULE>-<FINDING>). The distinct
-- module ID "http-cross-domain" is deliberate so the mapped catalog IDs are
-- exact. Finding metadata carries only the typed minimal evidence:
-- schema_version, document_type, wildcard_origin, applicable_grant_count,
-- policy_id, vantage_class and policy_match.
--
-- Effective wildcard grant:
--   * Flash: an <allow-access-from> entry whose domain classifies as "any"
--     ("*", "*.*", scheme wildcards). <allow-http-request-headers-from>
--     wildcards do not count. Subdomain ("*.example.com") and TLD wildcards
--     do not count.
--   * Silverlight: a <domain> entry whose URI host classifies as "any" in a
--     <policy> block that also contains a <grant-to> with at least one
--     <resource> or <socket-resource>. Wildcard and grant in disjoint policy
--     blocks do not count.
-- Grant counts are uncapped validator counts, not preview-list lengths.
--
-- Supported arguments (args):
--   * args.dispatch_mode: "permissive" (default), "identity-filtered", or
--     "disabled" (zero-request skip), as in the inventory collector.
--   * args.policy: optional restrictive policy object (see above). Malformed
--     values fail validate_args before any network I/O.
--   * Unsupported legacy/expansion arguments (truthy domain-lookup, custom
--     path/paths/url, truthy follow_redirects) fail validate_args.
--
-- scribe: {"match":{"protocols":["tcp"]}}
--
-- scribe-include: http-cross-domain-parser.lua

local POLICY_VANTAGES = { internal = true, external = true, loopback = true }

local function selected_policy(args)
  local policy = args.policy
  if type(policy) ~= "table" then
    return nil
  end
  if type(policy.id) ~= "string" or #policy.id > 64
    or not policy.id:match("^[a-zA-Z0-9][a-zA-Z0-9_.%-]*$")
    or not POLICY_VANTAGES[policy.vantage_class] then
    return nil
  end
  return policy
end

local function observe_http_cross_domain(ctx)
  local tls = ctx.target.tls == true
  local service_name = tls and "https" or "http"
  local policy = selected_policy(ctx.args)
  local restrictive = policy ~= nil and policy.require_no_wildcard_origins == true

  local cd_doc, cd_http_ok, cd_fatal, cd_val = inspect_policy_document(ctx, CROSSDOMAIN_PATH, "crossdomain")
  local ca_doc, ca_http_ok, ca_val
  if cd_fatal then
    ca_doc = {
      path = CLIENTACCESS_PATH,
      fetched = false,
      classification = "skipped_after_transport_error",
      valid = false,
      ambiguous = false,
      transport_failed = true,
      entry_count = 0,
      wildcard_detected = false,
      subdomain_wildcard_detected = false,
      detail = "Skipped after transport-level connection failure on /crossdomain.xml.",
    }
    ca_http_ok = false
    ca_val = nil
  else
    ca_doc, ca_http_ok, _, ca_val = inspect_policy_document(ctx, CLIENTACCESS_PATH, "clientaccesspolicy")
  end

  local docs = { cd_doc, ca_doc }
  local valid_count, ambiguous_count, not_found_count, failed_count = 0, 0, 0, 0
  local total_entries = 0
  for _, d in ipairs(docs) do
    if d.valid then
      valid_count = valid_count + 1
      total_entries = total_entries + (d.entry_count or 0)
    elseif d.ambiguous then
      ambiguous_count = ambiguous_count + 1
    elseif d.transport_failed then
      failed_count = failed_count + 1
    else
      not_found_count = not_found_count + 1
    end
  end

  local flash_grants = (cd_val and cd_val.wildcard_grant_count) or 0
  local silverlight_grants = (ca_val and ca_val.wildcard_grant_count) or 0

  local findings = {}
  if restrictive then
    if flash_grants > 0 then
      findings[#findings + 1] = {
        id = "flash-wildcard",
        title = "Legacy Flash cross-domain policy grants wildcard domain access",
        severity = "low",
        evidence = "A valid Flash policy at /crossdomain.xml permits all domains in an effective allow-access-from rule.",
        references = { "https://nmap.org/nsedoc/scripts/http-cross-domain-policy.html" },
        metadata = {
          schema_version = 1,
          document_type = "crossdomain",
          wildcard_origin = true,
          applicable_grant_count = flash_grants,
          policy_id = policy.id,
          vantage_class = policy.vantage_class,
          policy_match = true,
        },
      }
    end
    if silverlight_grants > 0 then
      findings[#findings + 1] = {
        id = "silverlight-wildcard",
        title = "Legacy Silverlight policy grants wildcard resource access",
        severity = "low",
        evidence = "A valid Silverlight policy at /clientaccesspolicy.xml grants a wildcard origin access to a defined application resource.",
        references = {
          "https://learn.microsoft.com/en-us/previous-versions/windows/silverlight/dotnet-windows-silverlight/cc645032(v=vs.95)",
        },
        metadata = {
          schema_version = 1,
          document_type = "clientaccesspolicy",
          wildcard_origin = true,
          applicable_grant_count = silverlight_grants,
          policy_id = policy.id,
          vantage_class = policy.vantage_class,
          policy_match = true,
        },
      }
    end
  end

  local http_responses = (cd_http_ok and 1 or 0) + (ca_http_ok and 1 or 0)
  local id_signals, seen_sig = {}, {}
  if cd_http_ok and cd_doc.status then
    add_unique_bounded(id_signals, seen_sig, "http_status_" .. tostring(cd_doc.status), 8)
  end
  if ca_http_ok and ca_doc.status then
    add_unique_bounded(id_signals, seen_sig, "http_status_" .. tostring(ca_doc.status), 8)
  end
  if cd_doc.valid then
    add_unique_bounded(id_signals, seen_sig, "cross_domain_policy_xml", 8)
  end
  if ca_doc.valid then
    add_unique_bounded(id_signals, seen_sig, "client_access_policy_xml", 8)
  end

  local obs = {
    source_nse = "retained/nse/http-cross-domain-policy.nse",
    inventory_only = not restrictive,
    proves_vulnerability = #findings > 0,
    proves_cve = false,
    external_dns_performed = false,
    redirects_followed = false,
    credentials_sent = false,
    checked_paths = { CROSSDOMAIN_PATH, CLIENTACCESS_PATH },
    max_read_bytes = ctx.limits.max_read_bytes,
    policies_found = valid_count > 0,
    valid_document_count = valid_count,
    ambiguous_document_count = ambiguous_count,
    not_found_document_count = not_found_count,
    failed_document_count = failed_count,
    total_entry_count = total_entries,
    flash_wildcard_grant_count = flash_grants,
    silverlight_wildcard_grant_count = silverlight_grants,
    documents = {
      crossdomain = sanitize_doc_for_output(cd_doc),
      clientaccesspolicy = sanitize_doc_for_output(ca_doc),
    },
  }
  if restrictive then
    obs.policy_id = policy.id
    obs.vantage_class = policy.vantage_class
  end

  if #findings > 0 then
    return {
      identity = {
        service = service_name,
        confidence = "high",
        signals = id_signals,
        basis = "Endpoint returned HTTP 200 with validated XML cross-domain policy document(s).",
      },
      assessment = {
        verdict = "vulnerable",
        outcome = "matched",
        confidence = "high",
        summary = "Validated legacy cross-domain policy document(s) contain effective wildcard grant(s) under the selected restrictive policy.",
        observations = obs,
      },
      reason = {
        code = "wildcard_grant_under_policy",
        detail = "A valid effective wildcard grant was observed in this run under the named deployment policy; scoped to clients honoring the legacy policy.",
      },
      findings = findings,
    }
  end

  -- No finding: retain inventory-only/unknown behavior.
  if valid_count > 0 then
    local assess_conf = (ambiguous_count == 0 and failed_count == 0) and "high" or "medium"
    return {
      identity = {
        service = service_name,
        confidence = "high",
        signals = id_signals,
        basis = "Endpoint returned HTTP 200 with validated XML cross-domain policy document(s).",
      },
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = assess_conf,
        summary = "Validated cross-domain policy document(s) observed; no effective wildcard grant finding under the selected policy state.",
        observations = obs,
      },
      reason = {
        code = "inventory_only",
        detail = "Policy presence and entries are observational evidence; without an applicable restrictive policy and an effective wildcard grant no finding is emitted.",
      },
    }
  end

  if not_found_count == 2 then
    return {
      identity = {
        service = service_name,
        confidence = "medium",
        signals = id_signals,
        basis = "Endpoint returned HTTP responses for /crossdomain.xml and /clientaccesspolicy.xml.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "Neither /crossdomain.xml nor /clientaccesspolicy.xml was present on the endpoint.",
        observations = obs,
      },
      reason = {
        code = "no_policy_documents",
        detail = "Both fixed policy paths returned absence statuses (404/410/204).",
      },
    }
  end

  if http_responses == 0 and failed_count > 0 then
    return {
      identity = {
        confidence = "none",
        basis = "Bounded HTTP requests failed before receiving an HTTP response.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "HTTP requests for /crossdomain.xml and /clientaccesspolicy.xml failed: " .. cd_doc.detail,
        observations = obs,
      },
      reason = {
        code = "request_failed",
        detail = "Endpoint did not yield a usable HTTP response for the fixed policy paths.",
      },
    }
  end

  local reason_code = "ambiguous_policy_response"
  if cd_doc.ambiguous and ca_doc.ambiguous then
    if cd_doc.classification == ca_doc.classification then
      reason_code = cd_doc.classification
    end
  elseif cd_doc.ambiguous then
    reason_code = cd_doc.classification
  elseif ca_doc.ambiguous then
    reason_code = ca_doc.classification
  elseif failed_count > 0 then
    reason_code = "partial_request_failure"
  end
  local identity_block
  if http_responses > 0 then
    identity_block = {
      service = service_name,
      confidence = "medium",
      signals = id_signals,
      basis = "Endpoint returned HTTP response(s) that did not contain validated XML policy documents.",
    }
  else
    identity_block = {
      confidence = "none",
      basis = "Responses could not be validated as XML policy documents.",
    }
  end
  return {
    identity = identity_block,
    assessment = {
      verdict = "unknown",
      outcome = "inconclusive",
      confidence = "none",
      summary = "No validated cross-domain policy document observed (" .. cd_doc.path .. ": " .. cd_doc.classification .. "; " .. ca_doc.path .. ": " .. ca_doc.classification .. ").",
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = "One or both fixed policy paths returned an ambiguous, non-XML, malformed, incomplete, redirected, or restricted response.",
    },
  }
end

local function is_truthy_unsupported_flag(val)
  if val == nil or val == false then
    return false
  end
  if type(val) == "string" then
    local lower = cdp_trim(val):lower()
    if lower == "" or lower == "false" or lower == "0" or lower == "no" then
      return false
    end
  end
  return true
end

local MODULE_SPEC = {
  id = "http-cross-domain",
  name = "HTTP Cross-Domain Policy Assessment",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http",
      "https",
      "http-alt",
      "https-alt",
      "http-proxy",
      "https-proxy",
      "ssl/http",
      "ssl/https",
      "http-mgmt",
      "https-mgmt",
      "www",
      "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888 },
    require_service = true,
  },
  limits = {
    max_requests = 2,
    max_path_bytes = 256,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_list_items = 48,
    max_signals = 16,
    max_findings = 8,
    max_references = 8,
    max_output_nodes = 512,
    max_output_bytes = 16384,
    max_output_depth = 7,
  },
  validate_args = function(args)
    if is_truthy_unsupported_flag(args["http-cross-domain-policy.domain-lookup"])
      or is_truthy_unsupported_flag(args["domain-lookup"])
      or is_truthy_unsupported_flag(args["domain_lookup"]) then
      return false, "domain-lookup is unsupported: external DNS and third-party lookups are forbidden"
    end
    if args.path ~= nil or args.paths ~= nil or args.url ~= nil then
      return false, "custom path/url arguments are unsupported: only /crossdomain.xml and /clientaccesspolicy.xml are read"
    end
    if is_truthy_unsupported_flag(args.follow_redirects) then
      return false, "follow_redirects is unsupported: redirects are never followed"
    end
    if args.policy ~= nil then
      local policy = args.policy
      if type(policy) ~= "table"
        or type(policy.id) ~= "string" or #policy.id > 64
        or not policy.id:match("^[a-zA-Z0-9][a-zA-Z0-9_.%-]*$")
        or not POLICY_VANTAGES[policy.vantage_class] then
        return false, "args.policy must be an object with id and vantage_class (internal, external or loopback)"
      end
      if policy.require_no_wildcard_origins ~= nil and type(policy.require_no_wildcard_origins) ~= "boolean" then
        return false, "args.policy.require_no_wildcard_origins must be a boolean"
      end
    end
    return true
  end,
  observe = observe_http_cross_domain,
}
