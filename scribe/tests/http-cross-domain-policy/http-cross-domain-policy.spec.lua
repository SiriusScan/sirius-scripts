-- Native Sirius-dialect HTTP Cross-Domain Policy Collector (http-cross-domain-policy).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded, zero-auth, read-only inventory collector for the two fixed public
-- cross-domain policy documents on a caller-supplied TCP HTTP(S) endpoint:
--   1. GET /crossdomain.xml         (Adobe Cross-Domain Policy File spec)
--   2. GET /clientaccesspolicy.xml  (Microsoft Silverlight Client Access Policy spec)
--
-- Safety and operational guarantees:
--   * Wire budget: at most 2 read-only HTTP GET requests (the two fixed paths).
--     Never follows redirects, never resolves external DNS, never contacts
--     third-party services (e.g. instantdomainsearch.com), never expands
--     targets, never fetches linked DTDs/resources, never sends credentials or
--     mutating methods.
--   * Dispatch: defaults to "permissive" (runs when service identity is missing
--     or unknown and on nonstandard ports) while enforcing ObservationCore hard
--     protocol/state/port/host guards. Strict identity matching is opt-in via
--     args.dispatch_mode = "identity-filtered", and "disabled" skips with zero
--     requests.
--   * Strict validation: parses XML with a bounded stack-based parser, enforces
--     expected policy root and element schemas, rejects soft 404s, HTML pages,
--     unsupported media types, binary payloads, malformed XML, and incomplete
--     or truncated XML. Commented-out entries are ignored.
--   * Inventory only: always returns verdict = "unknown" with no findings.
--     Inventories validated policy entries, wildcards, and metadata without
--     ever inferring a vulnerability or CVE.
--
-- Supported arguments (args):
--   * args.dispatch_mode:
--       "permissive" (default), "identity-filtered" (opt-in strict HTTP service
--       matching), or "disabled" (zero-request skip).
--   * Unsupported legacy/expansion arguments (truthy domain-lookup /
--     http-cross-domain-policy.domain-lookup, custom path/paths/url, or
--     truthy follow_redirects) fail validate_args before any network I/O.
--
-- scribe: {"match":{"protocols":["tcp"]}}

-- scribe-include: http-cross-domain-parser.lua

local function observe_cross_domain_policy(ctx)
  local tls = ctx.target.tls == true
  local service_name = tls and "https" or "http"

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
  local valid_count = 0
  local ambiguous_count = 0
  local not_found_count = 0
  local failed_count = 0
  local total_entries = 0
  local any_wildcard = false
  local any_sub_wildcard = false
  local any_hdr_wildcard = false
  local any_port_wildcard = false
  local any_site_control_all = false
  local any_insecure = false

  local trusted_domains, seen_domains = {}, {}
  local trusted_omitted = 0
  local wildcard_entries, seen_wildcards = {}, {}
  local subdomain_wildcards, seen_sub_wildcards = {}, {}

  local function collect_entries(doc_val)
    if not doc_val or not doc_val.ok then
      return
    end
    if doc_val.wildcard_header_detected then
      any_hdr_wildcard = true
    end
    if doc_val.wildcard_port_detected then
      any_port_wildcard = true
    end
    if doc_val.site_control_all_detected then
      any_site_control_all = true
    end
    if doc_val.insecure_transport_allowed then
      any_insecure = true
    end
    for _, value in ipairs(doc_val.all_domains) do
      local added, omitted = add_unique_bounded(trusted_domains, seen_domains, value, MAX_RECORDED_DOMAINS)
      if added and omitted then
        trusted_omitted = trusted_omitted + 1
      end
    end
    for _, value in ipairs(doc_val.all_wildcards) do
      add_unique_bounded(wildcard_entries, seen_wildcards, value, MAX_RECORDED_WILDCARDS)
    end
    for _, value in ipairs(doc_val.all_sub_wildcards) do
      add_unique_bounded(subdomain_wildcards, seen_sub_wildcards, value, MAX_RECORDED_WILDCARDS)
    end
  end

  collect_entries(cd_val)
  collect_entries(ca_val)

  for _, d in ipairs(docs) do
    if d.valid then
      valid_count = valid_count + 1
      total_entries = total_entries + (d.entry_count or 0)
      if d.wildcard_detected then
        any_wildcard = true
      end
      if d.subdomain_wildcard_detected then
        any_sub_wildcard = true
      end
    elseif d.ambiguous then
      ambiguous_count = ambiguous_count + 1
    elseif d.transport_failed then
      failed_count = failed_count + 1
    else
      not_found_count = not_found_count + 1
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
    inventory_only = true,
    proves_vulnerability = false,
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
    wildcard_detected = any_wildcard,
    subdomain_wildcard_detected = any_sub_wildcard,
    wildcard_header_detected = any_hdr_wildcard,
    wildcard_port_detected = any_port_wildcard,
    site_control_all_detected = any_site_control_all,
    insecure_transport_allowed = any_insecure,
    documents = {
      crossdomain = sanitize_doc_for_output(cd_doc),
      clientaccesspolicy = sanitize_doc_for_output(ca_doc),
    },
  }

  if #trusted_domains > 0 then
    obs.trusted_domains = trusted_domains
  end
  if trusted_omitted > 0 then
    obs.trusted_domains_omitted = trusted_omitted
  end
  if #wildcard_entries > 0 then
    obs.wildcard_entries = wildcard_entries
  end
  if #subdomain_wildcards > 0 then
    obs.subdomain_wildcards = subdomain_wildcards
  end

  -- Case 1: At least one validated policy document was observed.
  if valid_count > 0 then
    obs.classification = any_wildcard and "policy_observed_with_wildcards" or "policy_observed"
    local assess_conf = (ambiguous_count == 0 and failed_count == 0) and "high" or "medium"
    local summary
    if any_wildcard then
      summary = string.format(
        "Validated %d cross-domain policy document(s) with %d entry/entries including %d wildcard entry/entries (%s). Inventory only; does not infer a CVE.",
        valid_count,
        total_entries,
        #wildcard_entries,
        table.concat(wildcard_entries, ", ")
      )
    elseif total_entries > 0 then
      summary = string.format(
        "Validated %d cross-domain policy document(s) with %d scoped policy entry/entries and no unrestricted wildcards. Inventory only; does not infer a CVE.",
        valid_count,
        total_entries
      )
    else
      summary = string.format(
        "Validated %d restrictive cross-domain policy document(s) with 0 allowed domain entries. Inventory only; does not infer a CVE.",
        valid_count
      )
    end

    local detail = "Validated public cross-domain policy inventory collected; policy presence and wildcards are observational evidence and do not establish a CVE."
    if ambiguous_count > 0 or failed_count > 0 then
      detail = detail .. " The companion policy path returned an ambiguous or unavailable response."
    end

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
        summary = summary,
        observations = obs,
      },
      reason = {
        code = "inventory_only",
        detail = detail,
      },
    }
  end

  -- Case 2: Neither policy document exists (clean 404/410/204 on both paths).
  if not_found_count == 2 then
    obs.classification = "no_policy_documents"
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
        detail = "Both fixed policy paths returned absence statuses (404/410/204); inventory only.",
      },
    }
  end

  -- Case 3: No HTTP response received at all (transport failure).
  if http_responses == 0 and failed_count > 0 then
    obs.classification = "request_failed"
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

  -- Case 4: Ambiguous / rejected responses (soft 404, HTML, malformed/incomplete XML, redirects, auth walls, 5xx, etc.)
  obs.classification = "ambiguous"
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
  id = "http-cross-domain-policy",
  name = "HTTP Cross-Domain Policy Collector",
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
    return true
  end,
  observe = observe_cross_domain_policy,
}
