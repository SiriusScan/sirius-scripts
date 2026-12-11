# `http-cross-domain-policy` Scribe Collector & Test Suite

Bounded, zero-auth, read-only Sirius-dialect (`api_version = 1`) equivalent of `retained/nse/http-cross-domain-policy.nse`, composed from `scribe/authoring/observation_template.lua` (`ObservationCore`) via `scribe/authoring/compose.py`.

## Files

- `scribe/http-cross-domain-policy.lua`: Composed standalone native Sirius-dialect module.
- `scribe/tests/http-cross-domain-policy/http-cross-domain-policy.spec.lua`: Canonical hook-only spec retained for clean regeneration via `compose.py`.
- `scribe/tests/http-cross-domain-policy/fixtures.json`: Synthetic loopback fixture catalog covering positive, negative, and ambiguous policy responses.
- `scribe/tests/http-cross-domain-policy/test_http_cross_domain_policy.py`: Automated `unittest` suite exercising `../scribe-cli --dialect sirius` against loopback ephemeral nonstandard ports with exact connection/request measurement.

## Regeneration & Verification

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-cross-domain-policy/http-cross-domain-policy.spec.lua \
  --output scribe/http-cross-domain-policy.lua \
  --check-with ../scribe-cli

python3 scribe/tests/http-cross-domain-policy/test_http_cross_domain_policy.py
```

## Dispatch & Guardrails

- **Default mode (`permissive`)**: Runs when service identity is missing (`""`) or `"unknown"` and on nonstandard ports, while enforcing `ObservationCore` hard endpoint/protocol/state/port/host guards (`tcp` only, port `1..65535`, skips `closed`/`filtered`/`closed|filtered`).
- **Strict matching opt-in (`identity-filtered`)**: Pass `--args '{"dispatch_mode":"identity-filtered"}'` to require a matching HTTP service in `identity.services` (off-port targets with matching HTTP service still run; missing/unknown/mismatched services skip with `0` requests).
- **Explicit disable (`disabled`)**: Pass `--args '{"dispatch_mode":"disabled"}'` to skip with `0` requests.
- **Fixed scope**: Issues at most 2 read-only `http.get` requests (`/crossdomain.xml` and `/clientaccesspolicy.xml`) on the caller-supplied endpoint only. Short-circuits to 1 attempt on fatal transport dial errors. Never follows redirects, resolves external DNS, fetches DTDs, expands targets, sends auth/cookie headers, or uses mutating methods.
- **Inventory only**: Always returns `verdict = "unknown"` with empty `findings`; never infers a vulnerability or CVE.

## Parity Limits vs `retained/nse/http-cross-domain-policy.nse`

1. **No external domain availability lookup (`domain-lookup` / `instantdomainsearch.com`)**: Deliberately removed to enforce zero external DNS and zero third-party network traffic. Passing truthy `domain-lookup` or `http-cross-domain-policy.domain-lookup` fails `validate_args` before any I/O (`0` requests); passing `false` is accepted as a no-op.
2. **No HTTP redirect following**: Original NSE followed up to 3 redirects (`redirect_ok`). Scribe's `http.get` capability never follows redirects (`http.ErrUseLastResponse`) to preserve strict single-endpoint confinement; 301/302/303/307/308 responses are recorded as `redirect_not_followed` (`inconclusive`).
3. **Inventory verdict instead of Nmap `VULN`/`LIKELY_VULN`/`EXPLOIT`**: Original NSE emitted `vulns` states (`VULN` for `*`/`http://`/`https://`, `LIKELY_VULN` for any other domain, `EXPLOIT` for purchasable domains). This collector always emits `verdict = "unknown"` with structured inventory in `output.data.assessment.observations` (`wildcard_detected`, `subdomain_wildcard_detected`, `wildcard_entries`, `trusted_domains`, per-document `documents.*`) and never infers a CVE.
4. **No raw response bodies in output**: Original NSE echoed full raw XML bodies in `check_results`. `ObservationCore` forbids `body`/`raw_body`/`headers` output keys; this collector inventories validated structured entries (up to 16 entries per document, 24 deduplicated `trusted_domains`, 16 `wildcard_entries`/`subdomain_wildcards`) with explicit omission counters.
5. **Strict XML 1.0 & policy schema validation**: Original NSE used permissive `slaxml` attribute scraping without checking root elements, element hierarchy, or complete closing tags. This module validates well-formed XML, enforces `<cross-domain-policy>` and `<access-policy>/<cross-domain-access>/<policy>/<allow-from>/<domain>` schemas, ignores XML comments, and rejects soft 404s, HTML pages, DTD internal subsets, malformed XML, and incomplete/unclosed XML.
6. **16 KiB `ObservationCore` read ceiling (`max_read_bytes = 16384`)**: Policy documents larger than 16 KiB are truncated by `ObservationCore` (`body_truncated = true`) and conservatively rejected as `incomplete_xml` rather than emitting partial unvalidated entries.
7. **Scribe UTF-8 runtime boundary**: Non-UTF-8 binary responses fail Go-to-Lua UTF-8 conversion in `scribe` and are caught cleanly as `binary_body` (`ambiguous`) without aborting inspection of the companion policy document.
8. **Pinned `golua` runtime note**: Scribe's pinned `golua` VM returns `init`-relative indices from `string.find(needle, init, true)` when `init > 1`; the XML parser uses a portable byte-scan helper (`find_plain_from`) to remain immune to this quirk.
9. **No `ObservationCore` blockers**: The current `ObservationCore` interface supports all required capabilities, dispatch modes, bounds, and output fields without copying or modifying the core.

## Measured CLI Verification (`../scribe-cli --dialect sirius`)

Executed `python3 scribe/tests/http-cross-domain-policy/test_http_cross_domain_policy.py` (**15/15 test methods passed** across 44 measured CLI invocations):

- **Positive fixtures** (8 invocations): **2 GET requests** each (`/crossdomain.xml`, `/clientaccesspolicy.xml`), `outcome = "observed"`, `verdict = "unknown"`, `findings = []`.
- **Negative fixtures** (2 invocations: 404/404, 410/204): **2 GET requests** each, `outcome = "not_matched"`, `reason.code = "no_policy_documents"`.
- **Ambiguous / rejected fixtures** (13 invocations: HTML soft 404 with embedded XML, HTML as `text/xml`, plaintext & XML `<Error>` soft 404, malformed XML, unclosed/incomplete XML, >16 KiB truncated XML, DTD internal subset, swapped roots/broken schema, redirect + 401 auth, JSON + empty 200, non-UTF-8 binary, duplicate attr + credential URI, 500 + 403): **2 GET requests** each, `outcome = "inconclusive"`, `policies_found = false`, `wildcard_detected = false`.
- **Nonstandard-port & dispatch fixtures** (4 invocations): **2 GET requests** each on ephemeral loopback ports (default `permissive` with missing or `"unknown"` service, opt-in `identity-filtered` with matching `HTTP`, and credential-arg isolation with zero auth headers sent).
- **Skip-zero & rejected-arg fixtures** (15 invocations: `disabled`, `identity-filtered` missing/unknown/mismatch, `udp`, `closed`/`filtered`/`closed|filtered`, `port=0`, `--plan`, and unsupported args `domain-lookup`/`path`/`follow_redirects`/invalid `dispatch_mode`): strictly **0 TCP connections / 0 HTTP requests**.
- **Batch `--facts` (3 targets: open TCP + closed TCP + open UDP)**: strictly **2 GET requests** total (only the open TCP target ran).
- **Connection refused (closed ephemeral port)**: **1 dial attempt** (short-circuited companion path), `outcome = "unavailable"`, `reason.code = "request_failed"`.
