# certificate-chain

Native Scribe module covering all 22 `certificate-chain` catalog conditions in `conditions.csv`.

## Evidence Integrity: Independently Observed vs Host-Provided

- **Independently observed from one live TLS handshake (`tls.certificate_chain`)**:
  - Presented certificate chain (up to 16 certs), leaf & chain SHA-256 / SPKI SHA-256 digests, validity timestamps (`not_before_unix`, `not_after_unix`), RSA/ECDSA/Ed25519 key algorithm & bit length, signature algorithm & weak hash (MD2/MD4/MD5/SHA-1), RFC 5280 `basicConstraints`/`keyUsage`/`pathLen`/critical extensions, leaf EKU, SAN counts, length-aware ASN.1 CN embedded NUL (`U+0000`), offline 38-odd-prime ROCA modulus residue fingerprint, RFC 7633 TLS Feature (`status_request`), raw stapled OCSP response bytes, negotiated TLS version, and chain issuer-signature ordering.
- **Host-provided trusted context & operator policy (never taken from target banners/inventory or invented Lua labels)**:
  - **Host observation clock**: `observed_at_unix` supplied strictly by the Go host (`time.Now()`), never caller args.
  - **Trust anchors (`Options.TLSCertOptions.Roots`/`RootCerts` or OS `SystemCertPool`)**: local `crypto/x509.Verify` path trust, `verified_paths`, extraneous certificate identification, and local OCSP issuer lookup (zero remote AIA/CRL/OCSP fetches).
  - **Curated known shared-key records (`Options.TLSCertOptions.KnownSharedKeys`)**: host-owned `tlscap.SharedKeyRecord` entries binding exact leaf cert/SPKI SHA-256 digests to curated advisory/source/revision metadata. A profile may select a record via `known_shared_key_record_id`, but callers can never supply raw digests or invented provenance labels. Only the presented leaf (`chain_position = 0`) is checked — non-leaf CA/extra certs never match.
  - **Evidence-limited status for `SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY`**: no production curated vendor shared-key bundle is shipped in this PR; in default production deployments this condition reports `unknown` (`known_shared_key_status = "no_trusted_records"`) and is **evidence-limited** until an operator/curated host record bundle is configured, while verified end-to-end with synthetic host-trusted `SharedKeyRecord` fixtures.
  - **Operator deployment policy (`scribe_policy_args["certificate-chain"]` via `SiriusScan/app-scanner#33` + `SiriusScan/Sirius#231`)**: `policy_id`, `vantage_class`, `sni`, `expected_name`, `trust_store_id`, `trust_store_mode`, `renewal_window_days`, `forbid_ca_leaf`, `max_validity_days`, `validity_rule_revision`, `require_ordered_chain`, `forbid_extra_certificates`, `require_dns_san`, scalar `blocked_leaf_spki_sha256`/`blocked_leaf_spki_revision`, scalar `distrusted_anchor_sha256`/`distrusted_anchor_revision`/`distrusted_anchor_effective_after_unix`, and `known_shared_key_record_id`.
- **Path-attribution integrity for `SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR`**:
  - Evaluated strictly against `verified_paths` (requiring **all** verified paths to match an applicable dated distrust rule; an alternate valid non-distrusted path withholds affirmative with `distrusted_anchor_status = "alternate_valid_path"`), or against an unambiguous cryptographically verified `presented_issuer_path` when the chain is untrusted (ambiguous branching withholds affirmative with `path_ambiguous`). Unrelated extra CAs appended to a chain never match. Each rule preserves its own `list_revision` and `effective_after_unix`; conflicting scalar + list args are rejected before dialing.
- **Per-finding review mapping for ROCA (`CVE-2017-15361`)**:
  - Offline ROCA modulus classification establishes only a prerequisite, never key compromise or exploitation. Emitted as local informational review ID `review-cve-2017-15361` with `severity = "info"`, `metadata.review = true`, `metadata.related_cve = "CVE-2017-15361"`, `metadata.evidence_class = "prerequisite"`, `prerequisite_met = true`, `impact_demonstrated = false`. Under `SiriusScan/app-scanner#36` (`bff41bb`), maps to zero-risk `SIRIUS-REVIEW-CVE-2017-15361` (`RiskScore = 0`, `CVEID = ""`, `Confidence = 0.3`, `Tags = ["scribe", "patch-review"]`) even when a confirmed sibling finding (e.g. `SCRIBE-CERTIFICATE-CHAIN-EXPIRED`) is emitted in the same run. When only ROCA matches, `assessment.verdict` stays `unknown`.

## Community Saved Profile vs Remaining CLI/SDK-Only Options

- **Community saved profile (`scribe_policy_args["certificate-chain"]`, max 16 args/profile)**: all declared scalar `policy_args` in `scribe/manifest.json` (plus host-configured `Options.TLSCertOptions` for custom CA roots and curated `KnownSharedKeys`).
- **Remaining CLI/SDK-only options**:
  - Multi-entry bulk lists: `distrusted_anchors` (+ `distrusted_anchors_revision`, optional per-rule `list_revision`), `distrusted_spki_sha256` (+ `distrusted_spki_revision`) — mutually exclusive with scalar equivalents.
  - Per-invocation PEM trust bundle: `trust_anchors_pem` (Community scanner injects custom roots at host/runner level via `Options.TLSCertOptions`).
  - Runtime dispatch overrides: `dispatch_mode`, `skip_conflicting_product_at`.

## Verification

```sh
# 1. Recompose & check parity
python3 scribe/authoring/compose.py \
  --spec scribe/tests/certificate-chain/certificate-chain.spec.lua \
  --output scribe/certificate-chain.lua \
  --check-with /path/to/scribe-cli

# 2. Shared template accessor checks (50 checks)
python3 scribe/authoring/verify_template.py --scribe-cli /path/to/scribe-cli

# 3. CLI loopback suite
SCRIBE_CLI=/path/to/scribe-cli python3 -B -m unittest -v scribe/tests/certificate-chain/test_certificate_chain.py

# 4. Community thin-adapter suite (all 22 conditions + negative controls against app-scanner#39)
python3 scribe/tests/certificate-chain/verify_scanner.py /path/to/app-scanner

# 5. Saved-profile -> live handshake -> mapping regression (against app-scanner with #33 + #36 + #39)
python3 scribe/tests/certificate-chain/verify_profile.py /path/to/app-scanner-combined
```
