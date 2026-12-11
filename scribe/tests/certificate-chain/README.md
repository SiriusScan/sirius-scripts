# certificate-chain

Native Scribe module for all 22 `certificate-chain` catalog conditions in `conditions.csv`.

## Design & Evidence Contract

- **Single shared Go X.509 implementation**: Both `scribe` CLI (`SiriusScan/scribe#31`) and Community `app-scanner` (`SiriusScan/app-scanner#39`) use the same `github.com/SiriusScan/scribe/capability/tlscap` library (`tls.certificate_chain`). The scanner embeds it as a thin adapter with injectable host trust roots, store label, clock, and timeout budget (`Options.TLSCertOptions`).
- **Live wire acquisition only**: Performs one ordinary standard-library TLS handshake (`crypto/tls`) to the selected TCP endpoint (`max_requests = 1`), closes without sending application data, and evaluates the presented X.509 chain locally.
- **No inventory fallback**: `validate_args` accepts only dispatch controls and explicit policy/trust configuration. Forged or stale certificate/inventory fields in `args` fail before dialing (0 connections). Target metadata (`service`, `product`, `version`, `cpe`) is never used as certificate evidence.
- **Trusted provenance for vendor default keys**: For `SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY`, a configured fingerprint match alone does not prove vendor default provenance; an explicit trusted provenance source identifier (`known_shared_key_source` / `known_shared_keys_source`) is required alongside the digest and list revision, otherwise the condition remains `unknown`.
- **Strict `unknown` on absent evidence**: Missing trust store, absent/unverified/stale OCSP staple, missing policy scope (`policy_id` + `vantage_class` and rule settings), absent provenance/revision, or failed/plaintext handshakes yield `unknown` and zero findings.
- **No target expansion, weak-handshake enumeration, STARTTLS probing, active exploit tests, or remote AIA/CRL/OCSP lookups.**

## Community Saved Profile vs CLI/SDK Arguments

### Community saved profile (`scribe_policy_args["certificate-chain"]` via `SiriusScan/app-scanner#33` + `SiriusScan/Sirius#231`)

All 22 catalog conditions are reachable via the Community scalar profile path (with host-configured `TLSCertOptions` or system trust anchors):

| Scalar Profile `policy_args` | Type | Purpose |
| --- | --- | --- |
| `policy_id`, `vantage_class` | `identifier`, `enum` (`external`, `internal`, `scanner`) | Deployment policy scope required by all `policy` conditions |
| `sni`, `expected_name` | `host` | Explicit SNI and intended service DNS name or IP |
| `trust_store_id`, `trust_store_mode` | `identifier`, `enum` (`system`, `custom`, `none`) | Trust store selection (`none` leaves trust checks unknown) |
| `renewal_window_days` | `integer` (`1..3650`) | `SCRIBE-CERTIFICATE-CHAIN-SOON` |
| `forbid_ca_leaf` | `boolean` | `SCRIBE-CERTIFICATE-CHAIN-CA-LEAF` |
| `max_validity_days`, `validity_rule_revision` | `integer` (`1..36500`), `identifier` | `SCRIBE-CERTIFICATE-CHAIN-VALIDITY-DURATION` |
| `require_ordered_chain` | `boolean` | `SCRIBE-CERTIFICATE-CHAIN-CHAIN-ORDER` |
| `forbid_extra_certificates` | `boolean` | `SCRIBE-CERTIFICATE-CHAIN-EXTRA-CHAIN` |
| `require_dns_san` | `boolean` | `SCRIBE-CERTIFICATE-CHAIN-SAN-REQUIRED` |
| `blocked_leaf_spki_sha256`, `blocked_leaf_spki_revision` | `identifier` (64 lowercase hex), `identifier` | `SCRIBE-CERTIFICATE-CHAIN-LEAF-DISTRUSTED-SPKI` (single bounded fingerprint) |
| `distrusted_anchor_sha256`, `distrusted_anchor_revision`, `distrusted_anchor_effective_after_unix` | `identifier` (64 lowercase hex), `identifier`, `integer` (`0..2147483647`) | `SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR` (single bounded dated rule) |
| `known_shared_key_sha256`, `known_shared_key_revision`, `known_shared_key_source` | `identifier` (64 lowercase hex), `identifier`, `identifier` | `SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY` (single bounded fingerprint + required trusted vendor provenance source) |

*(Note: `app-scanner#33` enforces at most 16 policy arguments per saved profile invocation.)*

### Remaining CLI / SDK-only options

- **Bulk multi-entry lists**: `distrusted_anchors` (+ `distrusted_anchors_revision`), `known_shared_keys` (+ `known_shared_keys_revision` + `known_shared_keys_source`), `distrusted_spki_sha256` (+ `distrusted_spki_revision`) — use when matching more than one digest in a single invocation.
- **Per-invocation PEM trust bundle**: `trust_anchors_pem` (in Community scanner, custom operator CA bundles are injected at host/runner level via `Options.TLSCertOptions.Roots` / `RootCerts` / `TrustStoreID` rather than profile strings).
- **Runtime dispatch overrides**: `dispatch_mode`, `skip_conflicting_product_at`.

## Covered Catalog Conditions (22/22)

| Finding `id` | Mapped Sirius VID | Evidence Class |
| --- | --- | --- |
| `expired` | `SCRIBE-CERTIFICATE-CHAIN-EXPIRED` | `observed` |
| `untrusted` | `SCRIBE-CERTIFICATE-CHAIN-UNTRUSTED` | `observed` |
| `name-mismatch` | `SCRIBE-CERTIFICATE-CHAIN-NAME-MISMATCH` | `observed` |
| `self-signed` | `SCRIBE-CERTIFICATE-CHAIN-SELF-SIGNED` | `observed` |
| `small-rsa` | `SCRIBE-CERTIFICATE-CHAIN-SMALL-RSA` | `observed` |
| `weak-signature` | `SCRIBE-CERTIFICATE-CHAIN-WEAK-SIGNATURE` | `observed` |
| `not-yet-valid` | `SCRIBE-CERTIFICATE-CHAIN-NOT-YET-VALID` | `observed` |
| `soon` | `SCRIBE-CERTIFICATE-CHAIN-SOON` | `policy` |
| `distrusted-anchor` | `SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR` | `observed` |
| `constraints` | `SCRIBE-CERTIFICATE-CHAIN-CONSTRAINTS` | `observed` |
| `CVE-2017-15361` | `CVE-2017-15361` | `prerequisite` |
| `known-shared-key` | `SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY` | `observed` |
| `embedded-nul` | `SCRIBE-CERTIFICATE-CHAIN-EMBEDDED-NUL` | `observed` |
| `revoked` | `SCRIBE-CERTIFICATE-CHAIN-REVOKED` | `observed` |
| `wrong-eku` | `SCRIBE-CERTIFICATE-CHAIN-WRONG-EKU` | `observed` |
| `ca-leaf` | `SCRIBE-CERTIFICATE-CHAIN-CA-LEAF` | `policy` |
| `validity-duration` | `SCRIBE-CERTIFICATE-CHAIN-VALIDITY-DURATION` | `policy` |
| `must-staple` | `SCRIBE-CERTIFICATE-CHAIN-MUST-STAPLE` | `observed` |
| `chain-order` | `SCRIBE-CERTIFICATE-CHAIN-CHAIN-ORDER` | `policy` |
| `extra-chain` | `SCRIBE-CERTIFICATE-CHAIN-EXTRA-CHAIN` | `policy` |
| `leaf-distrusted-spki` | `SCRIBE-CERTIFICATE-CHAIN-LEAF-DISTRUSTED-SPKI` | `policy` |
| `san-required` | `SCRIBE-CERTIFICATE-CHAIN-SAN-REQUIRED` | `policy` |

## Verification

```sh
# Recompose and check
python3 scribe/authoring/compose.py \
  --spec scribe/tests/certificate-chain/certificate-chain.spec.lua \
  --output scribe/certificate-chain.lua \
  --check-with /path/to/scribe-cli

# Template verification (50 checks)
python3 scribe/authoring/verify_template.py --scribe-cli /path/to/scribe-cli

# CLI loopback tests
SCRIBE_CLI=/path/to/scribe-cli python3 -m unittest -v scribe/tests/certificate-chain/test_certificate_chain.py

# Production Community scanner adapter + all 22 VIDs + Runner.RunForHost end-to-end
python3 scribe/tests/certificate-chain/verify_scanner.py /path/to/app-scanner
```
