# certificate-chain

Native Scribe module for all 22 `certificate-chain` catalog conditions in `conditions.csv`.

## Design & Evidence Contract

- **Live wire acquisition only**: Performs one ordinary standard-library TLS handshake to the selected TCP endpoint via the `tls.certificate_chain` capability (`max_requests = 1`), closes without sending application data, and evaluates the presented X.509 chain locally.
- **No inventory fallback**: Caller arguments accept only dispatch settings and explicit trust/policy configuration (`policy_args` aligned with `SiriusScan/app-scanner#33` and `SiriusScan/Sirius#231`). Any forged or stale certificate/inventory fields in `args` are rejected before dialing (0 connections). Target metadata (`product`, `version`, `service`, `cpe`) is never used as certificate evidence.
- **Strict `unknown` on absent evidence**:
  - Missing/unavailable trust store (`trust_store_mode = "none"` or unavailable system roots) leaves `untrusted`, `self-signed`, and `extra-chain` unknown.
  - Missing/unverified/stale OCSP staple leaves `revoked` unknown (no remote OCSP or CRL lookups are ever performed).
  - Missing deployment policy scope (`policy_id` + `vantage_class` and the relevant rule setting) leaves policy conditions (`soon`, `ca-leaf`, `validity-duration`, `chain-order`, `extra-chain`, `leaf-distrusted-spki`, `san-required`) unknown.
  - Missing dated distrust / shared-key list & revision leaves `distrusted-anchor` and `known-shared-key` unknown.
  - Plaintext or unreachable endpoints return `verdict = "unknown"`, `outcome = "unavailable"`, `reason.code = "tls_handshake_failed"`, and zero findings.
- **No target expansion, weak-handshake enumeration, active exploit tests, or remote AIA/CRL/OCSP lookups.**

## Covered Catalog Conditions (22/22)

| Finding `id` | Mapped Sirius VID | Evidence Class | Prerequisite / Policy Input |
| --- | --- | --- | --- |
| `expired` | `SCRIBE-CERTIFICATE-CHAIN-EXPIRED` | `observed` | Live handshake + host clock |
| `untrusted` | `SCRIBE-CERTIFICATE-CHAIN-UNTRUSTED` | `observed` | Live handshake + trust store |
| `name-mismatch` | `SCRIBE-CERTIFICATE-CHAIN-NAME-MISMATCH` | `observed` | Live handshake + intended DNS/IP |
| `self-signed` | `SCRIBE-CERTIFICATE-CHAIN-SELF-SIGNED` | `observed` | Live handshake + trust store |
| `small-rsa` | `SCRIBE-CERTIFICATE-CHAIN-SMALL-RSA` | `observed` | Live handshake |
| `weak-signature` | `SCRIBE-CERTIFICATE-CHAIN-WEAK-SIGNATURE` | `observed` | Live handshake |
| `not-yet-valid` | `SCRIBE-CERTIFICATE-CHAIN-NOT-YET-VALID` | `observed` | Live handshake + host clock |
| `soon` | `SCRIBE-CERTIFICATE-CHAIN-SOON` | `policy` | `policy_id`, `vantage_class`, `renewal_window_days` |
| `distrusted-anchor` | `SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR` | `observed` | `distrusted_anchors`, `distrusted_anchors_revision` |
| `constraints` | `SCRIBE-CERTIFICATE-CHAIN-CONSTRAINTS` | `observed` | Live handshake |
| `CVE-2017-15361` | `CVE-2017-15361` | `prerequisite` | Live handshake (offline 38-prime ROCA check) |
| `known-shared-key` | `SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY` | `observed` | `known_shared_keys`, `known_shared_keys_revision` |
| `embedded-nul` | `SCRIBE-CERTIFICATE-CHAIN-EMBEDDED-NUL` | `observed` | Live handshake (length-aware ASN.1 CN check) |
| `revoked` | `SCRIBE-CERTIFICATE-CHAIN-REVOKED` | `observed` | Live fresh issuer-verified stapled OCSP |
| `wrong-eku` | `SCRIBE-CERTIFICATE-CHAIN-WRONG-EKU` | `observed` | Live handshake |
| `ca-leaf` | `SCRIBE-CERTIFICATE-CHAIN-CA-LEAF` | `policy` | `policy_id`, `vantage_class`, `forbid_ca_leaf` |
| `validity-duration` | `SCRIBE-CERTIFICATE-CHAIN-VALIDITY-DURATION` | `policy` | `policy_id`, `vantage_class`, `max_validity_days`, `validity_rule_revision` |
| `must-staple` | `SCRIBE-CERTIFICATE-CHAIN-MUST-STAPLE` | `observed` | Live handshake (RFC 7633 extension + staple check) |
| `chain-order` | `SCRIBE-CERTIFICATE-CHAIN-CHAIN-ORDER` | `policy` | `policy_id`, `vantage_class`, `require_ordered_chain` |
| `extra-chain` | `SCRIBE-CERTIFICATE-CHAIN-EXTRA-CHAIN` | `policy` | `policy_id`, `vantage_class`, `forbid_extra_certificates`, verified trust path |
| `leaf-distrusted-spki` | `SCRIBE-CERTIFICATE-CHAIN-LEAF-DISTRUSTED-SPKI` | `policy` | `policy_id`, `vantage_class`, `distrusted_spki_sha256`, `distrusted_spki_revision` |
| `san-required` | `SCRIBE-CERTIFICATE-CHAIN-SAN-REQUIRED` | `policy` | `policy_id`, `vantage_class`, `require_dns_san`, DNS target |

## Verification

```sh
# Recompose and check
python3 scribe/authoring/compose.py \
  --spec scribe/tests/certificate-chain/certificate-chain.spec.lua \
  --output scribe/certificate-chain.lua \
  --check-with /path/to/scribe-cli

# CLI loopback tests (positive, negative, unknown, forged-input rejection, dispatch skips)
SCRIBE_CLI=/path/to/scribe-cli python3 -m unittest scribe/tests/certificate-chain/test_certificate_chain.py

# Production Community scanner adapter + all 22 VIDs + Runner.RunForHost end-to-end
python3 scribe/tests/certificate-chain/verify_scanner.py /path/to/app-scanner
```
