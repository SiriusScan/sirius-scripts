# `tls-negotiation` Scribe Module Verification

Tests the production `tls-negotiation` module (`scribe/tls-negotiation.lua`) against real loopback TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3, multi-version, plaintext, and EOF responders.

## Initial Catalog Scope

- `SCRIBE-TLS-NEGOTIATION-TLS10` (`tls10`, `observed`): server selected TLS 1.0 in a completed single ordinary handshake below the operator's `min_tls_version` policy.
- `SCRIBE-TLS-NEGOTIATION-TLS11` (`tls11`, `observed`): server selected TLS 1.1 in a completed single ordinary handshake below the operator's `min_tls_version` policy.

## Explicit Boundaries & Non-Goals

- Runs only on an explicitly selected TLS TCP endpoint (`target.tls == true`, matching `endpoint_ip` and `endpoint_port`) with an applicable operator minimum-version policy (`policy_id`, `vantage_class`, `min_tls_version`).
- Uses one ordinary standard-library Go `crypto/tls` handshake (`tls.negotiation`) advertising TLS 1.3 maximum and TLS 1.0 minimum with standard-library default cipher suites, closing immediately with zero application bytes sent.
- Records only the protocol actually selected; a modern negotiation (TLS 1.2 / TLS 1.3) yields `verdict = "unknown"` with `older_versions_disabled_proven = false` and zero findings because a single modern handshake does not prove older versions are disabled.
- No fallback enumeration, exploit probes, SSLv2/SSLv3, renegotiation testing, forced weak cipher suites, endpoint sweep, or credential use.

## Verification

```sh
python3 scribe/tests/tls-negotiation/verify.py /path/to/app-scanner --scribe-cli /path/to/scribe-cli
```

When `/path/to/app-scanner` also includes the shared profile policy-argument plumbing (`SiriusScan/app-scanner#33`), `verify.py` additionally runs `TestTLSNegotiationCommunityProfileAdmissionEndToEnd` to verify `resolveScanPlanWithModules` + `admitScribePolicyArgs` + `Runner.RunForHost` + `MapResult`.
