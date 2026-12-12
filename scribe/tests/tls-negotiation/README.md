# `tls-negotiation` Scribe Module Verification

Tests the production `tls-negotiation` module (`scribe/tls-negotiation.lua`) against real loopback TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3, multi-version, plaintext, and EOF responders, plus raw TLS/SSLv2 wire responders for the wire posture checks.

## Catalog scope

The catalog VID is `SCRIBE-TLS-NEGOTIATION-<finding id>` (or the CVE ID for CVE findings), so every row below can only come from this module.

The `check` policy argument selects what runs. Profiles saved before `check` existed run `negotiation`, with the same envelope and the same one-request budget as before.

| `check` | Requests | Capability | Conditions |
| --- | --- | --- | --- |
| `negotiation` (default) | 1 | `tls.negotiation` | `SCRIBE-TLS-NEGOTIATION-TLS10`, `SCRIBE-TLS-NEGOTIATION-TLS11` |
| `wire_posture` | at most 13 | `tls.wire_probe` | `SCRIBE-TLS-NEGOTIATION-SSL3`, `-SSL2`, `CVE-2014-3566`, `CVE-2016-2183`, `-RC4`, `-MEDIUM`, `-NULL-ENCRYPTION`, `-ANONYMOUS`, `-SHORT-DH`, `-COMPRESSION`, `-EXPORT-SUITE`, `-NO-TLS12PLUS` |
| `all` | at most 14 | both | all of the above |

- `negotiation` needs `policy_id`, `vantage_class`, and `min_tls_version`. A TLS 1.2 or TLS 1.3 negotiation yields `verdict = "unknown"` with `older_versions_disabled_proven = false` and zero findings.
- `wire_posture` probes `tls_modern`, then (if it gets no TLS answer) `ssl2`, then the remaining standard profiles. `SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS` additionally needs `require_tls12_min = true` with `policy_id` and `vantage_class`, an accepted `tls_legacy` probe, and an explicit TLS alert to the modern offer (a timeout never matches). `CVE-2014-3566` and `CVE-2016-2183` are `prerequisite` findings (`prerequisite_met = true`, `impact_demonstrated = false`). `CVE-2009-3555` is evidence-limited: `renegotiation_info_present` is recorded in `assessment.observations` and never emitted as a finding. A clean, complete wire posture run returns `not_vulnerable`; because the module keeps its `{"match":{"protocols":["tcp"]}}` script header (as `tls-wire-posture` did), the engine reports that clean verdict as `skipped` without product identification, and no record is mapped.
- `all` uses the `negotiation` policy requirements, runs the wire probes first and then the handshake. Without findings it stays `unknown`, because one handshake cannot prove older versions are disabled.

## Boundaries

- Runs only on an explicitly selected TLS TCP endpoint (`target.tls == true`, matching `endpoint_ip` and `endpoint_port`). Missing endpoint selection or policy returns `unknown` with zero connections; other ports are skipped.
- No exploit probes, renegotiation, downgrade attacks, application data, endpoint sweep, or credentials. Target facts (service, product, version, CPE, TLS version hints) never establish a result, and undeclared or invalid policy arguments are rejected at admission.

## Capabilities and fail-closed behaviour

The manifest lists `tls.negotiation` and `tls.wire_probe`. The Community runner admits and runs a module whose listed capabilities are not all registered (it only reports it in `Summary.Unsupported`), so:

- On a runtime with `tls.negotiation` but without `tls.wire_probe` (app-scanner `main` + #46), the default `negotiation` check runs unchanged and emits `SCRIBE-TLS-NEGOTIATION-TLS10`.
- `wire_posture` and `all` fail closed there with zero dials and no records: the engine denies the ungranted capability (`Failed`, verdict `unknown`), and a direct runtime without grants reports `reason.code = "capability_unavailable"`.

## Verification

Against a scanner registering both capabilities (app-scanner `main` + #46 + #58):

```sh
python3 scribe/tests/tls-negotiation/verify.py /path/to/app-scanner [--scribe-cli /path/to/scribe-cli]
```

Runs `TestTLSNegotiationProductionModuleLoopback` (`internal/scribe`), then `TestTLSNegotiationCommunityProfileAdmissionEndToEnd`, `TestTLSNegotiationWirePostureSavedProfile`, `TestTLSNegotiationWirePostureEnvelope`, and `TestTLSNegotiationAllChecksRealTLS10` (`internal/scan`), all with `-race`.

Against a scanner without `tls.wire_probe` (app-scanner `main`, or `main` + #46):

```sh
python3 scribe/tests/tls-negotiation/verify.py --fail-closed /path/to/app-scanner
```

Runs `TestTLSNegotiationWirePostureFailClosed`, plus the negotiation suites when the scanner registers `tls.negotiation`.
