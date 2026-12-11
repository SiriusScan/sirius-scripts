# `tls-wire-posture` Verification Harness

This harness verifies the `tls-wire-posture` Scribe module over real loopback TCP listeners (raw TLS and SSLv2 wire frames plus a real Go `crypto/tls` TLS 1.2/1.3 listener) using Go's `-overlay` mechanism against an `app-scanner` checkout without modifying the scanner tree.

## Coverage

- **All 12 positive posture conditions**:
  1. Rank 14 (`SCRIBE-TLS-NEGOTIATION-SSL3` / `ssl3`)
  2. Rank 15 (`SCRIBE-TLS-NEGOTIATION-SSL2` / `ssl2`, including SSLv2-only fallback)
  3. Rank 16 (`CVE-2014-3566` / POODLE prerequisite, `prerequisite_met=true`, `impact_demonstrated=false`)
  4. Rank 17 (`CVE-2016-2183` / SWEET32 64-bit block prerequisite, `prerequisite_met=true`, `impact_demonstrated=false`)
  5. Rank 18 (`SCRIBE-TLS-NEGOTIATION-RC4` / `rc4`)
  6. Rank 19 (`SCRIBE-TLS-NEGOTIATION-MEDIUM` / `medium`)
  7. Rank 20 (`SCRIBE-TLS-NEGOTIATION-NULL-ENCRYPTION` / `null-encryption`)
  8. Rank 21 (`SCRIBE-TLS-NEGOTIATION-ANONYMOUS` / `anonymous`)
  9. Rank 22 (`SCRIBE-TLS-NEGOTIATION-SHORT-DH` / `short-dh`, `<= 1024` bits)
  10. Rank 54 (`SCRIBE-TLS-NEGOTIATION-COMPRESSION` / `compression`, pre-TLS-1.3 non-null)
  11. Rank 56 (`SCRIBE-TLS-NEGOTIATION-EXPORT-SUITE` / `export-suite`)
  12. Rank 92 (`SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS` / `no-tls12plus`, policy-scoped explicit alert rejection)
- **Evidence-limited non-emission**: Rank 55 (`CVE-2009-3555`) is never emitted even when `renegotiation_info_present == false`; only diagnostic telemetry is recorded in `data`.
- **Negative & safety checks**: clean TLS 1.2/1.3 (`not_vulnerable`), 2048-bit DHE clean, Rank 92 timeout non-match, Rank 92 missing policy scope non-match, non-TLS HTTP server (`unknown` with bounded 2 dials), spoofed `PortFact` ignored, decoy port skipped, forged undeclared policy argument rejected at admission, UTF-8 / `< 4096` byte `data` bound, and fail-closed execution (`TestTLSWirePostureFailClosed`) on scanners without `tls.wire_probe`.

## Usage

Full verification against a scanner with `tls.wire_probe`:

```bash
python3 scribe/tests/tls-wire-posture/verify_profile.py /path/to/app-scanner-batch4
```

Fail-closed verification against a scanner without `tls.wire_probe`:

```bash
python3 scribe/tests/tls-wire-posture/verify_profile.py --fail-closed /path/to/app-scanner-main
```
