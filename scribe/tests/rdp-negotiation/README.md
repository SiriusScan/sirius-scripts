# `rdp-negotiation` Profile Verification Harness

End-to-end saved-profile verification for `scribe/rdp-negotiation.lua` (`SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL`, Rank 12; `SCRIBE-RDP-NEGOTIATION-WEAK-ENCRYPTION`, Rank 34) against local loopback mock RDP TCP servers.

## Coverage

- **Positive (`vulnerable`)**:
  - `PROTOCOL_SSL` accepted without NLA (`SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL`) with `SSL_REQUIRED_BY_SERVER` on legacy probe.
  - Non-NLA + Legacy Standard RDP `low` and `client_compatible` encryption (emits both `SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL` and `SCRIBE-RDP-NEGOTIATION-WEAK-ENCRYPTION`, including when `non_nla` returns `SSL_NOT_ALLOWED_BY_SERVER`).
  - Classic X.224 CC / `PROTOCOL_RDP` with `high`, `fips`, or `none` encryption (emits only `nla-optional`, no `weak-encryption`).
  - Policy toggle `check_legacy_encryption=false` skips the second dial.
- **Clean (`not_vulnerable`)**: `HYBRID_REQUIRED_BY_SERVER` (`failure_code=5`) and `PROTOCOL_HYBRID` (`selected_protocol=2`) + `SSL_REQUIRED_BY_SERVER`, with and without `check_legacy_encryption=false`.
- **Inconclusive (`unknown`)**: Non-RDP HTTP banner returns `unknown` after 1 dial (without running legacy call); `INCONSISTENT_FLAGS` (`failure_code=4`) returns `unknown`.
- **Scope & Admission Guards**: TLS-flagged target skip (zero dials), wrong `endpoint_port` skip (zero dials), decoy port isolation, and forged undeclared policy arg rejection at admission.
- **Fail-Closed (`--fail-closed`)**: Against a scanner checkout lacking `rdp.negotiate`, verifies the module fails closed (`pcall` catches unavailability / runtime enforces `CapabilityDeniedError`) with zero dials, `unsupported_modules` reporting `rdp-negotiation`, and zero vulnerability submissions.

## Usage

```bash
python3 scribe/tests/rdp-negotiation/verify_profile.py /path/to/app-scanner-batch4
python3 scribe/tests/rdp-negotiation/verify_profile.py --fail-closed /path/to/app-scanner-main
```
