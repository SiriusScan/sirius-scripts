# rfb-security Saved-Profile Verification

Verifies `scribe/rfb-security.lua` directly against a `SiriusScan/app-scanner` `main` checkout using a Go test overlay in `internal/scan`.

## Conditions Covered
- **Rank 57** (`SCRIBE-RFB-SECURITY-CLEARTEXT`): VNC/RFB 3.7/3.8 pre-auth security-type list offers unencrypted Type `1` (None) or Type `2` (VNC Auth) over a non-TLS transport.
- **Rank 58** (`SCRIBE-RFB-SECURITY-NONE`): VNC/RFB 3.7/3.8 pre-auth security-type list explicitly advertises Type `1` (None) authentication (`evidence_class = "prerequisite"`).

## Running
```bash
python3 scribe/tests/rfb-security/verify_profile.py /path/to/app-scanner
```
