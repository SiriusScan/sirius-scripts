# `smb1-negotiate` Profile Verification Harness

End-to-end saved-profile verification for `scribe/smb1-negotiate.lua` (`SCRIBE-SMB-NEGOTIATE-SMB1`, Rank 11) against local loopback mock SMB TCP servers.

## Coverage

- **Positive (`vulnerable`)**: SMB1 `COM_NEGOTIATE` (`NT LM 0.12`) accepted with `dialect_index=0`, verifying `VID`, `high` severity, `finding_metadata.condition_id`, compact UTF-8 `data < 4096` bytes, and decoy port isolation.
- **Clean (`not_vulnerable`)**: SMB2-only reply (`\xfeSMB`), SMB1 dialect rejection (`0xFFFF`), and non-zero NTSTATUS (`STATUS_NOT_SUPPORTED`).
- **Inconclusive (`unknown`)**: Non-SMB HTTP banner and immediate EOF fail closed with zero findings.
- **Scope & Admission Guards**: TLS-flagged target skip (zero dials), wrong `endpoint_port` skip (zero dials), and forged undeclared policy arg rejection at admission.
- **Fail-Closed (`--fail-closed`)**: Against a scanner checkout lacking `smb.negotiate_v1`, verifies the module fails closed (`pcall` catches unavailability / runtime enforces `CapabilityDeniedError`) with zero dials, `unsupported_modules` reporting `smb1-negotiate`, and zero vulnerability submissions.

## Usage

```bash
python3 scribe/tests/smb1-negotiate/verify_profile.py /path/to/app-scanner-batch4
python3 scribe/tests/smb1-negotiate/verify_profile.py --fail-closed /path/to/app-scanner-main
```
