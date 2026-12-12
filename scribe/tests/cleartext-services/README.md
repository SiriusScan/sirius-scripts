# cleartext-services Verification Harness

Verifies `scribe/cleartext-services.lua` end-to-end through `ScanManager` saved-profile admission and `runScribePhase` against local mock TCP and UDP listeners.

## Coverage

- **Rank 30 (`SCRIBE-CLEARTEXT-SERVICES-TELNET`)**: positive Telnet IAC negotiation on cleartext TCP, negative plain-ASCII/HTTP/spoofed-banner endpoints, zero-dial enforcement for TLS or UDP targets, no banner/username/hostname leakage.
- **Rank 98 (`SCRIBE-CLEARTEXT-SERVICES-REXEC`)**: positive zero-credential rexecd reply on cleartext TCP, negative non-rexec binary reply, zero-dial enforcement for TLS targets, no error-text/username/hostname leakage.
- **Rank 99 (`SCRIBE-CLEARTEXT-SERVICES-XDMCP`)**: positive Willing (opcode 3) and Unwilling (opcode 4) replies on cleartext UDP, negative wrong-version reply, inconclusive silent-drop timeout, zero-dial enforcement for TCP or TLS targets, no hostname/status leakage.
- **Admission & Isolation**: wrong-port skip, decoy-port isolation, undeclared policy argument rejection, invalid service enum rejection, compact valid UTF-8 `data < 4096` bytes.
- **Fail-Closed (`--fail-closed`)**: verifies clean `unknown` completion with zero failures, zero dials, and zero findings on a scanner without `net.legacy_probe`.

## Usage

```bash
python3 scribe/tests/cleartext-services/verify_profile.py /path/to/app-scanner-batch4
python3 scribe/tests/cleartext-services/verify_profile.py --fail-closed /path/to/app-scanner-main
```
