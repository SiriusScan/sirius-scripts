# ntp-mdns-exposure Verification Harness

Verifies `scribe/ntp-mdns-exposure.lua` end-to-end through `ScanManager` saved-profile admission and `runScribePhase` against local mock UDP listeners.

## Coverage

- **Rank 45 (`SCRIBE-NTP-CONTROL-MODE6`)**: positive unauthenticated NTP mode 6 control reply (with and without optional `vantage_class`), negative error-bit (`noquery`) and wrong-sequence replies, inconclusive silent-drop timeout, zero-dial enforcement for TCP or TLS targets, no control-variable payload leakage.
- **Rank 47 (`SCRIBE-SERVICE-EXPOSURE-MDNS-ROUTED`)**:
  - **Pre-Dial Gate (0 Dials Verified)**: explicitly verifies zero network dials (`dialCount == 0`, `completed == 1`, `failed == 0`, 0 submissions) when `outside_local_segment` is omitted, `outside_local_segment == false`, or `vantage_class` is omitted.
  - Positive unicast mDNS PTR reply when `outside_local_segment == true` and `vantage_class` is set, negative non-DNS reply, zero-dial enforcement for TCP targets, no mDNS RR name or hostname leakage.
- **Admission & Isolation**: wrong-port skip, decoy-port isolation, spoofed `PortFact` rejection, undeclared policy argument rejection, compact valid UTF-8 `data < 4096` bytes.
- **Fail-Closed (`--fail-closed`)**: verifies clean `unknown` completion with zero failures, zero dials, and zero findings on a scanner without `net.legacy_probe`.

## Usage

```bash
python3 scribe/tests/ntp-mdns-exposure/verify_profile.py /path/to/app-scanner-batch4
python3 scribe/tests/ntp-mdns-exposure/verify_profile.py --fail-closed /path/to/app-scanner-main
```
