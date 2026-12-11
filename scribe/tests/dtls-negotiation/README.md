# dtls-negotiation Profile Verification Harness

Exercises `scribe/dtls-negotiation.lua` end-to-end through the Sirius Community scanner's Scribe catalog, saved profile admission, `dtls.wire_probe` UDP capability, and vulnerability mapping against real loopback UDP DTLS responders and a loopback TCP rejection control.

## Coverage

- **Rank 141 (`SCRIBE-DTLS-NEGOTIATION-DTLS10`)**:
  - Direct DTLS 1.0 (0xfeff) ServerHello over UDP (`cookie_verified=false`).
  - DTLS 1.0 ServerHello after HelloVerifyRequest cookie round-trip (`cookie_verified=true`).
  - DTLS 1.0 over UDP with `ssl/dtls` service hint.
- **Clean / Inconclusive / Isolation controls**:
  - DTLS 1.2 ServerHello (direct and post-HelloVerifyRequest).
  - Fatal DTLS `protocol_version` Alert (description 70).
  - Spoofed `PortFact` ignored on DTLS 1.2 listener.
  - Real loopback TCP listener rejected with zero hits (stream TLS never establishes DTLS 1.0).
  - Malformed non-DTLS datagram and silent UDP timeout fail closed (`unknown`).
  - Decoy UDP listener non-interference, wrong endpoint port skip, forged undeclared policy arg admission rejection, and `--fail-closed` verification against a scanner without `dtls.wire_probe`.

## Usage

```bash
python3 verify_profile.py /path/to/app-scanner-batch4
python3 verify_profile.py --fail-closed /path/to/app-scanner-main
```
