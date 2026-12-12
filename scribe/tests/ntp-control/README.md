# ntp-control Verification Harness

Verifies `scribe/ntp-control.lua` end-to-end through `ScanManager` saved-profile
admission, `runScribePhase`, and the Scribe mapper against local mock UDP
listeners.

Enable `scribe:ntp-control` in a Community saved profile:

```json
{
  "ntp-control": {
    "endpoint_ip": "192.0.2.10",
    "endpoint_port": 123,
    "vantage_class": "external"
  }
}
```

`vantage_class` is optional (`unspecified` when omitted). The module sends one
mode 6 READVAR request through `net.legacy_probe` (`app-scanner#58`) and
reports finding `mode6`, which the mapper emits as the catalog VID
`SCRIBE-NTP-CONTROL-MODE6` (rank 45). Only the reply class (mode, opcode,
status word, error bit) is kept; control variable payloads are never retained.

## Coverage

- **Positive**: unauthenticated mode 6 reply, with and without `vantage_class`;
  the mapped record must carry VID `SCRIBE-NTP-CONTROL-MODE6`,
  `finding_metadata.condition_id` equal to that VID, severity `medium`, and no
  control-variable text (`ntpd`, version, hostname, `Linux`, processor).
- **Negative**: error bit (`noquery`) replies, spoofed port facts, wrong
  sequence ID; silent drop yields no record.
- **Zero dials**: TCP target, TLS-tunnelled target, wrong endpoint port, decoy
  port isolation.
- **Admission**: undeclared policy arguments (including the dissolved
  `ntp-mdns-exposure` `service` selector) are rejected before any dial.
- **Fail-closed (`--fail-closed`)**: on a scanner without `net.legacy_probe`
  the SDK denies the capability, the task fails with
  `capability "net.legacy_probe" denied`, and the run produces zero records and
  zero dials.

## Usage

```bash
python3 scribe/tests/ntp-control/verify_profile.py /path/to/app-scanner-with-pr58
python3 scribe/tests/ntp-control/verify_profile.py --fail-closed /path/to/app-scanner-main
```
