# OT and clinical exposure policy (Modbus TCP, HART-IP, DICOM)

Enable `scribe:ot-clinical-exposure-policy` in a Community saved profile and
configure `scribe_policy_args`. The endpoint IP and port must match the selected
cleartext TCP target. Choose one check per profile entry; set `policy_id` to your
policy identifier and `vantage_class` to `internal`, `external`, or `loopback`.

Example `scribe_policy_args` for Modbus TCP:

```json
{
  "ot-clinical-exposure-policy": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 502,
    "check": "modbus",
    "policy_id": "ot-baseline",
    "vantage_class": "loopback",
    "disallow_exposure": true,
    "unit_id": 1
  }
}
```

For HART-IP:

```json
{
  "ot-clinical-exposure-policy": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 5094,
    "check": "hartip",
    "policy_id": "ot-baseline",
    "vantage_class": "loopback",
    "disallow_exposure": true
  }
}
```

For DICOM:

```json
{
  "ot-clinical-exposure-policy": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 104,
    "check": "dicom",
    "policy_id": "clinical-baseline",
    "vantage_class": "loopback",
    "disallow_exposure": true,
    "calling_aet": "ECHOSCU",
    "called_aet": "ANY-SCP"
  }
}
```

| `check` | Transport & args | Emitted VID |
| --- | --- | --- |
| `modbus` | Cleartext TCP; `unit_id` (1–246) | `SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-MODBUS-MEI-EXPOSED` |
| `hartip` | Cleartext TCP; no check-specific args | `SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-HARTIP-EXPOSED` |
| `dicom` | Cleartext TCP; `calling_aet`, `called_aet` (1–16 characters each) | `SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-DICOM-UNAUTH-ASSOCIATE` |

- Modbus sends one Read Device Identification request for the selected unit.
  Findings report object counts without vendor, product, firmware, or extended
  object strings.
- HART-IP sends Session Initiate and Command 0 only. Findings report session and
  ACK status and the HART protocol major revision, omitting device IDs, hardware
  codes, device/software revisions, and tags.
- DICOM sends one association request without C-ECHO or other DIMSE operations.
  Output omits AE titles, implementation UIDs and versions, and presentation
  contexts. A rejection does not establish that the Called AET was checked.

Disabled policies, failed endpoint guards, and incomplete or invalid responses
produce no findings. Live Community execution requires `app-scanner` hex
transport (`scribe >= v1.141.0`).

The v1.141.0 CLI reports a clean `not_vulnerable` result as skipped when there
is no declared product match. The suite checks this behavior with the shipped
TCP-only module and uses a fixture-only product hint to verify the underlying
negative results.

Run the loopback CLI verification suite from the repository root:

```sh
python3 -B scribe/tests/ot-clinical-exposure-policy/test_ot_clinical_exposure_policy.py --scribe-cli /tmp/scribe-hex-cli
```
