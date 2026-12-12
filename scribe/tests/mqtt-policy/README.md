# MQTT anonymous-connect policy

Enable `scribe:mqtt-policy` in a Community saved profile and set its
`scribe_policy_args` to the target endpoint, named authentication policy, and
observation vantage.

```json
{
  "mqtt-policy": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 1883,
    "policy_id": "mqtt-auth-required",
    "vantage_class": "internal",
    "require_authentication": true,
    "protocol_level": 4
  }
}
```

The module sends one minimal credentialless MQTT `CONNECT` packet (`CleanSession=1`
for MQTT 3.1.1 `protocol_level=4`, or `CleanStart=1` with zero properties for
MQTT 5.0 `protocol_level=5`, no username, no password, and no TLS client
certificate) over `tcp.exchange` and reads the 4-byte `CONNACK` header.

- A `CONNACK` with `Session Present == 0` and reason/return code `0x00` yields
  `SCRIBE-MQTT-POLICY-ANONYMOUS-CONNECT` with typed metadata (`protocol_level`,
  `session_accepted`, `username_sent`, `client_cert_used`, `policy_id`,
  `vantage_class`, `policy_match`). Topic ACLs remain separate and unverified.
- Explicit MQTT 3.1.1 rejection return codes (`0x01`..`0x05`) yield zero findings.
- Truncated replies, non-CONNACK frames, unexpected `Session Present` bits, or
  invalid framing yield `inconclusive` with zero findings.

Run the saved-profile fixture against a Community `app-scanner` checkout:

```sh
python3 scribe/tests/mqtt-policy/verify_profile.py /path/to/app-scanner
```
