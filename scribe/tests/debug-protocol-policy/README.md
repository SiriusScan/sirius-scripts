# Debug protocol exposure policy (JDWP, WDB, AJP13)

Enable `scribe:debug-protocol-policy` in a Community saved profile and set
`scribe_policy_args` to select a check for one fixed endpoint and vantage:

```json
{
  "debug-protocol-policy": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 5005,
    "check": "jdwp",
    "policy_id": "no-debug-exposure",
    "vantage_class": "loopback",
    "disallow_exposure": true
  }
}
```

| `check` | Transport | Emitted VID |
| --- | --- | --- |
| `jdwp` (handshake and Version reply) | Cleartext TCP | `SCRIBE-DEBUG-PROTOCOL-POLICY-JDWP-EXPOSED` |
| `wdb` (accepted WDB_TARGET_CONNECT) | Cleartext unicast UDP | `SCRIBE-DEBUG-PROTOCOL-POLICY-WDB-EXPOSED` |
| `ajp` (unauthenticated `GET /` returns 2xx with no challenge) | Cleartext TCP | `SCRIBE-DEBUG-PROTOCOL-POLICY-AJP-UNAUTH-ACCESS` |
| `ajp` (`GET /` returns 401 with Basic or MD5 Digest) | Cleartext TCP | `SCRIBE-DEBUG-PROTOCOL-POLICY-AJP-CLEARTEXT-AUTH` |

The target IP, port, and transport must match, TLS must explicitly be false,
and `vantage_class` must be `internal`, `external`, or `loopback`. A disabled
policy sends no probes. A non-match describes only this check from the chosen
vantage; incomplete or malformed replies do not produce a finding.
Scribe v1.141.0 reports a Lua `not_vulnerable` result as skipped under this
module's protocol-only matcher because no product identification is declared.
The loopback suite checks that behavior and verifies the Lua non-match result
with an equivalent legacy transport hint in a temporary copy.

JDWP reports protocol version numbers only, omitting VM banners. WDB reports
version presence flags, omitting version strings, bootline, and device/layout
details. AJP sends no credentials and omits status text, raw authentication
schemes and parameters, tokens, cookies, other headers, and body bytes.

Live Community execution requires `app-scanner` hex transport (`scribe >= v1.141.0`).
Run the loopback CLI verification from the repository root:

```sh
python3 -B scribe/tests/debug-protocol-policy/test_debug_protocol_policy.py --scribe-cli /tmp/scribe-hex-cli
```
