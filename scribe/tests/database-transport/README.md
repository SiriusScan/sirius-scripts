# Database transport policy

Select `scribe:database-transport` explicitly and set the following profile fields
for the one listener the policy covers.

```json
{
  "enabled_scripts": ["scribe:database-transport"],
  "scribe_policy_args": {
    "database-transport": {
      "endpoint_ip": "127.0.0.1",
      "endpoint_port": 3306,
      "require_tls": true,
      "policy_id": "database-tls-required",
      "vantage_class": "loopback"
    }
  }
}
```

The endpoint IP and port must exactly match the selected TCP endpoint.
The vantage is the operator's declaration. MySQL is the default when
`database_protocol` is omitted. For MySQL, the endpoint must use plain TCP.
The module reads one MySQL protocol
10 packet, bounded to 1,024 payload bytes plus its four-byte header, on one
connection. It sends zero application bytes. Community's TCP exchange bounds
the connection to ten seconds or the invocation deadline, whichever comes
first. A complete greeting with CLIENT_SSL set establishes that TLS is
advertised. A complete recognized greeting without that bit produces
`SCRIBE-DATABASE-TRANSPORT-MYSQL-NO-TLS`. The completed observation concerns
the server greeting and capability advertisement. It makes no TLS handshake
or certificate assessment.

Set `database_protocol` to `tds` to use one normal `tds.prelogin` on the
selected endpoint. The capability reads at most four packets or 4,096 wire
bytes and shares Community's TCP timeout. With its standard ENCRYPT_OFF
request, an attributable ENCRYPT_OFF response selects login-packet-only
encryption. ENCRYPT_NOT_SUP selects an unencrypted connection. Both permit a
clear application channel under MS-TDS and produce
`SCRIBE-DATABASE-TRANSPORT-TDS-CLEAR` when the named policy requires encryption.
ENCRYPT_ON, ENCRYPT_REQ, PRELOGIN over established TLS, and incomplete or
ambiguous responses produce no finding. The module closes after PRELOGIN and
does not attempt login or exchange application data.

MySQL requires the Community TCP exchange's `mysql_packet` frame selector
and profile policy argument support. Runtimes without the frame selector
yield no finding. An unsupported greeting format, truncated packet or
unidentified reply is inconclusive. PostgreSQL's single-byte SSLRequest
refusal needs corroboration from the same connection. Its catalog condition
remains unimplemented under the credential-free, no-login scope.

Run the registered runtime and serialized Community submission fixtures
with an app-scanner checkout that includes profile policy arguments, the
MySQL frame selector, and the shared TDS capability.

```sh
python3 scribe/tests/database-transport/verify_profile.py /path/to/app-scanner
```
