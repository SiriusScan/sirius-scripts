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

The endpoint IP and port must exactly match the selected plain TCP endpoint.
The vantage is the operator's declaration. The module reads one MySQL protocol
10 packet, bounded to 1,024 payload bytes plus its four-byte header, on one
connection. It sends zero application bytes. Community's TCP exchange bounds
the connection to ten seconds or the invocation deadline, whichever comes
first. A complete greeting with CLIENT_SSL set establishes that TLS is
advertised. A complete recognized greeting without that bit produces
`SCRIBE-DATABASE-TRANSPORT-MYSQL-NO-TLS`. The completed observation concerns
the server greeting and capability advertisement. It makes no TLS handshake
or certificate assessment.

The module requires the Community TCP exchange's `mysql_packet` frame selector
and profile policy argument support. Runtimes without the frame selector
yield no finding. An unsupported greeting format, truncated packet or
unidentified reply is inconclusive. PostgreSQL's single-byte SSLRequest
refusal needs corroboration from the same connection. Its catalog condition
remains unimplemented under the credential-free, no-login scope.

Run the registered runtime and Community mapping fixture from this checkout
with an app-scanner checkout that includes both dependencies.

```sh
python3 scribe/tests/database-transport/verify_profile.py /path/to/app-scanner
```
