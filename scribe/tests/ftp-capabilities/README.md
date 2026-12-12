# FTP cleartext authentication prerequisite

Enable `scribe:ftp-capabilities` in a Community saved profile and set its
`scribe_policy_args` to the cleartext FTP endpoint and named policy:

```json
{
  "ftp-capabilities": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 21,
    "policy_id": "ftp-transport-policy",
    "check_cleartext_auth": true
  }
}
```

On a cleartext (`tls=false`) TCP endpoint, the module reads the complete FTP
`220` greeting, sends `USER <probe_username>\r\n` (default `sirius_probe`), and
sends `QUIT\r\n` without ever sending `PASS`. A banner alone never produces a
finding.

- A complete `331` reply after a complete `220` greeting yields
  `SCRIBE-FTP-CAPABILITIES-FTP-CLEAR-AUTH` with typed metadata
  (`transport_encrypted=false`, `password_exchange_offered=true`,
  `evidence_origin="user_command_331"`, `prerequisite_met=true`,
  `impact_demonstrated=false`, `policy_id`).
- Explicit rejections (`530`, `534`, `550`, `230`, `500`, `502`, `421`) yield
  zero findings.
- TLS endpoints (`tls=true`), incomplete/truncated greetings or replies, and
  non-FTP banners yield zero findings (`inconclusive`).

Run the saved-profile fixture against a Community `app-scanner` checkout:

```sh
python3 scribe/tests/ftp-capabilities/verify_profile.py /path/to/app-scanner
```
