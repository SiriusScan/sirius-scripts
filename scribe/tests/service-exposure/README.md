# Legacy small-service exposure (Echo & QOTD)

Enable `scribe:service-exposure` in a Community saved profile and set its
`scribe_policy_args` to select either `echo` (RFC 862, rank 100) or `qotd`
(RFC 865, rank 101) over cleartext TCP or UDP:

```json
{
  "service-exposure": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 7,
    "check": "echo",
    "vantage_class": "internal"
  }
}
```

For `qotd`, also set `"policy_id"` and `"disallow_legacy_small_services": true`.

- `echo` sends two distinct ASCII probe payloads and requires exact verbatim
  echoes on both replies before reporting `SCRIBE-SERVICE-EXPOSURE-ECHO`.
- `qotd` executes two independent bounded QOTD exchanges (requiring EOF without
  truncation on TCP, or two <=512-byte datagrams on UDP) and validates printable
  ASCII quote structure while rejecting known protocol banners (`SSH-`, `220 `,
  `HTTP/`, `+OK`, `* OK`, `@RSYNCD:`, `RFB `, HTML, JSON). Quote text is never
  retained in output; on match it reports `SCRIBE-SERVICE-EXPOSURE-QOTD`.
- TLS endpoints, static banners, oversized replies, partial/non-EOF TCP streams,
  and disabled policies yield zero findings.

Run the saved-profile fixture against a Community `app-scanner` checkout:

```sh
python3 scribe/tests/service-exposure/verify_profile.py /path/to/app-scanner
```
