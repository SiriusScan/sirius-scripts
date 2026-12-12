# Service exposure (Echo, QOTD, routed mDNS)

Enable `scribe:service-exposure` in a Community saved profile and set its
`scribe_policy_args` to select one `check`:

| `check` | Catalog VID | Capability | Extra args |
| --- | --- | --- | --- |
| `echo` | `SCRIBE-SERVICE-EXPOSURE-ECHO` (rank 100) | `tcp.exchange` / `udp.exchange` | optional `disallow_legacy_small_services` (`false` disables) |
| `qotd` | `SCRIBE-SERVICE-EXPOSURE-QOTD` (rank 101) | `tcp.exchange` / `udp.exchange` | `policy_id`, `disallow_legacy_small_services: true` |
| `mdns-routed` | `SCRIBE-SERVICE-EXPOSURE-MDNS-ROUTED` (rank 47) | `net.legacy_probe` (`app-scanner#58`) | `outside_local_segment: true` |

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

- `echo` sends two distinct ASCII probe payloads and requires exact verbatim
  echoes on both replies before reporting `SCRIBE-SERVICE-EXPOSURE-ECHO`.
- `qotd` executes two independent bounded QOTD exchanges (requiring EOF without
  truncation on TCP, or two <=512-byte datagrams on UDP) and validates printable
  ASCII quote structure while rejecting known protocol banners (`SSH-`, `220 `,
  `HTTP/`, `+OK`, `* OK`, `@RSYNCD:`, `RFB `, HTML, JSON). Quote text is never
  retained in output; on match it reports `SCRIBE-SERVICE-EXPOSURE-QOTD`.
- `mdns-routed` (UDP only) sends one unicast `_services._dns-sd._udp.local` PTR
  query through `net.legacy_probe`, but only after the operator confirms the
  endpoint is outside the scanner's local segment
  (`outside_local_segment: true`); otherwise it returns `unknown`
  (`routed_vantage_unconfirmed`) without dialing. Only the reply class, AA bit,
  and answer count are kept; record names and hostnames are never retained.
  `disallow_legacy_small_services` and `policy_id` do not apply to it.
- TLS endpoints, static banners, oversized replies, partial/non-EOF TCP streams,
  and disabled policies yield zero findings.

Existing `echo`/`qotd` profiles are unchanged: `outside_local_segment` and
`mdns-routed` are additive, and the echo/QOTD paths never call
`net.legacy_probe`.

## Verification

```sh
# echo/QOTD suite + routed mDNS suite (scanner must register net.legacy_probe)
python3 scribe/tests/service-exposure/verify_profile.py /path/to/app-scanner-with-pr58
# echo/QOTD suite + fail-closed suite on a scanner without net.legacy_probe
python3 scribe/tests/service-exposure/verify_profile.py --fail-closed /path/to/app-scanner-main
```

On a scanner without `net.legacy_probe` the runner logs `service-exposure` under
`unsupported_modules` (it still runs the module); echo and QOTD behave exactly as
before, a confirmed `mdns-routed` task fails with
`capability "net.legacy_probe" denied` (zero dials, zero records), and an
unconfirmed `mdns-routed` task completes at the pre-dial gate.
