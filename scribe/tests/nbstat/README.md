# NBSTAT registered name count

The `nbstat` Scribe module sends one 50-byte NBSTAT wildcard query (transaction `0x1337`, encoded wildcard name, type `0x0021`, class IN) over cleartext UDP to one unicast endpoint. Loopback IPv4 and IPv6 endpoints are allowed, and any port in 1..65535 may be used. It accepts no arguments.

A reply is observed only when the header and answer pass strict bounds checks: matching transaction, response flag set, no truncation flag, no error code, exactly one answer, the echoed encoded wildcard name, type `0x0021`, class 1, and an RDATA length that covers the name-count byte plus 18 bytes per registered name within the datagram. The only observation is `registered_name_count`.

The module omits all NetBIOS names and suffixes, the MAC address, any vendor lookup, and the raw statistics block. The verdict is always `unknown`, findings are empty, and every failure returns an inconclusive assessment with a fixed reason code such as `tls_forbidden`, `endpoint_mismatch`, `unicast_ip_required`, `transport_error`, `response_incomplete`, or `invalid_response`.

This is a count-only port of the NSE `nbstat` script and the NBSTAT query in `netbios.lua`. The NSE script reports names, the logged-in user, the MAC address and vendor, and statistics. Those fields are not retained here.

## Verification

Because each `udp.exchange` call waits up to 5 seconds on a silent endpoint, invoke the CLI with `--timeout 6s` or higher so silent targets classify cleanly as `transport_error` (the scanner uses a 25-second script timeout).

```sh
python3 -B scribe/tests/nbstat/test_nbstat.py --scribe-cli /tmp/scribe-hex-cli
```
