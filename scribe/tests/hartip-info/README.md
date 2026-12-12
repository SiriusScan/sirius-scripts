# HART-IP Command 0 numeric codes

The `hartip-info` Scribe module opens one HART-IP session on the selected
cleartext TCP endpoint and sends Session Initiate followed by Command 0
(Read Unique Identifier). It accepts no arguments. TLS targets are rejected
as `tls_forbidden` and non-TCP targets as `endpoint_mismatch`.

This is a Command-0-only, opt-in OT scope: the module intentionally does
not send Command 20 (Read Long Tag) or Command 84 (Read Sub-Device Identity
Summary), because both NSE requests embed a long address derived from the
Command 0 reply (expanded device type plus the 3-byte device ID). Sending
them would require reply-derived addressing outside this fixed two-step
session, so they are out of scope here.

Both replies must carry a valid HART-IP header: version 1, message type 1
(Response), matching message ID (0, then 3), status 0, matching sequence
number (1, then 2), and a `byte_count` equal to the total message length.
The Command 0 payload is reported as numeric codes only:
`hart_protocol_major_revision`, `expanded_device_type_code`,
`manufacturer_id_code`, `device_revision`, and `software_revision`. The
3-byte device ID, long tag, sub-device data, IP address, and product or
manufacturer name lookups are strictly omitted. The verdict is `unknown`
and zero findings are emitted. Because `tcp.exchange` uses a single unframed
read per step (`nil` selector), a reply split across TCP segments yields
`response_incomplete`.

Run the loopback fixtures:

```sh
python3 -B scribe/tests/hartip-info/test_hartip_info.py --scribe-cli /tmp/scribe-hex-cli
```
