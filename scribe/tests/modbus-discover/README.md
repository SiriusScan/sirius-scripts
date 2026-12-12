# Modbus device identification count

The `modbus-discover` Scribe module sends one Modbus/TCP Read Device
Identification request (MEI `0x2B`, type `0x0E`, read code `0x01`, object
`0x00`) to the selected cleartext TCP endpoint. It never enumerates unit IDs.

Set the single required policy argument.

| Argument | Value |
| --- | --- |
| `unit_id` | Integer, or exact integral JSON number, from 1 through 246. |

Any other argument key, a string, boolean, non-integral number, or an
out-of-range value is rejected as `invalid_args` with zero wire contact.
TLS targets are rejected as `tls_forbidden` and non-TCP targets as
`endpoint_mismatch`. Any valid target port from 1 through 65535 is accepted.

A strict MBAP and MEI reply yields `modbus_device_id_objects` (0 to 3 basic
objects), `unit_id`, and `more_follows`. Only basic objects `0x00` (vendor
name), `0x01` (product code), and `0x02` (firmware revision) are kept, as
sanitized printable ASCII of at most 128 characters. Objects `0x03` and
above are omitted and not counted. An exception reply (`0xAB`) yields zero
objects and `exception_code`. The module reports `more_follows` without
following it, emits verdict `unknown`, and emits zero findings. Because
`tcp.exchange` performs one unframed read (`nil` selector), a reply split
across TCP segments yields `response_incomplete`.

Run the loopback fixtures:

```sh
python3 -B scribe/tests/modbus-discover/test_modbus_discover.py --scribe-cli /tmp/scribe-hex-cli
```
