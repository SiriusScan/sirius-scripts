# Lexmark configuration observation

Standalone native Scribe script: [lexmark-config.lua](../../lexmark-config.lua)

The script sends one directed unicast root PTR query to the target endpoint.
It requires a cleartext UDP endpoint and an eligible unicast IP, and it allows
loopback addresses. It accepts no arguments, and any valid target port in
`1..65535` can be used.

The reply parser is strict. It checks the DNS header, question, name
decompression, record bounds, and exact `RDLENGTH` use. It counts nonempty TXT
strings in TXT answers. It also reports whether a TXT string starts with
`PRINTERVIDPID`.

The script strictly omits all TXT string values. This includes IP addresses,
MAC addresses, hostnames, `PASSWORDSET` values, and model and PID values. The
verdict is always `unknown`, and the script emits zero findings.

## Offline tests

The tests use loopback UDP fixtures only.

```sh
python3 -B scribe/tests/lexmark-config/test_lexmark_config.py \
  --scribe-cli /tmp/scribe-hex-cli
```
