# Ubiquiti discovery

The `ubiquiti-discovery` Scribe module sends the 4-byte v1 discovery probe
`01 00 00 00` to the selected cleartext UDP endpoint. Port 10001 is advisory.
When the v1 probe gets no reply or an invalid reply, the module sends the v2
probe `02 08 00 00` once. The module accepts no arguments.

The address guard matches `coap-resources`. It allows unicast IPv4, IPv6, and
loopback, and rejects `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`, `::`,
`ff00::/8`, hostnames, and IPv4-mapped forms of the rejected ranges. It runs
before any exchange.

A reply is valid when it starts with version 1 and command 0, or version 2 and
command 6, 9, or 11. Its big-endian length field must be non-zero and equal
the remaining byte count, which rejects an echoed probe. The TLVs must fill
the payload exactly. At least one recognized discovery TLV must be present:
MAC (`0x01`, 6 bytes), MAC and IPv4 (`0x02`, 10 bytes), firmware (`0x03`),
product (`0x0c`), model (`0x14`, `0x15`), or version (`0x16`).

A valid reply produces an observed assessment with high confidence and the
observations `discovery_reply_observed` and `protocol` (`v1` or `v2`, from the
reply header). `model` comes from TLV `0x15`, then `0x14`, then `0x0c`.
`firmware_version` is the `v<major>.<minor>.<patch>...` suffix of TLV `0x03`,
then TLV `0x16`, then TLV `0x03` itself. Each value must be printable ASCII of
1 to 96 bytes after trimming spaces, or it is omitted. The first occurrence of
a TLV type is used.

The module omits MAC and IP addresses, user, salt, and challenge fields
(`0x06`-`0x09`), uptime, hostname, ESSID, management port, and configuration
state. The vulnerability verdict is unknown and no findings are emitted.

If neither probe yields a valid reply, the reason is `invalid_response` when
either probe received non-empty bytes that failed validation. Otherwise it is
`transport_error`. Empty datagrams and replies over 2,048 bytes count as no
reply.

Run the loopback suite from the repository root.

```sh
python3 -B scribe/tests/ubiquiti-discovery/test_ubiquiti_discovery.py \
  --scribe-cli /path/to/scribe-cli
```

The suite serves replies from IPv4 and IPv6 loopback sockets and checks the
probe sequence. Two cases wait for the five-second UDP exchange ceiling.
Address guards and combined transport outcomes use an in-memory fake exchange.
