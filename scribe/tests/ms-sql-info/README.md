# SQL Browser default-instance version

The Community port of [ms-sql-info.nse](../../../retained/nse/ms-sql-info.nse)
at `88b2d75` sends one `CLNT_UCAST_INST` request to the selected UDP endpoint
and reads one reply without retry. The 13-byte request is
`04 4d 53 53 51 4c 53 45 52 56 45 52 00`, including the terminating NUL.
The module uses the selected UDP port and a numeric destination. A hostname
requires a pinned connection IP. IPv6 supports native global and unique-local
addresses and loopback. For IPv4, addresses ending in two 1 bits can be
directed broadcasts on a /30 or wider subnet. To use such a host, supply its
actual subnet prefix length in `ipv4_prefix_length`. For example,
`192.0.2.127` is eligible on a /24 and is the broadcast address on a /25.
The module skips ambiguous destinations when the prefix is absent. On a /31
both addresses are hosts. UDP 1434 is advisory.
[MC-SQLR revision 19.0, §§2.2–2.2.5 and 4.2](https://winprotocoldocs-bhdugrdyduf5h2e4.b02.azurefd.net/MC-SQLR/%5bMC-SQLR%5d-240423.pdf) · [SQL Server default instance name](https://learn.microsoft.com/en-us/sql/database-engine/install-windows/install-sql-server-from-the-installation-wizard-setup#instance-configuration)

The host caps the datagram at 1,027 bytes, including the three-byte
`SVR_RESP` header. The parser checks the little-endian payload length and
the complete, double-semicolon-terminated record. It supports printable
ASCII, the four required keys in their documented order, and optional
`tcp` and `np` pairs in either order. It accepts a three- or four-component
numeric version of up to 16 bytes for `MSSQLSERVER`. The only extracted fact
is the Browser's declared version. Installed patch level remains unknown.
The verdict is `unknown` with zero findings.

Scribe requires valid UTF-8 at the capability boundary. Both supplied
CLIs accepted the synthetic section 4.2-shaped record and boundary
datagrams of 130 and 1,027 bytes. Both reported inconclusive for a valid
131-byte datagram starting with `05 80 00` and for a 1,028-byte datagram
over the host limit. In both failure cases the capability delivered zero
bytes to Lua. The section 4.2-shaped fixture substitutes a synthetic server
and the default instance for the example's named instance. Verification
used loopback fixtures.

Run from the repository root.

```sh
SCRIBE_CLI=/path/to/baseline-cli python3 scribe/tests/ms-sql-info/test_ms_sql_info.py -v
SCRIBE_CLI=/path/to/confidence-cli SCRIBE_EXPECT_CONFIDENCE=1 python3 scribe/tests/ms-sql-info/test_ms_sql_info.py -v
```

The suite checks the exact datagram and count, TCP and secondary endpoint
silence, malformed replies, reply limits, zero-wire guards, per-endpoint
confidence, output privacy, static validation, and deterministic composition.

The Community scanner accepted the default-instance fixture with a nested
named-pipe path. A different instance and a valid record with the 128-byte
payload length both returned an inconclusive observation.
