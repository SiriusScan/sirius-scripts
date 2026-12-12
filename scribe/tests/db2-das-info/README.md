# DB2 Administration Server release

The `db2-das-info` Scribe module opens one cleartext TCP session to an IBM DB2
Administration Server (DAS), usually on port 523. It sends the five requests
from `nse/db2-das-info.nse` byte for byte. The fourth request is send-only. The
module accepts no arguments.

This module covers TCP only. The NSE script can also run over UDP, but its
send-only fourth step has no `udp.exchange` equivalent. UDP DAS discovery with
`DB2GETADDR` is covered by `broadcast-db2-discover`.

Replies 1, 2, 3, and 5 are framed as DB2DAS packets: a 41-byte header that
starts with `00 00 00 00 "DB2DAS"`, and a 4-byte data length at offset 38. The
length is little-endian when header bytes 23-24 are `9z`, and big-endian
otherwise. Each non-empty reply must match its declared length exactly. Short
replies produce `response_incomplete`, and excess bytes produce
`invalid_response`. Reply 5 must be present.

Reply 5 data must hold at least 159 bytes. The NUL-terminated version string at
offset 97 must end before offset 158 and match `SQL<mm><nn><fixpack>`. The
release is reported as `<major>.<nn>.<fixpack>`, with the leading zero removed
from the two-digit major (`SQL09074` is `9.07.4`, `SQL10010` is `10.01.0`).
The big-endian length at offset 158, minus 4, gives the info section at offset
160. It must be at least 36 bytes and fit in the data. The server profile
starts at byte 37 of the info section.

A valid reply produces an observed assessment with high confidence and the
observations `das_profile_observed` and `release`. A `ServerType=` profile line
matching `DB2[A-Z0-9_]+` (3-32 bytes) adds `platform`. A `Platform=` line with
an integer of 0-65535 adds `platform_code`. The module omits `DB2System`,
`HostName`, `IpAddress`, `ServiceName`, `PortNumber`, instance and database
sections, `Drive` paths, `Authentication`, and the raw profile. The
vulnerability verdict is unknown and no findings are emitted.

Run the loopback suite from the repository root.

```sh
python3 -B scribe/tests/db2-das-info/test_db2_das_info.py \
  --scribe-cli /path/to/scribe-cli
```

The suite rebuilds the five requests from the NSE source and compares them with
the module and the bytes received by a loopback TCP server. It checks release
formatting, both header byte orders, framing errors, profile bounds, and
field privacy. Capability result shapes are checked with an in-memory fake.
