# NBD newstyle greeting observation

This port of [nbd-info.nse](../../../nse/nbd-info.nse) reads the first 18
bytes from one selected plaintext TCP endpoint and sends zero application
bytes. The greeting consists of the eight-byte `NBDMAGIC`, the eight-byte
`IHAVEOPT`, and a network-order 16-bit server flag field.
[Upstream NBD protocol at d4204109, newstyle negotiation](https://github.com/NetworkBlockDevice/nbd/blob/d4204109d63d298e89a134e4b664a4bdc4189434/doc/proto.md#newstyle-negotiation)

The allowlist accepts these four combinations of the two defined flags.

| Flags | Advertised negotiation | Advertised `no_zeroes` |
| --- | --- | --- |
| `0x0000` | newstyle | false |
| `0x0001` | fixed newstyle | false |
| `0x0002` | newstyle | true |
| `0x0003` | fixed newstyle | true |

`no_zeroes` records the server's `NBD_FLAG_NO_ZEROES` bit. Omitting the
124 bytes of zero padding after a successful `NBD_OPT_EXPORT_NAME` also
requires the corresponding client flag. This observation ends before
client flags or options. A match reports the NBD service and the two
advertisements above. The verdict is always `unknown` and there are zero findings.
[Upstream handshake flag definitions](https://github.com/NetworkBlockDevice/nbd/blob/d4204109d63d298e89a134e4b664a4bdc4189434/doc/proto.md#handshake-flags)

The host's capability-result conversion requires valid UTF-8 and preserves
NUL and the other control bytes in every allowlisted greeting. Invalid
UTF-8 within the first 18 bytes, including the oldstyle magic, becomes an
inconclusive transport error. A short read also becomes an inconclusive
transport error. Valid UTF-8 with incorrect magic or unknown flags stays
inconclusive. Raw bytes are omitted from output in every case.

Run the nine tests from the repository root with either CLI build.

```sh
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/nbd-info/test_nbd_info.py -v
```

The suite checks all four flag combinations on the wire, fragmentation,
trailing private bytes, short and invalid replies, zero-wire dispatch
guards, the request budget, deterministic composition, and CLI validation
and listing. Full-frame fixtures keep the server write side open until
the client closes. Each permitted fixture accepts one connection and
receives zero client bytes. The truncated fixtures signal EOF to exercise
the short-read path. The confidence test adapts to whether the CLI passes
supplied confidence through to the module.

The Community scanner also read the greeting from go-nbd v0.3.2 on loopback.
It reported fixed newstyle with `no_zeroes=false`. The server wrote 18 bytes
and read zero client bytes before EOF on its single connection.
[go-nbd server](https://github.com/pojntfx/go-nbd/blob/b9d19c256a0369ed074eaa18121bdf2eea9534d0/pkg/server/nbd.go#L63-L75)
