# Redis INFO Server observation

This port covers the `redis_version` field from
`retained/nse/redis-info.nse` at catalog commit
`2433b695c1aa452cddf9feea34eacb852c68518c`
(blob `fcfd4b7af32b54b46b408f2bc78e877b45dbbd7e`). The original reads
unscoped INFO, uses credentials when available, updates Nmap version and
CPE metadata, and gathers system and connection inventories through
additional commands. The port sends the 26-byte RESP2 array
`*2\r\n$4\r\nINFO\r\n$6\r\nSERVER\r\n` once over one selected plaintext
TCP connection. [Redis INFO](https://redis.io/docs/latest/commands/info/) ·
[RESP specification](https://redis.io/docs/latest/develop/reference/protocol-spec/)

A valid reply has one `# Server` section with a unique `redis_version`
field of three ASCII-decimal components, up to 64 characters. The output
contains service `redis` and `assessment.observations.redis_version`, with
verdict `unknown` and zero findings. A private Valkey 9.1.1 subprocess
returned `redis_version:7.2.4` and a separate `valkey_version:9.1.1` in a
714-byte frame with 706 payload bytes. The first field is a self-reported
compatibility value on Valkey. The observation's high confidence applies
to the protocol and the field declaration. Identity-filtered dispatch
uses the supplied service. The shared product confidence cutoff has no effect
because this module accepts Redis-compatible implementations.
[Valkey 9.1.1 server implementation](https://github.com/valkey-io/valkey/blob/9.1.1/src/server.c#L6111)

The fixed double CRLF ends the first bulk frame because this section's
last line and the enclosing RESP bulk string each end with CRLF. The
parser checks the declared byte length and every line inside that frame.
Bytes beyond the delimiter are outside the exchange. On both CLI builds
a complete 16,384-byte frame passes, 16,385 through 65,536 bytes exceed
the Lua inspection limit, and the host rejects a delimiter beyond
65,536 bytes. A short RESP error followed by EOF yields an inconclusive
transport result. If the socket stays open through the host deadline
(250 ms in the tests), the CLI returns an execution timeout with an
unknown verdict and empty output. Response errors are never copied.

Run from the catalog root, once per CLI build. Set
`SCRIBE_EXPECT_CONFIDENCE=0` for stock and `1` for the build that forwards
supplied confidence. Set `REDIS_SERVER` to an installed binary to also
start and clean up a private loopback daemon with persistence disabled.

```sh
SCRIBE_CLI=/path/to/scribe-cli SCRIBE_EXPECT_CONFIDENCE=0 \
  REDIS_SERVER=/path/to/redis-server \
  python3 scribe/tests/redis-info/test_redis_info.py -v
```

Both CLI builds also read `redis_version:7.2.5` from a private upstream Redis
7.2.5 daemon on loopback. [Redis 7.2.5 source](https://github.com/redis/redis/tree/f60370ce28b946c1146dcea77c9c399d39601aaa)
