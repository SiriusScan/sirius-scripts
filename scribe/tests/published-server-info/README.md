# Redis upstream security lifecycle

To evaluate one Redis endpoint, select `scribe:published-server-info` explicitly in a scan of one host that admits TCP port 6379 as an open `redis` service. The module supports the scanner's admitted plaintext or TLS transport at that endpoint. It sends exactly one [HELLO 3](https://redis.io/docs/latest/commands/hello/) request, then closes the connection. The RESP version changes only on that connection. With password-protected default users, Redis returns NOAUTH and the check is inconclusive.

The informational finding is emitted as `SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL`. The finding covers the branch named by the exact Redis declaration. The greeting is a self-reported declaration. Valkey normally declares `valkey`. With `extended-redis-compatibility yes` it can declare `redis 7.2.4`, which is outside this check's ended-branch table. Older forks and proxies may reproduce arbitrary Redis declarations byte for byte. A declared Redis release on an ended branch therefore leaves the running implementation and its own maintenance coverage unknown. [Valkey HELLO implementation](https://github.com/valkey-io/valkey/blob/9.1.1/src/networking.c) · [Valkey compatibility version](https://github.com/valkey-io/valkey/blob/9.1.1/src/version.h)

The upstream policy revision at **2026-08-18T03:15:58Z** lists the 6.0, 7.0 and 8.0 trains as unsupported. The finding records the UTC timestamp by which unsupported status was documented. The source gives no exact transition timestamp. The exact GA patch ranges run from .0 through .20, .15, and .6 respectively. The policy separately lists 6.2, 7.2 and 7.4 as supported, including extensions, so those releases are outside the finding. The listed trains stay ended, so the finding does not expire. Observations before the snapshot, or from 2038-01-01 (an implausible clock), are inconclusive. Each finding states when the policy was last reviewed, currently 2026-12-24. [Pinned upstream security policy](https://github.com/redis/redis/blob/7a89999232676fe7d661ddc1d2cd122d9cbade3a/SECURITY.md) · [6.0.20](https://github.com/redis/redis/releases/tag/6.0.20) · [7.0.15](https://github.com/redis/redis/releases/tag/7.0.15) · [8.0.6](https://github.com/redis/redis/releases/tag/8.0.6)

Redis Software and Redis Cloud each have separate lifecycle documentation. Provider support, contract terms, and distribution backports remain unverified. [Redis Software lifecycle](https://redis.io/docs/latest/operate/rs/installing-upgrading/product-lifecycle/) · [Redis Cloud version management](https://redis.io/docs/latest/operate/rc/databases/version-management/)

## Fixtures

Run from the companion app-scanner checkout. Registered module fixtures run with a controlled clock and exercise the native Lua runtime. Wire fixtures use ephemeral loopback listeners and assert the exact client request. The serialized scanner submission fixture also uses TCP 6379 on loopback and requires the port to be free.

```sh
REDIS_HELLO_SCRIPTS=/absolute/path/to/sirius-scripts \
  go test -short ./internal/scribe ./internal/scan -run RedisHello
```

The optional live fixture uses the registered scanner runner against loopback only. Start one local daemon on TCP 6379. Set `REDIS_HELLO_LIVE=redis` for Redis 7.0.15, `valkey` for default Valkey, or `valkey-compat` for Valkey configured with `extended-redis-compatibility yes`. Run the live fixture separately for each daemon. The Redis positive uses the scanner clock.

```sh
REDIS_HELLO_SCRIPTS=/absolute/path/to/sirius-scripts REDIS_HELLO_LIVE=redis \
  go test -short ./internal/scribe -run '^TestRedisHelloLive$' -count=1
```

The scanner companion supplies the typed HELLO acquisition and the source submission fixture. [app-scanner #53](https://github.com/SiriusScan/app-scanner/pull/53)
