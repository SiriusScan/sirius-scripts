# Redis upstream security lifecycle and affected-release review

To evaluate one Redis endpoint, select `scribe:published-server-info` explicitly in a scan of one host that admits TCP port 6379 as an open `redis` service. The module supports the scanner's admitted plaintext or TLS transport at that endpoint. It sends exactly one [HELLO 3](https://redis.io/docs/latest/commands/hello/) request, then closes the connection. The RESP version changes only on that connection. With password-protected default users, Redis returns NOAUTH and the check is inconclusive.

The informational finding is emitted as `SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL`. The finding covers the branch named by the exact Redis declaration. The greeting is a self-reported declaration. Valkey normally declares `valkey`. With `extended-redis-compatibility yes` it can declare `redis 7.2.4`, which is outside this check's ended-branch table. Older forks and proxies may reproduce arbitrary Redis declarations byte for byte. A declared Redis release on an ended branch therefore leaves the running implementation and its own maintenance coverage unknown. [Valkey HELLO implementation](https://github.com/valkey-io/valkey/blob/9.1.1/src/networking.c) · [Valkey compatibility version](https://github.com/valkey-io/valkey/blob/9.1.1/src/version.h)

The upstream policy revision at **2026-08-18T03:15:58Z** lists the 6.0, 7.0 and 8.0 trains as unsupported. The finding records the UTC timestamp by which unsupported status was documented. The source gives no exact transition timestamp. The exact GA patch ranges run from .0 through .20, .15, and .6 respectively. The policy separately lists 6.2, 7.2 and 7.4 as supported, including extensions, so those releases are outside the finding. Observations before the snapshot or at or after **2027-01-01T00:00:00Z** are inconclusive until the table is refreshed. [Pinned upstream security policy](https://github.com/redis/redis/blob/7a89999232676fe7d661ddc1d2cd122d9cbade3a/SECURITY.md) · [6.0.20](https://github.com/redis/redis/releases/tag/6.0.20) · [7.0.15](https://github.com/redis/redis/releases/tag/7.0.15) · [8.0.6](https://github.com/redis/redis/releases/tag/8.0.6)

Redis Software and Redis Cloud each have separate lifecycle documentation. Provider support, contract terms, and distribution backports remain unverified. [Redis Software lifecycle](https://redis.io/docs/latest/operate/rs/installing-upgrading/product-lifecycle/) · [Redis Cloud version management](https://redis.io/docs/latest/operate/rc/databases/version-management/)

## Affected-release review (opt-in)

Set the boolean policy argument `review_affected_releases` to `true` to add the Redis and MongoDB Server affected-release review previously proposed as `redis-mongo-release`. Without it, or with `false`, the module behaves exactly as described above: one HELLO, no review, no other request.

- **Redis.** The review reuses the HELLO declaration when the server answered with the standard Redis greeting, so a Redis 6.0+ endpoint still receives exactly one request. Every reviewed range predates Redis 6.0, which does not implement HELLO 3. When HELLO yields no greeting the review sends one bounded `INFO server` + `QUIT` exchange. It requires the `# Server` section, `redis_version`, and corroborating server fields. Only `redis_version` leaves the exchange; `config_file` and other fields are discarded. A HELLO that declares another product or an extended greeting is not reviewed and does not trigger the fallback.
- **Rules.** CVE-2018-11218 (`< 3.2.12`, `>= 4.0.0 < 4.0.10`), CVE-2017-15047 (`4.0.2`), CVE-2015-8080 (`2.8.0 < 2.8.24`, `3.0.0 < 3.0.6`, `5.0.0 < 5.0.8`) and CVE-2016-8339 (`3.2.0` to `3.2.3`) are evaluated with `release.match_rules` (`scheme = "numeric"`). Each finding is `review-cve-*` with `evidence_class = "affected_release"`, so Community records it as the module-independent zero-risk `SIRIUS-REVIEW-CVE-*` record (`RiskScore = 0`, `Severity = "informational"`, `Confidence = 0.3`, `Tags = ["scribe", "patch-review"]`). The lifecycle finding keeps `SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL`.
- **Rejections.** Distribution or backport suffixes (`backport_risk`), prerelease tags such as the catalog's `5.0 rc1` entry for CVE-2018-11218 (`prerelease_ambiguous`), incomplete releases such as `4.0`, `-NOAUTH`/`-ERR` replies, and truncated bulk strings are inconclusive with no finding.
- **MongoDB Server.** With review selected, an open `mongodb` service on TCP 27017 returns `reason = "evidence_limited"` (`missing_capability = "mongodb.buildinfo"`) without dialing. `buildInfo`/`hello` needs binary BSON `OP_MSG`/`OP_QUERY` framing with non-UTF-8 bytes that cannot cross the UTF-8 `tcp.exchange` bridge. The 10 MongoDB Server affected-release rows stay evidence-limited until a typed acquisition exists.
- **Fail-closed.** On a scanner without `require("release")`, selecting review returns `release_helper_unavailable` before any dial: zero requests, zero records and zero task failures.

The run data for a review keeps the lifecycle fields at the top level and nests the review outcome under `affected_release_review`.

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

The saved-profile review suite binds loopback TCP 6379 and 27017 and requires both to be free. `verify_profile.py` runs the controlled-clock module fixtures, the HELLO fixtures and the saved-profile suite with `-race`. Use a scanner with the typed HELLO acquisition ([app-scanner #53](https://github.com/SiriusScan/app-scanner/pull/53)) and the `release` helper and `SIRIUS-REVIEW` mapping ([app-scanner #36](https://github.com/SiriusScan/app-scanner/pull/36)). Run the fail-closed check against a scanner without `release`, such as `main`:

```sh
python3 scribe/tests/published-server-info/verify_profile.py /path/to/app-scanner-with-36-and-53
python3 scribe/tests/published-server-info/verify_profile.py --fail-closed /path/to/app-scanner-main
```

The scanner companion supplies the typed HELLO acquisition and the source submission fixture. [app-scanner #53](https://github.com/SiriusScan/app-scanner/pull/53)
