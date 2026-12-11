# Redis and MongoDB Server Release Review (`redis-mongo-release`)

Evaluates unauthenticated Redis `INFO server` (`redis_version`) declarations over RESP `tcp.exchange` (`scheme = "numeric"`) against 4 Redis CVE rules, emitting zero-risk `SIRIUS-REVIEW-CVE-*` records (`verdict = "unknown"`, `RiskScore = 0`, `Severity = "informational"`, `Confidence = 0.3`, `Tags = ["scribe", "patch-review"]`).

## Scope, Prerelease Safety & MongoDB Server Honesty

- **Redis (`product = "redis"`)**:
  - Sends `*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n` and `*1\r\n$4\r\nQUIT\r\n`, requires `# Server`, `redis_version`, and corroborating server fields, and fails closed (`verdict = "unknown"`, `0` findings) on `-NOAUTH`, `-ERR`, truncated bulk strings, incomplete versions (`7.2`), or distro/backport suffixes.
  - **Rank 716 (`CVE-2018-11218`) prerelease safety**: Covers `< 3.2.12` and `>= 4.0.0 and < 4.0.10`. The catalog's `5.0 rc1` prerelease entry stays non-emitting (`verdict = "unknown"`, `prerelease_ambiguous`) under `release.parse` prerelease safety rules.
- **MongoDB Server (`product = "mongodb"`, 10 rows)**:
  - **Evidence-limited** (ranks 481, 491, 517, 617, 641, 667, 679, 709, 865, 918): MongoDB Server `published-server-info` (`buildInfo` / `hello`) requires binary BSON wire protocol (`OP_MSG`/`OP_QUERY`) framing containing non-UTF8 bytes (`>= 0x80` and NULs) that cannot cross Lua's UTF-8 `tcp.exchange` bridge. Performs `0` network dials and returns `verdict = "unknown"` (`reason = "evidence_limited"`, `missing_capability = "mongodb.buildinfo"`).
- **Fail-closed**: Returns `verdict = "unknown"` with `0` findings, `0` dials, and `0` errors when `require("release")` is absent.

## Verification

Run against an `app-scanner` checkout with `release` support (`PR #36`):

```sh
python3 scribe/tests/redis-mongo-release/verify_profile.py /path/to/app-scanner
```

Run the fail-closed check against `app-scanner/main` (without `release`):

```sh
python3 scribe/tests/redis-mongo-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
