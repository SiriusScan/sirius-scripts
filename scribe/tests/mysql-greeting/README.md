# MySQL and MariaDB upstream security maintenance and affected-release review

Select `scribe:mysql-greeting` explicitly. The module uses the admitted plaintext TCP endpoint when the service is `mysql` or `mariadb`, or when the service identity is missing or unknown on port 3306. The scanner reads one protocol v10 greeting from that endpoint and closes the connection with zero client bytes sent. Scan facts and script arguments cannot supply the product release or the clock.

An affirmative observation maps under the `scribe` source to `SCRIBE-MYSQL-GREETING-MYSQL-SERVER-EOL` or `SCRIBE-MYSQL-GREETING-MARIADB-SERVER-EOL`. Each record includes the exact reported release, train, upstream support tier, end date, UTC evaluation time and typed predicate. Unknown support entitlement is recorded separately from the upstream lifecycle observation. A greeting is a server claim. A bare numeric greeting, an unrecognized suffix, a downstream package suffix, a hidden version, a prerelease and an unmapped train cannot establish the predicate. The MariaDB compatibility prefix `5.5.5-` is removed only alongside a recognized MariaDB suffix. MySQL requires an explicit Community or Commercial suffix. As a result, many ordinary MySQL Community greetings are inconclusive.

The calendar evaluates these sources.

- MySQL historical regular security maintenance ends at the transition to Oracle Sustaining Support. Oracle gives 2021-02-01, 2023-10-25 and 2026-04-21 for the 5.6, 5.7 and 8.0 trains. Sustaining Support and paid arrangements are outside the predicate. [Oracle notices](https://www.mysql.com/support/eol-notice.html)
- MySQL Innovation transitions use the succeeding GA release dates. This includes 9.5 → 9.6 on 2026-01-20, 9.6 → 9.7 on 2026-04-21 and calendar-versioned 26.7 → 26.10 on 2026-10-20. [MySQL release model](https://dev.mysql.com/doc/refman/26.10/en/mysql-releases.html) · [9.6.0](https://dev.mysql.com/doc/relnotes/mysql/9.7/en/news-9-6-0.html) · [9.7.0](https://dev.mysql.com/doc/relnotes/mysql/9.7/en/news-9-7-0.html) · [26.10.0](https://dev.mysql.com/doc/relnotes/mysql/26.10/en/news-26-10-0.html)
- MariaDB LTS uses Community security maintenance, including the two additional years of source security fixes where the Foundation offers them. The enterprise and extended columns describe separate tiers. Rollovers use the successor's GA date. The 12.2.2 vendor notes list 2026-02-12, a day earlier than the example in the source catalog. [Foundation maintenance policy](https://mariadb.org/about/#maintenance-policy) · [MariaDB release model](https://mariadb.com/docs/release-notes/community-server/about/release-model) · [12.1.2](https://mariadb.com/docs/release-notes/community-server/old-releases/12.1/12.1.2) · [12.2.2](https://mariadb.com/docs/release-notes/community-server/old-releases/12.2/12.2.2) · [12.3.2](https://mariadb.com/docs/release-notes/community-server/12.3/12.3.2)

The scanner supplies UTC at the end of the greeting read. Date-only vendor boundaries take effect at the start of that UTC day. This calendar covers 2023-01-01 through 2026-12-31 and requires a refresh for later dates. The date window detects gross clock error. The scanner clock must be synchronized for day-boundary decisions.

## Policy arguments

All arguments are optional. A profile without `scribe_policy_args` for `mysql-greeting` keeps the lifecycle behaviour above: one greeting read per selected endpoint and at most one lifecycle record.

| Argument | Type | Effect |
| --- | --- | --- |
| `review_affected_releases` | `boolean` | `true` also evaluates the same greeting against the audited Oracle MySQL Server affected-release rows. Absent or `false` disables review. |
| `endpoint_ip` | `host` | With `endpoint_port`, restricts the module to that single endpoint. Both must be supplied and must equal the admitted target. Otherwise the endpoint is skipped before any dial. |
| `endpoint_port` | `integer` (1..65535) | See `endpoint_ip`. Binding only narrows the service and port selection above. It never widens it. |

## Affected-release review

The review evaluates 30 audited Oracle MySQL Server affected-release catalog conditions across `5.5.x`, `5.6.x`, `5.7.x`, `8.0.x`, `8.4.x`, `9.x` and the 2026 CalVer train `26.7.0..26.7.1` (catalog ranks 235 through 724). It reuses the lifecycle greeting, so TCP/3306 is dialed once when lifecycle and review run together. Review does not depend on the lifecycle clock window.

- **Attribution.** Only strict three-part upstream Oracle MySQL tokens are accepted: bare `X.Y.Z`, `-log`, `-community`, `-gpl`, `-commercial`, `-enterprise-commercial-advanced`, and their `-log` variants. MariaDB, Percona, TiDB, Aurora, Azure, RDS and other fork or proxy tokens are rejected. Distributor and backport indicators (`ubuntu`, `+deb`, `~deb`, `.el9` and similar) set `backport_risk = true` in the review data. Prereleases (`-rc`, `-dmr`, `-m1`..`-m9`, `-alpha`, `-beta`, `-dev`) and unknown suffixes are also rejected. A MariaDB greeting can still yield a MariaDB lifecycle record.
- **Findings.** Each matching row emits a zero-risk review finding `review-cve-<id>` (`severity = "info"`, `metadata.evidence_class = "affected_release"`, `metadata.review = true`). With app-scanner #36, each finding maps to `SIRIUS-REVIEW-CVE-<id>` with no canonical CVE row. Component, configuration, privilege, platform and backport prerequisites cannot be verified from a pre-login greeting. Only the canonical release, branch and edition are retained.
- **Fail closed.** When review is selected on an engine without the `release` helper (`require("release")` fails, as on `app-scanner/main`), the module returns before dialing. That run has zero dials, zero findings and `data.affected_release.outcome = "unavailable"`. Without review, the lifecycle path keeps its existing single read on such engines.
- **Run data.** Review mode adds `data.affected_release` next to the lifecycle `outcome`, `reason` and `observations`. The run verdict stays `unknown`.

## Runtime and verification

Use the typed greeting companion and a Scribe release-parser pin. [app-scanner #45](https://github.com/SiriusScan/app-scanner/pull/45) (stacked on [#37](https://github.com/SiriusScan/app-scanner/pull/37)) provides the greeting and pins `v1.140.1-0.20261211154440-3f7096026a88` from [Scribe #29](https://github.com/SiriusScan/scribe/pull/29). [app-scanner #36](https://github.com/SiriusScan/app-scanner/pull/36) provides `SIRIUS-REVIEW-<CVE>` mapping for affected-release findings and pins the later `v1.140.1-0.20261211163649-8a106978bbf3`. The two PRs conflict only on that pin. Keep the later one. The original packet selector retains its contract. Engines without the typed greeting selector or the release helper yield an inconclusive assessment.

From this checkout, run the saved-profile fixture against a composed scanner (main + #36 + #45). It runs the companion lifecycle tests (`TestMySQLGreetingCalendar`, `TestMySQLGreetingSourceAndAdmission`) and the affected-release review suite through a test overlay:

```sh
python3 scribe/tests/mysql-greeting/verify_profile.py /path/to/app-scanner-composed
```

Fail-closed review verification against `app-scanner/main`, which lacks the `release` helper:

```sh
python3 scribe/tests/mysql-greeting/verify_profile.py --fail-closed /path/to/app-scanner-main
```

The composed suite also hides `require("release")` and the `release` global from the module on a runtime that does provide the greeting frame. This proves that the review guard, rather than a missing selector, keeps dials at zero.

For live coverage, also set `MYSQL_GREETING_LIVE_MARIADB_PORT` to the port of a local MariaDB 10.6 daemon listening on loopback. The companion test forwards the daemon's live greeting and verifies that the scanner closes without sending any bytes. The source admission test inspects the serialized sourced-host request submitted by the real scanner phase.
