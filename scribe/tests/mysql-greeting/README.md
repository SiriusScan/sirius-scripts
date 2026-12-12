# MySQL and MariaDB upstream security maintenance

Select `scribe:mysql-greeting` explicitly. The module uses the admitted plaintext TCP endpoint when the service is `mysql` or `mariadb`, or when the service identity is missing or unknown on port 3306. The scanner reads one protocol v10 greeting from that endpoint and closes the connection with zero client bytes sent. Scan facts and script arguments cannot supply the product release or the clock.

An affirmative observation maps under the `scribe` source to `SCRIBE-MYSQL-GREETING-MYSQL-SERVER-EOL` or `SCRIBE-MYSQL-GREETING-MARIADB-SERVER-EOL`. Each record includes the exact reported release, train, upstream support tier, end date, UTC evaluation time and typed predicate. Unknown support entitlement is recorded separately from the upstream lifecycle observation. A greeting is a server claim. A bare numeric greeting, an unrecognized suffix, a downstream package suffix, a hidden version, a prerelease and an unmapped train cannot establish the predicate. The MariaDB compatibility prefix `5.5.5-` is removed only alongside a recognized MariaDB suffix. MySQL requires an explicit Community or Commercial suffix. As a result, many ordinary MySQL Community greetings are inconclusive.

The calendar evaluates these sources.

- MySQL historical regular security maintenance ends at the transition to Oracle Sustaining Support. Oracle gives 2021-02-01, 2023-10-25 and 2026-04-21 for the 5.6, 5.7 and 8.0 trains. Sustaining Support and paid arrangements are outside the predicate. [Oracle notices](https://www.mysql.com/support/eol-notice.html)
- MySQL Innovation transitions use the succeeding GA release dates. This includes 9.5 → 9.6 on 2026-01-20, 9.6 → 9.7 on 2026-04-21 and calendar-versioned 26.7 → 26.10 on 2026-10-20. [MySQL release model](https://dev.mysql.com/doc/refman/26.10/en/mysql-releases.html) · [9.6.0](https://dev.mysql.com/doc/relnotes/mysql/9.7/en/news-9-6-0.html) · [9.7.0](https://dev.mysql.com/doc/relnotes/mysql/9.7/en/news-9-7-0.html) · [26.10.0](https://dev.mysql.com/doc/relnotes/mysql/26.10/en/news-26-10-0.html)
- MariaDB LTS uses Community security maintenance, including the two additional years of source security fixes where the Foundation offers them. The enterprise and extended columns describe separate tiers. Rollovers use the successor's GA date. The 12.2.2 vendor notes list 2026-02-12, a day earlier than the example in the source catalog. [Foundation maintenance policy](https://mariadb.org/about/#maintenance-policy) · [MariaDB release model](https://mariadb.com/docs/release-notes/community-server/about/release-model) · [12.1.2](https://mariadb.com/docs/release-notes/community-server/old-releases/12.1/12.1.2) · [12.2.2](https://mariadb.com/docs/release-notes/community-server/old-releases/12.2/12.2.2) · [12.3.2](https://mariadb.com/docs/release-notes/community-server/12.3/12.3.2)

The scanner supplies UTC at the end of the greeting read. Date-only vendor boundaries take effect at the start of that UTC day. This calendar covers 2023-01-01 through 2026-12-31 and requires a refresh for later dates. The date window detects gross clock error. The scanner clock must be synchronized for day-boundary decisions.

## Runtime and verification

Use the typed greeting companion and the Scribe release parser pin `v1.140.1-0.20261211154440-3f7096026a88`. The original packet selector retains its contract. Engines without the typed greeting selector or release helper yield an inconclusive assessment. [app-scanner #45](https://github.com/SiriusScan/app-scanner/pull/45) · [app-scanner #37](https://github.com/SiriusScan/app-scanner/pull/37) · [Scribe #29](https://github.com/SiriusScan/scribe/pull/29)

From the companion app-scanner checkout, use the registered scripts checkout for the end-to-end tests.

```sh
MYSQL_GREETING_SCRIPTS=/absolute/path/to/sirius-scripts \
  go test ./internal/scribe ./internal/scan -run 'MySQL'
```

For live coverage, also set `MYSQL_GREETING_LIVE_MARIADB_PORT` to the port of a local MariaDB 10.6 daemon listening on loopback. The test forwards the daemon's live greeting and verifies that the scanner closes without sending any bytes. The source admission test inspects the serialized sourced-host request submitted by the real scanner phase.
