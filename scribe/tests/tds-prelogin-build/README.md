# Microsoft SQL Server Upstream Lifecycle (`tds-prelogin-build`)

Catalog row 164 (`SCRIBE-TDS-PRELOGIN-BUILD-MICROSOFT-SQL-SERVER-EOL`).

## Selection and wire bounds

Select `scribe:tds-prelogin-build` explicitly (`enabled_by_default: false`). The module runs only on open TCP endpoints with a SQL Server/TDS service label (`ms-sql-s`, `mssql`, `tds`, `sqlserver`, `ms-sql`) or an empty/unknown service label on port `1433`.

Each invocation calls the shared bounded Go `tds.prelogin` capability (`github.com/SiriusScan/scribe/capability/tdscap`), which:

1. Connects once to the selected TCP endpoint (or completes TLS first when `target.tls` is true for TDS 8.0).
2. Sends one canonical 47-byte MS-TDS Section 2.2.6.5 / 4.1 `PRELOGIN` request (`VERSION`, `ENCRYPTION=ENCRYPT_OFF`, empty `INSTOPT`, zero `THREADID`, `MARS=0`, `TERMINATOR`).
3. Reads and strictly validates one bounded Table Response (`0x04`, up to 4 packets / 4,096 bytes) and records the scanner's UTC observation timestamp (`observed_at`).
4. Closes the connection immediately without sending TLS-over-TDS, `LOGIN7`, credentials, or discovery traffic.

Target inventory fields (`product`, `version`, `cpe`, `banner`) and caller-supplied script arguments are never used as evidence.

## Exact build catalog, publication dates, and ESU window semantics

TDS PRELOGIN exposes only the 3-part `major.minor.build` (`UL_VERSION`) plus `US_SUBBUILD` (not the 4th revision segment). Rather than matching numeric ranges, the module matches only an **exact published `major.minor.build` set** (687 corroborated entries across SQL Server 2005–2025) paired with each build's earliest official publication date (`build_published_on`) at 3-part PRELOGIN granularity.

- **Catalog gaps & unknown builds:** Any unlisted build number — including numbers that fall numerically between published builds (for example, `13.0.6301` between `13.0.6300` and `13.0.6419`, `13.0.7001`, `12.0.6025`, `11.0.7002`) — returns `inconclusive` (`build_outside_published_catalog`) with zero findings. Builds without corroborated publication dates in Microsoft's tables (such as SQL Server 2000 `8.0.*` and blank-date `9.0.1399`) are excluded and return `build_outside_published_catalog`.
- **Ambiguous tracks:** Builds whose servicing track conflicts or is unlabeled across Microsoft's tables (`13.0.4202`, `10.50.2550`, `9.0.3077`) are excluded and return `inconclusive` (`ambiguous_track_in_catalog`).
- **Build-before-publication control:** If the scanner's UTC date precedes `build_published_on` for the observed build (for example, `13.0.6500` observed before `2026-07-14`), the module returns `inconclusive` (`observation_precedes_build_publication`).
- **Mainstream vs. Extended Support:** Releases in Mainstream Support (SQL Server 2022/2025) or in Extended Support after Mainstream Support has ended (SQL Server 2017 through `2027-10-12`, SQL Server 2019 through `2030-01-08`, and SQL Server 2016 SP3 on dates before `2026-07-15T07:00:00Z`) return `not_matched` (`mainstream_support_active` / `extended_support_active`) with zero findings.
- **Extended Support vs. Paid Extended Security Updates (ESU):** Tracks past Fixed Lifecycle Extended Support (`13.0-sp3` and `13.0-sp3-acp` after `2026-07-14`; `12.0-sp3` after `2024-07-09`; `11.0-sp4` after `2022-07-12`; `10.50-sp3` and `10.0-sp4` after `2019-07-09`) emit one informational finding (`id = "microsoft-sql-server-eol"`, mapped VID `SCRIBE-TDS-PRELOGIN-BUILD-MICROSOFT-SQL-SERVER-EOL`) under the `scribe` source. `paid_esu_program_active` enforces **both** the ESU program start cutoff (`esu_start_cutoff`) and end cutoff (`esu_end_cutoff`), so it is `false` before ESU begins (during ordinary Mainstream/Extended Support), `true` only during the active ESU window, and `false` once ESU ends. `paid_esu_entitlement_verified` is always `false` because ESU enrollment and edition eligibility cannot be verified pre-auth. Superseded Service Packs record `support_tier = "microsoft_fixed_lifecycle_service_pack"` and `paid_esu_available = false`.
- **Unknown edition & conservative architecture bounds:** TDS PRELOGIN does not disclose SQL Server edition (Enterprise, Standard, Express, Developer, Web, Embedded) or CPU architecture. Every record sets `edition = "unknown"` and `deployment_support_verified = false`. For SQL Server 2008 SP3 and 2008 R2 SP2, the conservative IA64 upper bound (`2019-07-09`) is used.
- **Azure/managed services and proxies:** Known managed cloud hostnames (`.database.windows.net`, `.sql.azuresynapse.net`, `.rds.amazonaws.com`, etc.) return `inconclusive` (`managed_cloud_endpoint_excluded`) with zero dials. Documented version collisions return `inconclusive`: `12.0.2000` (`azure_sql_managed_version_collision` — shared by SQL Server 2014 RTM and versionless Azure SQL Database / Managed Instance) and `15.0.2000` (`azure_sql_edge_or_proxy_version_collision` — shared by SQL Server 2019 RTM, retired Azure SQL Edge, and Babelfish's default TDS version). Responses containing `FEDAUTHREQUIRED` or `NONCEOPT` (`federated_auth_managed_service_indicator`), non-zero `US_SUBBUILD`, unrecognized PRELOGIN options, non-zero `INSTOPT`, direct pre-PRELOGIN TLS (TDS 8.0) on pre-2022 builds, or clocks outside `2023-01-01`..`2037-12-31` return `inconclusive` with exact reasons and zero findings.
- **Calendar horizon:** The support dates were reviewed on 2026-12-24. A track past its end date stays `matched` at any later clock. A track still in support is `not_matched` through 2027-06-30 and `inconclusive` (`support_calendar_outdated`) after that, with zero findings.

## Official sources (lifecycle pages reviewed 2026-12-24, build tables 2026-12-11)

- [MS-TDS Section 2.2.6.5 PRELOGIN](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/60f56408-0188-4cd5-8b90-25c6f2423868) and [Appendix A](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/135d0ebe-5c4c-4a94-99bf-1811eccb9f4a)
- [KB321185 — Latest updates and version history for SQL Server](https://learn.microsoft.com/en-us/troubleshoot/sql/releases/download-and-install-latest-updates)
- Version-specific Microsoft build tables:
  - [KB5005684 — SQL Server 2025 build versions](https://support.microsoft.com/en-us/servicing/sql/sql-server-2025/kb5005684-build-versions)
  - [KB5023451 — SQL Server 2022 build versions](https://support.microsoft.com/en-us/servicing/sql/sql-server-2022/kb5023451-build-versions)
  - [KB4518398 — SQL Server 2019 build versions](https://support.microsoft.com/en-us/servicing/sql/sql-server-2019/kb4518398-build-versions)
  - [KB4047329 — SQL Server 2017 build versions](https://support.microsoft.com/en-us/servicing/sql/sql-server-2017/kb4047329-build-versions)
  - [KB3177312 — SQL Server 2016 build versions](https://support.microsoft.com/en-us/servicing/sql/sql-server-2016/kb3177312-build-versions)
  - [KB2936603 — SQL Server 2014 build versions](https://support.microsoft.com/en-us/servicing/sql/sql-server-2014/kb2936603-build-versions)
- Microsoft Fixed Lifecycle product pages (`sql-server-2025`, `sql-server-2022`, `sql-server-2019`, `sql-server-2017`, `sql-server-2016`, `sql-server-2014`, `microsoft-sql-server-2012`, `microsoft-sql-server-2008-r2`, `microsoft-sql-server-2008`, `microsoft-sql-server-2005`)
- [SQL Server Extended Security Updates FAQ](https://learn.microsoft.com/en-us/lifecycle/faq/sql-server-extended-security-updates)

## Runtime pin and verification

Requires the shared `tdscap` capability (`github.com/SiriusScan/scribe` at `v1.140.1-0.20261211163044-2cd173977620`) and the thin `app-scanner` capability registration.

```sh
python3 scribe/tests/tds-prelogin-build/test_tds_prelogin_build.py --scribe-cli /path/to/scribe-cli
python3 scribe/tests/tds-prelogin-build/verify_scanner.py /path/to/app-scanner
```
