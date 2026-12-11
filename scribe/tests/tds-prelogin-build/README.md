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

## Conservative exclusions and lifecycle distinctions

An affirmative observation emits one informational finding (`id = "microsoft-sql-server-eol"`, mapped to `SCRIBE-TDS-PRELOGIN-BUILD-MICROSOFT-SQL-SERVER-EOL` under the `scribe` source) only when the live PRELOGIN `UL_VERSION` matches an official Microsoft KB321185 servicing track whose Fixed Lifecycle security support has ended after the published Pacific Time cutoff.

- **Mainstream vs. Extended Support:** Releases that have exited Mainstream Support while remaining in Extended Support (for example, SQL Server 2017 through `2027-10-12` and SQL Server 2019 through `2030-01-08`) return `not_matched` (`extended_support_active`) with zero findings.
- **Extended Support vs. Paid Extended Security Updates (ESU):** Tracks past Fixed Lifecycle Extended Support (`13.0-sp3` and `13.0-sp3-acp` after `2026-07-14`; `12.0-sp3` after `2024-07-09`; `11.0-sp4` after `2022-07-12`) emit an upstream lifecycle observation with explicit typed fields separating `mainstream_support_end_date`, `extended_support_end_date`, `end_of_support_date`, `paid_esu_available`, `paid_esu_end_date`, `paid_esu_program_active`, and `paid_esu_entitlement_verified = false`. Superseded Service Packs (`13.0-sp2`, `12.0-sp2`, etc.) record `support_tier = "microsoft_fixed_lifecycle_service_pack"` and `paid_esu_available = false`.
- **Unknown edition:** TDS PRELOGIN does not disclose SQL Server edition (Enterprise, Standard, Express, Developer, Web, Embedded). Every record sets `edition = "unknown"` and `deployment_support_verified = false`. For SQL Server 2008 SP3 and 2008 R2 SP2, the conservative IA64 upper bound (`2019-07-09`) is used so unknown architecture cannot trigger an early match.
- **Azure/managed services and proxies:** Known managed cloud hostnames (`.database.windows.net`, `.sql.azuresynapse.net`, `.rds.amazonaws.com`, etc.) return `inconclusive` (`managed_cloud_endpoint_excluded`) with zero network dials. Documented version collisions return `inconclusive`: `12.0.2000` (`azure_sql_managed_version_collision` — shared by SQL Server 2014 RTM and versionless Azure SQL Database / Managed Instance) and `15.0.2000` (`azure_sql_edge_or_proxy_version_collision` — shared by SQL Server 2019 RTM, retired Azure SQL Edge, and Babelfish's default TDS product version). Responses containing `FEDAUTHREQUIRED` or `NONCEOPT` (`federated_auth_managed_service_indicator`), non-zero `US_SUBBUILD`, unrecognized PRELOGIN options, non-zero `INSTOPT`, direct pre-PRELOGIN TLS (TDS 8.0) on pre-2022 builds, unpublished build numbers, or clocks outside `2023-01-01`..`2026-12-31` return `inconclusive` with exact reasons and zero findings.

## Official sources (reviewed 2026-12-11)

- [MS-TDS Section 2.2.6.5 PRELOGIN](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/60f56408-0188-4cd5-8b90-25c6f2423868) and [Appendix A](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/135d0ebe-5c4c-4a94-99bf-1811eccb9f4a)
- [KB321185 — Latest updates and version history for SQL Server](https://learn.microsoft.com/en-us/troubleshoot/sql/releases/download-and-install-latest-updates)
- Microsoft Fixed Lifecycle product pages (`sql-server-2025`, `sql-server-2022`, `sql-server-2019`, `sql-server-2017`, `sql-server-2016`, `sql-server-2014`, `microsoft-sql-server-2012`, `microsoft-sql-server-2008-r2`, `microsoft-sql-server-2008`, `microsoft-sql-server-2005`)
- [SQL Server Extended Security Updates FAQ](https://learn.microsoft.com/en-us/lifecycle/faq/sql-server-extended-security-updates)

## Runtime pin and verification

Requires the shared `tdscap` capability (`github.com/SiriusScan/scribe` at `v1.140.1-0.20261211163044-2cd173977620`) and the thin `app-scanner` capability registration.

```sh
python3 scribe/tests/tds-prelogin-build/test_tds_prelogin_build.py --scribe-cli /path/to/scribe-cli
python3 scribe/tests/tds-prelogin-build/verify_scanner.py /path/to/app-scanner
```
