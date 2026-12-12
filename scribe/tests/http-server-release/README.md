# `http-server-release` — Apache HTTP Server & NGINX Open Source Product-Family Module

Read-only native Scribe module (`scribe/http-server-release.lua`) that performs **one ordinary bounded HTTP `HEAD` (or `GET` via explicit policy)** to the single selected service on every assessment, derives live product and release identity exclusively from that response's `Server` header, and evaluates independently sourced vendor release rules locally via Scribe's shared pure Go `release` library.

## Runtime Dependency & Reproducible Pin

- **Required Scribe runtime library:** built-in pure Go `release` library (`release.match_rules` with `apache-httpd` and `nginx-oss` schemes + pure UTC lifecycle date-boundary comparison, `SiriusScan/scribe` PR #29, commit `8a106978bbf3`).
- **Trusted receipt clock:** HTTP capabilities expose scanner-local UTC RFC3339Nano `observed_at` (never remote HTTP `Date` headers); missing/invalid clocks fail closed to `unknown` (`missing_clock` / `invalid_clock`) with zero findings.
- **No duplicate Lua matcher:** If executed on an older Scribe runtime without `release`, the module still performs its single live HTTP acquisition and fails closed to `verdict = "unknown"`, `outcome = "unavailable"`, `reason.code = "release_matcher_unavailable"` with **zero findings**.
- **Reproducible pin path:** `SiriusScan/app-scanner` PR #36 pins `github.com/SiriusScan/scribe v1.140.1-0.20261211163649-8a106978bbf3` in `go.mod` / `go.sum`.

## Evidence & Community Mapping Semantics

- **Live acquisition on every run:** `limits.max_requests = 1`. Never reads `target.product`, `target.version`, asset inventory, saved scan data, or caller-supplied version arguments as evidence (unknown/fact-injection args are rejected by `validate_args`).
- **Distinct Needs-review records for Apache affected-release signals (never canonical CVEs):** A bare upstream `Server` header cannot prove optional configuration, distro provenance, or unbackported binaries. Each matched affected-release advisory emits a zero-risk review finding (`id = "review-cve-..."`, `severity = "info"`, `metadata.review = true`, `metadata.evidence_class = "affected_release"`, `metadata.related_cve = "CVE-..."`, `prerequisites_verified = false`, `exploitation_verified = false`, `impact_verified = false`). Community `app-scanner` (PR #36) maps each to a distinct **`SIRIUS-REVIEW-CVE-*`** record (`CVEID = ""`, `RiskScore = 0`, `CVSSScore = 0`, `Severity = "informational"`, `Confidence = 0.3`, `Tags = ["scribe", "patch-review"]`) preserving exact deterministic order and endpoint context (`port`, `protocol`, `service`, `service_info`). Canonical `CVE-*` rows are never created and NVD/CVE enrichment is never triggered.
- **Accurately named upstream lifecycle facts:**
  - Apache HTTP Server EOL branches (`2.2.x`, `2.0.x`, `1.3.x`) emit `id = "apache-http-server-eol"` → **`SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL`** (`CVEID = ""`, `RiskScore = 0`, `review = false`).
  - NGINX Open Source EOL branches (catalog rank 160 ONLY; zero NGINX CVEs) emit `id = "nginx-eol"` → **`SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL`** (`CVEID = ""`, `RiskScore = 0`, `review = false`). Positive NGINX EOL findings report the declared release, branch, precise upstream tier (`historical_stable_eol` or `historical_mainline_eol`), `end_of_support_date`, `release_published_date`, and `evaluated_at`, while leaving `deployment_source`, `edition`, `build`, `patch_state`, `vendor_entitlement`, and `deployment_support_state` explicitly `"unknown"`.
- **Fail-closed on ambiguity, commercial editions, forks, backports, and clock boundaries:**
  - Missing `Server` header, redacted `Server: Apache` / `Server: nginx`, truncated versions (`Apache/2.4`, `nginx/1.28`), prereleases (`-rc1`), odd Apache development branches (`2.3.x`), conflicting multi-server or dual `Server` headers, downstream distro/build qualifiers (`(Ubuntu)`, `(Debian)`, `+deb12u1`, custom build comments), commercial NGINX Plus markers (`nginx-plus/...`, `(nginx-plus-r34)`), NGINX forks (`openresty`, `tengine`, `angie`, `freenginx`), unpublished patch numbers (`nginx/1.28.99`), pre-1.0/unverified branches (`nginx/0.8.55`, `nginx/1.32.0`), missing/invalid receipt clocks, clock earlier than release publication date, and exact `date == end_of_support_date` boundary days all yield `unknown` or `not_matched` with **zero findings**.
- **Branch-scoped numeric comparison:** Never uses lexical ordering; active NGINX mainline (`1.31.x`) and active stable (`1.30.x`) never infer EOL from the release of a newer patch alone.

## Covered NGINX Open Source Condition ID (Rank 160 — Lifecycle Only)

Reconciled directly against first-party `https://nginx.org/en/download.html`, `https://nginx.org/en/CHANGES`, and `https://nginx.org/en/CHANGES-1.*` (verified 2026-12-11), plus `https://web.archive.org/web/20240404205903/https://www.nginx.com/blog/nginx-1-18-1-19-released/#NGINX-Versioning-Explained`:

| Emitted Community VID | Lua Finding ID | Evidence Class | Active Supported Branches (Not EOL) | Historical Upstream EOL Branches (Strict `utc_date > eol_date`) | Notes |
| --- | --- | --- | --- | --- | --- |
| `SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL` | `nginx-eol` | `lifecycle` | `1.31.x` (`active_mainline`, `1.31.0`..`1.31.11`), `1.30.x` (`active_stable`, `1.30.0`..`1.30.9`) | `1.29` (`2026-05-13`, `historical_mainline_eol`), `1.28` (`2026-04-14`, `historical_stable_eol`), `1.27` (`2025-06-24`), `1.26` (`2025-04-23`), `1.25` (`2024-05-29`), `1.24` (`2024-04-23`), `1.23` (`2023-05-23`), `1.22` (`2023-04-11`), `1.21` (`2022-06-21`), `1.20` (`2022-05-24`), `1.19` (`2021-05-25`), `1.18` (`2021-04-20`), `1.17` (`2020-05-26`), `1.16` (`2020-04-21`), `1.15` (`2019-05-21`), `1.14` (`2019-04-23`), `1.13` (`2018-06-05`), `1.12` (`2018-04-17`), `1.11` (`2017-04-25`), `1.10` (`2017-04-12`), `1.9` (`2016-05-24`), `1.8` (`2016-04-26`), `1.7` (`2015-04-28`), `1.6` (`2015-04-21`), `1.5` (`2014-04-24`), `1.4` (`2014-04-24`), `1.3` (`2013-05-07`), `1.2` (`2013-05-13`), `1.1` (`2012-05-15`), `1.0` (`2012-04-23`) | Upstream lifecycle fact only (`risk = 0`); deployment source, edition, build, patch state, and vendor entitlement remain `"unknown"`. Zero NGINX CVEs are evaluated. |

The upstream calendar was checked through December 11, 2026 UTC. From December 12 onward, a published 1.30 or 1.31 release yields `support_calendar_outdated` and zero findings until the calendar is refreshed. Historical branches with a dated cutoff can still produce an upstream lifecycle finding after that date.

## Covered Apache HTTP Server Condition IDs (82/82 Accounted)

Reconciled against `https://httpd.apache.org/security/vulnerabilities_24.html`, `https://httpd.apache.org/dev/release.html`, and `https://endoflife.date/apache-http-server`.

### Distinct Emitted Record IDs (9 Apache IDs: 1 Lifecycle + 8 Affected-Release Review Signals)

| Emitted Community VID | Lua Finding ID | Related CVE | Evidence Class | Vendor-Verified Range | Fixed In | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL` | `apache-http-server-eol` | `""` | `lifecycle` | `2.2.x` (2017-07-11), `2.0.x` (2013-07-10), `1.3.x` (2010-02-03) | `2.4.x` | Upstream lifecycle fact only; downstream support unverified (`risk = 0`). |
| `SIRIUS-REVIEW-CVE-2021-41773` | `review-cve-2021-41773` | `CVE-2021-41773` (KEV) | `affected_release` | `== 2.4.49` | `2.4.50` | Needs review (`risk = 0`, `review = true`); Alias/directory/CGI config unverified. |
| `SIRIUS-REVIEW-CVE-2021-42013` | `review-cve-2021-42013` | `CVE-2021-42013` (KEV) | `affected_release` | `2.4.49` \| `2.4.50` | `2.4.51` | Needs review (`risk = 0`, `review = true`); Alias/directory/CGI config unverified. |
| `SIRIUS-REVIEW-CVE-2022-22720` | `review-cve-2022-22720` | `CVE-2022-22720` | `affected_release` | `>= 2.4.0` and `< 2.4.53` | `2.4.53` | Needs review (`risk = 0`, `review = true`); binary provenance/exploitation unverified. |
| `SIRIUS-REVIEW-CVE-2023-38709` | `review-cve-2023-38709` | `CVE-2023-38709` | `affected_release` | `>= 2.4.0` and `< 2.4.59` | `2.4.59` | Needs review (`risk = 0`, `review = true`); backend Content-Type control unverified. |
| `SIRIUS-REVIEW-CVE-2024-38476` | `review-cve-2024-38476` | `CVE-2024-38476` | `affected_release` | `>= 2.4.0` and `< 2.4.60` | `2.4.60` | Needs review (`risk = 0`, `review = true`); backend header output unverified. |
| `SIRIUS-REVIEW-CVE-2024-40725` | `review-cve-2024-40725` | `CVE-2024-40725` | `affected_release` | `2.4.60` \| `2.4.61` | `2.4.62` | Needs review (`risk = 0`, `review = true`); legacy `AddType` config unverified. |
| `SIRIUS-REVIEW-CVE-2024-42516` | `review-cve-2024-42516` | `CVE-2024-42516` | `affected_release` | `>= 2.4.0` and `< 2.4.64` | `2.4.64` | Needs review (`risk = 0`, `review = true`); backend Content-Type control unverified. |
| `SIRIUS-REVIEW-CVE-2026-59685` | `review-cve-2026-59685` | `CVE-2026-59685` | `affected_release` | `>= 2.4.0` and `< 2.4.69` (`Win32`/`Win64`) | `2.4.69` | Needs review (`risk = 0`, `review = true`); requires live Windows OS token (`Win32`/`Win64`). |

### Tracked Prerequisite-Gated Apache Rules (12 IDs — Always `unknown`, Zero Emitted Findings)

Evaluated locally in the same matcher batch to record `prerequisite_gated_in_range` truthfully while emitting zero findings:

`CVE-2023-25690`, `CVE-2024-38472`, `CVE-2024-38475` (KEV), `CVE-2024-38477`, `CVE-2024-40898`, `CVE-2025-23048`, `CVE-2025-53020`, `CVE-2026-119618`, `CVE-2026-42356` (vendor range `2.4.60..2.4.68`), `CVE-2026-47360` (vendor range `2.4.0..2.4.68`), `CVE-2026-56449` (vendor range `2.4.68` only), `CVE-2026-57941` (vendor range `2.4.17..2.4.68`).

### Uncovered Catalog Rows

- **Apache HTTP Server (61 IDs from `conditions.csv`):** Excluded because each requires optional Apache modules, platform-specific components, or non-default directives that cannot be established from one ordinary read-only HTTP request (`mod_proxy_ajp`, `mod_auth_digest`/`mod_authn_socache`, `mod_proxy_*`, `mod_http2`, `mod_dav*`, `mod_lua`/`mod_sed`, `mod_ssl`/`mod_md`, `mod_rewrite`/`mod_headers`/`mod_mime`/`mod_xml2enc`, `mod_session`/`mod_ldap`/`mod_heartmonitor`/`mod_charset_lite`/`mod_vhost_alias`/`mod_userdir`/`mod_macro`/`mod_isapi`, and non-default core directives).
- **NGINX Open Source CVEs (default scope):** Not evaluated unless the profile opts in with `affected_release_review = "all"` (see below); the default scope emits only rank 160 (`SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL`) for NGINX.

## Opt-in NGINX Open Source & lighttpd Affected-Release Review (25 IDs)

Folded from the former standalone `nginx-lighttpd-release` module (sirius-scripts PR #54) so one module per product family reads the endpoint once and the catalog-bound lifecycle VIDs above stay owned by `http-server-release`.

- **Selection:** `policy_args.affected_release_review` (`enum`: `"apache"` default, `"all"`). The default keeps every finding, request, and `policy_args` behaviour described above byte-for-byte unchanged (verified by differential runs of the pre-fold and folded modules). `"all"` additionally evaluates the NGINX Open Source and lighttpd review rules.
- **Same observation, no extra request:** the review reads the `Server` header from the single bounded `HEAD`/`GET` the module already sends (`limits.max_requests = 1`); with `method = "GET"` it reuses the `GET`.
- **Fail closed before any dial:** when `affected_release_review = "all"` and the runtime lacks the pure Go `release` library, the module returns `verdict = "unknown"`, `outcome = "unavailable"`, `reason.code = "release_matcher_unavailable"` with `io.requests_attempted = 0` and zero findings.
- **Strict upstream parsing (unchanged from the source module):** only exact `nginx/<major>.<minor>.<patch>` or `lighttpd/<major>.<minor>.<patch>` banners are evaluated. Bare banners, two-component releases, prereleases, leading zeros, any trailing comment or token, distro/backport markers (`(Ubuntu)`, `(Debian)`, `(Red Hat)`, `+deb`, `.el8`, ...), non-OSS NGINX (`openresty`, `nginx-plus`, `tengine`, `angie`, `cloudflare`), and conflicting multiple `Server` headers emit zero review findings.
- **Emitted records:** each in-range rule (matched, or in range with `prerequisites_unverified`) emits `id = "review-cve-..."`, `severity = "info"`, `metadata.evidence_class = "affected_release"`, `metadata.review = true`, `metadata.related_cve`, `metadata.advisory_id`, `metadata.product`, `metadata.observed_release`, `metadata.match_outcome`, `metadata.match_reason`, `prerequisites_verified = false`, `exploitation_verified = false`, `impact_verified = false`, `backport_risk = false`. Community (`app-scanner` PR #36) maps each to `SIRIUS-REVIEW-CVE-*` (`RiskScore = 0`, `Confidence = 0.3`, tags `scribe`, `patch-review`). These VIDs are module-independent, so they are identical to what `nginx-lighttpd-release` emitted. `assessment.observations.affected_release_review` records the scope, reason, product, release, evaluated rule count, and matched count. Lifecycle findings from the same response (for example `nginx-eol` on `nginx/1.25.3`) are kept and listed first.

| Product (scheme) | Emitted Community VIDs (`SIRIUS-REVIEW-` + CVE) |
| --- | --- |
| NGINX Open Source (`nginx-oss`, 21) | `CVE-2026-113425`, `CVE-2026-15176`, `CVE-2026-42055`, `CVE-2026-42530`, `CVE-2026-42533`, `CVE-2026-42945`, `CVE-2026-48142`, `CVE-2026-56434`, `CVE-2026-60005`, `CVE-2025-53859`, `CVE-2026-123007`, `CVE-2026-123633`, `CVE-2026-123634`, `CVE-2026-1642`, `CVE-2026-121810`, `CVE-2026-27651`, `CVE-2026-27654`, `CVE-2026-28753`, `CVE-2024-24989`, `CVE-2024-24990`, `CVE-2021-23017` |
| lighttpd (`numeric`, 4) | `CVE-2018-19052`, `CVE-2015-3200`, `CVE-2014-2323`, `CVE-2013-4508` |

The source module's `product` filter and `endpoint_ip`/`endpoint_port` binding args are not carried over: product selection comes from the live banner, and endpoint selection follows this module's existing dispatch (`dispatch_mode`).

## Verification

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-server-release/http-server-release.spec.lua \
  --output scribe/http-server-release.lua --check-with "$SCRIBE_CLI"

SCRIBE_CLI="$SCRIBE_CLI" SCRIBE_OLD_CLI="$SCRIBE_OLD_CLI" \
  python3 scribe/tests/http-server-release/test_http_server_release.py
```

Community saved-profile verification (race-enabled `go test` overlays). Default mode runs the ported affected-release review suite (`http_server_release_review_profile_test.go`) and the admission/mapping suite (`scanner_admission_test.go`) against an `app-scanner` checkout with PR #36; `--fail-closed` runs against `app-scanner` `main` (no `release` library) and checks zero dials and zero records when the review is selected:

```sh
python3 scribe/tests/http-server-release/verify_profile.py /path/to/app-scanner-with-pr-36
python3 scribe/tests/http-server-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
