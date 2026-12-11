# `openssl-banner-release` Scribe Module & Slice B3-9b Accounting

## Overview

`scribe/openssl-banner-release.lua` implements strictly defensive, passive HTTP `Server` banner auditing for **Rank 172 (`CVE-2014-0160`, OpenSSL Heartbleed)** within Batch 3 slice `b3-9b-openssl-components` (19 catalog rows total: **1 implemented**, **18 `evidence-limited`**).

### Behavioral Contract
- **Capabilities**: `["http.get"]` only (zero active probes, zero exploit payloads, zero TLS handshake fingerprinting).
- **Policy Arguments**:
  - `endpoint_ip` (`host`, required)
  - `endpoint_port` (`integer`, 1..65535, required)
  - `path` (`path`, optional, defaults to `"/"`)
- **Pre-Dial Guards**:
  - Validates `target`, integer port, allowlisted `args`, and `path` in both `rule` and `action`.
  - Never reads `target.product`, `target.version`, `target.service`, or `target.cpe`.
  - Guards `pcall(require, "release")` prior to any network dial so checkouts without the `release` stdlib (`app-scanner/main`) fail closed with `verdict = "unknown"`, `0` dials, `0` findings, and `0` errors.
- **Banner Parsing & Version Evaluation**:
  - Sends a single `http.get(req_path)` and inspects HTTP `Server` header(s) only when an explicit whitespace-delimited `OpenSSL/<ver>` token appears (e.g. `Apache/2.4.7 (Unix) OpenSSL/1.0.1f`).
  - Rejects all distributor, OS-packaged, and FIPS banners (`Ubuntu`, `Debian`, `+deb`, `~deb`, `CentOS`, `Red Hat`, `RHEL`, `el6`, `el7`, `Fedora`, `Alpine`, `FreeBSD`, `amzn`, `SUSE`, `-fips`, etc.) with `data.backport_risk = true`, `verdict = "unknown"`, and `0` findings.
  - Rejects prerelease versions (including `1.0.2-beta1`) with `verdict = "unknown"` and `0` findings.
  - Maps upstream OpenSSL releases cleanly into 4-component numeric form (`1.0.1` -> `1.0.1.0`, `1.0.1a` -> `1.0.1.1`, ..., `1.0.1f` -> `1.0.1.6`, `1.0.1g` -> `1.0.1.7`, `1.1.1k` -> `1.1.1.11`, `3.0.13` -> `3.0.13.0`) and evaluates `1.0.1.0..1.0.1.6` via `release.match_rules` (`scheme = "numeric"`, `has_unverified_prerequisites = true`).
  - Emits `verdict = "unknown"` with an informational review finding (`id = "review-cve-2014-0160"`, `severity = "info"` -> mapped to zero-risk `SIRIUS-REVIEW-CVE-2014-0160`) because heartbeat build flags (`-DOPENSSL_NO_HEARTBEATS`) and runtime TLS exposure cannot be proven from an HTTP banner alone.
  - Emits `verdict = "not_vulnerable"` with `0` findings for patched/unaffected upstream releases (`1.0.1g`, `1.1.1k`, `3.0.13`, `1.0.0l`, `1.0.2`, `0.9.8za`, etc.).

## Verification

Run both verification commands against the respective `app-scanner` checkouts:

```bash
python3 scribe/tests/openssl-banner-release/verify_profile.py /private/tmp/app-scanner-pr36
python3 scribe/tests/openssl-banner-release/verify_profile.py --fail-closed /private/tmp/app-scanner-main
```

## Slice B3-9b Accounting (19 Rows)

| Rank | Condition ID | Family | Status | Module / Technical Rationale |
| ---: | --- | --- | --- | --- |
| 172 | `CVE-2014-0160` | OpenSSL | `implemented` | `openssl-banner-release` — explicit HTTP `Server` `OpenSSL/<ver>` passive banner review (`1.0.1`..`1.0.1f` -> `SIRIUS-REVIEW-CVE-2014-0160`), excluding OS backports and prereleases. |
| 173 | `CVE-2017-5638` | Apache Struts | `evidence-limited` | Internal JVM framework; does not publish Struts version (`2.3.x < 2.3.32` / `2.5.x < 2.5.10.1`) or Jakarta multipart parser metadata in unauthenticated HTTP responses. |
| 174 | `CVE-2018-11776` | Apache Struts | `evidence-limited` | Does not emit Struts version (`2.3..2.3.34` / `2.5..2.5.16`) or `alwaysSelectFullNamespace` / namespace-less action config in passive HTTP responses. |
| 175 | `CVE-2023-50164` | Apache Struts | `evidence-limited` | Does not emit Struts core release (`2.0.0..2.5.32` / `6.0.0..6.3.0.1`) or vulnerable case-sensitive file-upload parameter configuration in unauthenticated HTTP banners. |
| 176 | `CVE-2024-53677` | Apache Struts | `evidence-limited` | Does not advertise Struts version (`2.0.0..<6.4.0`) or legacy `FileUploadInterceptor` usage in passive HTTP responses. |
| 177 | `CVE-2021-44228` | Apache Log4j Core | `evidence-limited` | `log4j-core` is an internal Java logging JAR that never publishes its version in HTTP banners; Java container banners or `log4j-api` presence cannot prove `log4j-core` version or `JndiLookup` state. |
| 178 | `CVE-2022-22965` | Spring Framework | `evidence-limited` | Spring Framework does not emit its exact release (`5.3.x < 5.3.18`, `5.2.x < 5.2.20`, EOL) in HTTP banners; Actuator exposes app build metadata rather than framework JAR versions, and JDK 9+ / Tomcat WAR / `DataBinder` prerequisites are unobservable. |
| 179 | `CVE-2022-22963` | Spring Cloud Function | `evidence-limited` | `spring-cloud-function-context` does not emit its release (`3.1.6`, `3.2.2`, EOL) or active routing-expression header handling in passive HTTP responses. |
| 192 | `CVE-2025-29927` | Next.js | `evidence-limited` | Standard Next.js HTTP headers/assets do not publish an authoritative exact package version (`11.1.4..<12.3.5`, `13.0.0..<13.5.9`, `14.0.0..<14.2.25`, `15.0.0..<15.2.3`) or distinguish self-hosted authorization middleware from exempt hosting platforms and reverse-proxy header stripping. |
| 193 | `CVE-2025-55182` | React Server Components | `evidence-limited` | Unauthenticated HTTP responses and browser React bundles do not expose exact server-side `react-server-dom-webpack`/`-parcel`/`-turbopack` versions (`19.0.0`, `19.1.0`, `19.1.1`, `19.2.0`) or Next.js App Router Flight patch state. |
| 194 | `CVE-2023-44487` | HTTP/2 implementation | `evidence-limited` | Cross-vendor fixed-build matrix across many HTTP/2 stacks; Scribe `http.get` cannot observe HTTP/2 `RST_STREAM` rate-limiting behavior or vendor mitigations, and `h2` negotiation alone is insufficient. |
| 195 | `CVE-2019-19781` | Citrix NetScaler | `evidence-limited` | Citrix ADC / Gateway does not publish its exact running firmware build revision before login; portal branding cannot distinguish patched builds or responder-policy mitigations without active path-traversal probing or authenticated inspection. |
| 196 | `CVE-2023-4966` | Citrix NetScaler | `evidence-limited` | NetScaler ADC / Gateway does not emit exact pre-auth firmware builds (`14.1 < 8.50`, `13.1 < 49.15`, `13.0 < 92.19`, FIPS) or confirm Gateway/AAA virtual server applicability passively. |
| 197 | `CVE-2018-13379` | Fortinet FortiOS | `evidence-limited` | FortiOS / FortiProxy SSL VPN portals do not publish exact firmware versions (`6.0.0..6.0.4`, `5.6.3..5.6.7`, `5.4.6..5.4.12`) before login; branding/assets cannot confirm patch state defensively. |
| 198 | `CVE-2023-27997` | Fortinet FortiOS | `evidence-limited` | FortiOS SSL VPN endpoints (including FortiOS-6K7K and multi-branch builds) do not expose an authoritative pre-auth firmware build revision in HTTP banners; requires authenticated CLI/API inventory. |
| 199 | `CVE-2024-21762` | Fortinet FortiOS | `evidence-limited` | FortiOS does not publish its exact running firmware revision (`7.4.0..7.4.2`, `7.2.0..7.2.6`, `7.0.0..7.0.13`, `6.4.0..6.4.14`, `6.2.0..6.2.15`) or mitigation status before authentication on SSL VPN interfaces. |
| 200 | `CVE-2024-3400` | PAN-OS | `evidence-limited` | PAN-OS GlobalProtect gateways/portals do not expose exact running release + hotfix (`10.2.0..<10.2.9-h1`, `11.0.0..<11.0.4-h1`, `11.1.0..<11.1.2-h3`), telemetry status, or Threat Prevention mitigation state pre-auth. |
| 201 | `CVE-2022-1388` | F5 BIG-IP | `evidence-limited` | F5 BIG-IP iControl REST / TMUI interfaces do not reliably publish exact pre-auth version and point/hotfix build (`16.1.x < 16.1.2.2`, `15.1.x < 15.1.5.1`, `14.1.x < 14.1.4.6`, `13.1.x < 13.1.5`, `12.1.x <= 12.1.6`), and persistence cookies expose neither version nor management-plane exposure. |
| 205 | `CVE-2021-3129` | Laravel Ignition | `evidence-limited` | `facade/ignition` does not emit its Composer package version (`< 2.5.2`) in standard unauthenticated HTTP headers; Laravel cookies/branding cannot prove Ignition version or enabled `APP_DEBUG=true` solution endpoint exposure passively. |
