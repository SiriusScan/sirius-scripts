# `http-server-release` — Apache HTTP Server Family Slice

Read-only native Scribe module (`scribe/http-server-release.lua`) that performs **one ordinary bounded HTTP `HEAD` (or `GET` via explicit policy)** to the single selected service on every assessment, derives live product and release identity exclusively from that response's `Server` header, and evaluates independently sourced vendor release rules locally via Scribe's pure Go `release` helper (with an identical numeric tuple fallback on older runtimes).

## Evidence & Truthfulness Guarantees

- **Live acquisition on every run:** `limits.max_requests = 1`. Never reads `target.product`, `target.version`, asset inventory, saved scan data, or caller-supplied version arguments as evidence (unknown/fact-injection args are rejected by `validate_args`).
- **Distinguishes affected-release observation from verified impact:** Emits typed findings with `verdict = "unknown"`, `evidence_class = "affected_release"` (or `"lifecycle"`), `exploitation_verified = false`, and `impact_verified = false`. Community scanner maps these with `confidence = 0.5` rather than verified-exploitation confidence (`0.9`).
- **Fail-closed on ambiguity and backports:** Missing `Server` header, redacted `Server: Apache`, truncated `Apache/2` or `Apache/2.4`, prereleases (`-rc1`, `-dev`), odd development branches (`2.3.x`), conflicting multi-server headers, or any downstream distro/vendor qualifier outside the allowlisted upstream OS tokens (`Unix`, `Win32`, `Win64`) — including `(Ubuntu)`, `(Debian)`, `(Red Hat Enterprise Linux)`, `(CentOS)`, `-deb*`, `.el*`, or unrecognized `(...)` qualifiers — return `unknown` with **zero affirmative CVE or EOL findings**.
- **Branch-scoped numeric comparison:** Never uses lexical ordering; `2.4.x` advisories are strictly scoped to branch `2.4` so EOL `2.2.34` never falsely matches `2.4.x` CVEs.

## Covered Apache HTTP Server Condition IDs (Verified Slice)

Reconciled against `https://httpd.apache.org/security/vulnerabilities_24.html`, `https://httpd.apache.org/dev/release.html`, and `https://endoflife.date/apache-http-server`.

### Affirmative-Capable Rules (9 IDs)

| Catalog / Finding ID | Type | Vendor-Verified Range | Fixed In | Notes |
| --- | --- | --- | --- | --- |
| `SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL` (`apache-http-server-eol`) | Lifecycle | `2.2.x` (2017-07-11), `2.0.x` (2013-07-10), `1.3.x` (2010-02-03) | `2.4.x` | Upstream EOL only; downstream extended support yields `unknown`. |
| `CVE-2021-41773` | Core affected release (KEV) | `== 2.4.49` | `2.4.50` | Disclosure/RCE depends on `Alias`/directory/CGI config (not verified). |
| `CVE-2021-42013` | Core affected release (KEV) | `2.4.49` \| `2.4.50` | `2.4.51` | Disclosure/RCE depends on `Alias`/directory/CGI config (not verified). |
| `CVE-2022-22720` | Core affected release | `>= 2.4.0` and `< 2.4.53` | `2.4.53` | Core HTTP request smuggling on body-discard error. |
| `CVE-2023-38709` | Core affected release | `>= 2.4.0` and `< 2.4.59` | `2.4.59` | Core HTTP response splitting (incomplete fix -> `CVE-2024-42516`). |
| `CVE-2024-38476` | Core affected release | `>= 2.4.0` and `< 2.4.60` | `2.4.60` | Core internal redirect handler invocation from backend headers. |
| `CVE-2024-40725` | Core affected release | `2.4.60` \| `2.4.61` | `2.4.62` | Core regression with legacy `AddType` handlers. |
| `CVE-2024-42516` | Core affected release | `>= 2.4.0` and `< 2.4.64` | `2.4.64` | Core HTTP response splitting (complete fix for `CVE-2023-38709`). |
| `CVE-2026-59685` | Core Windows affected release | `>= 2.4.0` and `< 2.4.69` (`Win32`/`Win64`) | `2.4.69` | Requires live Windows OS token (`Win32`/`Win64`); Unix -> `not_matched`, missing OS -> `unknown`. |

### Tracked Prerequisite-Gated Rules (12 IDs — Always `unknown`, Never Affirmative CVE)

Evaluated locally in the same matcher batch to record `prerequisite_gated_in_range` truthfully while emitting zero affirmative CVEs:

`CVE-2023-25690`, `CVE-2024-38472`, `CVE-2024-38475` (KEV), `CVE-2024-38477`, `CVE-2024-40898`, `CVE-2025-23048`, `CVE-2025-53020`, `CVE-2026-119618`, `CVE-2026-42356` (vendor range `2.4.60..2.4.68`), `CVE-2026-47360` (vendor range `2.4.0..2.4.68`), `CVE-2026-56449` (vendor range `2.4.68` only), `CVE-2026-57941` (vendor range `2.4.17..2.4.68`).

### Uncovered Catalog Rows (61 IDs from `conditions.csv`)

Excluded from affirmative emission because each requires optional Apache modules, platform-specific components, or non-default directives that cannot be established from one ordinary read-only HTTP request:

- **`mod_proxy_ajp` (6):** `CVE-2022-26377`, `CVE-2022-36760`, `CVE-2026-28780`, `CVE-2026-33857`, `CVE-2026-34032`, `CVE-2026-34059`
- **`mod_auth_digest` / `mod_authn_socache` (6):** `CVE-2020-35452`, `CVE-2026-33006`, `CVE-2026-33007`, `CVE-2026-48005`, `CVE-2026-73636`, `CVE-2026-73637`
- **`mod_proxy` / `mod_proxy_*` (11):** `CVE-2019-17567`, `CVE-2020-13950`, `CVE-2022-31813`, `CVE-2022-37436`, `CVE-2023-27522`, `CVE-2025-49630`, `CVE-2026-34355`, `CVE-2026-34356`, `CVE-2026-44186`, `CVE-2026-63045`, `CVE-2026-63718`
- **`mod_http2` (3):** `CVE-2023-43622`, `CVE-2026-48913`, `CVE-2026-49975`
- **`mod_dav` / `mod_dav_fs` / `mod_dav_lock` (4):** `CVE-2006-20001`, `CVE-2026-29169`, `CVE-2026-42535`, `CVE-2026-58415`
- **`mod_lua` / `mod_sed` (5):** `CVE-2022-22719`, `CVE-2022-23943`, `CVE-2022-29404`, `CVE-2022-30522`, `CVE-2022-30556`
- **`mod_ssl` / `mod_md` (4):** `CVE-2024-47252`, `CVE-2026-29168`, `CVE-2026-44185`, `CVE-2026-59797`
- **`mod_rewrite` / `mod_headers` / `mod_mime` / `mod_xml2enc` (6):** `CVE-2024-39573`, `CVE-2024-43204`, `CVE-2026-42536`, `CVE-2026-43951`, `CVE-2026-56154`, `CVE-2026-63686`
- **`mod_session` / `mod_ldap` / `mod_heartmonitor` / `mod_charset_lite` / `mod_vhost_alias` / `mod_userdir` / `mod_macro` / `mod_isapi` (9):** `CVE-2021-26690`, `CVE-2021-26691`, `CVE-2022-28330`, `CVE-2023-31122`, `CVE-2026-29167`, `CVE-2026-46729`, `CVE-2026-56153`, `CVE-2026-63292`, `CVE-2026-79768`
- **Non-default directives / Windows / 32-bit / third-party-module core prerequisites (7):** `CVE-2021-30641` (`MergeSlashes OFF`), `CVE-2022-22721` (32-bit + `LimitXMLRequestBody > 350MB`), `CVE-2022-28614` (`mod_lua`/third-party `ap_rwrite`), `CVE-2022-28615` (third-party `ap_strcmp_match`), `CVE-2024-43394` (Windows UNC + `mod_rewrite`/expr), `CVE-2026-33523` (proxy/backend modules), `CVE-2026-44631` (crafted regex config)

## Verification

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-server-release/http-server-release.spec.lua \
  --output scribe/http-server-release.lua --check-with "$SCRIBE_CLI"

SCRIBE_CLI="$SCRIBE_CLI" python3 scribe/tests/http-server-release/test_http_server_release.py
```
