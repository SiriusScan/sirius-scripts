# `http-server-release` — Apache HTTP Server & NGINX Open Source Lifecycle Module

Read-only native Scribe module (`scribe/http-server-release.lua`) that performs **one ordinary bounded HTTP `HEAD` (or `GET` via explicit policy)** to the single selected service on every assessment, derives live product and release identity exclusively from that response's `Server` header, and evaluates first-party upstream end-of-support lifecycle rules locally via Scribe's shared pure Go `release` library.

## Runtime Dependency

- **Required Scribe runtime library:** built-in pure Go `release` library (`release.match_rules` with `apache-httpd` and `nginx-oss` schemes + pure UTC lifecycle date-boundary comparison).
- **Trusted receipt clock:** HTTP capabilities expose scanner-local UTC RFC3339Nano `observed_at` (never remote HTTP `Date` headers); missing/invalid clocks fail closed to `unknown` (`missing_clock` / `invalid_clock`) with zero findings.
- **No duplicate Lua matcher:** If executed on an older Scribe runtime without `release`, the module still performs its single live HTTP acquisition and fails closed to `verdict = "unknown"`, `outcome = "unavailable"`, `reason.code = "release_matcher_unavailable"` with **zero findings**.

## Evidence & Community Mapping Semantics

- **Live acquisition on every run:** `limits.max_requests = 1`. Never reads `target.product`, `target.version`, asset inventory, saved scan data, or caller-supplied version arguments as evidence (unknown/fact-injection args are rejected by `validate_args`).
- **Upstream lifecycle facts:**
  - Apache HTTP Server EOL branches (`2.2.x`, `2.0.x`, `1.3.x`) emit `id = "apache-http-server-eol"` → **`SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL`** (`CVEID = ""`, `RiskScore = 0`).
  - NGINX Open Source EOL branches emit `id = "nginx-eol"` → **`SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL`** (`CVEID = ""`, `RiskScore = 0`). Positive NGINX EOL findings report the declared release, branch, precise upstream tier (`historical_stable_eol` or `historical_mainline_eol`), `end_of_support_date`, `release_published_date`, and `evaluated_at`, while leaving `deployment_source`, `edition`, `build`, `patch_state`, `vendor_entitlement`, and `deployment_support_state` explicitly `"unknown"`.
- **Fail-closed on ambiguity, commercial editions, forks, backports, and clock boundaries:**
  - Missing `Server` header, redacted `Server: Apache` / `Server: nginx`, truncated versions (`Apache/2.4`, `nginx/1.28`), prereleases (`-rc1`), odd Apache development branches (`2.3.x`), conflicting multi-server or dual `Server` headers, downstream distro/build qualifiers (`(Ubuntu)`, `(Debian)`, `+deb12u1`, custom build comments), commercial NGINX Plus markers (`nginx-plus/...`, `(nginx-plus-r34)`), NGINX forks (`openresty`, `tengine`, `angie`, `freenginx`), unpublished patch numbers (`nginx/1.28.99`), pre-1.0/unverified branches (`nginx/0.8.55`, `nginx/1.32.0`), missing/invalid receipt clocks, clock earlier than release publication date, and exact `date == end_of_support_date` boundary days all yield `unknown` or `not_matched` with **zero findings**.
- **Calendar horizon:** the calendars were reviewed on 2026-12-24 (`policy_reviewed_on`). A branch past its end date stays matched however old the calendar is. NGINX 1.30 and 1.31 have no published end date and end when a successor ships, so they are trusted through 2027-04-10 and 2027-04-23, the day before the earliest date on which past stable and mainline successors appeared. Apache 2.4, which has no announced end date, is trusted through 2027-06-30. After those days a release is `inconclusive` with `support_calendar_outdated` and zero findings.

## Verification

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-server-release/http-server-release.spec.lua \
  --output scribe/http-server-release.lua --check-with "$SCRIBE_CLI"

python3 scribe/tests/http-server-release/verify_profile.py /path/to/app-scanner
```
