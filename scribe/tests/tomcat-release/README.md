# `tomcat-release` Profile Verification Harness

This harness verifies [tomcat-release.lua](../../tomcat-release.lua) against a Community `app-scanner` checkout by overlaying `internal/scan/tomcat_release_profile_test.go`.

## Contract Covered

- Pre-dial scoping and admission checks (`endpoint_ip`, `endpoint_port`, optional `path`, optional `platform`).
- Guarded `require("release")`: fails closed cleanly with `verdict = "unknown"`, zero findings, and zero Lua errors on `app-scanner/main`.
- Strict HTTP release parsing from explicit `Apache Tomcat/<major>.<minor>.<patch>` banners/headers; rejects `Apache-Coyote/1.1` only, distro backport markers (`Ubuntu`, `Debian`, `+deb`, `el*`, `Red Hat`, etc.), prerelease/milestone tokens (`-M*`, `-rc*`), conflicting versions, and truncated responses.
- Ignores caller-supplied `target.product`, `target.version`, and `target.cpe`.
- Maps all 73 Wave 3 Apache Tomcat catalog advisories via `release.match_rules` to `SIRIUS-REVIEW-CVE-*` findings (`RiskScore = 0`, `CVEID = ""`, `Severity = "informational"`, `Confidence = 0.3`, `Tags = ["scribe", "patch-review"]`), with `has_unverified_prerequisites = true` and `require_platform = "windows"` gating where applicable, keeping `output.data` compact (`< 4 KiB`).

## Commands

Run against a scanner checkout with `release.match_rules` (`app-scanner#36`):

```sh
python3 scribe/tests/tomcat-release/verify_profile.py /path/to/app-scanner-pr36
```

Run fail-closed verification against `app-scanner/main` (without `require("release")`):

```sh
python3 scribe/tests/tomcat-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
