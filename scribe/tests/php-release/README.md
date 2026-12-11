# PHP Runtime Release Review (`php-release`)

Evaluates an endpoint-scoped `http.get` response's `X-Powered-By` and `Server` headers against 38 PHP runtime advisory rules (`scheme = "numeric"`), emitting zero-risk `SIRIUS-REVIEW-CVE-*` records (`verdict = "unknown"`, `RiskScore = 0`, `Severity = "informational"`, `Confidence = 0.3`, `Tags = ["scribe", "patch-review"]`).

## Scope & Safety Rules

- **Strict upstream parsing**: Requires exact `PHP/<major>.<minor>.<patch>` in `X-Powered-By` or `Server` tokens.
- **Backport & incomplete rejection**: Rejects major.minor-only declarations (`PHP/8.1`), prerelease tokens (`PHP/8.3.0RC1`), conflicting header versions, and distro/backport tokens (`-1ubuntu2.14`, `+deb12u1`, `remi`, `el8`, `(Ubuntu)`, `(Debian)`) with `0` findings (`verdict = "unknown"`).
- **Prerequisites & platform gating**: Sets `has_unverified_prerequisites = true` for extension/SAPI/stream-wrapper/platform-specific advisories (`prerequisites_unverified`), `has_unverified_prerequisites = false` for general core runtime CVEs (`CVE-2024-11235`, `CVE-2025-14178`, `CVE-2023-0662`), and `require_platform` for Windows (`CVE-2026-17545`) and NetBSD (`CVE-2026-7258`).
- **Fail-closed**: Returns `verdict = "unknown"` with `0` findings and `0` errors when the `release` helper is unavailable.

## Verification

Run against an `app-scanner` checkout with `release` support (`PR #36`):

```sh
python3 scribe/tests/php-release/verify_profile.py /path/to/app-scanner
```

Run the fail-closed check against `app-scanner/main` (without `release`):

```sh
python3 scribe/tests/php-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
