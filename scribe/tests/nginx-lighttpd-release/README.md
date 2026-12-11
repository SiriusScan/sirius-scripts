# NGINX Open Source and lighttpd Release Review (`nginx-lighttpd-release`)

Evaluates an endpoint-scoped `http.head` `Server` header against 21 NGINX Open Source (`scheme = "nginx-oss"`) and 4 lighttpd (`scheme = "numeric"`) advisory rules, emitting zero-risk `SIRIUS-REVIEW-CVE-*` records (`verdict = "unknown"`, `RiskScore = 0`, `Severity = "informational"`, `Confidence = 0.3`, `Tags = ["scribe", "patch-review"]`).

## Scope & Safety Rules

- **Strict upstream parsing**: Requires exact `nginx/<major>.<minor>.<patch>` or `lighttpd/<major>.<minor>.<patch>`.
- **Backport & derivative rejection**: Rejects bare banners (`nginx`, `lighttpd`), 2-component releases (`nginx/1.24`, `lighttpd/1.4`), non-OSS variants (`openresty`, `nginx-plus`, `tengine`, `angie`, `cloudflare`), and distro/backport tokens (`(Ubuntu)`, `(Debian)`, `(Red Hat)`, `+deb`, `el8`, etc.) with `0` findings (`verdict = "unknown"`).
- **Fail-closed**: Returns `verdict = "unknown"` with `0` findings and `0` errors when the `release` helper is unavailable.

## Verification

Run against an `app-scanner` checkout with `release` support (`PR #36`):

```sh
python3 scribe/tests/nginx-lighttpd-release/verify_profile.py /path/to/app-scanner
```

Run the fail-closed check against `app-scanner/main` (without `release`):

```sh
python3 scribe/tests/nginx-lighttpd-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
