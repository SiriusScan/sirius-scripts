# zimbra-connect-release Verification Harness

Saved-profile loopback integration tests for `scribe/zimbra-connect-release.lua`, covering 20 Wave 4 affected-release review rows:

- **14 Zimbra Collaboration rows** (`product = "zimbra"`): evaluates corroborated Zimbra Collaboration release and patch labels (encoded as 4-part `X.Y.Z.P` or 5-part `X.Y.Z.P.S` for sub-patches such as `8.8.15_P31.1`) against audited catalog advisory ranges. Strictly fails closed with `verdict = "unknown"` (`data.reason = "patch_level_unobserved"`, 0 findings) whenever a patch-dependent branch (`8.6.0`, `8.7.11`, `8.8.9`, `8.8.10`, `8.8.11`, `8.8.15`, `9.0.0`) is exposed without an explicit patch suffix (`_P*` / `Patch *`).
- **6 Adobe Connect rows** (`product = "adobe_connect"`): sends a single bounded `http.get` appending `?action=common-info` to the sanitized `path` (default `/api/xml`), validates `<results>`, `<status code="ok"/>`, Adobe Connect XML attribution (`<common-info>` or `<common>` + `<cookie>` / Connect fields), and evaluates clean 3-part `<version>` strings against all 6 catalog advisories.

## Verification

Run against an `app-scanner` checkout with `release` stdlib and `SIRIUS-REVIEW` mapping (PR #36):

```bash
python3 scribe/tests/zimbra-connect-release/verify_profile.py /path/to/app-scanner-pr36
```

Run fail-closed verification against `app-scanner/main` (without the `release` stdlib — verifies 0 network dials, 0 errors, and 0 findings):

```bash
python3 scribe/tests/zimbra-connect-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
