# `ats-squid-release` Saved-Profile Verification Fixture

This fixture verifies the opt-in `ats-squid-release` Scribe module against a
Sirius Community `app-scanner` checkout using deterministic loopback HTTP
responders (zero exploit payloads, single bounded `http.get`, strict endpoint
pinning).

## Coverage

- **Apache Traffic Server (`product = "ats"`, 12 Wave 3 CVEs)**:
  - Accepts strict 3-part `Server: ATS/<X.Y.Z>` and
    `Server: ApacheTrafficServer/<X.Y.Z>` banners.
  - Verifies exact range boundaries (`min_exclusive`, `max_exclusive`, exact
    matches, multi-CVE matches) across all 12 ATS advisories.
  - Rejects prereleases (`6.2.1-rc0`), downstream/distro backports
    (`backport_risk = true`, 0 findings), ambiguous multi-hop or competing-proxy
    `Via` chains, conflicting `Via` versions, auth challenges (`401`/`403`/`407`),
    redirects (`3xx`), truncated bodies, and non-3-part versions.
- **Squid (`product = "squid"`, 25 Wave 3 CVEs, PR #30 attestation contract)**:
  - Unattested stock Squid listeners (`attest_proxy_release_header ~= true` or
    missing `proxy_release_header`) perform **0 dials** and return
    `outcome = "evidence_limited"`, `reason = "missing_operator_header_attestation"`.
  - Opt-in operator-attested mode requires an exact single custom `X-*` header
    matching `^Squid/(%d+%.%d+[%.%d]*)$`, ignores stock `Server: squid/...` and
    `Via`, rejects duplicates/backports/prereleases, and records
    `release_provenance = "operator_attested"`.
  - Malformed `proxy_release_header` values (non-`X-`, `.`/`_` characters,
    `> 64` chars) are rejected pre-dial with **0 dials**.
- **Fail-closed on `app-scanner/main`**:
  - Guards `pcall(require, "release")` before dialing, yielding 0 dials,
    0 findings, and 0 errors when the `release` stdlib is unavailable.

## Usage

Against `app-scanner` PR #36 (with `release` stdlib and `SIRIUS-REVIEW-*` mapper):

```bash
python3 scribe/tests/ats-squid-release/verify_profile.py /path/to/app-scanner-pr36
```

Against `app-scanner` `main` (fail-closed check without `release` stdlib):

```bash
python3 scribe/tests/ats-squid-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
