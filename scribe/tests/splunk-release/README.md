# `splunk-release` Profile Verification Harness

Verifies `scribe/splunk-release.lua` (18 Wave 4 Splunk Enterprise affected-release catalog advisories) end-to-end against a Community `app-scanner` checkout using Go `-overlay`.

## Coverage
- Unauthenticated Splunk Enterprise version extraction from login HTML (`VERSION_LABEL` / `"version"` with Splunk attribution) and `/services/server/info` XML (`<s:key name="version">`).
- Exact and bounded version range checks across all 18 Splunk Enterprise advisories (including `9.0.10` inclusive vs exclusive boundaries, 4-part maintenance patches `7.0.0.1`, and exclusion of Splunk Light ranges on `CVE-2018-7429` / `CVE-2018-7432`).
- Fail-closed rejections: bare Splunk without version, uncorroborated JSON, Universal Forwarder / Splunk Light labels, prereleases, distributor backport tokens, 2-part truncated versions, conflicting version signals, HTTP `401`/`403`/`302`, truncated oversized responses, wrong/decoy port skips, invalid paths, forged policy arguments, and spoofed `PortFact` hints.
- Zero-risk `SIRIUS-REVIEW-CVE-*` mapping assertions and fail-closed verification when the `release` stdlib is unavailable.

## Usage
```bash
python3 scribe/tests/splunk-release/verify_profile.py /path/to/app-scanner-pr36
python3 scribe/tests/splunk-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
