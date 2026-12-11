# `websphere-release` Saved-Profile Verification

Loopback saved-profile verification suite for `scribe/websphere-release.lua`, covering all 36 audited Wave 3 IBM WebSphere Application Server (Traditional `7.x`/`8.x`/`9.x` and Liberty `17.0.*`..`26.0.*`) affected-release review rows.

## Coverage

- **Patched clean (`not_vulnerable`)**: Traditional `8.5.5.31`, Traditional `9.0.5.29`, Liberty `26.0.0.11`, Traditional `7.0.0.45`, and Liberty `17.0.0.2`.
- **Traditional vs Liberty multi-CVE & boundary precision**: `8.5.5.30`, `8.5.5.24`, `8.5.0.0`, `9.0.5.28`, `9.0.5.24` (HTTP 404 WebContainer), `9.0.5.18` (HTML console footer on custom `/ibm/console`), `9.0.0.0`, `26.0.0.10`, `26.0.0.8` (HTML IBM WebSphere Liberty attribution), `26.0.0.7`, `26.0.0.6`, `23.0.0.9`, and `23.0.0.7`.
- **Cross-edition separation**: Traditional releases never match Liberty-only rules, Liberty releases never match Traditional-only rules, and contradictory edition/version banners fail closed.
- **Fail-closed rejections**: Bare `IBM_HTTP_Server` (with or without version), generic `Open Liberty` without IBM WebSphere Application Server Liberty attribution, truncated 2/3-part versions (`8.5`, `9.0.5`), prereleases (`-beta1`, `-rc1`), downstream/distro suffixes (`(Debian)`, `+dfsg`), conflicting header/HTML versions, HTTP `401`/`403`/`302`, truncated oversized bodies, and non-WebSphere servers.
- **Policy, isolation, and anti-spoofing**: Decoy port skipped on every case, wrong port skipped pre-dial, invalid path rejected pre-dial, forged profile args rejected at admission, spoofed `PortFact` ignored, zero-risk `SIRIUS-REVIEW-CVE-*` mapping verified, and `--fail-closed` zero-dial verification when `release` stdlib is unavailable.

## Running

```bash
# Against app-scanner PR #36 (with release stdlib and SIRIUS-REVIEW mapper):
python3 scribe/tests/websphere-release/verify_profile.py /path/to/app-scanner-pr36

# Fail-closed against app-scanner main (without release stdlib):
python3 scribe/tests/websphere-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
