# `enterprise-web-release` Profile Verification Harness

Verifies `scribe/enterprise-web-release.lua` (18 Wave 4 advisories across Nagios XI, Oracle WebLogic Server, JetBrains TeamCity, Microsoft Exchange Server, and Webmin/Usermin) end-to-end against a Community `app-scanner` checkout using Go `-overlay`.

## Coverage
- **Nagios XI** (10 advisories): hidden `<input name="version">` and login footer extraction, CalVer normalization (`2024R1.2.2` -> `2024.1.2.2`, `2014R1.3` -> `2014.1.3`) alongside legacy `5.x.y` ranges, and clean boundary handling on `5.11.3` and `2024R1.3`.
- **Oracle WebLogic Server** (5 advisories): `WebLogic Server Version:` HTML and `Server: WebLogic Server` header attribution, strict 5-part `X.Y.Z.W.V` validation, and `has_unverified_prerequisites = true` for unobservable CPU patch state.
- **JetBrains TeamCity** (1 advisory, `CVE-2024-27198`): explicit `JetBrains TeamCity` attribution, `< 2023.11.4` boundary check, zero-padded CalVer month handling (`2024.03`), and EAP/prerelease rejection.
- **Microsoft Exchange Server** (1 advisory, `CVE-2021-26855` ProxyLogon): `X-OWA-Version` header and `/owa/auth/15.x.y.z/` asset path corroboration, exact per-CU Mar21SU build ranges across Exchange 2013 (`15.0`), 2016 (`15.1`), and 2019 (`15.2`), and rejection of 3-part truncated builds or uncorroborated headers.
- **Webmin / Usermin** (1 advisory, `CVE-2026-149213`): joint `Server: MiniServ/<ver>` header + HTML attribution distinguishing Webmin (`< 2.680`) vs Usermin (`< 2.580`) and rejecting ambiguous MiniServ pages.
- Shared fail-closed controls: HTTP `401`/`403`/`302`, truncated responses, wrong/decoy port skips, invalid paths/products, forged profile arguments, spoofed `PortFact` hints, zero-risk `SIRIUS-REVIEW-CVE-*` mapping, and `--fail-closed` verification without the `release` stdlib.

## Usage
```bash
python3 scribe/tests/enterprise-web-release/verify_profile.py /path/to/app-scanner-pr36
python3 scribe/tests/enterprise-web-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
