# `bind-dns-release` Profile Verification

Verifies `scribe/bind-dns-release.lua` end-to-end through `app-scanner`'s saved-profile admission, Scribe runner, `dns.chaos_txt` capability, `release.match_rules` comparator, and `SIRIUS-REVIEW-CVE-*` vulnerability mapper.

## Commands

Full loopback UDP/TCP verification against a scanner checkout with `dns.chaos_txt` and `release` stdlib:

```bash
python3 scribe/tests/bind-dns-release/verify_profile.py /path/to/app-scanner
```

Fail-closed verification against a scanner checkout without `release` / `dns.chaos_txt`:

```bash
python3 scribe/tests/bind-dns-release/verify_profile.py --fail-closed /path/to/app-scanner
```

## Coverage

- Upstream ISC BIND 9 standard releases (`X.Y.Z`, `X.Y.Z-P#`, `X.Y.Z-W#`, optional `BIND ` prefix) and Supported Preview Edition releases (`X.Y.Z-S#`) across UDP and TCP.
- Exact patch-level boundaries (`9.12.4-P1` vs `9.12.4-P2`, `9.10.4-P4`) and track isolation (`standard` vs `supported_preview`).
- Clean patched builds (`9.18.49`, `9.20.23`, `9.21.22`, `9.18.24-S1`) returning `not_vulnerable` with 0 findings.
- Fail-closed rejection of distro backports (Ubuntu, Debian, RedHat/el7, `-RH`, Alpine, FreeBSD), prereleases, masked banners, non-BIND implementations, multiple conflicting TXT records, empty answers, `REFUSED`, truncated replies, wrong port/protocol, forged policy arguments, and forged target version hints.
- Pre-dial fail-closed behavior (`0` dials, `0` errors, `0` findings) on older scanner builds lacking `require("release")`.
