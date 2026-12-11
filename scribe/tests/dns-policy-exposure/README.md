# `dns-policy-exposure` Profile Verification

Verifies `scribe/dns-policy-exposure.lua` end-to-end through `app-scanner`'s saved-profile admission, Scribe runner, `dns.recursion_probe` and `dns.chaos_txt` capabilities, and affirmative vulnerability mapper (`SCRIBE-DNS-POLICY-EXPOSURE-*`).

## Commands

Full loopback UDP/TCP verification against a scanner checkout with `dns.chaos_txt` and `dns.recursion_probe`:

```bash
python3 scribe/tests/dns-policy-exposure/verify_profile.py /path/to/app-scanner
```

Fail-closed verification against a scanner checkout without `dns.chaos_txt` / `dns.recursion_probe`:

```bash
python3 scribe/tests/dns-policy-exposure/verify_profile.py --fail-closed /path/to/app-scanner
```

## Coverage

- Rank 43 (`SCRIBE-DNS-POLICY-OPEN-RECURSION`): external UDP and TCP recursion probes verifying `NOERROR`, `RA=1`, `AA=0`, non-truncated reply, and `answer_count > 0` without leaking resolved IPs or TXT payloads.
- Rank 129 (`SCRIBE-DNS-POLICY-DNS-VERSION`): external UDP and TCP CHAOS TXT `version.bind` release disclosure across BIND, PowerDNS, and Unbound banners.
- Combined `check = "both"` mode emitting both findings from a single run.
- Negative and fail-closed cases: `internal`/`loopback` vantages, `REFUSED`, `RA=0`, `AA=1`, empty answers, masked banners (`not disclosed`, `[SECURED]`), truncated replies, `SERVFAIL`, wrong endpoint port/protocol, forged policy args, forged target facts, and fail-closed execution on older scanner builds.
