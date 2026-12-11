# Exim SMTP Greeting Release Review

Enable `scribe:smtp-greeting` in a Community saved profile and set
`scribe_policy_args` to the target TCP SMTP endpoint:

```json
{
  "smtp-greeting": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 25
  }
}
```

On a matching TCP endpoint, the module performs a single credential-free SMTP
greeting exchange (`220` single-line or `220-` multi-line) and closes cleanly
with `QUIT\r\n`:

- Strict upstream `ESMTP Exim <major>.<minor>[.<patch>]` greetings without
  downstream distribution or backport indicators are evaluated against the 24
  tracked Exim advisory ranges using `release.match_rules(..., { scheme = "numeric" })`.
- Matching ranges emit `verdict = "unknown"` and informational
  `SIRIUS-REVIEW-CVE-*` findings (`RiskScore = 0`, `CVEID = ""`,
  `Severity = "informational"`, `Confidence = 0.3`,
  `Tags = ["scribe", "patch-review"]`, `Metadata.review = true`,
  `Metadata.evidence_class = "affected_release"`). Canonical `CVE-*` VIDs are
  never emitted.
- Clean upstream Exim versions outside all 24 advisory ranges (e.g. `4.99.4`)
  return `verdict = "not_vulnerable"` (`outcome = "not_matched"`) with zero
  findings.
- Greetings containing downstream distribution or backport indicators
  (`Ubuntu`, `Debian`, `RedHat`, `RHEL`, `el7`/`el8`/`el9`, `CentOS`, `Fedora`,
  `amzn`, `Alpine`, `FreeBSD`, `SUSE`, `+deb`, `~bpo`, `~ubuntu`, etc.) set
  `backport_risk = true` and return `verdict = "unknown"`
  (`outcome = "inconclusive"`) with zero findings.
- Missing, non-220, non-Exim (e.g. bare `ESMTP`, Postfix, Sendmail),
  prerelease, malformed, or truncated greetings return `verdict = "unknown"`
  (`outcome = "inconclusive"`) with zero findings.
- When `require("release")` is unavailable, the module fails closed before
  dialing (`verdict = "unknown"`, `outcome = "inconclusive"`,
  `reason = "release_helper_unavailable"`) with zero findings and zero errors.

Run the saved-profile verification suite against `app-scanner` with `release`
helper and review mapping:

```sh
python3 scribe/tests/smtp-greeting/verify_profile.py /path/to/app-scanner
```

Run the fail-closed check against `app-scanner` without `release`:

```sh
python3 scribe/tests/smtp-greeting/verify_profile.py --fail-closed /path/to/app-scanner-main
```
