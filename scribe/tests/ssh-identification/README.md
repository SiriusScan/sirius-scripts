# OpenSSH identification banner release review (`ssh-identification`)

Enable `scribe:ssh-identification` in a Community saved profile with endpoint
`scribe_policy_args` (`endpoint_ip`, `endpoint_port`) to read the SSH
identification banner without authentication, reject downstream/distributor
packaging comments or suffixes (`backport_risk = true`, 0 findings), and
evaluate strict upstream OpenSSH releases (`SSH-2.0-OpenSSH_<major>.<minor>[.<micro>][p<patch>]`
or legacy `SSH-1.99-OpenSSH_...`) against the 18 Wave 3 catalog advisories.

Every matching rule emits a non-canonical informational review record
(`SIRIUS-REVIEW-CVE-*`, `RiskScore = 0`, `CVEID = ""`, `Confidence = 0.3`,
`Tags = ["scribe", "patch-review"]`, `verdict = "unknown"`) with
`metadata.review = true` and `metadata.evidence_class = "affected_release"`,
preserving sshd configuration, platform/libc, and vendor backport verification
outside banner-only inference.

## Verification

Run against an `app-scanner` checkout with `release` and `SIRIUS-REVIEW-*`
support (`app-scanner#36`):

```sh
python3 scribe/tests/ssh-identification/verify_profile.py /path/to/app-scanner
```

Run the fail-closed test against a baseline checkout without `require("release")`
(`app-scanner/main`):

```sh
python3 scribe/tests/ssh-identification/verify_profile.py --fail-closed /path/to/app-scanner
```
