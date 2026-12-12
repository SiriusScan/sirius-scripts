# ProFTPD greeting banner release review (`ftp-greeting`)

Enable `scribe:ftp-greeting` in a Community saved profile with endpoint
`scribe_policy_args` (`endpoint_ip`, `endpoint_port`) to read an FTP
endpoint's single-line or multi-line `220` greeting and close cleanly with
`QUIT`, reject downstream/distributor packaging tokens (`backport_risk = true`,
0 findings), and evaluate strict upstream `ProFTPD <ver> Server` releases
against Wave 3 catalog condition `CVE-2016-3125` (rank 423: `<= 1.3.5a` before
`1.3.5b` and `1.3.6rc1` before `1.3.6rc2`).

Any in-range match emits a non-canonical informational review record
(`SIRIUS-REVIEW-CVE-2016-3125`, `RiskScore = 0`, `CVEID = ""`,
`Confidence = 0.3`, `Tags = ["scribe", "patch-review"]`, `verdict = "unknown"`)
with `metadata.review = true` and `metadata.evidence_class = "affected_release"`,
leaving `mod_tls` / `TLSDHParamFile` configuration and downstream backports
for review.

## Verification

Run against an `app-scanner` checkout with `release` and `SIRIUS-REVIEW-*`
support (`app-scanner#36`):

```sh
python3 scribe/tests/ftp-greeting/verify_profile.py /path/to/app-scanner
```

Run the fail-closed test against a baseline checkout without `require("release")`
(`app-scanner/main`):

```sh
python3 scribe/tests/ftp-greeting/verify_profile.py --fail-closed /path/to/app-scanner
```
