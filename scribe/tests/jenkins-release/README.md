# Jenkins core affected-release patch review (`jenkins-release`)

Enable `scribe:jenkins-release` in a Community saved profile with `endpoint_ip`,
`endpoint_port`, and optional `path` (`/` by default) to inspect one bounded
HTTP GET for a corroborated upstream Jenkins release header (`X-Jenkins`).

## Semantics

- **Weekly (`2.X`, 2 numeric components)** and **LTS (`2.X.Y`, 3 numeric
  components)** are parsed via `release.parse(raw, "numeric")` and evaluated
  against separate `WEEKLY_RULES` and `LTS_RULES` tables derived from the 32
  audited Wave 4 Jenkins core catalog rows. A patched LTS release such as
  `2.440.3` will never cross-match a Weekly `< 2.442` upper bound.
- **Corroboration & hygiene**: Requires `X-Jenkins` plus independent Jenkins
  attribution (`X-Hudson`, `X-Jenkins-Session`, `X-Jenkins-CLI-Port`,
  `X-Instance-Identity`, or Jenkins UI HTML markers). Missing headers,
  uncorroborated `X-Jenkins`, prereleases (`-rc`, `-SNAPSHOT`), truncated
  responses, conflicting version signals, and downstream vendor/distro builds
  (`backport_risk = true`) fail closed as `unknown` with zero findings.
- **Advisory review output**: When `>= 1` rules match, returns `verdict = "unknown"`
  with informational `SIRIUS-REVIEW-CVE-*` findings (`RiskScore = 0`,
  `CVEID = ""`, `Severity = "informational"`, `Confidence = 0.3`,
  `Tags = ["scribe", "patch-review"]`). When `0` rules match on a clean
  corroborated upstream version, returns `verdict = "not_vulnerable"`.
- **Fail-closed fallback**: If the `release` Lua library is absent (e.g., on
  `app-scanner/main`), returns `verdict = "unknown"` with zero findings and zero
  errors.

## Verification

Run the saved-profile suite against a Community `app-scanner` checkout with
`release` and `SIRIUS-REVIEW` mapping support:

```sh
python3 scribe/tests/jenkins-release/verify_profile.py /path/to/app-scanner
```

Run the fail-closed check against an `app-scanner` checkout without `release`:

```sh
python3 scribe/tests/jenkins-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
