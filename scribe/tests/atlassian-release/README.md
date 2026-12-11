# Atlassian Jira & Confluence release-review profile

Enable `scribe:atlassian-release` in a Community saved profile and configure `scribe_policy_args["atlassian-release"]` with:

- `endpoint_ip` (`host`): target host IP matching the discovered endpoint.
- `endpoint_port` (`integer`, `1..65535`): target TCP port matching the discovered endpoint.
- `product` (`enum`: `"jira"`, `"confluence"`): expected Atlassian application family.
- `path` (`path`, optional): strict origin-form HTTP path (defaults to `/rest/api/2/serverInfo` for `jira` and `/` for `confluence`).

## Behavior

- Validates `args` and endpoint binding before dialing; rejects unknown or forged arguments at profile admission.
- Fails closed (`verdict = "unknown"`, zero findings, zero errors) when the `release` capability is absent (`app-scanner/main`).
- Performs a single unauthenticated `http.get` request and requires explicit product attribution:
  - **Jira**: `/rest/api/2/serverInfo` JSON (`version` plus `deploymentType` / `serverTitle` / `baseUrl`, excluding `deploymentType = "Cloud"`) or HTML with `ajs-application-name="jira"` / `atlassian-jira` and `<meta name="ajs-version-number">`.
  - **Confluence**: HTML with explicit Confluence markers (`X-Confluence-Request-Time`, `ajs-application-name="confluence"`, `atlassian-confluence`, `Powered by Atlassian Confluence`, or `ajs-context-path` with `confluence`) and `<meta name="ajs-version-number">` or footer version.
- Rejects cross-product mismatches, missing attribution, prerelease/distro/custom version strings, and truncated responses (`unknown`, zero findings).
- Evaluates 47 audited Wave 4 Atlassian conditions (14/14 Confluence, 33/34 Jira; Rank 743 `CVE-2020-14168` is excluded as `evidence-limited`) via `release.match_rules` (`scheme = "numeric"`).
- Emits zero-risk `SIRIUS-REVIEW-CVE-*` records (`verdict = "unknown"`, `severity = "informational"`, `riskScore = 0`, `confidence = 0.3`, `tags = ["scribe", "patch-review"]`) when one or more rules match, or `verdict = "not_vulnerable"` with zero findings when all rules evaluate cleanly outside affected ranges.

## Verification

Run against `app-scanner` PR #36 (`release` capability + review mapper):

```sh
python3 scribe/tests/atlassian-release/verify_profile.py /path/to/app-scanner-pr36
```

Run fail-closed check against `app-scanner` `main` (without `release` capability):

```sh
python3 scribe/tests/atlassian-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
