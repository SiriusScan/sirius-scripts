# `gitlab-release` Profile Verification Harness

Loopback saved-profile and fail-closed verification harness for `scribe/gitlab-release.lua` (44 Wave 4 GitLab CE/EE affected-release review rows).

## Scope

- **Single bounded request**: Performs one endpoint-bound `http.get` to `args.path` (default `"/help"`, or e.g. `"/api/v4/version"`), strictly scoped to `endpoint_ip` and `endpoint_port` via both `rule` and `action`.
- **Attribution & parsing**: Accepts either `/api/v4/version`-style JSON containing `"version"` plus a corroborating `"revision"` or GitLab field (`enterprise`, `kas`, `gitlab*`), or `/help` / HTML responses carrying explicit GitLab Community/Enterprise Edition headings or branded GitLab help/footer release markers. Ignores component versions such as GitLab Shell or Workhorse.
- **Edition & qualifier discipline**: Preserves and checks prerelease (`-rc`, `-alpha`, `-beta`, `-pre`, `-dev`, `-SNAPSHOT`) and downstream/distro backport (`ubuntu`, `debian`, `+deb`, `~deb`, `el*`, `rhel`, `centos`, `alpine`, `amzn`, `suse`) markers before stripping `-ce`/`-ee` into `edition` metadata (`"ce"`, `"ee"`, or `"unknown"`). Allows clean upstream Omnibus branding while requiring exact 3-part `X.Y.Z` upstream versions.
- **Review-only output**: Uses `require("release")` (`release.parse` and `release.match_rules`) and emits zero-risk informational `SIRIUS-REVIEW-CVE-*` review findings (`severity = "info"`, `metadata.review = true`, `metadata.evidence_class = "affected_release"`, `exploitation_verified = false`, `backport_risk = false`). Fails closed with 0 dials and 0 errors when the `release` stdlib is unavailable.

## Running Verification

Against an `app-scanner` checkout with `release` stdlib and `SIRIUS-REVIEW-*` mapper support (PR #36):

```bash
python3 scribe/tests/gitlab-release/verify_profile.py /path/to/app-scanner
```

Against an `app-scanner` checkout without the `release` stdlib (`main`, fail-closed check):

```bash
python3 scribe/tests/gitlab-release/verify_profile.py --fail-closed /path/to/app-scanner
```
