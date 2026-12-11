# CMS Published Release Advisory Review (`cms-release`)

Evaluates one credential-free HTTP `GET` per invocation against 121 Wave 4
cataloged CVEs across four CMS / web-application families:

| `product` | Default path | Required attribution & precision | Catalog rows |
| --- | --- | --- | ---: |
| `wordpress` | `/` | `<meta name="generator" content="WordPress X.Y[.Z]">` or RSS/Atom `<generator>` (`X.Y` normalized to `X.Y.0`) | 34 |
| `drupal` | `/CHANGELOG.txt` | Exact `Drupal X.Y.Z` (or `Drupal 6.Y` / `7.Y` in `CHANGELOG.txt`); major-only `X-Generator: Drupal 10` returns `unknown` with 0 findings | 33 |
| `joomla` | `/administrator/manifests/files/joomla.xml` | Joomla XML markers (`<name>files_joomla</name>` or `<extension ...>`) and `<version>X.Y.Z</version>` | 36 |
| `phpmyadmin` | `/` | Explicit `phpMyAdmin` attribution + exact 3- or 4-part patch version (`X.Y.Z[.W]`) | 18 |

## Review & Safety Contract

- Emits informational `SIRIUS-REVIEW-CVE-*` records (`RiskScore == 0`,
  `CVEID == ""`, `Severity == "informational"`, `Confidence == 0.3`,
  `Tags == ["scribe", "patch-review"]`) with `verdict = "unknown"` when one or
  more rules match; never emits canonical `CVE-*` records or `"vulnerable"`.
- Returns `verdict = "not_vulnerable"` with 0 findings when a clean upstream
  patch-level version matches 0 rules.
- Rejects distro/backport tokens (`+deb`, `ubuntu`, `el7`/`el8`, etc.) with
  `backport_risk = true` and 0 findings, rejects prereleases (`-rc1`, `-beta`,
  `-alpha`, `-dev`) with 0 findings, rejects cross-product mismatches, and
  fails closed when `require("release")` is absent.

## Verification

Run against `app-scanner` PR #36 (`require("release")` + per-finding review mapper):

```sh
python3 scribe/tests/cms-release/verify_profile.py /path/to/app-scanner-pr36
```

Run fail-closed verification against `app-scanner` `main` (without `release`):

```sh
python3 scribe/tests/cms-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
