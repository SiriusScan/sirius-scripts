# HTTP application runtime lifecycle

This opt-in collector compares a declared PHP release with the published
upstream security calendar. An opt-in affected-release review matches the same
response against PHP advisories; see
[Affected-release review](#affected-release-review).

| Saved profile role | Response evidence | Catalog VID |
| --- | --- | --- |
| `php-application` | One complete `X-Powered-By` value in the form `PHP/8.1.34` | `SCRIBE-HTTP-RUNTIME-RELEASE-PHP-RUNTIME-EOL` |
| `nodejs-application` | Runtime attribution is inconclusive | `SCRIBE-HTTP-RUNTIME-RELEASE-NODE-JS-EOL` is reserved and never emitted |

Select `scribe:http-runtime-release` in the saved profile and configure a path
and role for the intended origin.

```json
{
  "enabled_scripts": ["scribe:http-runtime-release"],
  "scribe_policy_args": {
    "http-runtime-release": {
      "path": "/app/status",
      "runtime_role": "php-application"
    }
  }
}
```

Each invocation sends one selected-origin GET to the supplied path on its
scanner-selected endpoint. The collector interprets a PHP-looking response
header as a declaration. A server or intermediary can emit that same value
independently of the running binary. The finding describes the calendar status
of the declared version. Edition, packaging, patch state and deployment support
remain unknown.

Redirects, cache or intermediary markers, repeated declarations, downstream
suffixes and missing exact releases produce an inconclusive observation. A
literal `X-Nodejs-Runtime: Node.js/v25.0.0` can come from ordinary header
configuration, even when the role and path are selected by the operator.
The Node.js role makes the selected request and returns inconclusive.
Framework labels, static JavaScript, supplied versions and service or inventory
facts have no evidentiary role.

The PHP calendar and stable release archive were checked on 2026-12-11.
The scanner's UTC response timestamp determines the date of comparison.
A release published after the observation, a missing clock or schedule, a scan
on the cutoff day or a cutoff that has yet to be verified as elapsed produces
an inconclusive observation. A lifecycle finding records the declared release,
publication date, upstream security support cutoff, observation timestamp and
evidence source.

- [PHP supported versions](https://www.php.net/supported-versions.php) · [PHP end of life](https://www.php.net/eol.php) · [PHP release archive](https://www.php.net/releases/)

The catalog's Node.js lifecycle row remains unsupported pending attributable
runtime evidence. PHP versions absent from the local snapshot remain unknown.

## Affected-release review

Set `review_affected_releases` to `true` on a `php-application` profile to
match the same response against the 38 PHP runtime advisories assigned to
this module. The review reads the response the lifecycle check already
received, so the invocation still sends one request. Without the option the
module's findings, request count and arguments are unchanged.

```json
{
  "enabled_scripts": ["scribe:http-runtime-release"],
  "scribe_policy_args": {
    "http-runtime-release": {
      "path": "/app/status",
      "runtime_role": "php-application",
      "review_affected_releases": true,
      "endpoint_ip": "192.0.2.10",
      "endpoint_port": 443
    }
  }
}
```

- Each in-range advisory becomes one zero-risk `SIRIUS-REVIEW-<CVE>` record
  (verdict `unknown`, severity informational, tags `scribe` and
  `patch-review`) with `evidence_class = "affected_release"`. Extension, SAPI,
  platform and vendor backport state remain unverified; advisories whose
  prerequisites are core-only report `match_outcome = "matched"`.
- The release must be an exact upstream `PHP/<major>.<minor>.<patch>` token in
  `X-Powered-By` or `Server`. Distribution and backport markers (`ubuntu`,
  `debian`, `+deb12u1`, `el8`, `remi` and similar), prereleases, incomplete
  tokens and conflicting versions produce no review records.
- `CVE-2026-17545` requires a Windows hint and `CVE-2026-7258` a NetBSD hint
  in the same response's `Server` or `X-Powered-By` field.
- The lifecycle check's response gates apply: redirects, non-2xx statuses,
  `Via` or `Age` headers and incomplete header blocks produce no review
  records. Response bodies and header values are never copied into output.
- On a scanner without the shared release helper, a selected review skips the
  endpoint before any request and returns no records.
- The optional `endpoint_ip` and `endpoint_port` pair binds the module to one
  endpoint; every other endpoint is skipped before any request. Without them
  the module runs on each eligible endpoint as before.
- `review_affected_releases` with the `nodejs-application` role is rejected
  as invalid arguments.

The rule table was ported unchanged from the retired `php-release` module
(sirius-scripts PR 54) and emits the same review VIDs and finding metadata.
The title of `CVE-2025-1736` reads `basic-auth` because the shared output
redaction rewrites the phrase `basic <token>`.

## Integration fixture

The integration tests read the repository's real manifest, admit a saved
scanner profile, run the declared module against loopback, and assert the
mapped records. The scanner checkout needs selected-origin HTTP, profile
policy arguments, UTC receipt timestamps and the Scribe release helper pin.
Scripts PR 11 supplies the selected-origin authoring primitive.

```sh
python3 scribe/tests/http-runtime-release/verify_profile.py /path/to/app-scanner
```

The fail-closed check runs against a scanner without the release helper,
such as `app-scanner` main:

```sh
python3 scribe/tests/http-runtime-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```

To run the lifecycle fixture alone:

- Scanner dependencies. [Selected-origin HTTP](https://github.com/SiriusScan/app-scanner/pull/32) · [Profile arguments](https://github.com/SiriusScan/app-scanner/pull/33) · [Receipt timestamps](https://github.com/SiriusScan/app-scanner/pull/44) · [Scribe dependency pin](https://github.com/SiriusScan/app-scanner/pull/36)
- Scribe dependency. [Shared release primitives](https://github.com/SiriusScan/scribe/pull/29)
- Scripts dependency. [Selected-origin authoring](https://github.com/SiriusScan/sirius-scripts/pull/11)

From the prepared scanner checkout, set `SIRIUS_RUNTIME_RELEASE_CATALOG` to
the absolute path of this scripts checkout. Use a Go overlay to run the
fixture in the scanner package without modifying either checkout.

```sh
runtime_overlay=$(mktemp)
runtime_scan_dir=$(go list -f '{{.Dir}}' ./internal/scan)
python3 - "$runtime_overlay" "$runtime_scan_dir" <<'PY'
import json, os, sys
from pathlib import Path

source = Path(os.environ["SIRIUS_RUNTIME_RELEASE_CATALOG"]).resolve()
test = "runtime_release_profile_test.go"
fixture = source / "scribe/tests/http-runtime-release" / test
destination = Path(sys.argv[2]) / test
Path(sys.argv[1]).write_text(json.dumps({"Replace": {str(destination): str(fixture)}}))
PY
go test -race -overlay "$runtime_overlay" ./internal/scan -run '^TestRegisteredHTTPRuntimeReleaseProfile$' -count=1
rm "$runtime_overlay"
```
