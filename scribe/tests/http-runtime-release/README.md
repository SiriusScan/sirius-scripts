# HTTP application runtime lifecycle

This opt-in collector compares a declared PHP release with the published
upstream security calendar.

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

The PHP calendar and stable release archive were checked on 2026-12-24.
The scanner's UTC response timestamp determines the date of comparison.
A release published after the observation, a missing clock or schedule or a scan
on the cutoff day produces an inconclusive observation. Every later day matches,
including for cutoffs that PHP published in advance: PHP 8.2 matches from
2027-01-01. A branch still in support is trusted through 2027-06-30. After that
day it is inconclusive with reason `support_calendar_outdated` until the calendar
is reviewed again. A lifecycle finding records the declared release, publication
date, upstream security support cutoff, observation timestamp, calendar review
date and evidence source.

- [PHP supported versions](https://www.php.net/supported-versions.php) · [PHP end of life](https://www.php.net/eol.php) · [PHP release archive](https://www.php.net/releases/)

The catalog's Node.js lifecycle row remains unsupported pending attributable
runtime evidence. The 38 affected-release rows assigned to this module remain
outside its lifecycle scope. Their application, feature, platform, patch and
advisory-specific prerequisites remain unverified. PHP versions absent from
the local snapshot remain unknown.

## Integration fixture

The integration test reads the repository's real manifest, admits a saved
scanner profile, runs its declared module against loopback, and asserts the
mapped records. The scanner checkout needs selected-origin HTTP, profile
policy arguments, UTC receipt timestamps and the Scribe release helper pin.
Scripts PR 11 supplies the selected-origin authoring primitive.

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
