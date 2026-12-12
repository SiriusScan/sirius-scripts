# HTTP Container Release

Select `scribe:http-container-release` in a Community profile. Set the path
under `scribe_policy_args` to a known public resource with the normal welcome
page or server banner. The default path is `/`.

```json
{
  "enabled_scripts": ["scribe:http-container-release"],
  "scribe_policy_args": {"http-container-release": {"path": "/public/welcome"}}
}
```

Each invocation makes one credential-free GET on the selected origin through
the [selected-origin adapter](https://github.com/SiriusScan/app-scanner/pull/32).
It does not follow redirects. An HTTP 200 response with a complete header
block is required. The Tomcat rule requires the stock ROOT welcome markup and
matching exact releases in its title and heading. The Jetty rule requires one
Jetty-generated `Server: Jetty(…)` token. Ambiguous fields, explicit proxy
evidence, product conflicts, truncated welcome documents, redacted versions
and distribution-suffixed versions yield unknown. Banner and page attribution
is limited to what the selected HTTP response advertises.

The module ships a snapshot of historical upstream EOL dates verified on
2026-12-11. The release sets use final public artifact identifiers from
[Maven Central for Tomcat](https://repo.maven.apache.org/maven2/org/apache/tomcat/tomcat-catalina/maven-metadata.xml)
and [Maven Central for Jetty](https://repo.maven.apache.org/maven2/org/eclipse/jetty/jetty-server/maven-metadata.xml).
Exact release membership is a local lookup. This module makes no vendor
requests during a scan and requires no version ordering library.

| Condition ID | Dated upstream branches |
| --- | --- |
| `SCRIBE-HTTP-CONTAINER-RELEASE-APACHE-TOMCAT-EOL` | [7.0](https://tomcat.apache.org/tomcat-70-eol.html) 2021-03-31, [8.0](https://tomcat.apache.org/tomcat-80-eol.html) 2018-06-30, [8.5](https://tomcat.apache.org/tomcat-85-eol.html) 2024-03-31, [10.0](https://tomcat.apache.org/tomcat-10.0-eol.html) 2022-10-31 |
| `SCRIBE-HTTP-CONTAINER-RELEASE-ECLIPSE-JETTY-EOL` | [9.4](https://github.com/jetty/jetty.project/issues/7958) January 2025, [10.0 and 11.0](https://github.com/jetty/jetty.project/issues/10485) 2025-01-01 |

The Jetty project distinguishes community support from upstream security EOL.
It calls the August 2025 Jetty 9.4.58 build a sponsored release for an already
EOL branch. The rule records January at month precision. All findings describe
the upstream support tier. Commercial support entitlement and distribution
security maintenance stay unknown. Branches outside the verified schedule
produce no finding. [Jetty 9.4.58 release notice](https://github.com/jetty/jetty.project/releases/tag/jetty-9.4.58.v20250814)

Run the fixture with an app-scanner checkout containing both
[app-scanner #32](https://github.com/SiriusScan/app-scanner/pull/32) and
[app-scanner #33](https://github.com/SiriusScan/app-scanner/pull/33). It
exercises the real saved-profile admission path, catalog, runtime, HTTP/TLS
transport and mapped JSON records. The loopback cases count requests
independently of the module's own request counters.

```sh
python3 scribe/tests/http-container-release/verify_community.py /path/to/app-scanner
```

## Affected-release review

Set `review_affected_releases` to also review Apache Tomcat advisories. The
module checks the same selected-origin response, so the invocation still
makes one GET. The review is pinned to one endpoint: `endpoint_ip` and
`endpoint_port` are required and any other endpoint is skipped before a
request. `platform` (`windows`, `linux` or `unknown`, default `unknown`)
gates Windows-only advisories. These three arguments are rejected when the
review is not selected, so existing profiles keep the lifecycle-only result.

```json
{
  "enabled_scripts": ["scribe:http-container-release"],
  "scribe_policy_args": {"http-container-release": {
    "review_affected_releases": true,
    "endpoint_ip": "192.0.2.10",
    "endpoint_port": 8080,
    "platform": "linux"
  }}
}
```

The review needs an explicit upstream `Apache Tomcat/<major>.<minor>.<patch>`
token in the `Server` header or the response body, at any status. An
`Apache-Coyote` banner alone, distribution backport markers (`Ubuntu`,
`+deb`, `el9` and similar), milestone or release-candidate tokens, conflicting
versions, malformed tokens and truncated responses stay unknown. Caller
product, version and CPE facts are ignored. A body beyond the 16 KiB read
limit counts as truncated. The release is matched with the engine's
`release.match_rules` helper against all 73 Wave 3 Apache Tomcat catalog
advisories. Each match is an informational finding `review-<cve>` with
`evidence_class = "affected_release"` and `review = true`, which Community
records as `SIRIUS-REVIEW-<CVE>` with zero risk, an empty CVE ID and the
`patch-review` tag. Configuration prerequisites and exploitation stay
unverified. Without the `release` helper the module fails closed before its
request and returns no findings.

The review findings are appended after the observation core normalizes the
lifecycle result. One release can match up to 54 advisories, which exceeds
the core's 32-finding ceiling, and the advisory titles are fixed catalog
text. The lifecycle verdict stays `unknown`.

Run the review suite with an app-scanner checkout containing
[app-scanner #32](https://github.com/SiriusScan/app-scanner/pull/32) and
[app-scanner #36](https://github.com/SiriusScan/app-scanner/pull/36). Run the
fail-closed check against app-scanner `main`, which has no `release` helper.

```sh
python3 scribe/tests/http-container-release/verify_profile.py /path/to/app-scanner-with-32-and-36
python3 scribe/tests/http-container-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```

The suite is ported from the standalone `tomcat-release` module
([sirius-scripts #59](https://github.com/SiriusScan/sirius-scripts/pull/59))
and keeps its affected and patched boundaries, backport, prerelease and
conflict rejection, Windows gating, forged-argument and spoofed-fact guards.
It adds a welcome page that yields the lifecycle record and the review
records from one request, and profiles without the review.
