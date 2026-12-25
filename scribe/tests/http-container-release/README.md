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
2026-12-24. Every listed branch had already ended, so the result does not depend
on the scanner clock. The release sets use final public artifact identifiers from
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
