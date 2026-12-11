# HTTP middleware & application release review (`http-middleware-release`)

Evaluates credential-free, bounded HTTP release indicators for six HTTP middleware and application products against the Wave 4 catalog advisories, emitting prerequisite-only `SIRIUS-REVIEW-CVE-*` findings when an attributable upstream release matches an advisory range.

## Supported products and signals

| `product` | Default path | Unauthenticated HTTP signal | Catalog ranks covered |
| --- | --- | --- | --- |
| `elasticsearch` | `/` | JSON `version.number` with `tagline == "You Know, for Search"` and `lucene_version` / `cluster_name` attribution (`X-Elastic-Product` mismatch rejected) | `419` (`CVE-2026-78605`) |
| `couchdb` | `/` | JSON `"couchdb": "Welcome"` + `"version"` | `607` (`CVE-2022-24706`), `703` (`CVE-2020-1955`) |
| `solr` | `/solr/admin/info/system` (Lua appends `?wt=json`) | JSON `lucene["solr-spec-version"]` with `responseHeader` / Lucene attribution | `505` (`CVE-2020-13957`), `556` (`CVE-2021-27905`), `570` (`CVE-2021-29943`), `582` (`CVE-2021-44548`), `711` (`CVE-2017-12629`), `747` (`CVE-2021-29262`), `764` (`CVE-2019-0192`), `780` (`CVE-2019-12409`) |
| `grafana` | `/api/health` (or `/login` via `args.path`) | `/api/health` JSON `version` + `database` + `commit`, or HTML `grafanaBootData` `buildInfo.version` | `416` (`CVE-2026-27880`), `482` (`CVE-2025-41115`) |
| `kibana` | `/api/status` (or `/login` via `args.path`) | `/api/status` JSON `version.number` + Kibana attribution (`kbn-name` / `X-Elastic-Product` / `status.overall`) or HTML `kbn-version` + `kbn-name` headers | `363` (`CVE-2026-33463`), `594` (`CVE-2018-17246`) |
| `ofbiz` | `/webtools/control/main` | Unauthenticated login/main HTML footer `Apache OFBiz` anchor followed by 3-part `VERSION` label | `637` (`CVE-2024-45195`) |

## Catalog exclusions (`evidence-limited`)

All 17 Wave 4 `Apache ActiveMQ Classic` rows (`183`, `417`, `432`, `442`, `455`, `466`, `478`, `584`, `601`, `622`, `784`, `811`, `836`, `861`, `875`, `888`, `905`) are excluded as `evidence-limited`. Stock ActiveMQ Classic serves only static branding on HTTP `GET /`, gates `/admin/` and `/api/jolokia/` behind HTTP Basic authentication (`401`), omits broker version headers on Jetty HTTP responses, and only exposes an unauthenticated broker version via binary OpenWire (`tcp:61616`) wire-format negotiation rather than bounded `http.get`.

## Safety and verdict contract

- **Pre-dial scoping**: Rejects unknown `args` keys, mismatched `endpoint_ip`/`endpoint_port`, non-TCP targets, and invalid `path` values before dialing. Never trusts `target.product`, `target.version`, `target.banner`, or `target.cpe`.
- **Fail-closed comparator guard**: Uses guarded `pcall(require, "release")` and returns `verdict = "unknown"` with zero findings and zero network requests if `release.match_rules` is absent.
- **Backport, prerelease, auth, and truncation handling**: Returns `verdict = "unknown"` with zero findings on `401`/`403`, truncated responses, distro backports/custom builds (`backport_risk = true`), or prereleases (`-rc1`, `-SNAPSHOT`, `build_snapshot = true`, etc.).
- **Patch-review findings**: Matched rules return `verdict = "unknown"` (never `"vulnerable"`) with `severity = "info"` and `metadata.review = true`, `metadata.evidence_class = "affected_release"`, mapping to `SIRIUS-REVIEW-CVE-*`. Clean upstream versions matching zero rules return `verdict = "not_vulnerable"` with zero findings.

## Verification

Run against an `app-scanner` checkout with `release` + `SIRIUS-REVIEW` mapping support (e.g., `SiriusScan/app-scanner#36`):

```sh
python3 scribe/tests/http-middleware-release/verify_profile.py /path/to/app-scanner
```

Run fail-closed verification against an `app-scanner` checkout without `require("release")` (e.g., `main`):

```sh
python3 scribe/tests/http-middleware-release/verify_profile.py --fail-closed /path/to/app-scanner
```
