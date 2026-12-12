# HTTP application release lifecycle and review

## Elasticsearch upstream lifecycle

Select `scribe:http-app-release` in a Community profile. The module makes one credential-free `GET /` to the selected TCP origin using its selected scheme. It requires the Elastic product header, a complete root-info response for a default release build, and the build hash of the corresponding published Elastic release. It treats unsupported response shapes, visible intermediary indicators, unknown distributions, and missing response timestamps as inconclusive. A transparent intermediary that reproduces the entire upstream response is indistinguishable from the origin on this exchange.

The local calendar covers 7.17, 8.17–8.19, and 9.0–9.6 releases and build hashes published through 2026-12-11. Other branches and releases remain unknown. The reference data comes from Elastic's published GitHub release tags and the dates in its Product & Version End of Life Policy. For an earlier minor, maintenance ends when Elastic publishes the replacing minor specified by that policy. The UTC cutoff day itself is inconclusive. An open-ended maintenance classification is bounded by the calendar date. [Elastic lifecycle policy](https://www.elastic.co/support/eol) · [Elastic releases](https://github.com/elastic/elasticsearch/releases)

The Community finding `SCRIBE-HTTP-APP-RELEASE-ELASTICSEARCH-EOL` means upstream security maintenance has ended for this release train. Elastic's published Support Term is a separate run observation and can extend beyond the maintenance cutoff. Deployment support remains unknown because contractual entitlement and downstream maintenance cannot be measured from the root response.

## Affected-release review

Profiles without policy arguments get only the lifecycle observation above. Setting `review_product` together with `endpoint_ip` and `endpoint_port` adds an affected-release review of that one endpoint. Every other endpoint keeps the default lifecycle request. Each invocation still makes at most one request. For `elasticsearch` on the default path, the review reuses the lifecycle's root response, so the EOL row and the CVE review come from the same `GET /`. Other products make one selected-origin `GET` to their product path instead of the lifecycle request. Matches are informational `SIRIUS-REVIEW-CVE-*` records with `metadata.evidence_class = "affected_release"`. A clean release produces no records.

| `review_product` | Default path (`review_path` overrides) | Credential-free release signal | Catalog ranks |
| --- | --- | --- | --- |
| `elasticsearch` | `/` | JSON `version.number` with `tagline == "You Know, for Search"` and `lucene_version` or `cluster_name` attribution. A non-Elasticsearch `X-Elastic-Product` is rejected. | 419 (`CVE-2026-78605`) |
| `couchdb` | `/` | JSON `"couchdb": "Welcome"` and `"version"` | 607 (`CVE-2022-24706`), 703 (`CVE-2020-1955`) |
| `solr` | `/solr/admin/info/system` (sent with `?wt=json`) | JSON `lucene["solr-spec-version"]` with `responseHeader` or Lucene attribution | 505, 556, 570, 582, 711, 747, 764, 780 (`CVE-2020-13957`, `CVE-2021-27905`, `CVE-2021-29943`, `CVE-2021-44548`, `CVE-2017-12629`, `CVE-2021-29262`, `CVE-2019-0192`, `CVE-2019-12409`) |
| `grafana` | `/api/health` (or `/login`) | Health JSON `version` with `database` and `commit`, or the login page `grafanaBootData` `buildInfo.version` | 416 (`CVE-2026-27880`), 482 (`CVE-2025-41115`) |
| `kibana` | `/api/status` (or `/login`) | Status JSON `version.number` with Kibana attribution, or HTML with `kbn-name` and `kbn-version` headers | 363 (`CVE-2026-33463`), 594 (`CVE-2018-17246`) |
| `ofbiz` | `/webtools/control/main` | The footer `Apache OFBiz` link followed by a three-part release | 637 (`CVE-2024-45195`) |

The review ignores supplied product, version and CPE facts. It returns no findings for `401` and `403` responses, other non-`200` statuses, responses larger than 256 KiB, distribution or custom builds, and prereleases. A matching range is a review signal, because component, configuration and backport prerequisites remain unverified. The review needs the scanner's release helper. Without it, the pinned endpoint gets no request and no findings.

The 17 Apache ActiveMQ Classic rows (183, 417, 432, 442, 455, 466, 478, 584, 601, 622, 784, 811, 836, 861, 875, 888, 905) stay evidence-limited. Stock ActiveMQ Classic serves only static branding on `GET /`, puts `/admin/` and `/api/jolokia/` behind HTTP Basic authentication, and reports its broker version only during OpenWire negotiation on `tcp:61616`.

## Verification

Run the Community profile, mapper and review fixtures from this repository with:

```sh
python3 scribe/tests/http-app-release/verify_community.py /path/to/app-scanner
python3 scribe/tests/http-app-release/verify_community.py --fail-closed /path/to/app-scanner-without-release-helper
lua scribe/tests/http-app-release/clock_test.lua
lua scribe/tests/http-app-release/review_args_test.lua
```

The scanner checkout needs the selected-origin GET and its receipt timestamp, plus the Go release helper Lua binding and the affected-release review mapping. [Selected origin](https://github.com/SiriusScan/app-scanner/pull/32) · [Receipt timestamp](https://github.com/SiriusScan/app-scanner/pull/44) · [Scanner helper pin and review mapping](https://github.com/SiriusScan/app-scanner/pull/36) · [Release helper](https://github.com/SiriusScan/scribe/pull/29)

## Other http-app-release catalog rows

### Adobe ColdFusion (150)

Adobe publishes Standard, Enterprise, and Developer editions, and documents exact runtime values as CFML server variables. `Server.ColdFusion.ProductName`, `ProductVersion`, `ProductLevel`, and `UpdateLevel` are available to code on the server. Displaying them on an ordinary public page requires application code. Adobe documents a password boundary for ColdFusion Administrator. Page text, a ColdFusion connector or asset, and a Tomcat header cannot establish the ColdFusion edition and running build. No product-generated declaration on an eligible public resource was verified for these editions. [Adobe editions](https://www.adobe.com/products/coldfusion-family.html) · [CFML server variables](https://guides.adobe.com/coldfusion/en/docs/develop-coldfusion-applications/__references__/server-variables.html) · [Administrator access](https://guides.adobe.com/coldfusion/en/docs/install-and-configure-coldfusion/administering-coldfusion.html)

Adobe publishes exact update builds and separate core and extended support dates. Its matrix lists ColdFusion 2021 core support through 2025-11-10 and extended support through 2026-11-10. Adobe dates its final core update, build `2021,0,23,330864`, to 2025-12-09. A final update date and an extended support entitlement answer different questions. [Adobe EOL matrix](https://helpx.adobe.com/support/programs/eol-matrix.html) · [ColdFusion 2021 update history](https://helpx.adobe.com/coldfusion/kb/coldfusion-2021-updates.html)

### Splunk Enterprise (152)

Splunk publishes separate on-premises Enterprise and Cloud Platform timelines. Its policy ends Enterprise 9.3 support on 2026-07-24 and lists Cloud 9.3.2411 separately, with support ending 2026-03-24. Enterprise packages identify exact builds, such as 9.3.9 build `305ee211181f`. A build ID in a package name establishes what Splunk shipped. [Splunk support policy](https://www.splunk.com/en_us/legal/splunk-software-support-policy.html) · [Enterprise downloads](https://www.splunk.com/en_us/download/previous-releases.html)

Inspection of the published Enterprise 9.3.9 and 10.6.1.1 packages found that the public Splunk Web shell uses `staticAssetId` to route browser assets. The default login partial provides `product_type`, `instance_type` and license indicators but omits runtime `version` and `build` when authentication is required for server-info. The packaged Web frontend configuration also omits its runtime `VERSION_LABEL` and `BUILD_NUMBER` without a session. Login content is configurable. The authenticated server-info API is the documented source for runtime identity, and Free and Trial flags describe licensing. No ordinary credential-free resource was verified that exposes the full release, build and hosting evidence required to choose the Enterprise calendar. [Splunk 9.3.9 package](https://download.splunk.com/products/splunk/releases/9.3.9/linux/splunk-9.3.9-305ee211181f-Linux-x86_64.tgz) · [Splunk 10.6.1.1 package](https://download.splunk.com/products/splunk/releases/10.6.1.1/linux/splunk-10.6.1.1-b2ae2962645c-linux-amd64.tgz) · [Splunk server-info reference](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/9.4/introspection-endpoints/introspection-endpoint-descriptions#fa5a47d5_4cfd_478d_a3de_7d2f09135c86--en__server.2Finfo) · [Splunk Web configuration](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/9.4/configuration-file-reference/9.4.0-configuration-file-reference/web.conf)
