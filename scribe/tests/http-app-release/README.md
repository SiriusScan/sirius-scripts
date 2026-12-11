# Elasticsearch upstream lifecycle

Select `scribe:http-app-release` in a Community profile. The module makes one credential-free `GET /` to the selected TCP origin using its selected scheme. It requires the Elastic product header, a complete root-info response for a default release build, and the build hash of the corresponding published Elastic release. It treats unsupported response shapes, visible intermediary indicators, unknown distributions, and missing response timestamps as inconclusive. A transparent intermediary that reproduces the entire upstream response is indistinguishable from the origin on this exchange.

The local calendar covers 7.17, 8.17–8.19, and 9.0–9.6 releases and build hashes published through 2026-12-11. Other branches and releases remain unknown. The reference data comes from Elastic's published GitHub release tags and the dates in its Product & Version End of Life Policy. For an earlier minor, maintenance ends when Elastic publishes the replacing minor specified by that policy. The UTC cutoff day itself is inconclusive. An open-ended maintenance classification is bounded by the calendar date. [Elastic lifecycle policy](https://www.elastic.co/support/eol) · [Elastic releases](https://github.com/elastic/elasticsearch/releases)

The Community finding `SCRIBE-HTTP-APP-RELEASE-ELASTICSEARCH-EOL` means upstream security maintenance has ended for this release train. Elastic's published Support Term is a separate run observation and can extend beyond the maintenance cutoff. Deployment support remains unknown because contractual entitlement and downstream maintenance cannot be measured from the root response.

Run the Community profile and mapper fixtures from this repository with:

```sh
python3 scribe/tests/http-app-release/verify_community.py /path/to/app-scanner
lua scribe/tests/http-app-release/clock_test.lua
```

The scanner checkout needs the selected-origin GET and its receipt timestamp, plus the Go release helper Lua binding. Verification used a combined scanner checkout at `4e5ce1a` with Scribe `3f7096026a88`. [Selected origin](https://github.com/SiriusScan/app-scanner/pull/32) · [Receipt timestamp](https://github.com/SiriusScan/app-scanner/pull/44) · [Scanner helper pin](https://github.com/SiriusScan/app-scanner/pull/36) · [Release helper](https://github.com/SiriusScan/scribe/pull/29)

## Other http-app-release catalog rows

### Adobe ColdFusion (150)

Adobe publishes Standard, Enterprise, and Developer editions, and documents exact runtime values as CFML server variables. `Server.ColdFusion.ProductName`, `ProductVersion`, `ProductLevel`, and `UpdateLevel` are available to code on the server. Displaying them on an ordinary public page requires application code. Adobe documents a password boundary for ColdFusion Administrator. Page text, a ColdFusion connector or asset, and a Tomcat header cannot establish the ColdFusion edition and running build. No product-generated declaration on an eligible public resource was verified for these editions. [Adobe editions](https://www.adobe.com/products/coldfusion-family.html) · [CFML server variables](https://guides.adobe.com/coldfusion/en/docs/develop-coldfusion-applications/__references__/server-variables.html) · [Administrator access](https://guides.adobe.com/coldfusion/en/docs/install-and-configure-coldfusion/administering-coldfusion.html)

Adobe publishes exact update builds and separate core and extended support dates. Its matrix lists ColdFusion 2021 core support through 2025-11-10 and extended support through 2026-11-10. Adobe dates its final core update, build `2021,0,23,330864`, to 2025-12-09. A final update date and an extended support entitlement answer different questions. [Adobe EOL matrix](https://helpx.adobe.com/support/programs/eol-matrix.html) · [ColdFusion 2021 update history](https://helpx.adobe.com/coldfusion/kb/coldfusion-2021-updates.html)

### Splunk Enterprise (152)

Splunk publishes separate on-premises Enterprise and Cloud Platform timelines. Its policy ends Enterprise 9.3 support on 2026-07-24 and lists Cloud 9.3.2411 separately, with support ending 2026-03-24. Enterprise packages identify exact builds, such as 9.3.9 build `305ee211181f`. A build ID in a package name establishes what Splunk shipped. [Splunk support policy](https://www.splunk.com/en_us/legal/splunk-software-support-policy.html) · [Enterprise downloads](https://www.splunk.com/en_us/download/previous-releases.html)

Inspection of the published Enterprise 9.3.9 and 10.6.1.1 packages found that the public Splunk Web shell uses `staticAssetId` to route browser assets. The default login partial provides `product_type`, `instance_type` and license indicators but omits runtime `version` and `build` when authentication is required for server-info. The packaged Web frontend configuration also omits its runtime `VERSION_LABEL` and `BUILD_NUMBER` without a session. Login content is configurable. The authenticated server-info API is the documented source for runtime identity, and Free and Trial flags describe licensing. No ordinary credential-free resource was verified that exposes the full release, build and hosting evidence required to choose the Enterprise calendar. [Splunk 9.3.9 package](https://download.splunk.com/products/splunk/releases/9.3.9/linux/splunk-9.3.9-305ee211181f-Linux-x86_64.tgz) · [Splunk 10.6.1.1 package](https://download.splunk.com/products/splunk/releases/10.6.1.1/linux/splunk-10.6.1.1-b2ae2962645c-linux-amd64.tgz) · [Splunk server-info reference](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/9.4/introspection-endpoints/introspection-endpoint-descriptions#fa5a47d5_4cfd_478d_a3de_7d2f09135c86--en__server.2Finfo) · [Splunk Web configuration](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/9.4/configuration-file-reference/9.4.0-configuration-file-reference/web.conf)
