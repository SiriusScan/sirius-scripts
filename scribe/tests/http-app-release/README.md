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
