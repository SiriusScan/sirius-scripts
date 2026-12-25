# Elasticsearch upstream lifecycle

Select `scribe:http-app-release` in a Community profile. The module makes one credential-free `GET /` to the selected TCP origin using its selected scheme. It requires the Elastic product header, a complete root-info response for a default release build, and the build hash of the corresponding published Elastic release. It treats unsupported response shapes, visible intermediary indicators, unknown distributions, and missing response timestamps as inconclusive. A transparent intermediary that reproduces the entire upstream response is indistinguishable from the origin on this exchange.

The local calendar covers 7.17, 8.17–8.19, and 9.0–9.6 releases and build hashes published through 2026-12-24. Other branches and releases remain unknown. The reference data comes from Elastic's published GitHub release tags and the dates in its Product & Version End of Life Policy. For an earlier minor, maintenance ends when Elastic publishes the replacing minor specified by that policy. The UTC cutoff day itself is inconclusive. A release train past its published cutoff stays matched on every later day.

A still-maintained answer is trusted through 2027-06-30. Elastic publishes no end date for 9.5 and 9.6, which end when 9.7 and 9.8 ship, so those trains have earlier limits: 2027-03-02 and 2027-05-25. They come from the feature freezes planned in Elastic's release API and the shortest time a minor has taken from freeze to release (23 days). After its limit a train is inconclusive with reason `support_calendar_outdated`. Observations and findings state the review date as `policy_reviewed_on`. [Elastic lifecycle policy](https://www.elastic.co/support/eol) · [Elastic releases](https://github.com/elastic/elasticsearch/releases) · [Elastic release API](https://elastic-release-api.s3.us-west-2.amazonaws.com/public/future-releases.json)

The Community finding `SCRIBE-HTTP-APP-RELEASE-ELASTICSEARCH-EOL` means upstream security maintenance has ended for this release train. Elastic's published Support Term is a separate run observation and can extend beyond the maintenance cutoff. Deployment support remains unknown because contractual entitlement and downstream maintenance cannot be measured from the root response.

Run the Community profile, mapper and fixed-clock fixtures from this repository with:

```sh
python3 scribe/tests/http-app-release/verify_community.py /path/to/app-scanner
python3 scribe/tests/clock/verify.py /path/to/app-scanner -run '^TestElasticsearch'
```

The scanner checkout needs the selected-origin GET and its receipt timestamp, plus the Go release helper Lua binding. Verification used a combined scanner checkout at `4e5ce1a` with Scribe `3f7096026a88`. [Selected origin](https://github.com/SiriusScan/app-scanner/pull/32) · [Receipt timestamp](https://github.com/SiriusScan/app-scanner/pull/44) · [Scanner helper pin](https://github.com/SiriusScan/app-scanner/pull/36) · [Release helper](https://github.com/SiriusScan/scribe/pull/29)
