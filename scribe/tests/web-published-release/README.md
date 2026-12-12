# Web-published upstream release lifecycle

Enable `scribe:web-published-release` and select the public MediaWiki Action API path in the saved scan profile.

```json
{
  "enabled_scripts": ["scribe:web-published-release"],
  "scribe_policy_args": {
    "web-published-release": {
      "siteinfo_path": "/w/api.php"
    }
  }
}
```

Supply exactly one path per invocation. Use `drupal_path` for a selected public Drupal HTML page, `siteinfo_path` for the MediaWiki Action API, or `zabbix_api_path` for the Zabbix JSON-RPC endpoint. The [affected-release review](#affected-release-review) adds `wordpress_path`, `joomla_manifest_path` and `phpmyadmin_path`. The module sends one credentialless request to the selected TCP origin and path.

Drupal and MediaWiki use GET. MediaWiki adds the fixed query `action=query&meta=siteinfo&siprop=general&format=json&formatversion=2`. It leaves redirects unfollowed and treats absent, partial, ambiguous or intermediary-marked responses as inconclusive. The MediaWiki core Action API emits `query.general.generator` directly from `MW_VERSION`. The rule requires this field in a complete Siteinfo response with the surrounding runtime fields and a published stable patch number. A fully emulated Siteinfo response can reproduce the same evidence. [API documentation](https://www.mediawiki.org/wiki/API:Siteinfo) · [Core response construction](https://github.com/wikimedia/mediawiki/blob/1.44.6/includes/api/ApiQuerySiteinfo.php#L231-L254)

Drupal uses the core-generated `X-Generator` header and requires a published whole-major cutoff. It records an integer `release_major` and `release_precision=major`. Drupal 8 uses November 17, 2021 because upstream's release history records 8.9.20 on that date after the original November 2 cutoff announcement. [Drupal 7 core generator](https://github.com/drupal/drupal/blob/7.103/includes/common.inc#L333-L345) · [Drupal 8 release announcement](https://www.drupal.org/psa-2021-06-29) · [Drupal 8.9.20](https://www.drupal.org/project/drupal/releases/8.9.20) · [Whole-major lifecycle history](https://www.drupal.org/about/core/policies/core-release-cycles/schedule#major-eol)

The Zabbix rule sends a fixed, read-only JSON POST for `apiinfo.version` with empty parameters and ID 1. It checks the first-party frontend response shape for the release branch, correlates the ID and matches an exact published version. The reply reports the frontend API release. There is no daemon version in it. The pinned calendar covers 6.0 LTS through the documented end of Limited Support and 7.2 as unsupported as of December 11, 2026, when upstream's 7.2 docs marked the branch unsupported. The exact 7.2 cutoff is left unset. [Zabbix API method and branch status](https://www.zabbix.com/documentation/7.2/en/manual/api/reference/apiinfo/version) · [6.0 and 7.2 source archives](https://cdn.zabbix.com/zabbix/sources/) · [Limited Support calendar](https://www.zabbix.com/life_cycle_and_release_policy)

The MediaWiki calendar covers published patch releases of 1.42–1.47 as of 2026-12-11. The receipt timestamp comes from the scanner. The whole UTC day or month published as the end-of-life window is inconclusive because the sources give no more precise cutoff. The finding records upstream security-support status for core and leaves downstream patches and deployment support unknown. [Lifecycle table](https://www.mediawiki.org/wiki/Version_lifecycle) · [Stable release archives](https://releases.wikimedia.org/mediawiki/)

| Rank | Condition | Runtime evidence |
| --- | --- | --- |
| 167 | Drupal core EOL | Implemented as `SCRIBE-WEB-PUBLISHED-RELEASE-DRUPAL-CORE-EOL` for runtime-declared majors 7, 8 and 9, after the respective whole-major cutoffs. [Drupal 7 policy](https://www.drupal.org/psa-2023-06-07) · [Drupal 9 policy](https://www.drupal.org/psa-2023-11-01) |
| 168 | GitLab EOL | Unknown. The reviewed Help template gates the release label on sign-in and the version badge on user permissions. The Metadata API requires authentication. A public brand label cannot establish the release or edition. [Help template](https://github.com/gitlabhq/gitlabhq/blob/v16.11.0/app/views/help/index.html.haml#L7-L15) · [Badge gate](https://github.com/gitlabhq/gitlabhq/blob/v16.11.0/app/helpers/version_check_helper.rb#L6-L15) · [Metadata API](https://docs.gitlab.com/api/metadata/) · [Maintenance policy](https://docs.gitlab.com/policy/maintenance/) |
| 169 | Joomla core EOL | Unknown. The default document generator is generic. Asset media versions are cache keys and the exact core version shown by system information belongs to the administrator interface. [Document generator](https://github.com/joomla/joomla-cms/blob/5.4.0/libraries/src/Document/Document.php#L78-L83) · [Media version](https://github.com/joomla/joomla-cms/blob/5.4.0/libraries/src/Version.php#L238-L258) · [Release roadmap](https://developer.joomla.org/roadmap.html) |
| 170 | MediaWiki EOL | Implemented as `SCRIBE-WEB-PUBLISHED-RELEASE-MEDIAWIKI-EOL`. Requires an exact, published release declared by the selected installation's core Action API and an elapsed upstream security-support window. |
| 171 | Zabbix EOL | Implemented as `SCRIBE-WEB-PUBLISHED-RELEASE-ZABBIX-EOL` for the declared web frontend API release. An unsupported branch or passed cutoff refers to the frontend. The server daemon and other release branches remain unknown. |

## Affected-release review

The module also carries the WordPress, Drupal, Joomla and phpMyAdmin core affected-release review that was developed as `cms-release` (PR #58). It covers the same 121 catalog rows with the same rules, extractors and finding contract, so each match still maps to `SIRIUS-REVIEW-<CVE>` (zero risk, empty `CVEID`, `evidence_class=affected_release`, tags `scribe` and `patch-review`). The review is opt-in. Lifecycle-only profiles behave as before.

```json
{
  "enabled_scripts": ["scribe:web-published-release"],
  "scribe_policy_args": {
    "web-published-release": {
      "endpoint_ip": "192.0.2.10",
      "endpoint_port": 443,
      "wordpress_path": "/",
      "review_affected_releases": true
    }
  }
}
```

| Product | Resource argument | Typical resource | Attribution and precision | Rows |
| --- | --- | --- | --- | ---: |
| WordPress | `wordpress_path` | `/` or `/feed/` | `<meta name="generator" content="WordPress X.Y[.Z]">` or an RSS/Atom generator (`X.Y` normalizes to `X.Y.0`) | 34 |
| Drupal | `drupal_path` | `/CHANGELOG.txt` or an HTML page | Exact `Drupal X.Y.Z` (`6.Y`/`7.Y` accepted) whose major agrees with `X-Generator`; a major-only generator stays unknown | 33 |
| Joomla | `joomla_manifest_path` | `/administrator/manifests/files/joomla.xml` | Joomla manifest markers (`<name>files_joomla</name>` or `<extension>`, no third-party name) with an exact `<version>X.Y.Z</version>` | 36 |
| phpMyAdmin | `phpmyadmin_path` | `/` | Explicit `phpMyAdmin` attribution with an exact 3- or 4-part release | 18 |

- `wordpress_path`, `joomla_manifest_path` and `phpmyadmin_path` require `review_affected_releases=true`. With `drupal_path`, the flag adds the review to the lifecycle check. Both evaluate the same response, so the invocation still sends one request.
- The review rejects distribution and backport tokens (`+deb`, `ubuntu`, `el8` and similar), prereleases (`-rc1`, `-beta`, `-alpha`, `-dev`), cross-product generator signals, non-core Joomla manifests and markers inside HTML comments. It records no finding when any of these appear.
- A truncated response, one above 512 KiB, or one whose status is not 200 is inconclusive. Lifecycle rules keep their 16 KiB response window.
- If the scanner lacks the `release` comparator (app-scanner PR #36), a review invocation returns `release_comparator_unavailable` before any request. That includes the Drupal lifecycle read it would otherwise share.
- `endpoint_ip` and `endpoint_port` are optional and must be supplied together. When present, the module skips every other endpoint before any request. They apply to lifecycle and review invocations alike.
- The module returns `verdict=unknown` for every outcome. A clean review is reported as `not_matched` in `assessment.observations.affected_release_review`. `cms-release` returned `not_vulnerable` instead. The engine reports that verdict as `skipped` unless the target matches the module's declared match hints.
- `cms-release` defaulted to a resource per product and retried the alternate HTTP scheme. This module reads only the operator-selected resource on the scheme from the scan's TLS fact.

The review fixture in `affected_release_test.go` ports every `cms-release` case. It adds a Drupal 9 page that yields the lifecycle finding and nine review records from one request, and WordPress 4.4.1, which matches 29 rules, the most of any cataloged release.

## Running the fixtures

Run the fixtures from the scripts checkout.

```sh
lua scribe/tests/web-published-release/clock_test.lua
lua scribe/tests/web-published-release/review_guard_test.lua
python3 scribe/tests/web-published-release/verify_community.py /path/to/app-scanner
python3 scribe/tests/web-published-release/verify_community.py --fail-closed /path/to/app-scanner-main
```

The first `verify_community.py` command needs a scanner with app-scanner PRs #36 and #52, the latter stacked on #44 and #32. `--fail-closed` runs only the review fail-closed fixture. It is meaningful on a scanner that has the selected-origin GET (#32) but not the release comparator (#36), as well as on `main`.

The fixtures exercise saved profiles, origin-preserving GET and POST, the shared Go release parser, typed scanner mapping and source-aware report submission. They used combined scanner head `1043f79` with Scribe `3f7096026a88`. Local Docker fixtures served Drupal 9.5.11 and the Zabbix 7.2.15 and 6.0.40 frontends. The scanner emitted Drupal and Zabbix 7.2 findings and no Zabbix 6.0 finding during its Limited Support term. All three condition records passed Community API ingestion, PostgreSQL JSONB readback, source-aware API retrieval and static rendering with the Community vulnerability evidence components. [Selected origin](https://github.com/SiriusScan/app-scanner/pull/32) · [Profile arguments](https://github.com/SiriusScan/app-scanner/pull/33) · [Scanner parser pin](https://github.com/SiriusScan/app-scanner/pull/36) · [Receipt timestamp](https://github.com/SiriusScan/app-scanner/pull/44) · [Release parser](https://github.com/SiriusScan/scribe/pull/29)

To repeat the live-service check, set `WEB_RELEASE_DRUPAL`, `WEB_RELEASE_ZABBIX` and `WEB_RELEASE_ZABBIX_SUPPORTED` to the matching local fixtures' loopback `IP:port`. The fixtures request Drupal's `/user/login` and the Zabbix frontends' `/api_jsonrpc.php`. Set `WEB_RELEASE_REPORT_DIR` to an existing directory to export the positive source-aware reports. [Selected-origin JSON POST](https://github.com/SiriusScan/app-scanner/pull/52)
