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

The module sends one credentialless `GET` per invocation to the selected TCP origin and supplied path. It adds the fixed query `action=query&meta=siteinfo&siprop=general&format=json&formatversion=2`. It leaves redirects unfollowed and treats absent, partial, ambiguous or intermediary-marked responses as inconclusive. The MediaWiki core Action API emits `query.general.generator` directly from `MW_VERSION`. The rule requires this field in a complete Siteinfo response with the surrounding runtime fields and a published stable patch number. A fully emulated Siteinfo response can reproduce the same evidence. [API documentation](https://www.mediawiki.org/wiki/API:Siteinfo) · [Core response construction](https://github.com/wikimedia/mediawiki/blob/1.44.6/includes/api/ApiQuerySiteinfo.php#L231-L254)

The pinned calendar covers the published patch releases of 1.42–1.47 as of 2026-12-11. The receipt timestamp comes from the scanner. The whole UTC day or month published as the end-of-life window is inconclusive because the sources give no more precise cutoff. The finding records upstream security-support status for core and leaves downstream patches and deployment support unknown. [Lifecycle table](https://www.mediawiki.org/wiki/Version_lifecycle) · [Stable release archives](https://releases.wikimedia.org/mediawiki/)

| Rank | Condition | Runtime evidence |
| --- | --- | --- |
| 167 | Drupal core EOL | Unknown. Core emits the major version in its public generator tag. Release files and assets do not establish the running patch release. [Core generator implementation](https://github.com/drupal/drupal/blob/11.0.0/core/modules/system/system.module#L607-L631) · [Release cycle](https://www.drupal.org/about/core/policies/core-release-cycles/schedule) |
| 168 | GitLab EOL | Unknown. The reviewed Help template gates the release label on sign-in and the version badge on user permissions. The Metadata API requires authentication. A public brand label cannot establish the release or edition. [Help template](https://github.com/gitlabhq/gitlabhq/blob/v16.11.0/app/views/help/index.html.haml#L7-L15) · [Badge gate](https://github.com/gitlabhq/gitlabhq/blob/v16.11.0/app/helpers/version_check_helper.rb#L6-L15) · [Metadata API](https://docs.gitlab.com/api/metadata/) · [Maintenance policy](https://docs.gitlab.com/policy/maintenance/) |
| 169 | Joomla core EOL | Unknown. The default document generator is generic. Asset media versions are cache keys and the exact core version shown by system information belongs to the administrator interface. [Document generator](https://github.com/joomla/joomla-cms/blob/5.4.0/libraries/src/Document/Document.php#L78-L83) · [Media version](https://github.com/joomla/joomla-cms/blob/5.4.0/libraries/src/Version.php#L238-L258) · [Release roadmap](https://developer.joomla.org/roadmap.html) |
| 170 | MediaWiki EOL | Implemented as `SCRIBE-WEB-PUBLISHED-RELEASE-MEDIAWIKI-EOL`. Requires an exact, published release declared by the selected installation's core Action API and an elapsed upstream security-support window. |
| 171 | Zabbix EOL | Unknown. The reviewed sign-in template suppresses the footer version. The setup/footer version identifies frontend code. `apiinfo.version` uses JSON-RPC POST and identifies the API version. The selected GET therefore supplies no confirmed running Zabbix server release. [Sign-in template](https://github.com/zabbix/zabbix/blob/6.0.0/ui/include/views/general.login.php#L94-L101) · [Setup template](https://github.com/zabbix/zabbix/blob/6.0.0/ui/setup.php#L175-L186) · [API method](https://www.zabbix.com/documentation/6.0/en/manual/api/reference/apiinfo/version) · [Lifecycle policy](https://www.zabbix.com/life_cycle_and_release_policy) |

Run the fixtures from the scripts checkout.

```sh
lua scribe/tests/web-published-release/clock_test.lua
python3 scribe/tests/web-published-release/verify_community.py /path/to/app-scanner
```

The Community fixture exercised the saved profile, origin-preserving GET, CLI-shared Go release parser, typed scanner mapping and source-aware report submission. It used combined scanner head `16158ba` with Scribe `3f7096026a88`. The submitted report also passed local Community API ingestion, PostgreSQL JSONB readback, source-aware API retrieval and static rendering with the Community vulnerability evidence components. [Selected origin](https://github.com/SiriusScan/app-scanner/pull/32) · [Profile arguments](https://github.com/SiriusScan/app-scanner/pull/33) · [Scanner parser pin](https://github.com/SiriusScan/app-scanner/pull/36) · [Receipt timestamp](https://github.com/SiriusScan/app-scanner/pull/44) · [Release parser](https://github.com/SiriusScan/scribe/pull/29)
