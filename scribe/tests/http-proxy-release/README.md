# HTTP proxy upstream release lifecycle

`http-proxy-release` is opt-in. It sends one credential-free origin-form `GET /` to each selected listener over the selected scheme. The result uses the headers from that response. It does not follow redirects, contact relay destinations, send proxy credentials, query management paths, or use target product and version hints.

## Profile policy

Set the following only for listeners under the same role and field contract.

```json
{
  "enabled_scripts": ["scribe:http-proxy-release"],
  "scribe_policy_args": {
    "http-proxy-release": {
      "proxy_role": "reverse-proxy",
      "proxy_release_header": "X-Listener-Release",
      "attest_proxy_release_header": true
    }
  }
}
```

Use `forward-proxy` or `reverse-proxy` for Squid and `reverse-proxy` for HAProxy. The example field name is illustrative. It is an operator-selected custom `X-*` response field, with a maximum name length of 64 characters. The listener must strip any upstream instances and generate exactly one value from its own running product and full release, for example `Squid/6.14` or `HAProxy/3.1.17`. The field must preserve any packaging, edition, build or prerelease qualifier so an ambiguous release can be left inconclusive. Set `attest_proxy_release_header` to true only when the operator has checked that the selected listener owns the declaration on every assessed response, including responses served from cache. A static response field from a backend application does not satisfy this contract. A role and a field name without the separate attestation leave attribution inconclusive even if the field contains a known release.

An unconfigured listener, a missing, duplicate, truncated or ambiguous field, an edition or release suffix, and an unsupported product or role leave the result inconclusive. A generic `Server` header, `Via` hop, HTTP 407, or Squid error indicator supplies no evidence about the selected proxy's release. HAProxy ordinarily does not advertise itself. The module has no independently attributable upstream-native declaration for either product within this observation scope. A stock listener without an operator-attested declaration remains evidence-limited.

## Lifecycle calendar

The scan uses the scanner's UTC timestamp at receipt of response headers. HTTP dates, profile settings, and client-provided version values have no influence on the clock. The local calendar is bounded to the upstream releases below and was checked on 2026-12-11. It does not assume that an unlisted branch is still supported or extrapolate new patch versions. The declaration is the calendar input. Typed evidence uses `declared_product`, `declared_release`, `declared_branch`, and `release_provenance = operator_attested`. It records the deployment's edition, patch state and support as unknown, and its source as unverified. Applicable distribution backports, paid support, and individual CVE prerequisites cannot be verified with this request.

| Product | Branch | Observed upstream releases | Effective UTC cutoff |
| --- | --- | --- | --- |
| HAProxy | 3.1 | 3.1.0–3.1.17 | 2026-04-01 |
| HAProxy | 2.9 | 2.9.0–2.9.15 | 2025-04-01 |
| HAProxy | 2.7 | 2.7.0–2.7.12 | 2024-04-06 |
| Squid | 4 | 4.1–4.17 | 2021-10-05 |
| Squid | 5 | 5.1–5.10 | 2024-10-02 |
| Squid | 6 | 6.1–6.14 | 2025-07-11 |

HAProxy publishes unmaintained status by quarter. The cutoff is the first UTC day after the quarter or after the last published release when later, as for 2.7.12. [HAProxy upstream schedule](https://www.haproxy.org/#down) · [2.7 changelog](https://www.haproxy.org/download/2.7/src/CHANGELOG)

Squid supports its latest stable version. The retirement dates for 4, 5 and 6 come from the lifecycle reference and are checked against actual upstream releases. The cutoff starts the following UTC day so a date with no confirmed timezone does not yield a same-day positive. Squid 5.10 was published on 2024-10-01 after the release of Squid 6.1, so the rule uses the later date as a conservative bound. The planned Squid 7.1 date was 2025-07-03 and the upstream changelog records the actual stable release on 2025-07-10. [Squid upstream versions](https://www.squid-cache.org/Versions/) · [Release schedule](https://wiki.squid-cache.org/ReleaseSchedule) · [Squid 5 release archive](https://www.squid-cache.org/Versions/v5/) · [Squid 7.1 changelog](https://github.com/squid-cache/squid/blob/SQUID_7_1/ChangeLog) · [Lifecycle reference](https://endoflife.date/squid)

`evaluation_cutoff_date` records the conservative cutoff used by the module. `published_lifecycle_window` preserves the published quarter or reference date. `end_of_support_date` is present when the sources support a specific day. A matched result maps to `SCRIBE-HTTP-PROXY-RELEASE-HAPROXY-EOL` or `SCRIBE-HTTP-PROXY-RELEASE-SQUID-EOL` as an operator-attested declaration evaluated against the upstream calendar, with an unknown security verdict. The published maintenance windows for covered Squid 7 and HAProxy 3.2 releases can yield a scoped `not_matched` with zero findings. The module leaves observations outside a documented window inconclusive.

## Verification

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-proxy-release/http-proxy-release.spec.lua \
  --output scribe/http-proxy-release.lua
python3 scribe/tests/http-proxy-release/verify.py /path/to/app-scanner
```

The fixture uses saved-profile admission, the Community scanner runner and mapper, the selected-origin HTTP adapter with UTC receipt time, and the shared native release matcher. The scanner checkout needs [selected-origin HTTP](https://github.com/SiriusScan/app-scanner/pull/32), [profile policy arguments](https://github.com/SiriusScan/app-scanner/pull/33), [UTC response receipt time](https://github.com/SiriusScan/app-scanner/pull/44), and a Scribe dependency with the [shared matcher](https://github.com/SiriusScan/scribe/pull/29) as pinned in [scanner PR 36](https://github.com/SiriusScan/app-scanner/pull/36). Update the manifest digest after recomposing the source.
