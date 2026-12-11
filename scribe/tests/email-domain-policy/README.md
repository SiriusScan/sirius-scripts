# Email domain policy fixtures

The module evaluates published DNS configuration for an operator-designated
mail domain against the selected authoritative DNS endpoint (UDP or plaintext
TCP). Each invocation sends non-recursive (`RD=0`) queries strictly to the
selected endpoint, performs no DNS walks, follows no CNAME/DNAME/include/redirect
targets, sends no mail, uses no third-party resolver, and ignores forged or
user-supplied records.

| Emitted VID | Scope |
| --- | --- |
| `SCRIBE-EMAIL-DOMAIN-POLICY-SPF-DUPLICATE` | Complete authoritative TXT RRset for the designated mail domain publishes more than one distinct SPF version-1 record (RFC 7208 §3.2/§4.5). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ALL` | Complete authoritative TXT RRset has a single syntactically valid SPF version-1 record whose effective policy provably reaches `+all` (or default-`+` `all`) without earlier blocking mechanisms or unfollowed DNS lookups (RFC 7208 §4.6/§5.1). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ABSENT` | Configured sending domain (`require_spf=true`) has an authoritative, complete DNS answer (non-SPF TXT RRset) or complete RFC 2308 denial (NODATA or NXDOMAIN with covering SOA and no referral NS) containing no SPF version-1 record (RFC 7208 §4.3-4.5). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-MONITOR` | Under a named enforcement policy (`require_dmarc_enforcement=true`), the exact `_dmarc.<mail_domain>` authoritative complete TXT RRset publishes a single valid non-PSD DMARC1 record with `p=none` (RFC 7489 §6.3-6.4 / RFC 9989 §5). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-MX-NULL-CONFLICT` | Complete authoritative MX RRset for the designated mail domain contains both a preference-0 null MX (`.`) and at least one ordinary mail exchanger (RFC 7505 §3/§4.1). |

## Policy arguments and request budget

Required policy arguments (admitted via Community profile `scribe_policy_args`
and trusted manifest `policy_args` in `SiriusScan/Sirius#231` and
`SiriusScan/app-scanner#33`):

- `mail_domain` (`type: "host"`): operator-designated ASCII LDH mail domain (IP literals and trailing dots are rejected).
- `policy_id` (`type: "identifier"`): named deployment policy identifier.
- `vantage_class` (`type: "enum"`): `internal`, `external`, or `loopback`.

Optional boolean arguments:

- `check_spf` (`type: "boolean"`, default `true`): query `<mail_domain> IN TXT`.
- `check_mx` (`type: "boolean"`, default `true`): query `<mail_domain> IN MX`.
- `require_spf` (`type: "boolean"`, default `false`): evaluate `SPF-ABSENT` on the `<mail_domain> IN TXT` result for a designated sending domain (0 extra queries).
- `require_dmarc_enforcement` (`type: "boolean"`, default `false`): query `_dmarc.<mail_domain> IN TXT` and evaluate `DMARC-MONITOR` against an exact-domain policy.

Request budget: **0 queries** when policy arguments are missing/invalid or the
endpoint is skipped/TLS; **1–2 queries** when `require_dmarc_enforcement` is
omitted/`false`; **at most 3 queries** (`<mail_domain> TXT`, `_dmarc.<mail_domain> TXT`,
`<mail_domain> MX`, all `RD=0`) per invocation.

Unauthoritative (`AA=0`), truncated (`TC=1` or RRset cap), referral (`NS` in
Authority), incomplete negative denial (missing/non-covering SOA), CNAME/DNAME,
unexpected answer RR, `SERVFAIL`/`REFUSED`, malformed or multiple DMARC records,
`psd=y`, partial `pct<100`, RFC 9989 `t=y` on enforcing `p`, or missing exact
`_dmarc.<mail_domain>` (ambiguous ancestry / additional DNS scope needed) return
`unknown` with zero findings. Raw TXT values, `rua`/`ruf` URIs, and MX exchange
hostnames are omitted from output and mapped vulnerability records.

Deferred catalog rows outside this single-domain non-walking slice:
`DMARC-ABSENT`, `DKIM-SHORT`, `MTA-STS-INVALID`, `MTA-STS-TESTING`, and
`DANE-BOGUS`.

## Verification

Run the loopback fixtures (and optional saved-profile admission regression with
`app-scanner#33`):

```sh
python3 scribe/tests/email-domain-policy/verify_community.py /path/to/app-scanner \
  --policy-args-scanner /path/to/policy-args-app-scanner
```
