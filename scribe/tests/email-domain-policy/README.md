# Email domain policy fixtures

The module evaluates published DNS configuration for an operator-designated
mail domain against the selected authoritative DNS endpoint (UDP or plaintext
TCP). Each invocation sends non-recursive (`RD=0`) queries strictly to the
selected endpoint, performs no DNS walks, follows no CNAME/include/redirect
targets, sends no mail, uses no third-party resolver, and ignores forged or
user-supplied records.

| Emitted VID | Scope |
| --- | --- |
| `SCRIBE-EMAIL-DOMAIN-POLICY-SPF-DUPLICATE` | Complete authoritative TXT RRset for the designated mail domain publishes more than one distinct SPF version-1 record (RFC 7208 §3.2/§4.5). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ALL` | Complete authoritative TXT RRset has a single syntactically valid SPF version-1 record whose effective policy provably reaches `+all` (or default-`+` `all`) without earlier blocking mechanisms or unfollowed DNS lookups (RFC 7208 §4.6/§5.1). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-MX-NULL-CONFLICT` | Complete authoritative MX RRset for the designated mail domain contains both a preference-0 null MX (`.`) and at least one ordinary mail exchanger (RFC 7505 §3/§4.1). |

## Policy arguments and request budget

Required policy arguments (admitted via Community profile `scribe_policy_args`
and trusted manifest `policy_args` in `SiriusScan/Sirius#231` and
`SiriusScan/app-scanner#33`):

- `mail_domain` (`type: "host"`): operator-designated ASCII LDH mail domain (IP literals and trailing dots are rejected).
- `policy_id` (`type: "identifier"`): named deployment policy identifier.
- `vantage_class` (`type: "enum"`): `internal`, `external`, or `loopback`.

Optional boolean arguments:

- `check_spf` (`type: "boolean"`, default `true`): query `TXT` for `mail_domain`.
- `check_mx` (`type: "boolean"`, default `true`): query `MX` for `mail_domain`.

Request budget: **0 queries** when policy arguments are missing/invalid or the
endpoint is skipped/TLS; **1 query** when only one of `check_spf`/`check_mx` is
enabled; **at most 2 queries** (`TXT` + `MX`, `RD=0`) per invocation.

Unauthoritative (`AA=0`), truncated (`TC=1` or RRset cap), CNAME, unexpected
answer RR, non-`NOERROR`, malformed, or DNS-lookup-dependent SPF records return
`unknown` with zero findings. Raw TXT values and MX exchange hostnames are
omitted from output and mapped vulnerability records.

Deferred catalog rows outside this single-domain non-walking slice:
`SPF-ABSENT`, `DMARC-ABSENT`, `DMARC-MONITOR`, `DKIM-SHORT`,
`MTA-STS-INVALID`, `MTA-STS-TESTING`, and `DANE-BOGUS`.

## Verification

Run the loopback fixture against an `app-scanner` checkout with the bounded
`dns.query` adapter:

```sh
python3 scribe/tests/email-domain-policy/verify_community.py /path/to/app-scanner
```
