# Email domain policy fixtures

The module evaluates published DNS configuration for an operator-designated
mail domain against the selected authoritative DNS endpoint (UDP or plaintext
TCP). Each invocation sends non-recursive (`RD=0`) queries strictly to the
selected endpoint, performs no DNS walks or selector enumeration, follows no
CNAME/DNAME/include/redirect targets, sends no mail, uses no third-party
resolver, and ignores forged or user-supplied records.

| Emitted VID | Scope |
| --- | --- |
| `SCRIBE-EMAIL-DOMAIN-POLICY-SPF-DUPLICATE` | Complete authoritative TXT RRset for the designated mail domain publishes more than one distinct SPF version-1 record (RFC 7208 §3.2/§4.5). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ALL` | Complete authoritative TXT RRset has a single syntactically valid SPF version-1 record whose effective policy provably reaches `+all` (or default-`+` `all`) without earlier blocking mechanisms or unfollowed DNS lookups (RFC 7208 §4.6/§5.1). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ABSENT` | Configured sending domain (`require_spf=true`) has an authoritative, complete DNS answer (non-SPF TXT RRset) or complete RFC 2308 denial (NODATA or NXDOMAIN with covering SOA and no referral NS) containing no SPF version-1 record (RFC 7208 §4.3-4.5). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-MONITOR` | Under a named enforcement policy (`require_dmarc_enforcement=true`), the exact `_dmarc.<mail_domain>` authoritative complete TXT RRset publishes a single valid non-PSD DMARC1 record with `p=none` (RFC 7489 §6.3-6.4 / RFC 9989 §5). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-DKIM-SHORT` | Observed property: for a supplied active selector (`dkim_selector`), the unique authoritative complete `<selector>._domainkey.<mail_domain>` TXT RRset publishes a valid RFC 6376 / RFC 8301 RSA SubjectPublicKeyInfo key whose actual public modulus is shorter than 1024 bits. Empty revoked keys (`p=`) and non-RSA keys (such as Ed25519) are distinct non-matching states. |
| `SCRIBE-EMAIL-DOMAIN-POLICY-MX-NULL-CONFLICT` | Complete authoritative MX RRset for the designated mail domain contains both a preference-0 null MX (`.`) and at least one ordinary mail exchanger (RFC 7505 §3/§4.1). |
| `SCRIBE-EMAIL-DOMAIN-POLICY-DANE-BOGUS` | Opt-in (`check_dane=true`), observed on the pinned SMTP endpoint only: STARTTLS completes, at least one operator-supplied DNSSEC-validated TLSA association uses supported usage/selector/matching parameters, and none of the supplied associations (primary or rollover) matches the presented certificate chain (RFC 6698 / RFC 7672). Requires the `dns.dane_smtp_check` capability (`SiriusScan/app-scanner#58`). |

## Policy arguments and request budget

Arguments admitted via Community profile `scribe_policy_args` and trusted
manifest `policy_args` (`SiriusScan/Sirius#231`, `SiriusScan/app-scanner#33`):

- `mail_domain` (`type: "host"`): required operator-designated ASCII LDH mail/signing domain (IP literals and trailing dots are rejected).
- `policy_id` (`type: "identifier"`): required for policy-class checks (SPF, DMARC, MX); may be omitted for observed-only `dkim_selector` invocations.
- `vantage_class` (`type: "enum"`): `internal`, `external`, or `loopback` (required with `policy_id`).
- `check_spf` (`type: "boolean"`, default `true`): query `<mail_domain> IN TXT` when policy context is present.
- `check_mx` (`type: "boolean"`, default `true`): query `<mail_domain> IN MX` when policy context is present.
- `require_spf` (`type: "boolean"`, default `false`): evaluate `SPF-ABSENT` on the `<mail_domain> IN TXT` result for a designated sending domain (0 extra queries).
- `require_dmarc` (boolean, default false) enables RFC 9989 discovery for rank 78. The module reports absence only when the selected endpoint gives a complete authoritative answer without a DMARC candidate at every applicable name. A referral or ambiguous candidate ends discovery with an unknown result.
- `require_dmarc_enforcement` (`type: "boolean"`, default `false`): query `_dmarc.<mail_domain> IN TXT` and evaluate `DMARC-MONITOR` against an exact-domain policy.
- `dkim_selector` (`type: "identifier"`, optional): active DKIM selector to query at `<dkim_selector>._domainkey.<mail_domain> IN TXT` for `DKIM-SHORT`.
- `check_dane` (`type: "boolean"`, default `false`): enables the SMTP DANE check for `DANE-BOGUS`. It never changes the DNS checks above; omitted or `false`, the module behaves and sends exactly what it sent before.
- `dane_endpoint_ip` (`type: "host"`) and `dane_endpoint_port` (`type: "integer"`, 1..65535): the single SMTP endpoint the DANE check may contact. Only a target with this exact IP and port takes the DANE path; it must be plaintext TCP (TLS targets are skipped). That invocation runs only the DANE check and sends no DNS query.
- `dane_mail_host` (`type: "host"`): MX host name used as the STARTTLS SNI (ASCII LDH; IP literals are rejected before any dial). It is never echoed into output.
- `dane_tlsa_record` / `dane_tlsa_record_rollover` (`type: "identifier"`): TLSA associations as `<usage>-<selector>-<matching_type>-<hex>` (for example `3-1-1-<64 hex>`). Supported SHA-256/SHA-512 associations with the wrong digest length are rejected before any dial. A rollover match suppresses the finding.
- `dane_tlsa_dnssec_validated` (`type: "boolean"`): the operator's attestation that the supplied TLSA RRset was DNSSEC-validated. Anything other than `true` yields `unknown` with zero dials.

Request budget: **0 queries** when arguments are missing/invalid or the
endpoint is skipped/TLS; **1 query** for observed-only `dkim_selector` (or
single-check invocations); **2 queries** for default SPF + MX; **at most 4 queries**
(`<mail_domain> TXT`, `_dmarc.<mail_domain> TXT`, `<dkim_selector>._domainkey.<mail_domain> TXT`,
`<mail_domain> MX`, all `RD=0`) per invocation with discovery disabled. Enabling discovery adds up to seven ancestor TXT queries, all sent to the same selected endpoint.

DANE budget (`check_dane=true`): **1 SMTP connection** on the pinned endpoint
(`dns.dane_smtp_check`: greeting, `EHLO`, `STARTTLS`, one TLS handshake,
`QUIT`) and **0** on every other endpoint. DNS endpoints keep the request
counts above. When the selection has no DNS check (no `policy_id` context and no
`dkim_selector`), every endpoint other than the pinned one is skipped before
any I/O.

On a runtime without `dns.dane_smtp_check` (for example app-scanner main
before #58) the module is still admitted and runs. The runner logs the
capability as unregistered and lists the module in `summary.Unsupported`. The
DNS checks keep their findings and request counts. Only the pinned DANE
invocation fails closed: the engine denies the capability call, the task is
recorded as failed (`capability "dns.dane_smtp_check" denied`), no SMTP
connection is opened and no record is emitted.

Unauthoritative (`AA=0`), truncated (`TC=1` or RRset cap), referral (`NS` in
Authority), incomplete negative denial (missing/non-covering SOA), CNAME/DNAME
aliases, multiple TXT records at a DKIM selector, malformed records, non-email
DKIM service (`s=`), or missing exact `_dmarc.<mail_domain>` with discovery disabled return `unknown` with zero findings. Raw TXT values, `p=` base64 key
blobs, `n=` notes, `rua`/`ruf` URIs, and MX exchange hostnames are omitted from
output and mapped vulnerability records.

Deferred catalog rows outside this slice:

- `SCRIBE-EMAIL-DOMAIN-POLICY-MTA-STS-INVALID` (rank 81) and `SCRIBE-EMAIL-DOMAIN-POLICY-MTA-STS-TESTING` (rank 82) remain **inconclusive (`unknown`)** under RFC 8461 and the current single-endpoint Scribe/Community evidence contract:
  1. Both catalog predicates require **two distinct live protocol origins in the same invocation**: the authoritative DNS TXT advertisement (`_mta-sts.<mail_domain> IN TXT` `v=STSv1; id=...`, RFC 8461 §3.1/§3.3/§4.1/§5.1) **and** the authenticated HTTPS policy document (`https://mta-sts.<mail_domain>/.well-known/mta-sts.txt`, RFC 8461 §3.2/§3.3). Operator scope or caller-supplied policy text cannot substitute for a live declaration.
  2. Each Scribe task is strictly confined to a single `(IP, Port, Protocol, TLS)` target: a plaintext DNS target cannot dial `mta-sts.<mail_domain>:443` without out-of-scope network access and third-party DNS resolution, and an HTTPS target cannot query `_mta-sts.<mail_domain> IN TXT` without out-of-scope DNS access or a third-party resolver.
  3. Community `app-scanner`'s `HTTPClient` (`internal/scribe/capabilities.go`) uses `InsecureSkipVerify: true` (`tls.verified = false`), so it does not authenticate HTTPS server certificates against a trust store as required by RFC 8461 §3.3.

## Verification

Run the loopback fixtures and saved-profile admission regression:

```sh
python3 scribe/tests/email-domain-policy/verify_community.py /path/to/app-scanner \
  --policy-args-scanner /path/to/policy-args-app-scanner
```

Run the opt-in DANE suite (saved-profile admission, scan phase, mapper and
submission) against app-scanner main + #58, and the fail-closed suite against
app-scanner main:

```sh
python3 scribe/tests/email-domain-policy/verify_profile.py /path/to/app-scanner-with-58
python3 scribe/tests/email-domain-policy/verify_profile.py --fail-closed /path/to/app-scanner-main
```
