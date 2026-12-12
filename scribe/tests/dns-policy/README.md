# DNS Policy (`SCRIBE-DNS-POLICY-*`) Fixtures

`scribe/dns-policy.lua` implements all six `dns-policy` rows of
`sirius-network-catalog/implementation-plan.csv`. The app-scanner mapper builds
`SCRIBE-<module id>-<finding id>`, so these VIDs can only come from the module
whose manifest id is `dns-policy`.

| Rank | Emitted VID | `check` | Capability | Scope |
| ---: | --- | --- | --- | --- |
| 83 | `SCRIBE-DNS-POLICY-DNSSEC-EXPIRED` | omitted or `dnssec_expired` (default) | `dns.dnssec_rrset` | Every cryptographically verified signature from an operator-trust-anchored zone key covering the designated authoritative RRset is strictly outside its RFC 1982 validity window beyond configured clock uncertainty, with no valid alternate signature, no unverifiable unsupported-algorithm trusted signature, and a reliable host observation clock (RFC 4034 / RFC 4035). |
| 43 | `SCRIBE-DNS-POLICY-OPEN-RECURSION` | `open_recursion` or `open_recursion_and_dns_version` | `dns.recursion_probe` | From an `external` vantage, one RD=1 probe for an operator-chosen name receives a non-truncated, non-authoritative NOERROR reply with RA=1 and at least one answer. Answer data is never retained. |
| 129 | `SCRIBE-DNS-POLICY-DNS-VERSION` | `dns_version` or `open_recursion_and_dns_version` | `dns.chaos_txt` | From an `external` vantage, CHAOS TXT `version.bind` discloses a recognizable exact release (self-reported, masked banners ignored). |
| 44 | `SCRIBE-DNS-POLICY-TRANSFER` | `transfer` | `dns.axfr_summary` | With `disallow_axfr=true`, an unauthenticated TCP AXFR completes (counts and serial only; no record contents or names retained). |
| 84 | `SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH` | `dnssec_ds_mismatch` | `dns.ds_check` | With `ds_validated=true`, the operator-supplied parent DS RRset (`trust_anchor_ds`, optional `trust_anchor_ds_alt`, SHA-256/SHA-384) matches no eligible child DNSKEY. |
| 136 | `SCRIBE-DNS-POLICY-ZONEMD-FAILURE` | `zonemd_failure` | `dns.zonemd_verify` | With `zonemd_authenticated=true`, a supported RFC 8976 ZONEMD fails verification against a complete same-serial TCP AXFR snapshot. |

## Check Selection and Compatibility

- Without a `check` argument the module behaves exactly as before: only the
  DNSSEC check runs, with the same arguments, dispatch, 0/1/2-query budget and
  output. Saved profiles created for the DNSSEC slice keep their behaviour.
- Every other check is opt-in through `check`, and is skipped before any dial
  unless `endpoint_ip` and `endpoint_port` name the assessed endpoint
  (`endpoint_protocol` optionally pins the transport). `transfer` and
  `zonemd_failure` also require plaintext TCP. Each evaluated condition uses one
  bounded capability exchange.
- Missing policy scope or attestation (`vantage_class`, `policy_id`,
  `zone_name`, `disallow_axfr`, `ds_validated`, `zonemd_authenticated`,
  `trust_anchor_ds`) yields `unknown` with zero queries.
- On a scanner that does not register an opt-in check's capability, the module
  is still admitted (the runner only warns and lists it as unsupported). The
  first call to the missing capability is denied by the SDK before any I/O: the
  task ends `failed` with verdict `unknown`, zero dials and zero records, and no
  further capability is called in that run. The default DNSSEC check never
  calls the opt-in capabilities.

## Trust Model, Bounds, and Constraints

- **Strictly bounded non-recursive lookups (`RD=0`, EDNS0 `DO=1`)**: Queries are pinned strictly to the selected UDP or plaintext TCP authoritative endpoint (`target.IP`/`target.Host` and `target.Port`). No zone transfers (`AXFR`/`IXFR`), no `ANY` queries, no zone walking or discovery, no CNAME following, no retries or protocol fallback, no third-party resolvers, and no TLS endpoints.
- **Request budget**:
  - **0 queries** when policy scope, trust anchor, or clock reliability attestation is missing/invalid, or when the endpoint is skipped/TLS.
  - **1 query** when `rrset_name == zone_name` and `rrtype == "DNSKEY"`, or when `DNSKEY` validation fails before querying a non-`DNSKEY` RRset.
  - **At most 2 queries** (`DNSKEY` at `zone_name`, then `<rrtype>` at `rrset_name`).
- **Explicit operator-controlled trust anchor**: Signer key trust is established live by hashing eligible (`ZoneKey`, non-revoked per RFC 5011, `Protocol=3`) live `DNSKEY` records against operator-supplied SHA-256 (`digest_type=2`) or SHA-384 (`digest_type=4`) DS trust anchor(s) (`trust_anchor_ds`, optional `trust_anchor_ds_alt` for KSK rollover) and verifying `RRSIG(DNSKEY)` and `RRSIG(<rrtype>)` cryptographically using Go stdlib crypto over canonical RFC 4034/4035 RRsets. Never uses inventory or previously observed keys as evidence, and never treats an unverified or untrusted signature's expiry timestamp as a finding.
- **Supported algorithms & valid alternates**: Supports DNSSEC verification for algorithms `5` (`RSASHA1`), `7` (`RSASHA1-NSEC3-SHA1`), `8` (`RSASHA256`), `10` (`RSASHA512`), `13` (`ECDSAP256SHA256`), `14` (`ECDSAP384SHA384`), and `15` (`ED25519`). Any currently valid alternate signature produces a clean negative (`not_matched`, 0 findings). An applicable signature matching a trusted key with an unsupported algorithm (e.g., `16` Ed448) yields `unknown` (`unsupported_algorithm`) when no supported valid signature exists.
- **Clock reliability and uncertainty**: Requires explicit `clock_reliable = true` policy attestation plus Go runtime wall-clock sanity (`observed_at_unix >= 2024-01-01T00:00:00Z`), and applies `+/- clock_uncertainty_seconds` (default `300`, range `0..86400`) around every signature's RFC 1982 inception and expiration boundaries. Signatures inside the uncertainty band yield `unknown` (`clock_uncertain`).

## Policy Arguments

Admitted via Community scan profiles (`scribe_policy_args` in `SiriusScan/Sirius#231` and `SiriusScan/app-scanner#33` + DNSSEC profile policy types):

- `zone_name` (`type: "dns-name"`, required): authoritative zone apex (ASCII DNS name; IP literals and trailing dots rejected).
- `rrset_name` (`type: "dns-name"`, optional, defaults to `zone_name`): owner name of the designated RRset; must equal `zone_name` or be a subdomain of `zone_name`.
- `rrtype` (`type: "enum"`, required): one of `SOA`, `NS`, `A`, `AAAA`, `MX`, `TXT`, `DNSKEY`, `CAA`.
- `trust_anchor_ds` (`type: "dnssec-ds"`, required): canonical DS trust anchor `"<key_tag> <algorithm> <digest_type> <hex_digest>"` (`digest_type` 2 or 4).
- `trust_anchor_ds_alt` (`type: "dnssec-ds"`, optional): alternate DS trust anchor for KSK rollover.
- `vantage_class` (`type: "enum"`, required): `internal`, `external`, or `loopback`.
- `clock_uncertainty_seconds` (`type: "integer"`, optional, `0..86400`, default `300`): symmetric clock skew uncertainty window in seconds.
- `clock_reliable` (`type: "boolean"`, required `true` to assert expiry): operator attestation that the scanner host clock is synchronized within `clock_uncertainty_seconds`.

Opt-in check arguments:

- `check` (`type: "enum"`): `dnssec_expired` (default), `open_recursion`,
  `dns_version`, `open_recursion_and_dns_version`, `transfer`,
  `dnssec_ds_mismatch`, `zonemd_failure`.
- `endpoint_ip` (`host`), `endpoint_port` (`integer`, `1..65535`),
  `endpoint_protocol` (`enum`: `udp`, `tcp`): endpoint pins (required for every
  check except `dnssec_expired`).
- `policy_id` (`identifier`, required for `open_recursion` / `dns_version`),
  `probe_domain` (`dns-name`, default `example.com`), `probe_qtype` (`enum`:
  `A`, `AAAA`, `TXT`, `NS`; default `A`).
- `disallow_axfr`, `ds_validated`, `zonemd_authenticated` (`boolean`): operator
  attestations required by `transfer`, `dnssec_ds_mismatch` and
  `zonemd_failure`. `dnssec_ds_mismatch` reads the parent DS RRset from
  `trust_anchor_ds` / `trust_anchor_ds_alt` and the zone from `zone_name`.

## Verification

DNSSEC fixtures (package `scribe`, direct engine plus mapper), including the
opt-in checks failing closed when their capability is not granted. Needs the
`dns.dnssec_rrset` extension (app-scanner#48):

```sh
python3 scribe/tests/dns-policy/verify_community.py /path/to/app-scanner
```

Opt-in checks end to end through saved-profile admission, the Scribe phase and
the mapper (package `scan`). Needs app-scanner#48, #49, #57 and #58:

```sh
python3 scribe/tests/dns-policy/verify_profile.py /path/to/app-scanner
```

Fail-closed behaviour on scanners lacking some or all opt-in capabilities
(for example app-scanner `main`, or `main` + #48 + #49):

```sh
python3 scribe/tests/dns-policy/verify_profile.py --fail-closed /path/to/app-scanner
```
