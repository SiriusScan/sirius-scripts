# DNS Policy (`SCRIBE-DNS-POLICY-DNSSEC-EXPIRED`) Fixtures

This module implements the first slice of the `dns-policy` collector from
`sirius-network-catalog/conditions.csv`: **`SCRIBE-DNS-POLICY-DNSSEC-EXPIRED`**.

| Emitted VID | Scope |
| --- | --- |
| `SCRIBE-DNS-POLICY-DNSSEC-EXPIRED` | Every cryptographically verified signature from an operator-trust-anchored zone key covering the designated authoritative RRset is strictly outside its RFC 1982 validity window beyond configured clock uncertainty, with no valid alternate signature, no unverifiable unsupported-algorithm trusted signature, and a reliable host observation clock (RFC 4034 / RFC 4035). |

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

## Deferred `dns-policy` Catalog Rows

Outside this first slice and not emitted by this module:
`SCRIBE-DNS-POLICY-OPEN-RECURSION`, `SCRIBE-DNS-POLICY-TRANSFER`,
`SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH`, `SCRIBE-DNS-POLICY-DNS-VERSION`,
and `SCRIBE-DNS-POLICY-ZONEMD-FAILURE`.

## Verification

Run the loopback signed-DNSSEC fixtures against an `app-scanner` checkout with
the `dns.dnssec_rrset` capability extension:

```sh
python3 scribe/tests/dns-policy/verify_community.py /path/to/app-scanner
```
