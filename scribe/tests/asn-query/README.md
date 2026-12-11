# Offline ASN attribution

`scribe:asn-query` is an opt-in host observation. Set
`SIRIUS_GEOIP_ASN_DB` at scanner startup to a local GeoLite2-ASN MMDB v2 file.
The scanner reads a snapshot of the regular file, capped at 128 MiB to allow
for the ASN prefix table, and looks up the selected host's literal IPv4 or
IPv6 address. The operator manages database licensing and updates. An unset
path, unreadable or unsupported database, uncovered address, or absent or
invalid field yields no attribution.

The observation contains only the numeric `autonomous_system_number` declared
for the address in that database. Current routing verification and a complete
list of origins are outside the scope of this lookup. The port performs no DNS,
Team Cymru queries, or automatic downloads and emits no peers, prefixes, or
organization names. ASN values must be integers from 1 through 4294967294,
excluding the reserved 65535 under RFC 7300. Private-use and other special-use
ASNs in that range convey only what the database declared.

The scanner supplies the measurement as `args.ip_asn.autonomous_system_number`.
The vulnerability verdict is always `unknown` and the module emits no findings.
Absent or malformed measurements yield an inconclusive result.

From the catalog root, run `python3 -B scribe/tests/asn-query/test_asn_query.py`.
Set `SCRIBE_CLI` to pick the executable or `SCRIBE_CONFIDENCE_CLI` to exercise
a second build. The tests pass synthetic measurements directly to the script.
