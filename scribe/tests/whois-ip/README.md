# Offline RIR attribution

`scribe:whois-ip` is an opt-in, capability-free host observation. Set
`SIRIUS_RIR_DELEGATED_FILE` at scanner startup to one RIR's uncompressed,
dated delegated statistics file. Obtain and verify the file with the publisher
before configuring it. The scanner reads one regular file at startup, capped
at 64 MiB, with a 16 KiB line buffer and up to one million records.

The reader supports versions `2` and `2.3` from AFRINIC, APNIC, ARIN, LACNIC
and RIPE NCC, including opaque extensions in either version. It checks the
header date, reporting registry, total and per-resource summary counts, and
resource framing. IPv4 records cover an inclusive start and count, including
non-CIDR intervals. IPv6 records cover an aligned prefix and length. ASN
records count toward file validation. The file may contain comments, blank
lines, CRLF, and a final record without a newline. Choose a single publisher's
file. The reader expects the records and header to identify the same RIR.

A unique `allocated` or `assigned` record for the selected literal IP reports
only the registry and the header end date in `YYYY-MM-DD` format. An uncovered,
reserved, available, or overlapping address yields an inconclusive result.
An absent, malformed, or over-limit snapshot supplies no measurement. The
scanner passes the result as `args.rir_allocation` with `registry` and
`snapshot_date`. The vulnerability verdict is always `unknown`, with zero
findings.

Unlike the retained Nmap script, which follows referrals to query current
WHOIS records, this observation reflects a publisher's dated coverage. The
scanner performs no WHOIS, RDAP, DNS, or automatic downloads for this lookup.
The output carries no address or prefix, organization, or geolocation fields.

Format references
[RIPE NCC RIR Statistics Exchange Format](https://ftp.ripe.net/pub/stats/ripencc/RIR-Statistics-Exchange-Format.txt)
and [APNIC extended delegated statistics](https://ftp.apnic.net/stats/apnic/README-EXTENDED.TXT).

From the catalog root, run `python3 -B scribe/tests/whois-ip/test_whois_ip.py`.
Use `SCRIBE_CLI` to pick the executable and `SCRIBE_CONFIDENCE_CLI` to test a
second build. The CLI tests pass synthetic measurements and use documentation
IP addresses.
