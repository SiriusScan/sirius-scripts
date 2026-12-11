# Offline MaxMind country attribution

`scribe:ip-geolocation-maxmind` is an opt-in host observation. An operator
supplies a local GeoIP2-Country or GeoLite2-Country MMDB v2 file in scanner
configuration and manages its license and updates. The scanner reads a
startup snapshot of the regular file, capped at 64 MiB, and queries the
literal target address. The lookup uses no DNS, network service, or
automatic database download. Script arguments carry the country code only.

The retained NSE script uses the legacy MaxMind `.dat` format and supports
IPv4. This port uses Country MMDB files and supports IPv4 and IPv6 where the
configured database has coverage. The observation contains only
`country_iso_code` from `country.iso_code`. It reports the country attributed
to the address by the configured database and makes no claim about the
host's physical presence. Registered and represented countries, city,
region, and coordinates are outside the observation.

Absent attribution produces an inconclusive result. A supplied
`args.ip_country` object must contain only `country_iso_code`, a string of
exactly two uppercase ASCII letters. Unknown arguments and malformed
measurements are rejected. The verdict is always `unknown` and the
module emits no findings. The Scribe CLI drops JSON object fields set to
`null` before Lua runs, so a null `ip_country` is treated as absent.

## Offline CLI tests

From the catalog root, run `python3 -B scribe/tests/ip-geolocation-maxmind/test_ip_geolocation_maxmind.py`.
The suite uses `SCRIBE_CLI`, a sibling `../scribe-cli`, or the `scribe`
executable on the path. Set `SCRIBE_CONFIDENCE_CLI` to exercise a second
build. The suite supplies synthetic measurements and does not open a socket
or use a database. Scanner reader tests use a pinned synthetic MMDB fixture.
