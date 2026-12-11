# Offline SOA timer comparison

`scribe:dns-check-zone` reports the REFRESH, RETRY, and EXPIRE values observed
in one authoritative SOA response from a saved query and response. It applies
the retained NSE script's legacy advisory comparisons.

| Timer | Meets legacy advisory |
| --- | --- |
| REFRESH | 1200–43200 seconds, inclusive |
| RETRY | 180 seconds or more |
| EXPIRE | 1209600–2419200 seconds, inclusive |

The verdict is `unknown` and the module produces no findings. The values
describe the captured response and yield no measurement of how secondary
servers behave.

## Supported capture

Configure the operator-supplied file and the exact apex together. The loader
accepts a stable regular file up to 16 MiB and 65,536 frames, in uncompressed
classic PCAP 2.4 format with Ethernet link type 1. It accepts either byte order
and microsecond or nanosecond timestamps. Records must include the full frame.
The supported exchange uses untagged Ethernet, unfragmented IPv4 with
global-unicast addresses (including RFC 1918 private addresses; excluding
loopback, link-local, unspecified, multicast, and limited broadcast), and UDP
with one port 53 and one nonzero client port other than 53.
IPv4 and UDP lengths must agree and fit within each frame. Captured checksums
are left unchecked to accommodate checksum offload. IPv6, VLAN tags, and TCP
are outside the subset. The loader ignores other fully captured traffic where
possible and fails closed on malformed capture records or unsafe UDP/53 lengths
and initial UDP/53 fragments.

The apex uses ASCII DNS hostname labels, including punycode if needed, with
1–63 characters per label, letters, digits, and interior hyphens. It requires
at least two labels, at most 253 characters before the optional trailing dot,
and a final label containing a nondigit. Case and one trailing dot are
normalized. The request and reply must each carry the IN SOA question for this
apex and share a transaction ID. The reply follows the request in file order,
uses the reverse addresses and ports, and must be authoritative, untruncated,
and successful. Only a complete IN SOA at the queried apex in the Answer
section supplies timer values. Unrelated records contribute no data. The
network source of the reply identifies the sampled peer. Multiple eligible
exchanges and duplicate packets for the sampled transaction make the
measurement unusable.

The scanner loads the capture once at startup. It retains only the timer values,
the sampled peer's IPv4 address for matching, and the optional observation
time. The response timestamp is included in UTC RFC3339 form when both
timestamps are populated, have valid fractional units, and agree with packet
order. The timestamp records the capture clock's reported time. The scanner
provides `args.soa_timers` only for the measured peer with the matching scan
subject and module selection. The module emits the three integer fields
`refresh_seconds`, `retry_seconds`, and `expire_seconds` and a
`*_meets_legacy_advisory` boolean for each timer under
`assessment.observations`. That object also includes `observed_at` when
provided. The assessment source is `operator_saved_soa_pcap`. Missing or
unusable evidence is inconclusive. Disabled dispatch and endpoint targets
skip the module.

Run `python3 -B scribe/tests/dns-check-zone/test_dns_check_zone.py` from the
catalog root. Set `SCRIBE_CLI` and optionally `SCRIBE_CONFIDENCE_CLI` to select
the CLI builds. The scanner's Go tests construct synthetic frames, write a
standard PCAP file, and exercise the file loader. The Lua fixtures exercise
the same reduced argument shape used by the scanner. All tests are offline.
