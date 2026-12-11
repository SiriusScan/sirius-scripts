# Traceroute hop inventory

`targets-traceroute.lua` reports `assessment.observations.responding_intermediate_ip_count`
from a recorded Nmap XML trace for one host. The count covers distinct literal
IP addresses in the trace's hop rows. The scanner canonicalizes IPv6 and
unmaps IPv4-mapped IPv6, then excludes the destination IP and any other
literal IP listed as an address on that host in the XML. Distinct responding
IPs remain distinct when their recorded hostnames match. The measurement
uses no name resolution.

`assessment.observations.trace_complete` is true when the last TTL carries
the primary destination address and each TTL from 1 through that response
has a literal IP. Gaps, timeout rows and traces with no recorded destination
can still yield a partial count. A trace with just the destination at TTL 1
reports a complete zero. A recorded destination after a gap with no other
qualifying responses reports a partial zero. When there is no trace, the
trace is empty, or there are no usable responses and no recorded destination,
the result is inconclusive. Partial counts describe the responding addresses
represented in the report. Network changes, unobserved hops, multiple
interfaces on one router, and Nmap's shared hop cache limit what this count
can say about the network path.

The scanner accepts one trace block and TTLs 1 through 30, the pinned
Nmap traceroute limit, with at most one row per TTL and up to 64 target address
entries. It withholds the measurement for invalid literal addresses,
duplicate TTLs, multiple trace blocks, or rows past the recorded destination.
The scanner passes only `args.trace_hops = {count, complete}`. The module
uses schema version 1 with an `unknown` verdict and emits no findings or
hop identities. It skips endpoint tasks and hosts with `dispatch_mode`
set to `disabled`.

## Scanner configuration and XML provenance

Select `scribe:targets-traceroute` in a template with a manifest entry that
declares `target_scope: host`, `host_input: trace_hops`, and an empty
capability list. Measurement requires a scanner integration that already
supplies trace-bearing Nmap XML through `ParseScanOutput` for that host.
Community currently has no supported scan option to collect traceroute XML.
Its Nmap invocation uses service detection and optional selected NSE scripts,
so selecting the module in the stock workflow yields `missing_measurement`.
This port adds no probing, flags, targets, or XML import option.

The saved XML fixture in the scanner's `modules/nmap/testdata/traceroute.xml`
follows a pinned renderer. The renderer omits timed-out hops, emits
`rtt="--"` when timing is unavailable on a recorded IP row, and can emit a
`trace` without probe attributes for a directly connected target. The
extractor uses literal IP and TTL evidence with or without an RTT value.
[XML renderer](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/output.cc#L2353-L2406)
[Traceroute implementation](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/traceroute.cc#L1390-L1420)

## Offline tests

Run the CLI metadata checks and host task fixtures from the scripts
repository root.

```sh
SCRIBE_CLI=../scribe-cli SCRIBE_CONFIDENCE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 -B scribe/tests/targets-traceroute/test_targets_traceroute.py
```

Run the XML parser and host task delivery checks from the scanner repository
root. The test database initialization points to an unused Unix socket
directory.

```sh
trace_test_socket_dir=$(mktemp -d)
trap 'rmdir "$trace_test_socket_dir"' EXIT
DB_HOST="$trace_test_socket_dir" go test -short \
  -run 'TestMeasuredTraceHops|TestHostObservationReceivesMeasuredTraceHops' \
  ./modules/nmap ./internal/scan
```
