# Offline Tor consensus membership

`scribe:tor-consensus-checker` reports `listed_in_consensus` for the literal
target IPv4 address. Membership is exact equality with the primary IPv4 address
in an `r` record of the operator's Tor v3 unflavored network-status consensus.
An observed `false` means the address was absent from that snapshot's primary
IPv4 records. The result identifies its source as
`operator_tor_consensus_snapshot` and always uses the `unknown` verdict.

Configure the scanner with a path only if your Tor client authenticated the
exact bytes in that local snapshot. The configured path is the operator's
attestation. Keep the file stable while the scanner loads it. The reader loads
one immutable copy at scanner startup from a regular file, with a 16 MiB file
limit and a 16 KiB line limit. Restart the scanner to use a replacement.
It expects a raw consensus with the directory footer used by consensus methods
9 and later. It recognizes the standard preamble and router-status fields
used by the fixtures below. An unfamiliar extension can make the snapshot
inconclusive. The reader requires at least one complete signature block.
A cut within a block is detectable. Removing a whole trailing block can
still leave a structurally valid document. Keep the Tor-verified file intact
through loading. The scanner relies on Tor for cryptographic verification
and uses its own parser for framing and primary addresses. [Tor Directory Protocol, vote and consensus
status document formats](https://spec.torproject.org/dir-spec/consensus-formats.html)

At each lookup the scanner checks the interval `valid-after <= now < valid-until`
against its wall clock. `fresh-until` falls within that interval and marks when
a newer consensus is expected. Missing, rejected, or out-of-window snapshots
and unsupported target addresses yield inconclusive results. Leave the path
unset when the exact bytes lack Tor client authentication. This lookup uses
local input and requires no networking capability. [Tor Directory Protocol,
voting timeline](https://spec.torproject.org/dir-spec/outline.html#voting-timeline)

The scanner supplies `args.tor_consensus.listed_in_consensus` as a boolean on
successful lookup. Standalone CLI tests supply synthetic measurements. From
the catalog root, run
`python3 -B scribe/tests/tor-consensus-checker/test_tor_consensus_checker.py`.
Set `SCRIBE_CLI` and optionally `SCRIBE_CONFIDENCE_CLI` to select the builds.
The Go reader tests use a pinned, signed Chutney fixture at fixed UTC times.
A separate offline format check used the CollecTor consensus for
2026-12-11 16:00 UTC. After removing the archive's `@type` line, the parser
read 9,933 relay rows containing 7,392 distinct primary IPv4 addresses.
At 16:05 UTC it reported both a listed address and an unlisted address
correctly. At `valid-until` it withheld the observation. The SHA-256 of the
annotated archive file was
`dd54469b096b25feadb9216a52768ba56b39041784c61165248663460297bcf8`.
[CollecTor consensus](https://collector.torproject.org/recent/relay-descriptors/consensuses/2026-12-11-16-00-00-consensus)
