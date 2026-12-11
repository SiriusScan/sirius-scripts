# DNS resolution inventory

The retained NSE host action resolves Nmap's original target name in the
scan's address family, removes the selected address, and can add the remaining
addresses to the target list. Its prerule also accepts a separate hostname
list. The Scribe port implements the host inventory observation using the
scanner's existing target preparation as its source. [Retained resolveall source](../../../retained/nse/resolveall.nse)

For each literal IP produced by a successful `DNSName` lookup, scanner target
preparation counts the distinct other addresses in that IP's family from the
same lookup result. IPv4-mapped IPv6 addresses count as IPv4, matching the
scanner's existing `net.IP.String` conversion. The first original hostname
that resolves to an IP supplies that IP's count. Later aliases supply counts
for their own newly associated IPs. A literal target also produced by an
explicit hostname in the same request has that hostname's measurement even
if the literal appeared first. Literal-only inputs, including ranges, CIDRs,
and IP literals supplied as `DNSName`, have no measurement. Empty or failed
lookups contribute no measurement.

Each run retains one integer per DNS-derived IP. Host snapshots read the
run's counts, and the runner passes only
`args.dns_resolution.other_address_count` to the host module. The module
performs zero lookups, exposes aggregate data only, and has no target queue
access. Scanner target preparation and scheduling use their existing address
list. The CLI's normal execution envelope still identifies the target the
caller supplied.

The module publishes `assessment.observations.other_address_count` with
`outcome: observed`, including zero when the selected address was the
family's only distinct result. Missing inputs produce `outcome: inconclusive`
with reason `missing_measurement` and an empty observation. Both outcomes
carry verdict `unknown` and emit zero findings. The module skips endpoint
tasks and host tasks with `dispatch_mode: disabled`.

## Offline verification

Run from the scripts repository root with the baseline and target-confidence
CLI builds:

```sh
SCRIBE_CLI=../scribe-cli SCRIBE_CONFIDENCE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 -B scribe/tests/resolveall/test_resolveall.py
```

The CLI tests run `--check` and `--list-modules` and assert identical
observation data on both builds. They exercise positive counts, zero, missing
inputs, malformed inputs, extra fields, and dispatch. The Go tests inject
synthetic resolver responses to exercise dual-stack results, duplicates,
alias precedence, literal and failed inputs, unchanged target ordering,
run isolation, and host input delivery with and without Nmap facts.

Run from the scanner repository root:

```sh
resolveall_socket_dir=$(mktemp -d)
trap 'rmdir "$resolveall_socket_dir"' EXIT
DB_HOST="$resolveall_socket_dir" go test -short -run TestDNSResolution ./internal/scan
```

Catalog integration requires a host-scoped manifest entry with
`host_input: dns_resolution`, the Lua source SHA-256, and an empty capability
list. The focused scanner test builds that catalog entry in a temporary
repository.
