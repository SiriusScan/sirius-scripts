# Duplicate MAC groups

`scribe/duplicates.lua` ports the grouping operation from the ARP/MAC branch
of `retained/nse/duplicates.nse` to one offline Scribe task at scan end. The
task uses host `scan`, port `0`, and an empty protocol. The module uses zero
network capabilities and always returns verdict `unknown` with zero findings.
Omit `dispatch_mode` or set it to `permissive` to run the task. The rule skips
`disabled`, ordinary host tasks, and endpoint tasks.

`Script.Args.mac_groups` contains `expected_hosts`, an integer from 0 to
65,536, and `hosts`, a dense array of at most 256 records. Each record has an
integer `id` from 1 through `expected_hosts` and an integer `group` from 1
through 65,536. Each ID may appear once. The scanner supplies scan-local host
ordinals and opaque group numbers for equal, directly measured link-layer
addresses from that scan. It omits hosts without a single usable individual
MAC. All grouping state lives inside the invocation.

`assessment.observations` contains `expected_hosts`, `measured_hosts`,
`coverage_complete`, `shared_group_count`, and `hosts_in_shared_groups`.
Each group with at least two measured host ordinals contributes one to the
group count. Each ordinal in such a group contributes one to the host count.
Coverage is complete when every expected ordinal has a measurement. With
partial coverage, both group and host counts are lower bounds for that scan.
Two distinct measured groups give an observed zero, as does an explicitly
empty scan. A missing payload, a nonempty scan with zero measured hosts, or
an invalid payload gives an inconclusive result with `coverage_complete: false`
and no counts.

The original script prints MACs and IPs for its ARP groups and also compares
SSL certificates, SSH host keys, and NetBIOS information. This port summarizes
only the supplied link-layer grouping. The output contains aggregate counts
and omits identifiers. Shared groups describe address equality in the supplied
observations. Host identity and multihoming remain undetermined.

The Scribe SDK exposes empty JSON objects and arrays as the same Lua table,
drops null object fields, and rejects null array entries during conversion.
The module validates the payload as represented in Lua.

## Offline tests

Run from the catalog root using both CLI builds.

```sh
SCRIBE_CLI=../scribe-cli SCRIBE_CONFIDENCE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 -B scribe/tests/duplicates/test_duplicates.py
```

The suite exercises `--check`, `--list-modules`, and `--facts` with synthetic
scan and endpoint targets. It uses `../scribe-cli` or the `scribe` executable
on the path when `SCRIBE_CLI` is unset. Set `SCRIBE_CONFIDENCE_CLI` to add a
second build. Planner probes default to disabled in these CLI builds.

When the scanner exceeds its collection budget it passes the single-field object
`{"input_limit": true}`. This yields reason `input_limit` with no partial counts.
