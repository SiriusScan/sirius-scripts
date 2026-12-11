# Port states

`scribe/port-states.lua` summarizes named port measurements supplied to a
Scribe host task (`target.port == 0`). Set `Script.Args.port_states` to an object
with a Boolean `complete` and a dense `rows` array. Each row contains
`protocol`, `state`, and a nonempty `ports` string such as `"22,25-27"`.
Protocols are `tcp`, `udp`, and `sctp`. States are `open`, `closed`,
`filtered`, `unfiltered`, `open|filtered`, and `closed|filtered`. Decimal
ports run from 0 to 65535. Nmap supports measuring port zero when explicitly
selected. [Nmap port specification](https://nmap.org/book/man-port-specification.html)

Rows can arrive in any order. The module sorts and merges overlapping or
adjacent ranges within the same protocol and state. A port assigned different
states in a single protocol invalidates the entire measurement. The
`assessment.observations` object holds `membership_complete` and `states`,
a protocol-to-state map of canonical CSV ranges. Completeness describes the
supplied membership, so omitted ports have no reported state. A partial
measurement with named ports reports those ports with
`membership_complete: false`. An explicitly complete empty measurement reports
an empty map. Missing measurements and incomplete empty measurements are
inconclusive. The verdict is always `unknown` and there are no findings.

`dispatch_mode` defaults to `permissive`. Setting it to `disabled` skips the
host task. Endpoint tasks also skip. Unknown arguments and malformed
measurements produce an inconclusive result with a fixed reason code. The
module caps input at 512 rows, 4,096 intervals and 64 KiB of CSV, and caps
combined output CSV at 16 KiB. Exceeding a module limit returns an inconclusive
result with empty states and `membership_complete: false`.

## Offline tests

From the catalog root, run:

```sh
python3 -B scribe/tests/port-states/test_port_states.py
```

The suite uses `SCRIBE_CLI`, a sibling `../scribe-cli`, or the `scribe` executable
on the path. Set `SCRIBE_CONFIDENCE_CLI` to exercise a second build. Both builds accept
`--check`, `--list-modules`, and host-only execution using `--facts <json-file>`
with an explicit empty protocol. They also accept
`--host 192.0.2.1 --port 0 --protocol ''`. The CLI leaves planner probes disabled
by default. Both builds reject `--no-probes` as undefined.

Both builds reject JSON arguments larger than 64 KiB before Lua runs. A hard
VM limit such as `--cpu 100` returns a runtime error with an unknown verdict and
empty output. Lua receives neither the host's hard budget nor a result when
that budget terminates the invocation. The SDK converts empty JSON objects and
arrays to the same Lua table, drops null object fields, and rejects null array
entries before the rule runs.

## Community integration

Select `scribe:port-states` with a scanner that supports the catalog's
`target_scope: host`. The scanner runs one offline task per host after Nmap.
It supplies the named members of explicit rows and compressed XML groups.
Older XML that gives only a group count leaves membership incomplete.
The scan tool execution records the result under `host_observations.port-states`.
Older endpoint-only runners pass an empty argument map and skip the host rule.
[Companion scanner PR](https://github.com/SiriusScan/app-scanner/pull/31)
