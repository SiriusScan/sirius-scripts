# Reverse index

`scribe/reverse-index.lua` reduces scan-wide port facts in one offline task after
the scanner finishes collecting host results. Use a Scribe target with logical
`host` set to `"scan"`, `port` set to `0`, and `protocol` set to `""`. Endpoint
and ordinary host tasks skip. `dispatch_mode` defaults to `permissive`, and
`disabled` skips the task. The reducer requires no capabilities. It always
returns an `unknown` vulnerability verdict and emits zero findings.

## Scanner contract

Pass the selected scan's host count as `expected_hosts` and one record in
`hosts` per measured host. `id` is a scan-local integer ordinal between 1 and
`expected_hosts`. The scanner replaces a host's record on retry. A duplicate
ordinal invalidates the input. Mark `complete` false when the XML leaves any
relevant membership unnamed. Hosts without measurements have no record. A
complete measurement with zero eligible ports has `complete: true` and
`rows: []`. Supply dense arrays and use only the fields shown here.

```json
{
  "port_index": {
    "expected_hosts": 2,
    "hosts": [
      {"id": 1, "complete": true, "rows": [
        {"protocol": "tcp", "ports": "443"},
        {"protocol": "udp", "ports": "53,5300-5301"}
      ]},
      {"id": 2, "complete": true, "rows": [
        {"protocol": "tcp", "ports": "443"}
      ]}
    ]
  }
}
```

The scanner supplies only XML-named TCP and UDP memberships in `open` or
`open|filtered` states. Each row has a nonempty CSV of decimal ports or
inclusive ranges in `0..65535`, with no whitespace or leading zeros. The ABI
uses ordinals and numeric port identifiers throughout. Scan hostnames, IP
addresses, service names, and raw XML stay with the scanner.

`assessment.observations` for the example contains `expected_hosts: 2`,
`measured_hosts: 2`, `coverage_complete: true`, and
`counts: {"tcp":{"443":2},"udp":{"53":1,"5300":1,"5301":1}}`. Each JSON
port key is a string, and each value is the number of distinct supplied hosts
with that named port on that transport. Overlapping ranges and repeated rows
from one host contribute once per transport and port. Coverage is complete
when every expected host has a record and each record is complete. With
partial coverage, counts include only the named memberships supplied and are
lower bounds. An absent key represents no named observation in the input.

An explicitly empty scan (`expected_hosts: 0`, `hosts: []`) has complete
coverage and empty counts. A nonempty scan with zero measured hosts or a
missing `port_index` produces an inconclusive assessment. Malformed input,
unknown fields, duplicate host ordinals, and exceeded limits also produce
inconclusive assessments. Those assessments carry a fixed reason code and
omit counts. The limits are 65,536 expected hosts, 256 supplied host records,
8,192 expanded memberships before deduplication, 1,024 distinct protocol and
port pairs, and 64 KiB of aggregate input text.

The raw NSE script collects memberships in Nmap's registry during host rules
and lists IP addresses in a postrule. It supports grouping by service name
and horizontal or vertical display. The native reducer publishes numeric
port counts per transport from supplied scan facts. [Retained NSE source](../../../retained/nse/reverse-index.nse)

## Offline verification

From the catalog root, run the suite with both CLI builds.

```sh
SCRIBE_CLI=/tmp/sirius-repos.NRkkgCHQ/scribe-cli \
  SCRIBE_CONFIDENCE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 -B scribe/tests/reverse-index/test_reverse_index.py
```

The suite uses `SCRIBE_CLI`, a sibling `../scribe-cli`, or `scribe` on the path.
It exercises `--check`, `--list-modules`, and `--facts` with `--args`. In Lua,
`target.host` is the literal string `"scan"`. The CLI result retains that
string and omits the zero port and empty protocol fields. The CLI enforces
its own 64 KiB serialized argument limit before running Lua. Scribe's JSON
conversion maps empty arrays and objects to the same Lua table, drops null
object fields, and rejects null array entries before invoking the reducer.

When the scanner exceeds its collection budget it passes the single-field object
`{"input_limit": true}`. This yields reason `input_limit` with no partial counts.
