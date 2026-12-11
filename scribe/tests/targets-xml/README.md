# Saved Nmap XML address counts

`scribe/targets-xml.lua` runs once on a scan task with host `scan`, port
`0`, an empty protocol, and no capabilities. `dispatch_mode` defaults to
`permissive`, and `disabled` skips the task.

Pass `Script.Args.xml_address_counts` as an object containing both integer
fields `ipv4` and `ipv6`. Supply nonnegative counts with a combined maximum
of 100,000. The result reports both counts, including zeros, under
`data.assessment.observations` with `source: "saved_nmap_xml"` and
`report_complete: true`. The verdict is `unknown` and there are no findings.
Absent or invalid counts are inconclusive with `report_complete: false` and
no count fields.

The scanner startup loader reads one operator-provisioned, regular, saved Nmap
XML file. It counts each direct IPv4 or IPv6 `address` row under a direct
`nmaprun/host` whose own unique direct `status` has `state="up"`. Duplicate
rows within or across hosts each contribute an occurrence. The counts describe
address rows, so totals can differ from unique address or host totals. MAC
rows, host hints, and nested script output contribute no occurrences. Both
families are always represented, including when the file has zero qualifying
rows.

The loader checks the whole XML document through EOF and validates the relevant
host statuses and IP address literals. It withholds the pair on malformed or
ambiguous input, missing/unreadable input, or exceeded limits. A rooted,
well-formed report can describe an interrupted scan. `report_complete` refers
to parsing the saved file. The report provides no evidence about current scan
coverage. The loader returns only the count pair. The Lua observer receives no
filename or addresses and uses no network or file capabilities.

The parser limits reports to 16 MiB, 1,000,000 XML tokens, 64 nested elements
including the root, 100,000 direct hosts, 200,000 direct address rows
including MAC rows, and 100,000 combined counted IP occurrences. It accepts
Nmap's bare `<!DOCTYPE nmaprun>` when present. It does not load stylesheets,
DTDs, or external entities. [Nmap XML output example](https://nmap.org/book/output-formats-xml-output.html#output-formats-xml) · [Nmap XML renderer](https://github.com/nmap/nmap/blob/master/xml.cc) · [Nmap XML DTD](https://nmap.org/book/nmap-dtd.html)

## Offline tests

From the catalog root, run:

```sh
python3 -B scribe/tests/targets-xml/test_targets_xml.py
```

The suite uses `SCRIBE_CLI`, a sibling `../scribe-cli`, or `scribe` on the
path. Set `SCRIBE_CONFIDENCE_CLI` to test a second build. The suite runs
`--check` and `--list-modules` and executes synthetic scan facts. The Go tests
use abbreviated published Nmap XML output and synthetic saved reports.
