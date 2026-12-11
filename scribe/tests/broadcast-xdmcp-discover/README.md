# XDMCP willingness observation

`scribe/broadcast-xdmcp-discover.lua` consumes the host input
`xdmcp_willingness` with the shape `{"willing": true}` or `{"willing": false}`.
The assessment records the boolean as `observations.willing` with source
`nmap_service_detection`. A missing or invalid input produces an inconclusive
assessment with empty observations. The verdict is always `unknown` and the
module emits zero findings. Endpoint tasks and host tasks with disabled
dispatch skip.

The retained NSE script broadcasts an XDMCP query to the LAN and labels hosts
by the replies it receives. The catalog script carries over the willingness
observation for the measured host. In Nmap 7.991, the UDP `xdmcp` version probe
targets port 177 with a directed Query (opcode 2). Its service signatures emit
`willing; status: $2` for Willing (opcode 5) and `unwilling; status: $2` for
Unwilling (opcode 6). The fixed prefix encodes the matched opcode. The text
substituted for `$2` is the responder's status. Nmap also has a Willing
signature under another UDP probe, and the XML service record does not name the
probe that produced the match. [Retained NSE](../../../retained/nse/broadcast-xdmcp-discover.nse) · [Nmap probe signatures](https://github.com/nmap/nmap/blob/master/nmap-service-probes)

The scanner requires exactly one explicit UDP/177 port row on the matched host
and an `open` state. Its XML service must have `method="probed"`, `conf="10"`,
`name="xdmcp"`, `product="XDMCP"`, no tunnel, and an exact fixed `extrainfo`
prefix (`willing; status: ` or `unwilling; status: ` followed by a nonblank
status value, or `willing; status:` / `unwilling; status:` when Nmap's template
trimmer strips a whitespace- or comma-only status). The scanner uses the prefix
and discards the status. Duplicate UDP/177 rows leave the input absent. Nmap assigns
confidence 10 to its service probe matches, and updates `open|filtered` to
`open` after receiving a response during version detection. [Nmap confidence assignment](https://github.com/nmap/nmap/blob/master/portlist.cc) · [Nmap version detection](https://github.com/nmap/nmap/blob/master/service_scan.cc)

The default Community scan has no UDP scan flag. This observation relies on
existing Nmap version-detection XML for UDP/177. A directed Willing or
Unwilling reply is an advertisement from the measured endpoint at measurement
time. The assessment covers that endpoint's reply. LAN discovery and XDMCP
session establishment are outside its scope.

## Offline tests

Run the CLI syntax, metadata, and behavior checks from the scripts repository.

```sh
SCRIBE_CLI=../scribe-cli SCRIBE_CONFIDENCE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 -B scribe/tests/broadcast-xdmcp-discover/test_broadcast_xdmcp_discover.py
```

Run the saved-XML tests from the scanner repository with an unused database
socket directory.

```sh
xdmcp_test_socket_dir=$(mktemp -d /tmp/xdmcp-test-db.XXXXXX)
trap 'rmdir "$xdmcp_test_socket_dir"' EXIT
DB_HOST="$xdmcp_test_socket_dir" go test -short -run '^TestMeasuredXDMCPWillingness(HostInput|SavedXML|RejectsInsufficientEvidence)$' ./modules/nmap
```
