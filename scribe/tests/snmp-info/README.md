# SNMPv3 engine boots observation

`scribe/snmp-info.lua` accepts the host input `snmp_engine_boots` with the
shape `{"engine_boots": 6}`. Its sole observation is
`assessment.observations.engine_boots`. A missing or invalid input produces
an inconclusive result with empty observations. The verdict is always
`unknown` and the module emits zero findings. Endpoint tasks and host tasks
with `dispatch_mode: "disabled"` skip.

The retained `nse/snmp-info.nse` decodes an SNMPv3 USM response and emits
`<elem key="snmpEngineBoots">6</elem>` directly under the port's
`<script id="snmp-info">`. The scanner requires a single such contributor
result on a UDP port numbered 161 or labeled `snmp`, in state `open` or
`open|filtered`. For either state, the structured result supplies the response
evidence. Host scripts, text-only output, nested tables, and duplicate records
or fields are ambiguous or insufficient. The measurement carries only the
integer. [Retained contributor](../../../nse/snmp-info.nse)

RFC 3414 permits 0 through 2147483647. The counter tracks reinitializations of
the authoritative SNMP engine since its engine ID was last configured. It
starts at zero and also increments when the engine time rolls over. The
maximum is a latched wire value that can also indicate that the current count
could not be determined. The observation provides no duration or machine
uptime. [RFC 3414 §§2.2.2 and 2.4](https://www.rfc-editor.org/rfc/rfc3414.html#section-2.2.2)

The default Community Nmap invocation has no UDP scan flag, so a normal
Community scan supplies no SNMP measurement. The host module consumes only a
contributor result already present in the supplied Nmap XML.

## Offline tests

Run the CLI syntax, metadata, and behavior checks from the scripts repository.

```sh
SCRIBE_CLI=../scribe-cli SCRIBE_CONFIDENCE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 -B scribe/tests/snmp-info/test_snmp_info.py
```

Run the saved-XML tests from the scanner repository with an unused database
socket directory.

```sh
snmp_test_socket_dir=$(mktemp -d)
trap 'rmdir "$snmp_test_socket_dir"' EXIT
DB_HOST="$snmp_test_socket_dir" go test -short -run TestSNMPEngineBoots ./modules/nmap
```
