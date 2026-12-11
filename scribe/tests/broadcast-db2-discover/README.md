# DB2 discovery release observation

The host input is `db2_discovery: {"release": "9.07.0"}`. The assessment
publishes only the release under `assessment.observations.release` and records
`assessment.source = "nmap_service_detection"`. Missing or invalid input
produces an inconclusive result with empty observations. The verdict is always
`unknown` and the script emits zero findings. Endpoint tasks and host tasks
with `dispatch_mode: "disabled"` skip.

The saved Nmap XML must contain exactly one UDP/523 port record on the matched
host, with state `open`. Its typed service record must have `method="probed"`,
`conf="10"`, no tunnel, `name="ibm-db2"`, `product="IBM DB2 Database Server"`,
and extra info beginning with `Hostname: ` followed by a nonblank value (or
`Hostname:` when Nmap trims a whitespace- or comma-only hostname). The
version must have one ASCII digit, a dot, two ASCII digits, a dot, and one or
more ASCII digits. Nmap stores up to 78 rendered version bytes. If application CPEs
are present, they must identify IBM DB2 and any explicit version must agree.
Hardware and OS CPEs can accompany the record. Only the version passes to Scribe.

These fields match the installed Nmap `ibm-db2-das-udp` rule for a
`DB2RETADDR` response. The XML establishes a probed service match with that
field signature, and may omit the probe's name. The installed rule groups
`SQL0(\d)(\d\d)(\d+)` as `$1.$2.$3`, so `SQL09070` yields `9.07.0`.
The retained script prefixes that release with `IBM DB2 v` and splits the
release after the first two major and two minor digits, stripping a leading
major zero. It can therefore display `10.05.0` for `SQL10050`, which the
installed UDP match cannot produce. Leading zeros inside the minor and
hotfix captures are preserved. [Retained script](../../../retained/nse/broadcast-db2-discover.nse)

The complete release string describes the measured endpoint and carries no
vulnerability or applicability claim. Stock Community Nmap invocations lack
UDP coverage. The module uses an already available XML record and initiates no
scan or target discovery.

## Offline tests

From the scripts repository, run the syntax, metadata, and behavior tests with
both CLIs.

```sh
SCRIBE_CLI=../scribe-cli SCRIBE_CONFIDENCE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 -B scribe/tests/broadcast-db2-discover/test_broadcast_db2_discover.py
```

From the scanner repository, run the saved XML tests with an unused absolute
database socket directory.

```sh
db2_test_socket_dir=$(mktemp -d)
trap 'rmdir "$db2_test_socket_dir"' EXIT
DB_HOST="$db2_test_socket_dir" go test -short -run '^TestMeasuredDB2Discovery' ./modules/nmap
```
