# PC-Duo responder observation

The Scribe host module reads the `pc_duo_discovery` measurement from saved Nmap
XML. Each role requires one open UDP port row with one state and one service
element. The service must be a confidence-10 probed match with no tunnel.

| UDP port | Service name | Product | Observation key |
| --- | --- | --- | --- |
| 1505 | `pc-duo` | `Vector PC-Duo` | `pc_duo_host_responder` |
| 2303 | `pc-duo-gw` | `Vector PC-Duo Gateway Server` | `pc_duo_gateway_responder` |

The service extra info must start with `Servername: ` and contain a nonblank
capture, or equal `Servername:` when Nmap trims an empty capture. The extractor
discards the captured name and verifies each role independently.

The module accepts one or both observation keys, each set to the boolean
`true`. It records valid measurements with source `nmap_service_detection`,
an `unknown` verdict, and zero findings. Missing or invalid input produces an
inconclusive assessment with empty observations. Endpoint tasks and host tasks
with disabled dispatch skip.

## Offline tests

Run the CLI tests from the scripts repository. The suite listens on TCP and UDP
loopback ports 1505 and 2303 and checks for zero TCP connections and UDP datagrams.

```sh
python3 -B scribe/tests/broadcast-pc-duo/test_broadcast_pc_duo.py \
  --scribe-cli /path/to/scribe-cli
```

You can also set `SCRIBE_CLI` to select the binary.

Run the saved-XML tests from the scanner repository with an unused database
socket directory.

```sh
pc_duo_test_socket_dir=$(mktemp -d)
trap 'rmdir "$pc_duo_test_socket_dir"' EXIT
DB_HOST="$pc_duo_test_socket_dir" go test -mod=readonly -race -short -count=1 ./modules/nmap
```
