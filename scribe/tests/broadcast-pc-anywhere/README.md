# pcAnywhere responder observation

The Scribe host module consumes the saved Nmap measurement
`pcanywhere_discovery = {"pcanywhere_responder": true}`. The scanner requires a
single open UDP/5632 row with one state and one service element. The service
must be a confidence-10 probed match for `pc-anywhere`, with product
`Symantec pcAnywhere` and no tunnel. Its extra info must contain `Servername: `
followed by a nonblank capture, or the exact marker `Servername:` when Nmap
trims an empty capture. The scanner discards the captured name.

The module records a positive observation with source `nmap_service_detection`.
It returns an `unknown` verdict and zero findings. Missing or invalid input
produces an inconclusive assessment with empty observations. Endpoint tasks
and host tasks with disabled dispatch skip. The module runs offline and
reports presence for the measured host from saved XML.

## Offline tests

Run the CLI tests from the scripts repository. The suite listens on TCP and UDP
loopback port 5632 and checks for zero TCP connections and UDP datagrams.

```sh
python3 -B scribe/tests/broadcast-pc-anywhere/test_broadcast_pc_anywhere.py \
  --scribe-cli /path/to/scribe-cli
```

You can also set `SCRIBE_CLI` to select the binary. Repeat the command with
each CLI build you want to verify.

Run the saved-XML tests from the scanner repository with an unused database
socket directory.

```sh
pcanywhere_test_socket_dir=$(mktemp -d)
trap 'rmdir "$pcanywhere_test_socket_dir"' EXIT
DB_HOST="$pcanywhere_test_socket_dir" go test -mod=readonly -race -short -count=1 ./modules/nmap
```
