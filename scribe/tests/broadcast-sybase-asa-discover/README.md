# Sybase SQL Anywhere responder observation

The Scribe host module consumes the saved Nmap measurement
`sybase_discovery = {"sql_anywhere_responder": true}`. The scanner requires a
single open UDP/2638 row with one state and one service element. The service
must be a confidence-10 probed match for `sybaseanywhere`, with product
`Sybase SQL Anywhere` and no tunnel. Its extra info must contain
`Instance name: ` followed by a nonblank capture, or the exact marker
`Instance name:` when Nmap trims an empty capture. The observation contains
only the responder flag. The scanner discards the captured instance name,
advertised port, version, and CPE.

The module runs offline and records the observation with source
`nmap_service_detection`. It returns an `unknown` verdict and zero findings.
Missing or invalid input produces an inconclusive assessment with a reason
code and empty observations. Endpoint tasks and host tasks with disabled
dispatch skip.

## Offline tests

Run the CLI tests from the scripts repository. The suite listens on TCP and UDP
loopback port 2638 and checks for zero TCP connections and UDP datagrams.

```sh
python3 -B scribe/tests/broadcast-sybase-asa-discover/test_broadcast_sybase_asa_discover.py \
  --scribe-cli /path/to/scribe-cli
```

You can also set `SCRIBE_CLI` to select the binary. Repeat the command with
each CLI build you want to verify.

Run the saved-XML tests from the scanner repository. Short mode skips the
package's live Nmap integration tests.

```sh
GOPROXY=off GOSUMDB=off DB_HOST="$PWD/modules/nmap" go test -mod=readonly -race -short -count=1 ./modules/nmap
```
