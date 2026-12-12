# WDB version

The `wdb-version` Scribe module sends one ONC RPC
`WDB_TARGET_CONNECT` call to a VxWorks Wind DeBug agent on the selected
cleartext UDP endpoint. It reads only the agent version and the
optional VxWorks version from an accepted reply.

This is OT and ICS scope. Use it only on endpoints that are in scope
for embedded-device assessment. The module accepts no arguments. It
sends to one eligible unicast IP address. It allows loopback addresses
in `127.0.0.0/8` and `::1` for tests.

Unlike the source NSE script, this module does not send
`WDB_TARGET_DISCONNECT`. It emits verdict `unknown` and zero findings,
and it never reports the endpoint as vulnerable. It omits the boot
line, BSP name, CPU type, memory base and size and regions, host-pool
base and size, agent MTU, and page size.

Run the loopback tests from the scripts checkout.

```sh
python3 -B scribe/tests/wdb-version/test_wdb_version.py --scribe-cli /tmp/scribe-hex-cli
```
