# Vuze DHT PING observation

The `vuze-dht-info` Scribe module works over cleartext IPv4 UDP only and accepts no arguments. IPv6 targets return `ipv4_required`. It sends one deterministic 42-byte PING in the request-header format of `vuzedht.lua`: connection id `ff00000000000000`, action 1024, transaction 1, protocol `0x32`, vendor 0, network 0, local protocol `0x32`, a length-4 zero IPv4 address, port 0, instance 1, and time 0. Any port in 1..65535 may be used.

A reply of at least 26 bytes with action 1025 and transaction 1 is observed. When the reply is an ERROR (action 1032, transaction 1) with error type 1 (wrong address) and a valid 4-byte IPv4 address plus port, the module sends one retry with transaction 2 that embeds that returned address. A retry reply with action 1025 and transaction 2 is observed. Other replies return `invalid_response`, `wrong_address`, or `transport_error`.

The only observations are `protocol_version`, `vendor_id`, and `network_id` from the reply header. The module omits the connection id, transaction id, instance id, and any ERROR or contact IP address or port. The verdict is always `unknown` and findings are empty.

This is a reduced port of the NSE `vuze-dht-info` script and the PING and ERROR handling in `vuzedht.lua`. The NSE script reports transaction, connection, and instance identifiers and follows a wrong-address error to identify the node. Those identifiers and addresses are not retained here.

## Verification

Because a wrong-address retry can perform two sequential `udp.exchange` calls (up to 5 seconds each on silence), invoke the CLI with `--timeout 12s` or higher when testing silent targets (the scanner uses a 25-second script timeout).

```sh
python3 -B scribe/tests/vuze-dht-info/test_vuze_dht_info.py --scribe-cli /tmp/scribe-hex-cli
```
