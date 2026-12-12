# NBNS advertised address count

The `nbns-interfaces` Scribe module works over cleartext IPv4 UDP only and accepts no arguments. IPv6 targets return `ipv4_required`. It sends the same 50-byte NBSTAT wildcard query as `nbstat`, reads the 18-byte name entries (15-byte name, 1-byte suffix, 2-byte flags), and selects the first unique entry (group flag `0x8000` clear) whose suffix is `0x20`, following the server-name selection used by `get_server_name` in `netbios.lua`. When no such entry exists it returns `no_server_name`.

It then RFC 1001 first-level encodes that 16-byte server name (the 15-byte name plus `0x20`) and sends one NB query (type `0x0020`, class IN). The reply is validated as a DNS-style message: matching transaction, response flag set, no truncation, no error code, at least one answer, and a question count of 0 or 1 with a matching question when present. Names are decoded with a cycle-guarded compression decoder. Each NB answer must have an RDATA length of at least 6 and a multiple of 6 within the datagram. The observation is `advertised_address_count`, the summed `RDLENGTH / 6` count over NB answers, capped at 1024.

The module omits the hostname, all NetBIOS names, and every advertised IPv4 address. The verdict is always `unknown` and findings are empty.

This is a count-only port of the NSE `nbns-interfaces` script, which lists the hostname and each interface address through `netbios.nbquery` and the DNS name decoding in `dns.lua`. Those values are not retained here.

## Verification

Because the script performs up to two sequential `udp.exchange` calls (up to 5 seconds each on silence), invoke the CLI with `--timeout 12s` or higher when testing silent targets (the scanner uses a 25-second script timeout).

```sh
python3 -B scribe/tests/nbns-interfaces/test_nbns_interfaces.py --scribe-cli /tmp/scribe-hex-cli
```
