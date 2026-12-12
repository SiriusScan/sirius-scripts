# DNS service discovery observation

Standalone native Scribe script: [dns-service-discovery.lua](../../dns-service-discovery.lua)

The script sends one directed unicast 46-byte UDP PTR query for
`_services._dns-sd._udp.local` to the target endpoint. It requires a cleartext
UDP endpoint and an eligible unicast IP, and it allows loopback addresses in
`127.0.0.0/8` and `::1`. It accepts no arguments, and any valid target port in
`1..65535` can be used.

The reply parser is strict. It checks the DNS header, question, name
decompression, record bounds, and exact `RDLENGTH` use. It counts distinct PTR
targets for the enumeration name. It reports only
`service_type_count` and the sorted and capped `service_types` list.

The script strictly omits instance names, SRV hostnames and ports, A and AAAA
addresses, and all TXT record data. The verdict is always `unknown`, and the
script emits zero findings.

## Offline tests

The tests use loopback UDP fixtures only.

```sh
python3 -B scribe/tests/dns-service-discovery/test_dns_service_discovery.py \
  --scribe-cli /tmp/scribe-hex-cli
```
