# DNS SRV record count

The `dns-srv-enum` Scribe module sends one non-recursive (`RD=0`) IN SRV query
to the selected cleartext UDP or TCP DNS endpoint. Set all five policy arguments.

| Argument | Value |
| --- | --- |
| `service` | One token from the table below. |
| `domain` | ASCII DNS domain with 1–63 byte letters/digits/hyphens labels. Each label starts and ends with a letter or digit. The final label contains a letter or hyphen. The full query name is at most 253 bytes, excluding the wire root label. |
| `endpoint_ip` | Literal IP matching the target IP. |
| `endpoint_port` | Integer from 1 through 65535 matching the target port. |
| `resolver_transport` | `udp` or `tcp`, matching the target transport. The service's owner prefix independently specifies the advertised service transport. |

| Service token | SRV owner prefix |
| --- | --- |
| `gc-tcp` | `_gc._tcp` |
| `autodiscover-tcp` | `_autodiscover._tcp` |
| `kerberos-tcp` | `_kerberos._tcp` |
| `kerberos-udp` | `_kerberos._udp` |
| `kpasswd-tcp` | `_kpasswd._tcp` |
| `kpasswd-udp` | `_kpasswd._udp` |
| `ldap-tcp` | `_ldap._tcp` |
| `sip-tcp` | `_sip._tcp` |
| `sip-udp` | `_sip._udp` |
| `xmpp-server-tcp` | `_xmpp-server._tcp` |
| `xmpp-client-tcp` | `_xmpp-client._tcp` |

A complete authoritative answer yields a `srv_record_count` of 1 to 64,
including records whose target is the DNS root. An authoritative empty
NOERROR or NXDOMAIN answer yields zero when the authority section includes
exactly one covering SOA and no NS records. Inconclusive replies omit the count.
Rejected arguments and endpoint mismatches send zero queries. The module
discards queried names and record contents and emits zero findings.

Run the loopback fixtures from the scripts checkout.

```sh
GOFLAGS=-short python3 -B scribe/tests/dns-srv-enum/verify_profile.py /path/to/app-scanner
```

The verifier checks the published manifest digest and uses a Go test overlay. It checks
`RunForHost` and scanner phase metadata, including endpoint isolation and
evidence privacy, over both UDP and TCP.
