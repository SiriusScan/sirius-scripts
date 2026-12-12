# BJNP discovery observation

Standalone native Scribe script: [broadcast-bjnp-discover.lua](../../broadcast-bjnp-discover.lua)

## Identity scope

This script uses directed unicast identity queries on one connected
`udp.exchange` endpoint. The original LAN broadcast discovery phase is out of
scope, because a connected `udp.exchange` cannot do the broadcast send and
multi-reply receive cycle. The script does not send to a broadcast or multicast
address.

The script requires a cleartext UDP endpoint and an eligible unicast IP, and it
allows loopback addresses. It accepts no arguments, and any valid target port
in `1..65535` can be used.

Port dispatch is as follows:

| Target port | Queries |
| --- | --- |
| 8611 | Printer identity only |
| 8612 | Scanner identity only |
| Other | Printer first, then scanner only if needed |

The script reports only `bjnp_identity_attribute_count` and `device_class`. It
strictly omits all key-value pair values and all raw identity data. The verdict
is always `unknown`, and the script emits zero findings.

## CLI timeout guidance

Each `udp.exchange` waits up to 5 seconds internally, so CLI runs on silent
endpoints need `--timeout 6s` or higher for single-probe ports (`8611`, `8612`)
and `--timeout 12s` or higher for two-probe fallback on other ports. The scanner
uses a 25-second script timeout.

## Offline tests

The tests use loopback UDP fixtures only.

```sh
python3 -B scribe/tests/broadcast-bjnp-discover/test_broadcast_bjnp_discover.py \
  --scribe-cli /tmp/scribe-hex-cli
```
