# Legacy Jenkins UDP discovery

This observation sends one 10-byte `JENKINSUDP` datagram to the selected
plaintext UDP endpoint. Port 33848 is advisory. The native module uses unicast.
The retained NSE script broadcasts and can collect replies from multiple hosts.

The guard checks the pinned IP when supplied and otherwise checks the host as a
numeric IP. Use `ipv4_prefix_length` when the endpoint's subnet prefix is known.
Without a prefix, the guard skips addresses that could be directed broadcasts on
a /30 network. All dispatch and address checks run before the exchange.

The reply must be a UTF-8 `<hudson>` document within 4,096 bytes, 16 levels, and
128 elements. A valid direct `version` element yields an observed assessment
with high confidence. A single valid direct `slave-port` element adds
`agent_port`. The module reports an unknown vulnerability verdict and emits
zero findings. URLs, instance IDs, and raw XML are omitted.

Transport failures, incomplete replies, budget exhaustion, and malformed
documents produce inconclusive assessments with fixed reason codes. The CLI
UDP capability reports oversized and invalid UTF-8 datagrams as transport
errors. The shared observation core reports an explicit capability truncation
flag as `response_incomplete`.

From the repository root, regenerate the module and run the loopback suite.

```sh
python3 -B scribe/authoring/compose.py \
  --spec scribe/tests/broadcast-jenkins-discover/broadcast-jenkins-discover.spec.lua \
  --out scribe/broadcast-jenkins-discover.lua
python3 -B scribe/tests/broadcast-jenkins-discover/test_broadcast_jenkins_discover.py \
  --scribe-cli /path/to/scribe-cli
```

The suite verifies the wire exchange on IPv4 and IPv6 loopback, rejects invalid
replies, checks dispatch and request limits, and compares the composed bytes
with the catalog file. Address rejection tests use a simulated exchange so they
cannot send to the candidate addresses.
