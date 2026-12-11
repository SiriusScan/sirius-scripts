# Directed WS-Discovery observation

The native module sends a WS-Discovery 2005/04 device Probe followed by a
WS-Discovery 2009/01 WCF Probe to the selected UDP endpoint. It validates one
datagram per exchange and correlates each SOAP 1.2 reply by its addressing and
discovery namespaces, Action, and RelatesTo. A valid reply to either probe
produces a high-confidence observation with match counts and presence booleans.
The vulnerability verdict is always unknown. The module emits zero findings
and omits response text and observed product identity.

The [retained NSE script](../../../retained/nse/wsdd-discover.nse) runs both
probes concurrently on UDP port 3702 and displays the discovery details.
The native module runs the exchanges sequentially, accepts eligible endpoints
on other UDP ports, and reports aggregate observations. It sends no multicast
or broadcast traffic and does not follow advertised addresses.

The module requires a numeric IP and prefers the pinned IP when supplied.
For IPv4, `ipv4_prefix_length` lets the guard check the subnet's broadcast
and network addresses. Without a prefix, the guard skips addresses whose
last two bits are set because they can be /30 directed broadcasts. The IPv6
guard follows the SQL Browser module and accepts global unicast, unique-local
unicast, and loopback. When neither probe matches, the module reports the
first applicable reason in this order: request budget exhaustion, incomplete
reply, transport failure, or invalid response.

## Verify locally

Run from the repository root with the Scribe CLI built for the target runtime.

```sh
python3 -B scribe/authoring/compose.py \
  --spec scribe/tests/wsdd-discover/wsdd-discover.spec.lua \
  --out scribe/wsdd-discover.lua
python3 -B scribe/tests/wsdd-discover/test_wsdd_discover.py --scribe-cli /path/to/scribe-cli
```

The suite pins the full 597-byte and 578-byte requests by SHA-256 and exercises
both dialects over loopback. It checks correlation, namespace scoping,
parser limits, dispatch guards, request accounting, and response privacy.
It runs the read-limit checks with injected capability replies so the bounds
are covered on systems with smaller UDP send limits. Where the socket supports
datagrams over 16,384 bytes, it also tests the real UDP boundary. The suite
recomposes the catalog file and compares it byte-for-byte with the checked-in
file.
