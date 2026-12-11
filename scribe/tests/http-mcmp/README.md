# HTTP mod_cluster advertised version

The optional [Scribe module](../../http-mcmp.lua) makes one `http.head` call for
`HEAD /` on the supplied TCP endpoint, with no credentials or module-supplied
request headers. It evaluates a complete `Server` field from the final 2xx
response. Apache's mod_cluster source defines `mod_cluster/1.3.20.Final` as
`MOD_CLUSTER_EXPOSED_VERSION` and registers it with `ap_add_version_component`.
[Version definition](https://github.com/modcluster/mod_cluster/blob/45265ef9c1f53c71af5241f9deae19fd839263c8/native/include/mod_proxy_cluster.h#L31)
and [registration](https://github.com/modcluster/mod_cluster/blob/45265ef9c1f53c71af5241f9deae19fd839263c8/native/mod_proxy_cluster/mod_proxy_cluster.c#L2776).

The version is recorded verbatim at
`output.data.assessment.observations.advertised_version` when a single
case-sensitive `mod_cluster` product advertises a supported version. The
observation describes the HTTP peer's self-reported response. The observed
identity records HTTPS when the host supplies the negotiated TLS parameters
and generic HTTP otherwise. The vulnerability verdict is always `unknown`
with zero findings. The retained [NSE script](../../../retained/nse/http-mcmp.nse)
checks MCMP availability with PING and collects configuration with DUMP.
Both behaviors are outside this inventory scope.

The parser follows the [RFC 9110 Server grammar](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.4)
over a single field of at most 512 bytes as delivered by ObservationCore.
It accepts whitespace-separated products and comments, including quoted pairs
and up to eight levels of nesting. Versions must have two or more ASCII
decimal components separated by dots, optionally followed by literal `.Final`,
with at most 32 bytes total. Repeated fields or repeated exact products, missing
or unsupported evidence, malformed or truncated responses, authentication
challenges, and non-2xx final statuses yield `inconclusive`. The HTTP runtime's
parsed field view can normalize wire details such as obsolete line folding.
The module emits no raw headers, other products, comments, or error strings.

Static matching uses TCP only. The default `permissive` mode permits an unknown
service on any TCP port. `identity-filtered` applies the shared HTTP service and
mod_cluster product hints, and `disabled` skips before I/O. The optional
`skip_conflicting_product_at` threshold depends on the runtime supplying a
confidence score. The module rejects all other arguments.

From the repository root, regenerate and verify with the CLI under test.

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-mcmp/http-mcmp.spec.lua \
  --output scribe/http-mcmp.lua
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/http-mcmp/test_http_mcmp.py
```

Both CLI builds passed eight test methods covering reproducible composition,
`--check`, `--list-modules`, and 79 plaintext HTTP/1.1 loopback cases per
build. The baseline sent 62 single `HEAD /` requests and skipped wire I/O in
17 cases. The confidence-aware build sent 61 single requests and skipped wire
I/O in 18 cases, including an exact-threshold identity conflict. The redirect
destination received zero connections. Fixtures exercise the canonical
advertisement, lookalikes, ambiguity, incomplete responses, redaction, and
dispatch. A separate scanner check with a synthetic Apache Server field returned
`1.3.20.Final` over HTTP and HTTPS. When a plaintext HEAD reached the TLS
listener, it returned HTTP 400 and the observation was inconclusive.
