# HTTP Via metadata observer

[`scribe/http-traceroute.lua`](../../http-traceroute.lua) sends one ordinary, credential-free `HEAD /` to the supplied TCP endpoint. It passes no custom request headers, including `Max-Forwards`, and makes no follow-up requests. It reads only the `Via` response field. Authentication challenges and redirects are assessed from the initial response using the same Via rules as any other response.

A complete, accepted field list yields the integer `output.data.assessment.observations.via_entry_count`. The count includes repeated entries and repeated field lines. It describes entries declared in the one response and cannot establish a count of distinct machines or hops, reconstruct a network route, or determine whether a reverse proxy is present. An absent, empty, malformed, unsupported, or truncated field list or a transport failure yields `inconclusive`, a fixed reason code, and no count. The verdict is always `unknown`, with zero findings. Observed service identity records the HTTP protocol family. The module emits no response field values, names of recipients, addresses, ports, comments, protocol tokens, or URLs. The CLI and ObservationCore still report their standard caller-supplied endpoint and identity metadata.

The protocol-only static match permits TCP on any port. Default `permissive` dispatch accepts eligible endpoints with missing or unrelated service labels. `identity-filtered` requires a recognized HTTP(S) service label, and `disabled` skips before I/O. The generic `skip_conflicting_product_at` argument is accepted. This observer declares no product allowlist, so there is no module-specific product conflict to apply that threshold to. Other script arguments are rejected before I/O.

## Accepted syntax

The recognizer uses the [RFC 9110 Via grammar](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.3), including the [list, token, whitespace, quoted-pair, and comment grammar](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6). It accepts a token version with an optional token protocol name followed by `/`, required SP or HTAB, a recipient token or an unreserved URI host followed by a colon and nonempty decimal port, and an optional comment preceded by required whitespace. Each field line must be a nonempty comma-separated list of complete entries. Commas inside comments are comment text, including commas next to quotes, in nested comments, or escaped with backslash. Double quotes inside a comment are ordinary comment characters. Backslash consumes one permitted octet.

The recognizer declines empty members, including leading or trailing commas that RFC 9110 asks general-purpose recipients to tolerate in reasonable numbers. It also declines empty port suffixes, bracketed address literals, quoted recipients, comments spanning repeated lines, and comment nesting deeper than eight. Capture is limited to 16 Via field values of at most 512 bytes each by ObservationCore. The module discards the entire count if any line fails syntax or capture checks. It sees the HTTP runtime's parsed header values, so wire-level details that the runtime normalizes, such as optional boundary whitespace and obsolete line folding, are unavailable to the recognizer. HTTP parsing or capture failures reported by the runtime yield the fixed transport error reason.

## Retained NSE scope

The retained [NSE script](../../../retained/nse/http-traceroute.nse) compares status, body titles, Via, and other headers across three requests with varying `Max-Forwards` values. It supports a caller-selected method and path, including TRACE and inspection of reflected `X-Forwarded-For`. The native module retains only observation of the declared `Via` field from one fixed request.

## Reproduction and measured evidence

From the repository root:

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-traceroute/http-traceroute.spec.lua \
  --output scribe/http-traceroute.lua
SCRIBE_CLI=/path/to/scribe-cli \
  python3 scribe/tests/http-traceroute/test_http_traceroute.py
SCRIBE_CLI=/path/to/confidence-aware/scribe-cli \
  python3 scribe/tests/http-traceroute/test_http_traceroute.py
```

Each CLI passed all eight test methods across 74 invocations. The suite checks composition byte parity and runs `--check` and `--list-modules` on the composed file. Each of 56 eligible synthetic loopback invocations opened one connection and sent exactly one `HEAD /` with only ordinary client headers. The fixtures cover repeated declarations, accepted syntax and comments, malformed or unsupported syntax, capture boundaries, transport failures, misleading headers, omission of raw response data, authentication challenges, redirects, and off-port dispatch. The redirect destination received zero connections. Sixteen disabled, ineligible, or invalid-argument invocations opened zero connections. These fixtures exercise plaintext HTTP/1.1 and the supplied CLI builds.
