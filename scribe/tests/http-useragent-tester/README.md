# HTTP Vary User-Agent observation

The [Scribe module](../../http-useragent-tester.lua) sends one credential-free
`HEAD /` to the selected TCP endpoint with the HTTP client's default User-Agent.
The retained NSE script compares GET responses across a browser identity and
built-in or caller-supplied User-Agents. It follows redirects, compares status
and redirect destinations, and can add redirect hosts as new targets. The Scribe
module records only the server's declaration about representation selection in
the final 2xx response. Client access policy is outside the scope of that
observation. [Original NSE script](../../../retained/nse/http-useragent-tester.nse)
and [RFC 9110 §12.5.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.5).

- `output.data.assessment.observations.vary_lists_user_agent` is `true` when
  the complete enumerated list contains the exact field name `User-Agent`,
  matched case-insensitively, and `false` when a complete enumerated list
  contains only other field names. Both are `observed` outcomes.
- Repeated Vary lines form one list, and repeating a name has the same meaning
  as listing it once. SP and HTAB around list elements are optional whitespace.
  Empty elements are ignored within the host's bounded capture. An empty-only
  list has no explicit selection. A single wildcard as the only nonempty
  element leaves the selection fields unspecified. Combining a wildcard with
  another wildcard or a named field is ambiguous. Both wildcard cases, absent
  or empty Vary, malformed tokens, truncation, transport failure, and non-2xx
  statuses produce `inconclusive` with the boolean field omitted.
  [RFC 9110 §5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.2),
  [§5.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1),
  and [§5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2).
- `http_status` is present when the capability returns a usable HTTP response.
  `output.data.reason.code` describes the result with a fixed code. Observed
  identity is `https` when the response exposes TLS parameters and `http`
  otherwise. The verdict is always `unknown` and findings are empty.

ObservationCore exposes at most 16 Vary values of up to 512 bytes each. The
module checks truncation before parsing and uses the HTTP runtime's parsed
header view, which can normalize wire details such as obsolete line folding.
Raw headers, field-name lists, redirect URLs, and transport errors are omitted
from output.

The default `permissive` mode allows any applicable TCP endpoint.
`identity-filtered` requires a supplied HTTP-family service and `disabled`
skips before I/O. The shared `skip_conflicting_product_at` argument accepts
numbers greater than zero and at most one. This protocol-level observer has no
product filter, so the cutoff has no effect. The module accepts only those two
shared dispatch arguments.

From the repository root, regenerate the module and run the fixtures with the
CLI under test.

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-useragent-tester/http-useragent-tester.spec.lua \
  --output scribe/http-useragent-tester.lua
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/http-useragent-tester/test_http_useragent_tester.py
```

The baseline and confidence-aware CLIs each passed six test methods, including
byte-for-byte composition parity, `--check`, and `--list-modules`. Each build
sent 47 single `HEAD /` requests and completed 17 zero-wire cases. The redirect
destination received no connections. The CLI fixtures use plaintext HTTP/1.1. The scanner HTTP client also
returned the expected boolean over both HTTP and HTTPS for lists that included
or omitted User-Agent, with one HEAD per case.
