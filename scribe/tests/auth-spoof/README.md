# Ident pre-query reply observation

This inventory module covers the unsolicited first-line receive in
[the original NSE](../../../nse/auth-spoof.nse) (blob
`42f0c4d6cc584aa3855f4c9e9ec7fd71d9af929c`). On the operator-selected
plaintext TCP endpoint it makes one connection, sends zero application bytes,
and receives through the first LF. The assessment reports
`pre_query_reply_observed` as its only protocol signal. An inconclusive result omits this field. The vulnerability verdict is always `unknown`, with no findings.
Response identities, port pairs, error codes, and raw lines stay private.

The recognizer requires a complete CRLF-terminated Ident `USERID` or `ERROR`
reply and accepts horizontal whitespace between fields. Each port must contain
one to five decimal digits and denote a value from 1 to 65535. The literal
pair `0,0`, with optional surrounding field whitespace, also matches as the
legacy form shown in the NSE. An `INVALID-PORT` error can echo out-of-range
values of up to five digits. A `USERID` reply requires an ASCII operating
system token, an optional charset token, and an identifier of one to 512
bytes. Spaces and tabs after the final colon count as identifier bytes. It accepts colons
inside the identifier. An `ERROR` reply requires a standard code or a
syntactically valid extension beginning with `X`. It checks field shape and
length, with no operating-system or charset registry lookup. The native host
requires valid UTF-8 when delivering replies to Lua. [RFC 1413, sections 4–5](https://www.rfc-editor.org/rfc/rfc1413.html#section-4)

The limit is 1,000 bytes including CRLF for inspection. The shared TCP
delimiter reader has a 64 KiB transport ceiling. The standalone CLIs apply
a five-second socket deadline and the Community TCP capability applies a
ten-second deadline. An earlier invocation deadline can yield a Scribe timeout
before Lua returns an inconclusive assessment.

Permissive dispatch accepts eligible TCP endpoints at any port, including
those with missing identity. Port 113 is advisory. Identity-filtered dispatch
recognizes the `auth` and `ident` service hints or the listed Ident products.
Disabled dispatch, non-TCP endpoints, and TCP endpoints marked for TLS generate
zero requests. The optional `skip_conflicting_product_at` control uses the
supplied score on engines that expose it.

Run from the repository root with either CLI build.

```sh
SCRIBE_CLI=/path/to/scribe-cli PYTHONDONTWRITEBYTECODE=1 \
  python3 scribe/tests/auth-spoof/test_auth_spoof.py -v
```

The tests reproduce the composed file byte for byte and run CLI validation
and listing. Loopback fixtures verify one connection with zero received
client bytes on attempted exchanges, zero TCP or UDP traffic on skips, and
first-line framing with a fragmented reply and a peer that keeps writing
open. They also cover the inspection boundary, oversized and missing
replies, malformed fields, the silent-peer deadline, the request budget,
response privacy, and the optional confidence cutoff.
