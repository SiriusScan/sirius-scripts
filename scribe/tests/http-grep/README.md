# HTTP root IPv4 count

`http-grep` inventories the IPv4 pattern from the retained NSE script's defaults.
Its only request is a credential-free `GET /` to the supplied TCP endpoint.
It scans the plaintext response body, including HTML markup, attributes,
comments, and script source. Redirects and embedded URLs generate no follow-up
requests. The assessment's only observation is the integer `ipv4_count` for a
complete supported body. A complete miss reports zero. Inconclusive assessments
omit the count. Every assessment has an unknown verdict and zero findings.

## Token boundaries

A token is a maximal run of source bytes between the start or end of the body
and any of these ASCII delimiters.

- Space, tab, carriage return, and line feed
- Quotes (`'`, `"`) and brackets (`< > ( ) [ ] { }`)
- `, ; = / ? & # | !`

The entire token must contain four decimal octets separated by three dots. Each
octet uses ASCII digits, has a value from 0 through 255, and uses a leading zero
only for the single digit `0`. Every distinct token counts once. All other
bytes stay inside a token, including dots, colons, hyphens, underscores, signs,
percent signs, and non-ASCII bytes. This excludes numeric suffixes and
prefixes, hostname labels, a terminal hostname dot, identifiers, address-port
pairs, and IPv6-embedded literals. A literal query value such as
`?ip=192.0.2.1&x=1` can count. HTML entities and URL escapes are scanned as
written, with no decoding or query parsing.

## Supported responses

The module requires HTTP 200, one `Content-Type` of `text/html` or `text/plain`,
and either absent `Content-Encoding` or one `identity` value. Media type
parameters are limited to a single optional `charset` of `utf-8` or
`us-ascii`, with optional quotes and case-insensitive names and values. The
module treats an undeclared charset as UTF-8. It requires valid bytes in the
selected charset and rejects C0 and C1 controls and DEL, except for tab, CR,
and LF.

The inspection limit is 16 KiB. A supplied `Content-Length` must match the
byte length. The host reads nonempty close-delimited bodies through EOF and
decodes complete chunked responses. An incomplete chunk stream yields an
inconclusive result. For empty responses the normalized view requires an
explicit length of zero to distinguish an empty body from an unavailable one.
Scribe exposes normalized HTTP headers and enforces its own transport read
limit before the module applies the 16 KiB inspection limit. The module cannot
inspect wire details the HTTP parser discards. Auth challenges are detected
from status and standard challenge headers. HTML is treated as source text
without inspecting page behavior or login forms.

## Verification

Run `SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/http-grep/test_http_grep.py`
from the repository root. The suite regenerates the module, compares its bytes,
runs `--check` and `--list-modules`, and uses ephemeral IPv4 loopback listeners
for the origin and potential secondary contacts.
