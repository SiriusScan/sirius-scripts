# HTTP HTML markup comment inventory

The retained NSE source is `retained/nse/http-comments-displayer.nse` at blob
`11e2120842eb6f0932941e2b90cb3249fe9fa65f`. The Community port makes one
credential-free `GET /` on the supplied TCP endpoint. The port omits crawling,
custom paths, redirect following, comment extraction, context, line numbers,
and JavaScript and CSS comment matching. The legacy `singlepages` and
`context` arguments are rejected before any request.

The scanner examines the first 16,384 bytes of an HTTP 200 response with a
`text/html` media type. Each fully closed markup comment in HTML data counts
once, including repeats. It recognizes `-->`, `--!>`, and the abrupt empty
forms `<!-->` and `<!--->`. Quoted attribute values, raw text, and escaped
markup can contain delimiter-like text without contributing to the count.
An incomplete construct or truncated body makes the count a lower bound.
A positive lower bound is `observed`, a zero lower bound is `inconclusive`,
and a complete zero is `not_matched`. The vulnerability verdict is always
`unknown` and the module emits zero findings.

The scanner works on bytes and assumes ASCII-compatible HTML. It treats
CDATA sections and scripting-enabled `noscript` content as opaque and uses
lexical states without building a DOM. Browser recovery from malformed tags and
HTML/SVG/MathML namespace transitions can differ. Scribe's HTTP client applies
its own network read limit and can discard an oversized body before the module
gets a prefix, yielding an inconclusive zero lower bound. HTTP parser errors
whose details are clipped by the shared hook use the transport-error reason.

Run from the repository root with a real CLI and ephemeral loopback fixtures.

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-comments-displayer/http-comments-displayer.spec.lua \
  --output scribe/http-comments-displayer.lua --check-with /path/to/scribe-cli
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/http-comments-displayer/test_http_comments_displayer.py
```
