# HTTP root status inventory

The retained NSE script (blob `4907d2e7370704e4c75423995edb0d4acee29a3e`)
crawls up to 40 pages by default and lists their URLs by error code. The
Scribe module makes one credential-free `GET /` call to the supplied TCP endpoint.
It classifies only the root response, with no crawling, redirects, or
configurable error codes, paths, headers, or credentials.

The observation contains the numeric HTTP status and, for 100–599, its numeric
class. Statuses 400–599 yield `observed`. Statuses 200–399 yield `not_matched`
for a root HTTP error. Informational or nonstandard statuses exposed by the
HTTP client yield `inconclusive`. Client failures yield `unavailable`. The
client consumes interim statuses while waiting for a final response and can
reject a malformed redirect target or an unreadable or oversized GET body
before exposing any status. The verdict is always `unknown`, with no findings.

The request budget counts HTTP capability calls. In both tested CLI builds,
the HTTP transport replayed a GET after a reused connection closed without a
response, producing three wire requests across two module invocations. The
module has no per-call control over connection reuse or transport retries.

```sh
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/http-errors/test_http_errors.py -v
```
