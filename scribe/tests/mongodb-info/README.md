# MongoDB legacy HTTP status version

The Community module makes one credential-free `GET /` through Scribe's HTTP
capability, on the selected TCP endpoint. The scanner can retry with the alternate
scheme when it detects a scheme mismatch. Dispatch defaults to permissive. The optional identity-filtered and
disabled modes and `skip_conflicting_product_at` cutoff use the shared
observation core. Dispatch skips and invalid arguments require zero requests.
The cutoff uses a supplied score when the host exposes one.

The observer accepts HTTP 200 with one HTML Content-Type and either no
parameters or a UTF-8 charset. It corroborates the legacy home page using
identical `mongod` or `mongos` title and heading text, the adjacent
`/_commands` and `/_replSet` links and their fixed labels, and the closed
version block in its upstream position. It accepts the upstream optional
command-link strip and OpenSSL build line. The version must be a dotted
three-part numeric release of at most 64 characters. Prereleases, build
suffixes, alternate layouts, incomplete headers and conflicting markup in
the status header are inconclusive. Redirects and access challenges terminate
the observation.

The version is self-reported. The observed identity uses the HTTP service family. It reports HTTPS
when the final response includes negotiated TLS parameters. Both standalone
CLIs omit those parameters. A corroborated page also supplies the MongoDB
product and release. The verdict
is always `unknown` with zero findings. Display names and ports, build and
system fields, links, lists, status-plugin data and logs are excluded from
the observation. The shared result envelope includes supplied endpoint
metadata and request counts separately.

The module inspects at most the first 16 KiB and stops at the boundary after
the closed version block. The same HTTP response can contain later plugin
output, including logs, which the host transport can receive. The module
does not parse or report that content. The tested CLIs cap each host call
at 64 KiB of response headers and 1 MiB of body data, with a per-call
deadline governed by the CLI timeout. The 16 KiB bound applies to
inspection, so a large page can still fail the host response limit even when
its version block appears early. A version block whose closing tag falls
outside the inspection prefix is inconclusive.

The retained NSE script (blob `931f667345d0ce283a0670578b4e2e122b033046`)
uses MongoDB wire commands and can authenticate. This inventory port covers
only a publicly visible legacy HTTP home page on the selected endpoint.
It makes no port guesses or offsets and sends no database, JSON status,
linked-command or log requests. Modern MongoDB installations may have no
legacy HTTP interface.

The parser and synthetic fixtures follow MongoDB r2.6.12, commit
`d73c92b1c85703828b55c2916a5dd4ad46535f6a`. The title, stylesheet and heading
come from the HTML helpers. The page handler renders the navigation and
command links before writing the version block and plugin output.
[Page and version block](https://github.com/mongodb/mongo/blob/d73c92b1c85703828b55c2916a5dd4ad46535f6a/src/mongo/db/dbwebserver.cpp#L419-L470) ·
[Version block fields](https://github.com/mongodb/mongo/blob/d73c92b1c85703828b55c2916a5dd4ad46535f6a/src/mongo/db/dbwebserver.cpp#L68-L76) ·
[Version string](https://github.com/mongodb/mongo/blob/d73c92b1c85703828b55c2916a5dd4ad46535f6a/src/mongo/util/version.cpp#L92-L98) ·
[HTML helpers](https://github.com/mongodb/mongo/blob/d73c92b1c85703828b55c2916a5dd4ad46535f6a/src/mongo/util/mongoutils/html.h)

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/mongodb-info/mongodb-info.spec.lua \
  --output scribe/mongodb-info.lua --check-with /path/to/scribe-cli
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/mongodb-info/test_mongodb_info.py -v
```

Set `SCRIBE_TEST_TLS=1` to include the HTTPS fixture with OpenSSL and a Go
runtime that supports per-process CA trust. The fixture creates a temporary
CA for the subprocess.

With the Community scanner HTTP client on loopback, the r2.6.12 fixture
returned HTTP or HTTPS according to the final connection in all four
combinations of server transport and supplied TLS hint.
