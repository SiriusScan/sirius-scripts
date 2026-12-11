# XML-RPC public documentation method count

`xmlrpc-methods` ports the inventory purpose of `nse/xmlrpc-methods.nse`
(blob `96102fc4258c060baa6833b42197d5efb0594033`) to the public documentation
page. It makes one endpoint-bound, credential-free `GET /` through
`http.get` on the selected TCP endpoint. The host chooses the scheme from
endpoint facts. The module follows no redirects, stylesheet links, or help
links and performs no RPC calls.

The supported layout is the CPython 3.14 `xmlrpc.server.DocXMLRPCServer`
default title and heading with the `ServerHTMLDoc` and `pydoc.HTMLDoc`
Methods table, verified on CPython 3.14.7. The recognizer requires HTTP 200,
a single `text/html` Content-Type (optionally with a UTF-8 charset), and the
complete UTF-8 page within 16 KiB. Content ranges and encodings other than identity yield an inconclusive result. It checks the generated structure through
the closing HTML tag, including the matching anchor and label, plain-text
signature, and closing delimiters of each method row. Escaped text and
pydoc's inline links, line breaks, and strong text are allowed inside the
description fields. An empty generated Methods content cell yields zero.
Unsupported layouts, inconsistent rows, malformed sections, and partial
responses yield an inconclusive assessment with no count. Older templates,
custom page titles or headings, reformatted markup, and raw markup in
signatures are outside this coverage. [CPython XML-RPC renderer](https://github.com/python/cpython/blob/v3.14.7/Lib/xmlrpc/server.py) · [CPython pydoc HTML renderer](https://github.com/python/cpython/blob/v3.14.7/Lib/pydoc.py)

The only assessment observation is `documented_method_count`. Method names,
signatures, descriptions, URLs, response headers, and runtime identity are
omitted. The verdict is always `unknown` and there are zero findings. The
count describes the rendered page. Method access, execution, and RPC
introspection are outside the observation.

ObservationCore defaults to permissive dispatch on eligible TCP endpoints.
Identity-filtered mode checks the supplied XML-RPC service or product hints.
Disabled mode skips the request. The optional shared
`skip_conflicting_product_at` filter uses supplied product confidence when the
runtime exposes it. The module rejects other arguments before network I/O.

Run from the repository root with CPython 3.14. The suite renders genuine
zero-method and multi-method pages in process without binding an RPC listener.
The loopback HTTP fixtures check the wire request, output privacy, decoys,
redirect and auth responses, the body limit, dispatch, and zero connections
for skipped or invalid inputs. Each run verifies static checks, byte-for-byte
recomposition, and TCP-only planner metadata.

```sh
SCRIBE_CLI=/path/to/scribe-cli \
  python3 scribe/tests/xmlrpc-methods/test_xmlrpc_methods.py -v

SCRIBE_CLI=/path/to/confidence-aware/scribe-cli \
  python3 scribe/tests/xmlrpc-methods/test_xmlrpc_methods.py -v
```
