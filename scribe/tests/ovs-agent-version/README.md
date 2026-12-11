# Oracle Virtual Server Agent public documentation observation

The port covers the root GET branch of `retained/nse/ovs-agent-version.nse`
(blob `96135e67606fb2e34cb6b97ba26162220139a26c`). It sends one
credential-free `GET /` to the selected TCP endpoint through Scribe's
endpoint-bound HTTP capability. The target supplies a TLS hint. The scanner host can retry on a transport
scheme mismatch. The capability does not follow redirects. The port omits the NSE's XML-RPC POST, 3.0/3.0.1 error
fingerprints, header-derived version details and exact 2.2 version assertion.

HTTP 200 and one complete `text/html` Content-Type are required. The media
type may include a UTF-8 charset. The
recognizer checks the first 16 KiB for the explicit document head and its
whitespace-normalized title, `Python: OVSAgentServer Document`, followed by the
ordinary pydoc heading table with `OVSAgentServer` in its first heading cell.
Parsing finishes at the close of that cell. Truncation beyond complete evidence
is recorded alongside an observation. A missing signature in a truncated
prefix is inconclusive. The recognizer accepts the legacy and current renderer
prefixes and declines other markup layouts, including intervening script,
comment or template markup. A match records a historical association with
2.2. The observed identity has no version field, the vulnerability verdict
remains unknown, and the module emits zero findings. Response headers, raw
paths and documentation content are omitted from output.

The suite renders the modern fixture at runtime with the installed CPython
`xmlrpc.server.DocXMLRPCServer.generate_html_documentation` and no listening
XML-RPC socket. It was verified with CPython 3.14.7. The synthetic legacy
fixture follows the public CPython 2.5.6 `ServerHTMLDoc.docserver` and
`pydoc.HTMLDoc.page` and `heading` templates. [Current DocXMLRPCServer source](https://github.com/python/cpython/blob/v3.14.7/Lib/xmlrpc/server.py) · [Legacy DocXMLRPCServer source](https://github.com/python/cpython/blob/v2.5.6/Lib/DocXMLRPCServer.py) · [Legacy pydoc source](https://github.com/python/cpython/blob/v2.5.6/Lib/pydoc.py)

Run from the repository root.

```sh
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/ovs-agent-version/test_ovs_agent_version.py -v
```

The tests check byte-for-byte recomposition, `--check`, TCP-only module metadata
from `--list-modules`, request count and headers, zero requests on skipped and
invalid cases, absence of fixture strings, and the 16 KiB boundary. The stock CLI TLS case checks for a ClientHello and rejects the handshake
locally. Both CLI builds end that invocation after the rejected handshake. All network fixtures are loopback-only.
