# HTTP Subversion repository root index

The Scribe module makes one credential-free `GET /` against the selected TCP
endpoint. Dispatch defaults to permissive. The shared core also provides
disabled and identity-filtered modes and the optional supplied product
confidence cutoff. Other arguments are rejected before a request.

The observation requires HTTP 200, one supported Content-Type with either no
parameters or an explicit UTF-8 charset, and a complete document within 16 KiB. It recognizes two forms of the Apache Subversion
`mod_dav_svn` directory index:

- XML with the Subversion stylesheet declaration, the fixed internal DTD,
  the `svn` release version and project link, and a single `index` with an
  explicit `path="/"`. The revision is optional. The parser matches the DTD
  as literal text and does not resolve entities or retrieve the stylesheet.
- Default HTML with matching `title` and `h2` text of the form
  `Revision N: /` (with optional repository name and basename prefixes),
  the directory list, and the upstream `Powered by Apache Subversion` footer
  with its project link and release version. The footer depends on Apache
  ServerSignature, so an HTML index with that setting off is inconclusive.

The parser requires the upstream structural markup through the closing tags.
Generic directory listings, parent repository catalogs, subdirectory
listings, modified templates, incomplete pages and ambiguous revisions are
inconclusive. Redirects and authentication challenges are not followed.

Observation fields are `http_status` when available, `node_kind` set to
`directory` on a corroborated root index, and `revision` when explicit.
Revisions are decimal strings to preserve precision. The parser accepts
one to 19 ASCII digits in the range 0 through 9223372036854775807 and removes
leading zeros. Evidence consists of a fixed summary and the observed HTTP
protocol family. The scanner can correct the supplied transport scheme. The response body, product version, repository names, paths,
URLs, entry names and entry contents are omitted. The verdict is always
`unknown` and the module emits no findings.

The retained NSE script (blob `257d38ca3ddfae39bcc70c11203bd7c05d2bde00`)
uses depth-zero WebDAV `PROPFIND` on a caller-selectable URL and can issue
a second `PROPFIND` for the repository root. This port preserves directory
node kind and revision when the public index corroborates them. It omits
DAV requests and properties, path overrides, file-node detection, the
repository root and relative URL, UUID, and last-changed author, revision
and timestamp. It does not traverse links or request files.

Sources for the grammar and synthetic fixtures are `set_headers` and
the `emit_collection_head`, `emit_collection_entry` and
`emit_collection_tail` functions in Apache Subversion 1.14.x.
[Upstream repos.c, commit d434dc1](https://github.com/apache/subversion/blob/d434dc14866e0c48602dba59a15443255d0b8c1e/subversion/mod_dav_svn/repos.c#L3283)

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-svn-info/http-svn-info.spec.lua \
  --output scribe/http-svn-info.lua --check-with /path/to/scribe-cli
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/http-svn-info/test_http_svn_info.py -v
```
