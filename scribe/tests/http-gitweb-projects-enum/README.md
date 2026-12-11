# HTTP Gitweb project-list inventory

The retained NSE script (blob `306fb33a87db79703d4ef0207a4ebe0c2fc80720`)
defaults to `GET /` and emits repository names, descriptions, owners, and
totals. The Scribe port makes one endpoint-bound, credential-free `GET /`.
It does not accept a path override, send caller-provided headers, follow
redirects or page links, or access repositories.

The observation requires HTTP 200 with a single `text/html` Content-Type,
an active `meta name=generator` in an explicit HTML head, and a table with
the exact `project_list` class token. The generator must start with the
case-insensitive `gitweb` family name followed by a slash, ASCII whitespace,
or the end of the value. A project row has complete project and titled
description links in adjacent data cells referencing the same Gitweb
summary target. The parser accepts CGI project queries and PATH_INFO
links, with a corresponding project action link required for PATH_INFO.
The optional leading forks cell, owner cell, and age cell can vary.

The parser inspects at most 16 KiB and counts identifiable, explicitly
closed rows. A closed table with no data rows yields an observed empty inventory.
A table containing only unrecognized data rows is inconclusive. Gitweb pages that show a no-projects message and omit the table
remain inconclusive. A truncated response yields an observed lower bound only if
the generator, table, and at least one complete row were visible. Output
contains status, table presence, completeness, a count when corroborated,
and fixed evidence. Observed identity records only HTTP or HTTPS service.
The verdict is always `unknown`, with no findings.

The parser handles the generated Gitweb markup, including legacy query
separators, with conservative handling of malformed or noncanonical HTML.
Its count covers rows in the returned page. The host HTTP client's own
read limit can reject the response before the module receives a prefix.

```sh
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/http-gitweb-projects-enum/test_http_gitweb_projects_enum.py -v
```
