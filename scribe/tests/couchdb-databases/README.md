# CouchDB database list aggregate observation

The port preserves the retained NSE script's unauthenticated `GET /_all_dbs`
on the selected TCP endpoint. It makes one request with a fixed path and
uses the engine's transport settings for that endpoint. The module sends no
credentials, follows no redirects, and issues no retries, alternate requests,
pagination, database reads, or document reads. Dispatch defaults to
permissive. Identity-filtered dispatch uses supplied CouchDB hints for
eligibility, and disabled dispatch skips the request. The module also
supports the shared `skip_conflicting_product_at` argument. It rejects other
arguments before network I/O.

A positive observation requires HTTP 200, one complete `application/json`
or `text/plain` Content-Type with optional UTF-8 charset, and an array of
nonempty JSON strings. The parser validates UTF-8, JSON escapes, surrogate
pairs and array separators without materializing individual strings.
`entry_count` counts entries, including repeats. A complete empty array
produces zero with `completeness = "complete"`.

When the response extends beyond the 16 KiB inspection cap, the parser
requires at least one nonempty string followed by a comma. Every visible
byte must remain consistent with the array grammar. The count includes
only entries whose closing quote and following comma or closing bracket are
visible. A visibly invalid tail discards the count even if earlier entries
were valid. A capped response that meets these conditions reports
`completeness = "lower_bound"`. A response the host rejects before returning
a prefix remains inconclusive.

The array provides structural evidence at this route. Other services can
return the same shape, so neither the response nor a supplied identity
label establishes observed Apache CouchDB identity. The original NSE blob
`c53c04b037b36338fa4ccb998371306bcac1bdf2` reports the array members and
assigns a product. This port records only the aggregate, completeness and
fixed evidence. It emits no database names, versions, raw headers, URLs or
body content. The vulnerability verdict is always `unknown`, with zero
findings.

The loopback fixtures are synthetic. Their successful response shapes,
media types and auth statuses come from the published API contract. The
escaped strings and boundary cases exercise the JSON grammar independently of
CouchDB naming rules. [Apache CouchDB server API](https://docs.couchdb.org/en/stable/api/server/common.html#get--_all_dbs)

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/couchdb-databases/couchdb-databases.spec.lua \
  --output scribe/couchdb-databases.lua --check-with /path/to/scribe-cli
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/couchdb-databases/test_couchdb_databases.py -v
```
