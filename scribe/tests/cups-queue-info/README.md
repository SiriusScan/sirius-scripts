# CUPS active jobs page inventory

The observation makes one credential-free, endpoint-bound `GET /jobs/` with a
16 KiB parsing limit. The TCP planner uses protocol only. Shared observation
dispatch defaults to permissive, so an open endpoint can be selected without a
service label or a port 631 match. The hook accepts only the shared
`dispatch_mode` and `skip_conflicting_product_at` arguments.

A corroborated response reports `page_job_count` and `page_complete = true`.
The count represents complete displayed rows on the initial default English
active-jobs page served as `text/html` with an optional UTF-8 charset. The parser checks the Jobs title, CUPS stylesheet, active
navigation, unfiltered search, active-view switches and ordering banner. It
checks the seven-column table and each active row, including its destination,
state layout, and matching job controls. It requires the closing table and
document. `page_complete` applies to the parsed page. The assessment verdict
is always `unknown`, with zero findings. Observed CUPS identity is separate
from identity supplied by the caller. The hook emits fixed reasons on failure.
Job identifiers, user names, titles, queue names, links, response headers,
session tokens, and raw markup stay out of its output.

## Template provenance and limits

- Upstream source is OpenPrinting CUPS **v2.4.11**. The list is in
  `jobs.tmpl`. `jobs-header.tmpl` defines the default active view and
  `search.tmpl` renders the root search form.
  [Job rows](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/jobs.tmpl)
  [View header](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/jobs-header.tmpl)
  [Search form](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/search.tmpl)
  [Document header](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/header.tmpl.in)
  [Document trailer](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/trailer.tmpl)
- The installed English templates are **Apple CUPS 2.3.4** on macOS build
  `26A428`, as reported by `cups-config --version` and `header.tmpl`.
  In `/usr/share/cups/templates`, the SHA-256 of `jobs.tmpl` is
  `29dcfba28206bffe13b81c684f2ba95456ff1855ca098ebb185bc313502ba502` and
  that of `jobs-header.tmpl` is
  `2f4ae1f091cf11c77c1d13b85b425b0523f7bc41b27b355c50f92f02031a2a9b`.
  This version uses the older wrapper classes and active-jobs banner.
- A first page with paging controls contains 100 rows in these layouts. The
  stock row controls alone exceed the parsing limit at that page size. The
  fixture backend verified that 101 synthetic jobs render 100 rows with paging
  bars above and below the table. This response is inconclusive at 16 KiB.
  [CGI listing implementation](https://github.com/OpenPrinting/cups/blob/v2.4.11/cgi-bin/ipp-var.c)
  [Page size](https://github.com/OpenPrinting/cups/blob/v2.4.11/cgi-bin/cgi-private.h)
  [Paging template](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/pager.tmpl)
- The job template omits the table when it has no job IDs and has no explicit
  empty marker. The installed CGI rendered byte-identical HTML for a successful
  empty IPP response and an IPP `client-error-not-authorized` response. Both
  are inconclusive. Localized, customized, access-controlled, and oversized
  listings can also be inconclusive.

The retained NSE at Git blob `e89b1aef7b92fe611a5aba0d1e0fa269a8a7d85e`
uses the IPP helper to enumerate queued jobs by printer, including individual
job identifiers, state, owner, and title. The Scribe observation reads only
the fixed web UI path and inventories public page rows. It does not follow
links, page, submit forms, change jobs, or issue IPP requests. It cannot
establish the scheduler's job total or jobs outside the public active listing.

## Verification

From the repository root, set `SCRIBE_CLI` to the CLI build under test.

```sh
output_dir=$(mktemp -d)
python3 scribe/authoring/compose.py \
  --spec scribe/tests/cups-queue-info/cups-queue-info.spec.lua \
  --output "$output_dir/cups-queue-info.lua" --check-with "$SCRIBE_CLI"
cmp scribe/cups-queue-info.lua "$output_dir/cups-queue-info.lua"
PYTHONDONTWRITEBYTECODE=1 python3 scribe/tests/cups-queue-info/test_cups_queue_info.py -v
```

The loopback suite reuses the printer fixture server. It tests the upstream
template-derived English layout, ambiguous emptiness, lookalikes, partial
rows, redirects, challenges, non-HTML responses, malformed and oversized
bodies, the exact byte limit, dispatch, and leakage sentinels. It checks the
destination Host header, exact method and target, credential-free header
allowlist, one connection and one request per eligible case, and zero
connections for skipped or invalid cases.

When the installed jobs CGI and templates are present, the suite also invokes
the CGI using an isolated home and a private loopback backend that replies to
one IPP Get-Jobs with synthetic values. Scribe then reads the CGI's generated
HTML from a separate loopback HTTP server. The CGI fixture uses no real queues,
jobs, or external network targets.

Both CLI builds passed six test methods and made exactly one GET in each of
61 eligible cases. The baseline build had 13 zero-connection cases. The
confidence build had 14, including the additional conflicting-product skip.
Both builds reported a TCP-only matcher with zero lint warnings. The
installed CGI fixture reported four displayed rows for the populated example,
no count for the empty and denied responses, and truncation for the paged
response.
