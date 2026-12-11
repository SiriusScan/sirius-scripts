# CUPS printer page inventory

The probe makes one unauthenticated GET to `/printers/` on the supplied TCP
endpoint. A successful observation reports `page_queue_count` and
`state_counts` for `idle`, `processing`, `stopped` and `unknown`, all under
`scope = "printers_listing_page"`. The vulnerability verdict is always
`unknown` and findings are empty.

The parser recognizes the shipped English CUPS listing. It corroborates the
CUPS title and stylesheet, active Printers navigation, root search form and
listing banner. A populated listing must contain the expected table and exactly
the advertised number of complete queue rows. It emits zero for the stock
`No printers.` page with no rows or active pagination controls. A complete
row with a blank, unfamiliar or ambiguous status contributes to `unknown`.
The shipped label `Paused` contributes to `stopped`. Optional state messages
do not affect counts. Authentication challenges, redirects, unrecognized
markup and incomplete responses return no queue counts. A page above the
16 KiB parsing limit is inconclusive even when the retained prefix has a
complete table. Localized and customized layouts may also be inconclusive.

## Template provenance

- OpenPrinting CUPS tag `v2.4.11` supplies the page wrappers, active navigation,
  stylesheet and root search form.
  [Header](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/header.tmpl.in)
  [Search form](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/search.tmpl)
  [Trailer](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/trailer.tmpl)
- The same tag supplies the centered `Showing N of M printer(s).` or
  `No printers.` banner, five-column `Printer List` table and
  `Idle`/`Processing`/`Paused` labels. Its root listing CGI excludes printer
  classes, renders at most `CUPS_PAGE_MAX` queue rows, and emits the paging
  controls around the table when the result spans pages. The parser checks
  `N` against the rows and uses `M` only to validate page structure.
  [Listing banner](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/printers-header.tmpl)
  [Printer table](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/printers.tmpl)
  [Paging bar](https://github.com/OpenPrinting/cups/blob/v2.4.11/templates/pager.tmpl)
  [Listing CGI](https://github.com/OpenPrinting/cups/blob/v2.4.11/cgi-bin/printers.c)
  [Page size constant](https://github.com/OpenPrinting/cups/blob/v2.4.11/cgi-bin/cgi-private.h)
- The installed Apple CUPS templates under `/usr/share/cups/templates` had
  a header identifying CUPS 2.3.4, the same banner and printer table, older
  wrapper classes and a trailing paging bar. The loopback suite models both
  template layouts with synthetic values. The installed Apple CGI also rendered
  an empty list and a three-queue list from a loopback IPP fixture. Both Scribe
  builds reported zero for the first page and one queue in each of the idle,
  processing and stopped states for the second.

## IPP coverage

The NSE baseline at Git blob `9f96c78a926d1a479d2b8fb6b74cceac7041fd89`
calls `ipp.Helper:getPrinters()` on open TCP port 631 or an endpoint
identified as IPP. It enumerates the printer records returned by IPP and
reports each queue's name, DNS-SD name, location, make/model, numeric-state
mapping and job count. The Scribe port reads the ordinary CUPS web UI and
counts the states advertised to an unauthenticated visitor on its first
listing page. The page may be absent, access-controlled, localized or
paginated even when IPP is available. An empty page means the UI advertised
zero visible queues. The port issues no IPP operations and follows no
links. Its output omits all per-queue fields, version strings, status
messages and raw response data.

## Verification

From the repository root, set `SCRIBE_CLI` to the binary under test.

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/cups-info/cups-info.spec.lua \
  --output scribe/cups-info.lua --check-with "$SCRIBE_CLI"
python3 scribe/tests/cups-info/test_cups_info.py -v
```
