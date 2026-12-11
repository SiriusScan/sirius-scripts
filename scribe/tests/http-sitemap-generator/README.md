# Declared sitemap inventory

The primary sources are the [Sitemaps 0.9 protocol and XML examples](https://www.sitemaps.org/protocol.html), the [URL set schema](https://www.sitemaps.org/schemas/sitemap/0.9/sitemap.xsd), and the [sitemap index schema](https://www.sitemaps.org/schemas/sitemap/0.9/siteindex.xsd).

The retained NSE script at blob `bb2f8f5a389e77fd7a64d6074deb6e7e55345a31` spiders from a configurable start URL and summarizes discovered directories, depth, and file extensions. The native port has narrower parity. It inventories the structure declared by one credential-free GET to `/sitemap.xml` on the supplied endpoint. It never crawls or follows redirects, sitemap pages, or location links. Legacy crawler arguments and other module-specific arguments are rejected before I/O.

The native module requires HTTP 200 with an XML media type and a `urlset` or `sitemapindex` root in the Sitemaps 0.9 namespace. It uses XML 1.0 with UTF-8 and honors scoped default namespace and prefix declarations. The count includes only fully closed, direct `url` or `sitemap` children with a single same-namespace `loc` containing non-whitespace text and no child elements. The parser validates the syntax of predefined escapes and numeric character references without reconstructing location text. DTDs, custom entities, and references in namespace declarations are rejected. This is a structural count. It does not validate location URLs, optional fields, or extension schemas.

The parser examines at most 16 KiB, with a maximum of 32 open elements and 32 attributes per element. A complete inventory may have zero entries. A truncated prefix with a corroborated root and at least one complete entry yields a lower bound when the inspected XML has no detected syntax error. A truncated prefix with no complete entries is inconclusive. Observation fields are `document_kind`, `entry_count`, and `count_complete`, with kind and count supplied when an inventory is observed. Evidence strings are fixed. All results retain the unknown vulnerability verdict and have zero findings.

## Compose and verify

Run from the repository root with `SCRIBE_CLI` set to the executable under test.

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-sitemap-generator/http-sitemap-generator.spec.lua \
  --output scribe/http-sitemap-generator.lua \
  --check-with "$SCRIBE_CLI"

python3 scribe/tests/http-sitemap-generator/test_http_sitemap_generator.py
```

The suite uses an ephemeral loopback port and verifies the exact request, absence of credentials, output redaction, and zero connections for skipped or rejected invocations. Without `SCRIBE_CLI`, it defaults to `../scribe-cli`.

Both CLI builds passed `--check` and `--list-modules`, with TCP as the sole planner match and no listing warnings. Each build passed all 9 test methods across 81 invocations. The loopback server saw 65 GET requests. The other 16 invocations opened zero connections.
