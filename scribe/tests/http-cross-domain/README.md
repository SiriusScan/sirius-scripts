# `http-cross-domain` Scribe Policy Assessment & Test Suite

Policy-gated assessment companion to the inventory collector
`scribe/http-cross-domain-policy.lua`. The two modules share the bounded
XML/policy parser at authoring time via
`scribe/authoring/fragments/http-cross-domain-parser.lua` (composed into each
standalone module by `scribe/authoring/compose.py`); neither duplicates it.

## Behavior

- Fetches only `GET /crossdomain.xml` and `GET /clientaccesspolicy.xml` on the
  caller-supplied TCP endpoint, live in this run. No redirects, credentials,
  external DNS, or other hosts.
- Without `args.policy`, or without `require_no_wildcard_origins = true`,
  returns `verdict = "unknown"` with no findings (inventory-only).
- With an explicit restrictive policy and a valid effective wildcard grant,
  emits exactly one finding per document kind:
  - `flash-wildcard` → `SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD`
    (effective `<allow-access-from>` "any" entries in `/crossdomain.xml`)
  - `silverlight-wildcard` → `SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD`
    ("any" `<domain>` in a `<policy>` block that also grants a
    `<resource>`/`<socket-resource>` in `/clientaccesspolicy.xml`)
- Finding metadata is the typed minimal set: `schema_version`,
  `document_type`, `wildcard_origin`, `applicable_grant_count`, `policy_id`,
  `vantage_class`, `policy_match`. The manifest entry declares the
  `policy_args` descriptor for the Community profile `scribe_policy_args`
  contract keyed by module ID.

## Regeneration & Verification

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-cross-domain/http-cross-domain.spec.lua \
  --output scribe/http-cross-domain.lua \
  --check-with /path/to/scribe-cli

SCRIBE_CLI=/path/to/scribe-cli \
python3 scribe/tests/http-cross-domain/test_http_cross_domain.py
```
