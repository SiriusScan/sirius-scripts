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
- Without a named deployment policy, or without `require_no_wildcard_origins = true`,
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

A saved Community profile selects this module and supplies scalar policy settings.

```json
{
  "enabled_scripts": ["scribe:http-cross-domain"],
  "scribe_policy_args": {
    "http-cross-domain": {
      "policy_id": "legacy-browser-policy",
      "vantage_class": "external",
      "require_no_wildcard_origins": true
    }
  }
}
```

The corresponding CLI `--args` object is the inner object. The scanner validates its keys and types against the hash-matched catalog entry. Flash confirmation requires a literal wildcard for web access. A disabled XML meta-policy, conflicting declarations or a response-level meta-policy suppresses that confirmation.

## Regeneration & Verification

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-cross-domain/http-cross-domain.spec.lua \
  --output scribe/http-cross-domain.lua \
  --check-with /path/to/scribe-cli

SCRIBE_APP_SCANNER=/path/to/app-scanner SCRIBE_CLI=/path/to/scribe-cli \
python3 scribe/tests/http-cross-domain/test_http_cross_domain.py
```

With the scanner profile adapter present, the optional Go fixture admits the saved profile, runs the registered module against loopback and checks both mapped VIDs and typed per-finding fields.
