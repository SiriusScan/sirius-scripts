# ssl-cert-intaddr

The native observation counts complete RFC1918 IPv4 attribute values in the
negotiated TLS leaf certificate's subject and issuer. A matching value is a
canonical four-octet decimal literal in 10/8, 172.16/12, or 192.168/16. The
count is per attribute occurrence. The parser handles escaped DN characters
and comma or plus separators, and excludes numeric OID attributes, partial
matches, DNS names, and URI or path values. Output contains per-name status and
aggregate counts. Raw certificate names, attribute values and addresses are
omitted. The vulnerability verdict is always unknown.

The NSE script searches for address substrings in subject, issuer and
certificate extensions on eligible SSL services whose target address is
outside RFC1918 space. The native scope is the leaf names supplied by the
scanner's HTTP capability. The endpoint's own address scope has no bearing
on the name counts. A result says nothing about external reachability, NAT,
DNS resolution, chain trust, SANs or other extensions.

Permissive TCP dispatch admits an open endpoint with missing service identity
or a nonstandard port. The module sends at most one capability call, a
credential-free `HEAD /` with no custom headers, and uses the response from
that call without following redirects. Scheme selection and any transport
retry or fallback are controlled by the host HTTP client. Plaintext responses
and stock Scribe CLI responses lack leaf name facts, even when endpoint
identity is supplied. Such responses are inconclusive. Malformed or oversized
names also leave a result inconclusive unless a complete name independently
contains a match. A zero-match result requires both names to be complete and
parseable. The shared accessor bounds each name to 2048 bytes.

From the catalog root, compose and check the module with a stock CLI. Run the
CLI fixture once per historical or paired binary.

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/ssl-cert-intaddr/ssl-cert-intaddr.spec.lua \
  --output scribe/ssl-cert-intaddr.lua --check-with "$SCRIBE_CLI"
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/ssl-cert-intaddr/test_ssl_cert_intaddr.py
```

The CLI fixture checks deterministic composition, `--check`, `--list-modules`,
dispatch, privacy, and exact zero or one loopback connections. For real
certificate positives, point the Go overlay fixture at a draft scanner source
checkout containing the production HTTP TLS metadata provider. The fixture
runs the composed module in the actual Scribe Lua runtime, with only the
production `HTTPClient.Head` capability registered. It generates ephemeral
TLS leaves, exercises plaintext and TLS, and checks exact wire counts and the
byte limit. The overlay keeps the scanner checkout untouched.

```sh
python3 scribe/tests/ssl-cert-intaddr/verify_scanner.py /path/to/scanner-checkout
```
