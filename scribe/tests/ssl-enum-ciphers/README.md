# ssl-enum-ciphers Community observation

The NSE `ssl-enum-ciphers` script varies ClientHello parameters across many connections, including on STARTTLS services. It reports supported suites and compressors, cipher preference, grades and warnings. The Community module records the TLS version and cipher suite negotiated for one ordinary HTTPS session. Its assessment identifies the scope as `single_negotiated_session`. The verdict is always `unknown` and there are zero findings.

The module calls `http.head("/")` once on the selected TCP endpoint. It defaults to permissive dispatch and accepts the shared `dispatch_mode` and `skip_conflicting_product_at` controls. The module has no product allowlist, so a valid conflict threshold leaves dispatch eligibility unchanged. Disabled dispatch and failed endpoint or identity filters skip before network I/O. Target TLS and service hints can guide dispatch or the host client's initial HTTP scheme. The evidence comes from the shared response view's `tls_parameters()`, which reads the scanner host's TLS wire version and bounded suite name.

The allowlist uses exact names from Go's `crypto/tls.CipherSuites()` and `crypto/tls.InsecureCipherSuites()`, with the versions listed in their `SupportedVersions`. Accepted historical suites are vocabulary for reading host evidence. The module uses the client's default handshake. A recognized pair yields `tls_version` and `cipher_suite`. Missing, partial, unknown, overlong, malformed and inconsistent pairs yield `inconclusive` with no observation fields. Headers, body content and certificate names supply no evidence to this assessment.

The inventory describes the session used by the host HTTP client. It carries no statement about configured cipher suites, other protocol versions, preference, certificate trust, grades or vulnerabilities.

## Engine results and limits

- The production scanner's `HTTPClient.Head` returns `tls.version` and `tls.cipher_suite` from `tlsFacts` for an HTTPS response with a peer certificate. The Go overlay runs the composed Lua and compares the emitted pair with the server's `r.TLS` on the same request. Loopback TLS 1.2, TLS 1.3 and plaintext cases each recorded one TCP connection and one `HEAD /`. All three returned a redirect with decoy TLS headers. Plaintext was inconclusive.
- The scanner host client can retry once using the alternate HTTP scheme when it detects a scheme mismatch. The Lua limit counts host calls. Connection reuse is also controlled by the host. The matching-scheme fixtures use a fresh client and exercise a fresh session for each HTTPS case.
- Native Lua injected fixtures cross-check every Go suite against TLS 1.0 through 1.3 using Go's advertised version matrix. They also cover unknown versions and numeric suite IDs, arbitrary names, incomplete or incorrectly typed metadata, overlong names, control characters and plausible hints in headers and body. TLS 1.0 and 1.1 coverage is validation of metadata only.
- The stock CLI builds at `170958ad63fd` and `a8cf06e43eac` expose HTTP status, headers and body via `http.head`. For both builds, successful loopback TLS 1.2 and 1.3 requests complete as inconclusive. Each CLI fixture run recorded seven single-connection invocations and twelve zero-connection invocations.

## Reproduce

Run from the scripts repository root. Composition uses the shared `scribe/authoring/observation_template.lua` with the `tls_parameters()` accessor.

```sh
python3 -B scribe/authoring/compose.py \
  --spec scribe/tests/ssl-enum-ciphers/ssl-enum-ciphers.spec.lua \
  --output scribe/ssl-enum-ciphers.lua
```

The CLI test recomposes into a temporary directory, checks byte parity, exercises `--check` and `--list-modules`, and verifies dispatch and wire counts. It uses Python SSL and an OpenSSL-generated loopback certificate. The fixture supplies the trust file to each CLI subprocess, including the Go 1.27 platform trust override on macOS.

```sh
SCRIBE_CLI=/path/to/scribe-cli \
  python3 -B scribe/tests/ssl-enum-ciphers/test_cli.py
SCRIBE_CLI=/path/to/confidence-aware/scribe-cli \
  python3 -B scribe/tests/ssl-enum-ciphers/test_cli.py
```

Use the scanner source checkout with production `internal/scribe/capabilities.go`. The runner overlays only the test source and loads the generated module from the scripts checkout.

```sh
python3 -B scribe/tests/ssl-enum-ciphers/verify_scanner.py \
  /path/to/app-scanner
```
