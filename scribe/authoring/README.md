# Native Sirius observation modules

For a complete module and its database contract, see [Authoring a Scribe module that produces queryable Sirius findings](typed-findings.md). It covers the native and composed return tables, Community record mapping, PostgreSQL queries and an executable offline example. [Engine and persistence measurements](measurements.md) records the benchmark workloads and the source-aware database round trip.


Scribe loads each native module as a self-contained Lua descriptor. Keep the
module-specific spec beside its fixtures, then compose the catalog file from
that spec and the shared core. Regenerate the catalog file when either input
changes. Register the composed path, capabilities and SHA-256 digest in
[the Scribe manifest](../manifest.json) so Community can select it by ID.
The unconfigured template defaults to disabled.

```sh
python3 scribe/authoring/compose.py --spec path/to/module.spec.lua \
  --output scribe/module.lua --check-with /path/to/scribe-cli
python3 scribe/authoring/verify_template.py --scribe-cli /path/to/scribe-cli
```

## Before sending

A module declares its transport, identity hints, request budget and the
capabilities it uses. The HTTP hooks use endpoint-bound GET and HEAD. The
host provides TLS verification, connection pooling, deadlines and body limits.

A module that only interprets supplied endpoint facts can set `transport = "any"`
and `capabilities = {}`. The composer then matches TCP and UDP. The shared core
requires a zero request budget for this mode and rejects network capability declarations.
Set the transport to TCP or UDP when a zero-request comparison only applies
to one protocol. The usual endpoint-state and dispatch checks still apply.

Choose `default_mode = "permissive"` for production observations so that an
unknown service or a nonstandard port remains eligible. Declare transport as
the static planner match. A static service or required-port restriction can
exclude an endpoint before the module sees its arguments.

| Runtime argument | Behavior |
| --- | --- |
| `dispatch_mode = "disabled"` | Skip before making a module request. |
| `dispatch_mode = "permissive"` | Run on an eligible endpoint even if its identity is unknown. |
| `dispatch_mode = "identity-filtered"` | Require matching declared service or product hints. Useful when the operator accepts the coverage tradeoff. |
| `skip_conflicting_product_at = 0.9` | Optional. Skip if an identified product conflicts with this module’s declared product list and the supplied identity score reaches the cutoff. An absent, zero or weaker score leaves this filter inactive. |

The cutoff must be greater than zero and at most one. Engines exposing
`target.confidence` can apply it. On older engines the score is absent. An
explicit strict identity filter still applies its own matching rules. Scribe
supplies the identity score; the number does not measure the likelihood of a
vulnerability. Closed endpoints, incompatible transports and a module's TLS
requirements have separate guards. Scribe reports a rule skip with an unknown
verdict; look in the module log for the decision code.

## Observation hook

Define `local MODULE_SPEC` with `id`, `name`, `transport`, `capabilities`,
`dispatch`, `identity`, `limits` and `observe(ctx)`. A hook can validate its
arguments before dispatch. Its optional pure `guard(target,args,mode)` returns
an eligibility boolean, a reason code and a short explanation.

Use `ctx.http_head(path)` for header checks where HEAD is representative and
`ctx.http_get(path)` when the original needs a body or has method-specific
semantics. Both expose status, a bounded body slice, truncation state and
case-insensitive header access. Use `header_truncated(name)` when a complete
field is required. Response slicing limits how much the hook examines. The
host HTTP client's response-size limit governs bytes read from the network.
Request budgets count calls to the host. Its HTTP transport can replay an
idempotent request when a reused connection breaks.

For plaintext TCP modules declaring `tcp.exchange`, `ctx.gopher_root()` sends the two-byte empty selector and reads to EOF. `ctx.uptime_agent_version()` sends `ver` followed by LF and reads through the first LF. `ctx.rsync_module_list()` sends the protocol 29 greeting and a blank module line, then reads the public menu to EOF. `ctx.gpsd_greeting()` waits for the first LF-terminated line and sends zero application bytes. `ctx.nbd_greeting()` sends zero application bytes and reads exactly 18 bytes. `ctx.redis_server_info()` sends the RESP2 command `INFO SERVER` and reads through the double CRLF that ends a single nonempty INFO section in its bulk reply. `ctx.weblogic_t3_handshake()` sends the 25-byte `t3 12.1.2` handshake header and reads through the first LF, and `ctx.weblogic_t3_echo_check()` sends the 25-byte `t3 11.1.2` echo-check header and reads through the first LF. These accessors take zero arguments, consume one request from the invocation budget and enforce the module’s read limit on the returned data. The host caps each read at 64 KiB.

For UDP modules declaring `udp.exchange`, `ctx.sql_browser_default_instance()` sends one fixed SQL Browser request for `MSSQLSERVER` to the selected UDP endpoint and reads up to 1,027 bytes. `ctx.wsdd_probe_devices()` sends a fixed 597-byte WS-Discovery 2005/04 SOAP Probe and reads up to 16,384 bytes, `ctx.wsdd_probe_wcf_services()` sends a fixed 578-byte WS-Discovery 2009/01 WCF SOAP Probe and reads up to 16,384 bytes, and `ctx.jenkins_udp_discovery()` sends the fixed 10-byte `JENKINSUDP` probe and reads up to 4,096 bytes. All of these accessors take zero arguments and consume one request from the budget. The native Lua host requires both capability arguments and results to contain valid UTF-8 strings.

On hosts that return TLS metadata, `response.certificate_name("subject")` and
`response.certificate_name("issuer")` expose the negotiated leaf certificate’s
distinguished names for local classification. The second return value is
`complete` for a string of at most 2048 bytes, `oversized` for a longer
field, or `unavailable` when the host omitted it. The latter two return
`nil` as the value. Keep raw names out of module output. Body truncation
includes both the host’s truncation flag and the per-module read limit.

On a successful HTTP response, `response.tls_parameters()` returns the host's
TLS wire version and cipher suite name for that connection. A missing or
malformed pair, including a suite name longer than 128 bytes, yields two nil
values. A hook can compare the pair with supported TLS constants before
including it in output. A single handshake establishes only the selection
made on that connection.

Return `identity` with observed signals, `assessment` with an explicit verdict,
outcome and confidence, and `reason` when evidence is inconclusive. Output
contains the supplied identity separately, including a positive supplied score
when available. For inventory, use the unknown vulnerability verdict even when
the observation itself has high confidence. Keep request counts, measured
fields and short evidence; omit credentials and raw response bodies.

## Port acceptance

Read the original at the blob recorded in the retention inventory. Document
the observable condition and any original behavior omitted from the native
port. Verify a positive, negative and inconclusive fixture with the real CLI.
Include a soft 404 or login response wherever it can resemble a positive.
Count requests on an ephemeral loopback server. Disabled and filtered cases
must send zero module requests. Also exercise missing identity and a nonstandard
port, test truncation or malformed protocol data, and record any remaining
differences from the NSE original. Test on synthetic fixture data before
making an equivalence claim.
