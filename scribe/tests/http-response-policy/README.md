# HTTP response policy fixtures

The module samples GET `/` or the named policy's origin-form `path` on the selected TCP origin. Select the scheme and
logical Host as endpoint inputs. The Community adapter pins the connection to
the endpoint, sends no credentials and uses one fresh connection. A complete
header block and known transport and authority class are required. The HTTPS
findings describe the wire response, including on endpoints with self-signed
certificates. They do not establish browser certificate trust or preloaded HSTS
state.

| Emitted VID | Scope |
| --- | --- |
| `SCRIBE-HTTP-RESPONSE-POLICY-HSTS-ABSENT` | A complete HTTPS header block for a DNS authority omits Strict-Transport-Security. |
| `SCRIBE-HTTP-RESPONSE-POLICY-HSTS-ZERO` | The HTTPS DNS response has one syntactically valid HSTS field with max-age zero and the policy requires HSTS. |
| `SCRIBE-HTTP-RESPONSE-POLICY-HSTS-INVALID` | The HTTPS DNS response has one ASCII HSTS field that violates RFC 6797 syntax and the policy requires HSTS. Repeated field lines are ambiguous. |
| `SCRIBE-HTTP-RESPONSE-POLICY-FRAME` | The policy requires framing restrictions for interactive HTML, and the observed 200 HTML response lacks an enforcing frame-ancestors directive and valid X-Frame-Options. |
| `SCRIBE-HTTP-RESPONSE-POLICY-NOSNIFF` | The policy requires nosniff for the observed browser-facing 200 response and the header does not provide it. |
| `SCRIBE-HTTP-RESPONSE-POLICY-CSP-REPORT-ONLY` | The policy requires script enforcement on the observed 200 HTML document and the response only reports a script restriction. The collector requires a complete, unencoded ASCII document with no possible CSP meta tag. It recognizes report-only script source lists consisting of `'self'` or `'none'`. |
| `SCRIBE-HTTP-RESPONSE-POLICY-MIXED-ACTIVE` | A complete HTTPS 200 HTML document declares an HTTP script, stylesheet, or frame reference under a policy that disallows mixed active declarations. `reference_counts` stores only named categories and integer counts. |
| `SCRIBE-HTTP-RESPONSE-POLICY-INTERNAL-IP` | Requires `check_internal_ip`. A complete header block on the selected response names an RFC 1918 IPv4 literal in `Location`, `Content-Location`, `Server`, `X-Backend-Server`, `X-Server-IP`, `X-Upstream`, `X-Forwarded-Server` or `Via`. Literals equal to the endpoint IP, the logical host or a literal in the requested path are excluded, as are `Server` product versions. |
| `SCRIBE-HTTP-RESPONSE-POLICY-TRACE` | Requires `check_trace`. After the selected GET establishes an HTTP origin, one `TRACE` of the same path returns an HTTP/1.0 or HTTP/1.1 200 `message/http` body that starts with this request's `TRACE` line and echoes its probe field. An `Allow` list alone is inconclusive. |

The optional policy arguments are `policy_id` (an identifier),
`vantage_class` (`internal`, `external` or `loopback`), and any applicable boolean
requirements. Set `require_hsts` for a DNS endpoint requiring a valid positive
HSTS lifetime. Set `require_frame_restriction` for an interactive HTML route,
`require_nosniff` for a browser-facing response, and
`require_script_enforcement` for an HTML document that requires enforcing CSP.
Set `require_no_mixed_active` for a secure document that disallows mixed active
declarations. The observed-evidence checks `check_internal_ip` and `check_trace`
do not need a named policy. `check_internal_ip` reads the same response.
`check_trace` raises the request budget for that invocation from one to two.
Profiles that select neither keep one GET and the same output. The operator supplies applicability for the chosen route and vantage. A
finding's `policy_match=true` means its catalog predicate matched under that
policy. These checks describe one response. Missing policy or required evidence
leaves the corresponding condition unknown.

The mixed-content check inspects up to 16 KiB of unencoded HTML. It resolves
references against the request URL and the first usable head base, respects
enforcing CSP upgrades, and leaves ambiguous base timing, URL syntax and
nested HTML contexts unknown. It examines static declarations without
requesting referenced resources. Browser execution and runtime-created
references are outside this observation.

These two checks replace the `http-response-extras` module, whose findings
mapped to `SCRIBE-HTTP-RESPONSE-EXTRAS-*` rather than the catalog VIDs.
Unlike that module, the private-address check reuses the selected GET instead
of a separate HEAD, and TRACE is sent only after that GET returns a complete
header block for the selected scheme. TRACE uses `tcp.exchange` through the
core's fixed `http_trace` request. A host that does not grant `tcp.exchange`
runs unselected checks unchanged. If TRACE is selected there, Scribe's
capability denial fails that invocation without a TRACE request or records.

Run the fixture with an app-scanner checkout containing the selected-origin
adapter, mixed-content adapter and profile policy argument support. The
observed-check fixtures cover TRACE echoes over HTTP/1.0, HTTP/1.1, chunked
framing and TLS, rejected or non-echo replies, incomplete replies, and private,
public, version-string and client-supplied address literals.
The fixture verifies the registered module hash and runs the Community
catalog, Runner, native runtime, HTTP transport and finding mapper against
loopback HTTP and TLS. Policy cases supply explicit arguments to the same native
engine used by the Runner. The saved-profile cases exercise profile loading,
scan admission, the Scribe phase and the source-aware report sent to a
loopback ingestion endpoint.

```sh
python3 scribe/tests/http-response-policy/verify_community.py /path/to/app-scanner --saved-profile
```
