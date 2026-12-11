# HTTP response policy fixtures

The module samples GET `/` on the selected TCP origin. Select the scheme and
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

The optional policy arguments are `policy_id` (an identifier),
`vantage_class` (`internal`, `external` or `loopback`), and any applicable boolean
requirements. Set `require_hsts` for a DNS endpoint requiring a valid positive
HSTS lifetime. Set `require_frame_restriction` for an interactive HTML route,
`require_nosniff` for a browser-facing response, and
`require_script_enforcement` for an HTML document that requires enforcing CSP.
The operator supplies applicability for the chosen root route and vantage. A
finding's `policy_match=true` means its catalog predicate matched under that
policy. These checks describe one response. Missing policy or required evidence
leaves the corresponding condition unknown.

Verified coverage excludes TRACE, private backend address attribution and
mixed active content. TRACE requires an active request. A private IP literal
in an arbitrary header cannot establish backend attribution. Mixed-content
classification requires HTML and URL resolution beyond these header checks.

Run the fixture with an app-scanner checkout containing the selected-origin
adapter. The fixture verifies the registered module hash and runs the Community
catalog, Runner, native runtime, HTTP transport and finding mapper against
loopback HTTP and TLS. Policy cases supply explicit arguments to the same native
engine used by the Runner. The default HSTS case also exercises RunForHost.

```sh
python3 scribe/tests/http-response-policy/verify_community.py /path/to/app-scanner
```
