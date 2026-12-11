# Protected Resource CORS Policy

Enable `scribe:web-origin-policy` in a Community scan profile and supply the scope through the authenticated template API.

```json
{
  "id": "private-dashboard",
  "name": "Private dashboard",
  "enabled_scripts": ["scribe:web-origin-policy"],
  "scan_options": {"scan_types": ["vulnerability"]},
  "scribe_policy_args": {
    "web-origin-policy": {
      "policy_id": "private-dashboard-v1",
      "vantage_class": "internal",
      "resource_class": "private",
      "resource_host": "dashboard.example.test",
      "resource_port": 443,
      "resource_scheme": "https",
      "resource_path": "/dashboard"
    }
  }
}
```

The profile designates one protected resource by exact scheme, selected host, port and path. Use the host name supplied to the scan when the resource depends on a virtual host. The vantage class labels the scanner's deployment vantage. Deploy the scanner in that vantage. The path is at most 256 bytes and excludes query strings and fragments. The module is disabled by default.

The module sends one ordinary GET to the scoped resource. It evaluates the two singleton CORS headers from a complete successful HTTP response. Missing or mismatched policy scope yields unknown with zero requests. Redirects, challenges, incomplete responses, and ambiguous or malformed declaration fields yield unknown. A complete response with different valid headers or absent declarations supplies a negative for the two predicates on that response.

| Finding ID | Positive predicate |
| --- | --- |
| `SCRIBE-WEB-ORIGIN-POLICY-CORS-NULL` | Literal `Access-Control-Allow-Origin: null` and singleton `Access-Control-Allow-Credentials: true`. This records a prerequisite with `impact_demonstrated: false`. |
| `SCRIBE-WEB-ORIGIN-POLICY-CORS-WILDCARD` | Singleton `Access-Control-Allow-Origin: *` on the private resource's credentialless response. A simultaneous credentials declaration remains a header fact. Browsers reject wildcard Allow-Origin for credentialed fetches. |

Coverage applies to the declaration of this GET response at this path and vantage. It excludes origin-conditioned responses, preflight, authenticated responses, other paths and browser access demonstrations. The two predicates are mutually exclusive, so a completed invocation emits at most one finding. The scanner maps the short IDs to their catalog IDs and retains the booleans and status as typed finding metadata.

Deployment needs the selected-origin HTTP adapter and profile argument admission in app-scanner, the Community API profile argument field, and a synced scripts catalog with this module's manifest hash. The current Community editor can preserve saved settings through the API update behavior. Use the authenticated API to author or clear the settings.

Run the synthetic wire and Community-profile fixtures against an app-scanner checkout with both scanner changes.

```sh
python3 -B scribe/tests/web-origin-policy/verify.py /path/to/app-scanner
```

To verify with the two scanner PRs in separate checkouts, pass the policy-argument checkout first and the selected-origin HTTP checkout as `--adapter`. The fixture uses loopback hosts and checks the exact number of capability calls, HTTP requests, and generated Sirius records.
