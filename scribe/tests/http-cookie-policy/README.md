# HTTP Cookie Policy

Select `scribe:http-cookie-policy` for an HTTP endpoint. Every assessment sends
one credential-free GET of `/` through the scanner's selected-origin adapter.
The adapter reports the transport of the response and keeps the request on
the selected endpoint. Configure the TLS hint to select HTTPS. The collector
uses separate Set-Cookie header fields and emits at most one finding per ID.
Each finding represents the first matching directive and includes a count
when multiple directives match.

The browser conditions require a named deployment policy and a vantage.
Specify the exact case-sensitive session cookie name for the two session
conditions. HttpOnly additionally requires an explicit script-isolation
policy. Apply the profile to endpoints where that declaration is valid.

```json
{
  "scribe_policy_args": {
    "http-cookie-policy": {
      "policy_id": "browser-app",
      "vantage_class": "external",
      "session_cookie_name": "app_session",
      "require_httponly": true
    }
  }
}
```

| Sirius VID | Affirmative evidence |
| --- | --- |
| `SCRIBE-HTTP-COOKIE-POLICY-SECURE` | A cookie identified as a session credential by policy is missing Secure. |
| `SCRIBE-HTTP-COOKIE-POLICY-HTTPONLY` | A cookie identified as a session credential is missing HttpOnly, which the policy requires. |
| `SCRIBE-HTTP-COOKIE-POLICY-BIGIP-TOPOLOGY` | The shared legacy BIG-IP classifier recognizes a default-route-domain IPv4 persistence endpoint. The finding keeps the family and scope. |
| `SCRIBE-HTTP-COOKIE-POLICY-SAMESITE-NONE` | One directive declares SameSite=None and lacks Secure. |
| `SCRIBE-HTTP-COOKIE-POLICY-HOST-PREFIX` | A __Host- directive lacks Secure, declares Domain, or lacks an explicit Path=/. |
| `SCRIBE-HTTP-COOKIE-POLICY-SECURE-PREFIX` | A __Secure- directive lacks Secure or was emitted by a confirmed insecure origin. Browser loopback exceptions apply. |

Per-condition states distinguish an observed compliant directive from missing
policy or unobservable evidence. A failed selected transport, truncated
Set-Cookie fields, and undecodable BIG-IP tokens leave affected predicates
unknown. The scanner's local-ID convention yields the VIDs above and stores
typed fields in source-specific `metadata.finding_metadata`.

## Verify

Recompose from the shared template after applying the selected-origin
template change in [sirius-scripts #11](https://github.com/SiriusScan/sirius-scripts/pull/11).

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-cookie-policy/http-cookie-policy.spec.lua \
  --output /tmp/http-cookie-policy.lua
cmp scribe/http-cookie-policy.lua /tmp/http-cookie-policy.lua
```

Run the loopback suite with the
[selected-origin adapter](https://github.com/SiriusScan/app-scanner/pull/32),
[scanner profile policy](https://github.com/SiriusScan/app-scanner/pull/33),
and [cookie-name policy argument](https://github.com/SiriusScan/app-scanner/pull/35)
applied. Community profile persistence uses
[Sirius #231](https://github.com/SiriusScan/Sirius/pull/231).
Set `SCANNER` to the scanner checkout and run from this repository's root.
The overlay keeps the fixture with its module while exercising the real
scanner runner and mapper.

```sh
export COOKIE_POLICY_MODULE="$(pwd -P)/scribe/http-cookie-policy.lua"
export SCANNER=/path/to/app-scanner
python3 - <<'PY'
import json
import os
from pathlib import Path
import subprocess
import tempfile

scanner = Path(os.environ["SCANNER"]).resolve()
fixture = Path("scribe/tests/http-cookie-policy/http_cookie_policy_test.go").resolve()
with tempfile.TemporaryDirectory(prefix="scribe-cookie-policy-") as directory:
    overlay = Path(directory) / "overlay.json"
    target = scanner / "internal/scribe" / fixture.name
    overlay.write_text(json.dumps({"Replace": {str(target): str(fixture)}}))
    subprocess.run(
        ["go", "test", "-race", "-overlay", str(overlay), "./internal/scribe",
         "-run", "^TestHTTPCookiePolicy$", "-count=1"],
        cwd=scanner,
        check=True,
    )
PY
```
