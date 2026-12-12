# HTTP proxy Basic authentication policy

`http-proxy-policy` sends one origin-form `GET /` to the selected TCP listener through the Community scanner's selected-origin HTTP capability. The response must establish a cleartext hop, final HTTP 407 status, and a valid Basic challenge in `Proxy-Authenticate`. The module sends no credentials and opens no tunnel. It ignores redirects and any advertised destinations. A proxy that challenges only requests to external destinations may give a different response to this check.

The finding maps to `SCRIBE-HTTP-PROXY-POLICY-PROXY-BASIC`. Its evidence includes the integer status, normalized scheme, and boolean transport and completeness flags. The module omits realms and raw headers. A complete TLS response, a complete non-407 response, or a complete cleartext 407 with only other schemes yields a negative for the request. A failed request, missing transport metadata, or missing, malformed or truncated challenge on a cleartext 407 yields unknown.

Regenerate and run the loopback fixture from the catalog root with the selected-origin authoring helper and shared authentication parser available. [Authoring helper](https://github.com/SiriusScan/sirius-scripts/pull/11) · [Authentication parser](https://github.com/SiriusScan/sirius-scripts/pull/13)

```sh
python3 scribe/authoring/compose.py \
  --spec scribe/tests/http-proxy-policy/http-proxy-policy.spec.lua \
  --output scribe/http-proxy-policy.lua
python3 scribe/tests/http-proxy-policy/verify.py /path/to/app-scanner
```

The fixture requires app-scanner's selected-origin HTTP capability. Complete negative cases retain `outcome = "not_matched"` with `verdict = "unknown"` because the request establishes a scoped result for this response. It uses the native Scribe runtime and scanner mapper, measures local connection and request counts, and checks finding metadata and the final VID. Update the manifest SHA-256 after regenerating the module.
