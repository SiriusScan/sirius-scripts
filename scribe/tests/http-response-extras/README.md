# http-response-extras Saved-Profile Verification

Verifies `scribe/http-response-extras.lua` directly against a `SiriusScan/app-scanner` `main` checkout using a Go test overlay in `internal/scan`.

## Conditions Covered
- **Rank 40** (`SCRIBE-HTTP-RESPONSE-POLICY-INTERNAL-IP`, mapped VID `SCRIBE-HTTP-RESPONSE-EXTRAS-INTERNAL-IP`): RFC1918 IPv4 disclosure in server-generated response headers (`location`, `content-location`, `server`, `x-backend-server`, `x-server-ip`, `x-upstream`, `x-forwarded-server`, `via`) distinct from target authority and client-supplied input.
- **Rank 42** (`SCRIBE-HTTP-RESPONSE-POLICY-TRACE`, mapped VID `SCRIBE-HTTP-RESPONSE-EXTRAS-TRACE`): Affirmative `HTTP/1.0 200` / `HTTP/1.1 200` `message/http` TRACE response echoing both the `TRACE <path>` request line and the `X-Sirius-Trace-Check: sirius-trace-probe` header.

## Running
```bash
python3 scribe/tests/http-response-extras/verify_profile.py /path/to/app-scanner
```
