# AJP authentication challenge fixture

`scribe/ajp-auth.lua` is a standalone native module. It sends one AJP13
`GET /` Forward Request and reports the response status and its
`WWW-Authenticate` challenge metadata.

## Request

The request follows the layout of `AJP.ForwardRequest` in Nmap's
`nselib/ajp.lua`:

```
12 34 <len>  02 (FORWARD_REQUEST) 02 (GET)
"HTTP/1.1"  "/"  remote_addr  <null remote_host>  server_name
port  is_ssl=0  header_count=1  A00B (Host) server_name  FF (ARE_DONE)
```

- `remote_addr` is `target.ip`, or `target.host` when there is no IP.
- `server_name` is `target.host`, or `target.ip` when there is no host.
- Both values are checked with the same rules as `is_valid_host` in
  `scribe/authoring/observation_template.lua` (the module returns
  `invalid_target` if they fail). The Scribe CLI already rejects these hosts
  before the module runs, so this check is defense in depth.

The request has no path argument, no Authorization header, no cookies, and no
request attributes. In particular it never sends attribute `0x0A`
(`javax.servlet.include.*`). The module accepts no arguments. It rejects TLS
targets (`tls_forbidden`) and non-TCP targets before connecting.

## Response

One `tcp.exchange` reads the reply up to the first END_RESPONSE prefix,
`41 42 00 02 05`. The reply must end with that prefix and be at most 64 KiB.
A strict packet walker then checks it:

- Every packet must start with `AB` and a length. Packets must line up exactly
  with the delimiter. A false delimiter inside a body chunk gives
  `response_incomplete`.
- `SEND_HEADERS` (`0x04`) may appear once:
  - The status must be `100..599`.
  - A status message of `0xFFFF` is treated as null and nothing more is read.
  - Coded header names `0xA001..0xA00B` and string header names are both
    decoded.
  - Only `www-authenticate` values are kept, matched case-insensitively.
    `Set-Cookie` and all other headers are discarded.
- `SEND_BODY_CHUNK` (`0x03`) is skipped unread.
- `GET_BODY_CHUNK` (`0x06`) and unknown codes give `invalid_response`.
- A missing `SEND_HEADERS` gives `response_incomplete`.

The challenge values go through the `WWW-Authenticate` parser and
safe-parameter allowlist copied verbatim from `scribe/http-auth.lua`. These
values are never emitted:

- `nonce`, `opaque`, and other non-allowlisted parameters
- token68 blobs
- raw header text, cookies, and body bytes

Omitted values are counted in `omitted_secret_count`. Observations report:

- `auth_required` and `status`
- `challenge_scope` and `challenge_state`
- `schemes` and `challenges`
- `omitted_secret_count`
- `credentials_sent = false`

The module always returns verdict `unknown` and emits zero findings.

## Run

From the repository root:

```sh
python3 -B scribe/tests/ajp-auth/test_ajp_auth.py --scribe-cli /path/to/scribe-cli
```

The CLI must support `tcp.exchange` with `{encoding = "hex"}`. The suite uses
loopback fixtures only. It also checks that the parser functions still match
`scribe/http-auth.lua` byte for byte.
