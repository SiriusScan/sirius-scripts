# SMB1 security mode

The `smb-security-mode` Scribe module sends one SMB1 `NT LM 0.12`
Negotiate Protocol request to the selected cleartext TCP endpoint and
reads the security mode byte from a valid SMB1 negotiate response.

Scope is direct-hosted SMB over TCP, which is typically TCP/445. The
TCP/139 NetBIOS session-service path is out of scope. The module accepts
no arguments, and any valid target port from 1 to 65535 can be used.

A complete valid response produces `smb1_security_mode`,
`authentication_level_user`, `challenge_response_supported`, and
`message_signing` observations. An SMB2 answer, a malformed reply, and
a truncated reply produce an inconclusive assessment with a fixed code
in `data.reason`. The module omits the account used, domain, server
name, GUID, security blob, server challenge, and server time and
timezone. It emits verdict `unknown` and zero findings. Because `tcp.exchange`
performs one unframed read per step (`nil` selector), a reply split across
TCP segments yields `response_incomplete`.

Run the loopback tests from the scripts checkout.

```sh
python3 -B scribe/tests/smb-security-mode/test_smb_security_mode.py --scribe-cli /tmp/scribe-hex-cli
```
