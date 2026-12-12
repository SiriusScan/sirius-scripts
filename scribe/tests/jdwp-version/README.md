# JDWP Version fixture

`scribe/jdwp-version.lua` is a standalone native module. It observes whether a
TCP endpoint is a Java Debug Wire Protocol (JDWP) agent and reads its
VirtualMachine.Version reply.

## Opt-in debugger attach

A JDWP handshake attaches a debugger session to the remote JVM, so this module
runs only when it is selected explicitly. The module keeps that session as
small as possible.

- It opens a single cleartext TCP session. It sends `JDWP-Handshake` and then
  one VirtualMachine.Version command (command set 1, command 1, packet id 1).
- It sends no other JDWP command: no suspend, class, thread, or event requests.
  It then closes the connection.
- It accepts no arguments. It rejects TLS targets (`tls_forbidden`) and non-TCP
  targets (`endpoint_mismatch`) before connecting.
- It always returns verdict `unknown` and emits zero findings.

## Reply handling

- The handshake echo must be exactly the 14 bytes `JDWP-Handshake`. Any other
  echo returns `not_jdwp`.
- The Version reply is capped at 16384 bytes. It must be a reply packet with
  id 1 and flags `0x80`. An echo service returns flags `0x00`, which gives
  `not_jdwp`.
- The declared packet length must match the bytes received exactly.
  - Too few bytes returns `response_incomplete`.
  - Extra bytes return `invalid_response`.
- A nonzero error code with an 11-byte packet is observed as
  `version_reply = false` with `error_code`.
- All five Version fields are bounds-checked, and the parser must end exactly
  at the end of the packet. Every string must be valid UTF-8. `jdwp_major` and
  `jdwp_minor` must be in `0..1000`.
- Output fields:
  - `description_line`: only the first line, sanitized, at most 256 characters.
  - `vm_name`: sanitized, at most 128 characters, omitted if empty.
  - `vm_version`: emitted only when it matches `^[0-9A-Za-z._+-]+$` and is at
    most 64 characters.

## Run

From the repository root:

```sh
python3 -B scribe/tests/jdwp-version/test_jdwp_version.py --scribe-cli /path/to/scribe-cli
```

The CLI must support `tcp.exchange` with `{encoding = "hex"}`. The suite uses
loopback fixtures only. It checks:

- the exact bytes sent
- echo-service rejection
- length framing
- field bounds and sanitizing
- transport errors
- that rejected arguments and TLS targets open no connection
