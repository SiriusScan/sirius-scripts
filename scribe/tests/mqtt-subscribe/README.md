# MQTT broker version fixture

`scribe/mqtt-subscribe.lua` is a standalone native module. It observes whether
an MQTT 3.1.1 broker accepts an anonymous session, and reads the broker's
`$SYS/broker/version` value if the broker publishes it.

## Safety properties

- **No arguments.** Topic, credential, and client-id arguments are all rejected
  (`invalid_args`) before any connection.
- **No credentials.** CONNECT (`100c00044d5154540402001e0000`) has only the
  CleanSession flag set, keep-alive 30, and an empty client identifier. It has
  no username, password, or will. Observations always report
  `credentials_sent = false`.
- **No wildcards.** SUBSCRIBE (`821800010013245359532f62726f6b65722f76657273696f6e00`)
  requests only the literal topic `$SYS/broker/version` at QoS 0 with packet
  id 1. It never subscribes to `#` or `$SYS/#`.
- **No other payloads.** Payloads of PUBLISH packets on other topics are
  discarded unread and only counted in `unexpected_topic_count`. A version
  PUBLISH that arrives before SUBACK is ignored.
- It always returns verdict `unknown` and emits zero findings.

## Wire behavior

The primary session is CONNECT (read 4 bytes), then SUBSCRIBE (read 5 bytes),
then DISCONNECT (read to EOF). The SUBSCRIBE and DISCONNECT replies are joined,
capped at 16384 bytes, and checked with a strict MQTT packet walker.

The walker enforces these rules:

- Remaining Length is 1 to 4 bytes. Truncated packets are rejected.
- Exactly one SUBACK `90 03 00 01 <rc>` is required, with `rc` in
  `{0, 1, 2, 0x80}`.
- PUBLISH packets with QoS 3 are rejected.
- Topic and packet-id fields are bounds-checked.
- Any other packet type is rejected.

If the primary session fails at the transport level, the module makes one
fallback session: CONNECT (read 4 bytes), then DISCONNECT (write only).

- CONNACK return codes 1 to 5 are reported as an observed refusal with the
  standard reason name.
- Return code 0 gives `subscribe_session_incomplete`.
- A second transport failure gives `transport_error`.

## TLS

The module supports both cleartext (`target.tls ~= true`) and TLS
(`target.tls == true`) endpoints. TLS is handled by `tcp.exchange`.

The stock Scribe CLI verifies server certificates, so a loopback fixture with
a self-signed certificate cannot complete a handshake. The TLS test checks the
contract instead: both the primary and fallback attempts open with a TLS
ClientHello, no cleartext MQTT bytes are sent, and the result is
`transport_error`. All cleartext behavior is covered against loopback MQTT
fixtures.

TLS sessions that complete against untrusted certificates depend on the
scanner's own TLS configuration. This suite does not cover them.

## Run

From the repository root:

```sh
python3 -B scribe/tests/mqtt-subscribe/test_mqtt_subscribe.py --scribe-cli /path/to/scribe-cli
```

The CLI must support `tcp.exchange` with `{encoding = "hex"}`. The suite uses
loopback fixtures only.
