# Uptime Agent version observation

This port covers the `ver` branch of `retained/nse/uptime-agent-info.nse`
(blob `daaccf32ab768b50764c7b8b030029bae3175148`). It sends exactly
`ver\n` once to the selected plaintext TCP endpoint and inspects its first
complete line, up to 256 bytes including the line ending. It omits the NSE's
system inventory, hostname and CPE updates, and Nmap port-version side effects.

The recognizer requires the literal `up.time agent ` prefix, a dotted
ASCII-decimal release of at most 64 characters, and LF or CRLF. It also
accepts the literal `linux` suffix after one or two spaces. The public
OpenVMS source declares `up.time agent 6.0.0  linux\n` and appends it in the
`ver` handler. A match reports the canonical service, product, and release.
Response text and platform suffixes stay out of output. Every result has
verdict `unknown` and zero findings. [Public version declaration](https://github.com/uptimesoftware/uptime-openvms-agent/blob/master/uptime-agent.c#L421) · [Version handler](https://github.com/uptimesoftware/uptime-openvms-agent/blob/master/uptime-agent.c#L837-L841)

Run from the repository root against either CLI build.

```sh
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/uptime-agent-info/test_uptime_agent_info.py -v
```

The loopback suite checks deterministic composition, CLI validation and
TCP-only metadata, the four request bytes and single connection, a split
reply with the connection still open, and zero traffic on skips and invalid
arguments. Both CLIs report EOF before LF as `transport_error`. A complete
257-byte line reaches the observation limit and yields `response_incomplete`.
The confidence-enabled CLI applies the optional conflicting-product cutoff
at the configured threshold. The stock CLI omits supplied product confidence
and keeps that endpoint eligible in permissive mode.
