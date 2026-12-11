# gpsd VERSION greeting observation

This banner-only port covers the initial connection and greeting read in
[the retained gpsd NSE](../../../retained/nse/gpsd-info.nse) at commit
`030e393`. It makes one connection to the operator-selected plaintext TCP
endpoint and sends zero application bytes. It does not implement the
original NSE's location watch and sends no gpsd commands.

gpsd sends a top-level JSON `VERSION` object as soon as a client connects.
The gpsd 3.25 connection handler calls `json_version_dump`, which emits
`class`, `release`, `rev`, `proto_major`, and `proto_minor`, followed by CRLF.
The recognizer accepts LF or CRLF and inspects only the first line, with a
2048-byte inspection limit including the terminator. The underlying Scribe
TCP delimiter reader has a separate 64 KiB transport ceiling.
[Protocol manual](https://gpsd.io/gpsd_json.html#_version) · [Connection handler](https://github.com/ntpsec/gpsd/blob/8501f01b257b226b9ad34190628e23838babadff/gpsd/gpsd.c#L2775) · [Renderer](https://github.com/ntpsec/gpsd/blob/8501f01b257b226b9ad34190628e23838babadff/gpsd/gpsd_json.c#L125-L132)

The parser validates the complete first object with at most eight container
levels. It requires unique top-level `class`, `release`, `proto_major`, and
`proto_minor` fields. A match reports the self-reported release as two or more
dot-separated ASCII digit groups up to 32 bytes, and protocol components
written as decimal integers from 0 to 65535. Additional fields, such as
`rev` and `remote`, stay private. A first TPV, SKY, or device report is
inconclusive, even if a VERSION follows. The verdict is always `unknown`
and there are no findings.

Run from the repository root against either CLI build.

```sh
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/gpsd-info/test_gpsd_info.py -v
```

The loopback tests check deterministic composition, CLI validation and
listing, the exact 2 KiB boundary, fragmented greetings, first-LF behavior
with the peer still open, invalid replies, dispatch, the request budget, and
output privacy. Allowed exchanges accept one connection and receive no
client bytes. Skips and invalid arguments create no network traffic. The
ordinary greeting fixture was verified byte for byte against the unchanged
upstream gpsd 3.25 renderer compiled with the release's protocol numbers and
a synthetic revision, without GPS hardware.
