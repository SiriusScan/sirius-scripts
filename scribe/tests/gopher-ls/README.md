# Gopher root menu inventory

`gopher-ls` carries over the root inventory purpose of the retained Nmap
script. It sends one empty selector (`CR LF`) to the selected plaintext TCP
endpoint. The module requires EOF, a final standalone `.` line ending in
`CR LF`, and at most 16 KiB of response data. It opens one connection and
follows zero menu links. [RFC 1436](https://www.rfc-editor.org/rfc/rfc1436)

The assessment reports four counts for a supported menu.

- `text_count` counts type `0` rows and `directory_count` counts type `1` rows.
- `other_entry_count` counts types `2`, `4`–`9`, `T`, `g`, `I`, `h`, and `s`.
- `selectable_entry_count` is the sum of the other three counts.

Selectable rows require a display title, a selector field that may be empty,
a DNS-style host field and a decimal port of 1–65535. Additional tab-delimited
fields are ignored. Type `i` information rows and type `+` alternate-server
rows contribute zero to the count. An info-only menu reports zero. A bare
terminator is ambiguous. Malformed rows, unsupported item types, error rows,
partial replies and oversized replies yield an inconclusive assessment.
The counts describe menu advertisements. The assessment retains only the
counts, reports an `unknown` verdict and emits zero findings.

Dispatch is permissive by default. Identity-filtered mode requires a
matching supplied Gopher service or product, including on off-port TCP
endpoints. Disabled mode skips I/O. Only the shared dispatch arguments
`dispatch_mode` and `skip_conflicting_product_at` are accepted.

Run the loopback suite independently with each CLI from the repository root.
The suite verifies recomposition, `--check`, `--list-modules`, connection
counts, exact request bytes and zero contacts with a second listener.

```sh
SCRIBE_CLI=/path/to/scribe python3 scribe/tests/gopher-ls/test_gopher_ls.py -v
SCRIBE_CLI=/path/to/confidence-aware/scribe python3 scribe/tests/gopher-ls/test_gopher_ls.py -v
```

The TCP host reads through EOF with a 64 KiB ceiling. Both standalone CLI
builds returned a transport error above 64 KiB. The scanner implementation
marks overflow as truncated with `eof=false`. Either result is inconclusive.
