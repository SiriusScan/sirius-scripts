# Rsync daemon module listing

The module writes `@RSYNCD: 29\n\n` once to the selected plaintext TCP
endpoint. The blank module line requests the public menu. Nmap's rsync
library uses the same bytes in two writes. Upstream rsync 3.4.1 accepted the
combined write on loopback and closed the connection after sending the menu.
The observation requires a supported daemon greeting, a final standalone
`@RSYNCD: EXIT` line, EOF, and at most 16 KiB. [rsync daemon source](https://github.com/RsyncProject/rsync/blob/v3.4.1/clientserver.c) · [Nmap rsync library](https://github.com/nmap/nmap/blob/master/nselib/rsync.lua)

The assessment's `listing_row_count` counts visible listing-shaped rows.
Upstream emits a name padded to at least 15 bytes, a tab, and an optional
comment. The parser accepts that form and unpadded tab-delimited rows. It
allows normalized internal spaces and rejects empty names, slash, closing
bracket, and the reserved global section. A greeting followed immediately
by the terminator corroborates zero rows. [rsync daemon configuration](https://github.com/RsyncProject/rsync/blob/v3.4.1/rsyncd.conf.5.md#module-parameters)

The daemon writes MOTD text before the menu and appends a newline. If the
MOTD already ended in a newline, the last blank line separates it from the
menu. Without a blank separator, a MOTD row that looks like a listing can
contribute to the count. The count measures visible row syntax. It cannot
establish the installed inventory or whether a listed module allows access.
Plain text before recognizable rows can be an MOTD. A text-only or malformed
listing region, an error or authentication control, or an incomplete
exchange is inconclusive. The response contributes only the count to the
assessment. The verdict is always `unknown` and the module emits zero findings.
The standalone CLI can record a deadline error if the daemon leaves the
connection open past the scan timeout.

Dispatch is permissive by default. Identity-filtered mode uses supplied rsync
service or product facts, including on off-port TCP endpoints. Disabled mode
skips I/O. The only arguments are `dispatch_mode` and
`skip_conflicting_product_at`.

Run from the repository root with each CLI. Set `RSYNC_DAEMON` to an upstream
rsync binary to include a genuine loopback daemon with synthetic read-only
modules. Set `SCRIBE_EXPECT_CONFIDENCE` to `0` for the baseline CLI or `1` for
the confidence-aware CLI to assert the supplied confidence path explicitly.

```sh
SCRIBE_CLI=/path/to/scribe RSYNC_DAEMON=/path/to/rsync \
  python3 scribe/tests/rsync-list-modules/test_rsync_list_modules.py -v
```
