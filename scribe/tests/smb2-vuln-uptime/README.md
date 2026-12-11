# SMB2 uptime inventory

`scribe/smb2-vuln-uptime.lua` reports elapsed uptime in seconds from two
timestamps supplied to a Scribe host task. The only observation is
`assessment.observations.uptime_seconds`. Equal timestamps produce an observed
zero. Missing or invalid inputs produce an inconclusive result with empty
observations. Verdicts are always `unknown` and the module emits zero findings.
`dispatch_mode` defaults to `permissive`. A `disabled` host task or any
endpoint task skips.

The scanner exposes `measuredSMBUptime(host gonmap.Host)` for the `smb_uptime`
host input. It supplies only `current_unix_s` and `boot_unix_s` as integer UTC
seconds. This input depends on existing structured NSE results from an
operator-selected `smb2-time` contributor in the current host's Nmap run. Both
the extractor and Scribe module work on supplied data and make no network calls.

## Source and XML representation

The bundled `nse/smb2-time.nse` matches the installed Nmap 7.991 script in
`/opt/homebrew/share/nmap/scripts`. Its host action calls `smb2.negotiate_v2`
once and returns a `stdnse.output_table` with sibling `date` and `start_date`
elements only on success. In `nselib/smb2.lua`, both fields come from one
SMB2 NEGOTIATE response. It truncates the FILETIME tick counts to seconds
before converting from the 1601 epoch to Unix time. With no offset argument,
`nselib/datetime.lua` formats through `os.date` with the `!` UTC prefix and
emits `YYYY-MM-DDTHH:MM:SS` without a zone suffix. A raw zero boot FILETIME
produces an explicit `start_date` of `N/A`. Negotiation failure returns a
plain `Protocol negotiation failed (SMB2)` string. The retained script also
checks for a zero boot value. [Contributor](https://github.com/nmap/nmap/blob/master/scripts/smb2-time.nse)
[SMB2 negotiation](https://github.com/nmap/nmap/blob/master/nselib/smb2.lua)
[Datetime formatter](https://github.com/nmap/nmap/blob/master/nselib/datetime.lua)

The extractor requires exactly one matching result. The stock hostscript
proves TCP through `smb.get_port`, which requires an open TCP port and accepts
an operator's `smbport` override. Hostscript XML leaves the selected port
unspecified, so the extractor checks for a valid open TCP port on the same
host without assigning one to the result. It also accepts a result explicitly
attached to a valid open TCP port. It rejects duplicate, incomplete, and
malformed pairs, and reads only the two top-level XML elements. Both seconds
must fall after the FILETIME epoch and within the four-digit calendar, the
boot second must be nonzero, and the current second must be at least the boot
second. [SMB port selection](https://github.com/nmap/nmap/blob/master/nselib/smb.lua)

## Offline tests

From the scripts repository root, run both CLI builds with:

```sh
SCRIBE_CLI=../scribe-cli SCRIBE_CONFIDENCE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 -B scribe/tests/smb2-vuln-uptime/test_smb2_vuln_uptime.py
```

The CLI suite checks syntax and metadata along with host observations,
validation, and dispatch behavior. The scanner suite uses renderer-shaped
XML fixtures, including the hostscript layout and synthetic variants with
port-scoped results. These tests cover parsers and the host task with supplied
data. They do not exercise live SMB negotiations or confirm how a particular
SMB server populates its timestamps.

From the scanner repository root, direct database initialization to an unused
temporary Unix socket directory when running the focused test:

```sh
smb_test_socket_dir=$(mktemp -d)
trap 'rmdir "$smb_test_socket_dir"' EXIT
DB_HOST="$smb_test_socket_dir" go test -short -run TestMeasuredSMBUptime ./modules/nmap
```
