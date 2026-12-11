# Offline crt.sh subdomain count

`scribe:hostmap-crtsh` reports a count of distinct strict subdomains in the
operator's saved crt.sh JSON response. The result uses the `unknown` verdict,
produces zero findings, and describes only the submitted snapshot. This
partial equivalent of the retained NSE script uses local input and performs
no DNS resolution, HTTP requests, provider lookups, or target expansion.

Configure a stable regular file and the exact DNS query domain together.
Use the original JSON array saved for that domain. The domain is supplied
by the operator because crt.sh rows do not prove which query produced them.
Each array element must be an object with exactly one string `name_value`
member. Other members are ignored, including `common_name`. The loader
requires valid UTF-8 and a complete JSON document with no trailing content
other than whitespace. The limits are 16 MiB and 100,000 identity lines,
including duplicates, blank lines, and lines that cannot be counted. The
scanner loads the file at startup. Restart it to use a replacement.

Each newline-delimited `name_value` identity is treated as one candidate,
with LF and CRLF supported. The loader strips one leading `*.` and validates
the remaining static name. For example, `*.www.example.org` and
`WWW.example.org.` contribute one distinct name for `example.org`. The
query apex is excluded, and an identity must end at the exact domain on a
DNS label boundary. Names use ASCII letters, digits, and interior hyphens,
with 1–63 characters per label, at least two labels, at most 253 characters
before the optional trailing dot, and a final label containing a nondigit.
ASCII case and a single trailing dot are normalized for both counting and
lookup. Blank identities, IP literals, email addresses, URLs, Unicode
names, and other invalid DNS names are ignored as whole lines.

The scanner retains only the query domain and count. It supplies
`args.crtsh_snapshot.subdomain_count` only for the exact normalized
resource-owner hostname in the configured scan scope. A successful lookup
produces `assessment.observations.subdomain_count` with
`assessment.source = "operator_saved_crtsh_response"`. An empty array or
a response with no qualifying identities yields an observed zero. The
count provides no evidence of current DNS resolution or complete
Certificate Transparency coverage.

Missing, unreadable, malformed, or over-limit reports, mismatched subjects,
and global scans without a resource-owner hostname leave the measurement
absent. Lua returns an inconclusive result without a count. Unexpected
argument fields or invalid measurements are also inconclusive. Disabled
dispatch and endpoint targets skip the module.

From the catalog root, run
`python3 -B scribe/tests/hostmap-crtsh/test_hostmap_crtsh.py`.
Set `SCRIBE_CLI` and optionally `SCRIBE_CONFIDENCE_CLI` to select the two builds.
The CLI tests use synthetic counts. The scanner's Go tests exercise the
loader with crt.sh-shaped JSON.
