# rsync file-service module-list policy

Enable `scribe:file-service-policy` in a Community saved profile and set its
`scribe_policy_args` to the cleartext rsync endpoint, named policy, and vantage:

```json
{
  "file-service-policy": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 873,
    "policy_id": "rsync-module-confidentiality",
    "vantage_class": "internal",
    "disallow_public_module_list": true
  }
}
```

On a cleartext (`tls=false`) TCP endpoint, the module reads the `@RSYNCD:`
greeting line, sends `@RSYNCD: 31.0\n#list\n`, and reads the listing through EOF.

- When `@RSYNCD: EXIT` terminates the listing and at least one module entry is
  counted, the module reports `SCRIBE-FILE-SERVICE-POLICY-RSYNC-MODULES` with
  typed metadata (`protocol="rsync"`, `resource_class="module_list"`,
  `visibility_scope="unauthenticated"`, `item_count`, `policy_id`,
  `vantage_class`, `policy_match=true`). Module names and comments are never
  retained.
- Empty listings (`@RSYNCD: EXIT` with 0 modules) and `@ERROR:` denials yield
  zero findings.
- TLS endpoints, non-rsync banners, missing `@RSYNCD: EXIT` terminators, and
  truncated listings yield zero findings (`inconclusive`).

## Check selection

The optional `check` policy argument selects one check per profile:

| `check` | Catalog condition | Extra policy arguments | Capability |
| --- | --- | --- | --- |
| `rsync_modules` (default when omitted) | `SCRIBE-FILE-SERVICE-POLICY-RSYNC-MODULES` | `disallow_public_module_list` | `tcp.exchange` |
| `ipp_jobs` | `SCRIBE-FILE-SERVICE-POLICY-IPP-JOBS` | `disallow_public_jobs`, optional `ipp_path` | `net.legacy_probe` |

Profiles saved before check selection existed omit `check` and keep exactly the
rsync behaviour above. A profile that mixes arguments of the other check sends
nothing.

### IPP print-job metadata (`check=ipp_jobs`)

```json
{
  "file-service-policy": {
    "check": "ipp_jobs",
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 631,
    "policy_id": "corp-print-privacy-v1",
    "vantage_class": "internal",
    "disallow_public_jobs": true,
    "ipp_path": "/printers/"
  }
}
```

On the selected TCP endpoint (IPP, or IPPS when the endpoint is TLS), the
module sends one unauthenticated IPP `Get-Jobs` request through
`net.legacy_probe` (`ipp_path` defaults to `/printers/`).

- A successful IPP status with at least one job group exposing attribute names
  reports `SCRIBE-FILE-SERVICE-POLICY-IPP-JOBS` (severity `medium`) with the
  attribute category names and job count only. Job names, users and URIs are
  never retained.
- IPP `0x0401`, `0x0402` and `0x0403` denials and successful zero-job replies
  are clean (`not_vulnerable`).
- Non-IPP replies, HTTP errors, and IPP server errors are `unknown`.
- `disallow_public_jobs` other than `true`, a wrong endpoint, or mixed rsync
  arguments send nothing.
- On a scanner without `net.legacy_probe`, the module stays admissible and its
  rsync check keeps working; `check=ipp_jobs` fails closed with a capability
  denial before any dial and records nothing.

## Verification

Run the saved-profile fixtures against a Community `app-scanner` checkout that
registers `net.legacy_probe` (app-scanner#58):

```sh
python3 scribe/tests/file-service-policy/verify_profile.py /path/to/app-scanner
```

Run the fail-closed fixtures (rsync check plus IPP zero-dial denial) against a
scanner without `net.legacy_probe`:

```sh
python3 scribe/tests/file-service-policy/verify_profile.py --fail-closed /path/to/app-scanner-main
```
