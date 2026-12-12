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

Run the saved-profile fixture against a Community `app-scanner` checkout:

```sh
python3 scribe/tests/file-service-policy/verify_profile.py /path/to/app-scanner
```
