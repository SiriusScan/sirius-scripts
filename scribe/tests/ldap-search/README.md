# LDAP Root DSE naming contexts

The `ldap-search` Scribe module sends one anonymous base-object LDAP search
to the selected cleartext TCP endpoint. Set `endpoint_ip` to the target IP
and `endpoint_port` to the target TCP port. A complete Root DSE result
produces a `naming_contexts_count` observation. A missing attribute or an
empty value set in a complete result produces a count of zero.

Incomplete replies and rejected endpoints produce an inconclusive
assessment with a fixed code in `data.reason`. The module discards the attribute values and LDAP diagnostic
text and emits zero findings.

Run the fixture from the scripts checkout.

```sh
GOFLAGS=-short python3 -B scribe/tests/ldap-search/verify_profile.py /path/to/app-scanner
```

The verifier checks the published manifest digest and runs the same loopback cases
through `RunForHost` and the scanner's Scribe phase. It checks count
projection, evidence privacy, saved-profile admission, and endpoint
isolation.
