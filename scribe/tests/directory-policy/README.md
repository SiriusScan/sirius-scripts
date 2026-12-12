# LDAP directory policy

Enable `scribe:directory-policy` in a Community saved profile and set its
`scribe_policy_args` to the cleartext listener's IP and TCP port and the name of
the policy that disallows advertising SASL PLAIN.

```json
{
  "directory-policy": {
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 389,
    "policy_id": "directory-cleartext-rules",
    "disallow_plain_sasl": true
  }
}
```

The scanner's `ldap.rootdse` capability sends one anonymous base-object
search for `supportedSASLMechanisms`. The module reports
`SCRIBE-DIRECTORY-POLICY-LDAP-PLAIN-SASL` when the attribute contains the exact
mechanism `PLAIN` and LDAP returns a successful search completion. The finding
describes the advertisement only. A bind requirement, missing attribute, or
malformed or incomplete search is inconclusive. A complete mechanism list
without `PLAIN` yields no finding.

## Check selection

The optional `check` policy argument selects one check per profile:

| `check` | Catalog condition | Extra policy arguments | Capability |
| --- | --- | --- | --- |
| `ldap_plain_sasl` (default when omitted) | `SCRIBE-DIRECTORY-POLICY-LDAP-PLAIN-SASL` | `disallow_plain_sasl` | `ldap.rootdse` |
| `ldap_anon_search` | `SCRIBE-DIRECTORY-POLICY-LDAP-ANON-SEARCH` | `vantage_class`, `disallow_anonymous_read`, `base_domain`, `entry_rdn_value`, `protected_attribute`, optional `entry_rdn_attr` (default `cn`) and `container_ou` | `ldap.anon_search` |

Profiles saved before check selection existed omit `check` and keep exactly the
SASL PLAIN behaviour above. A profile that mixes arguments of the other check
sends nothing.

### Anonymous protected-attribute read (`check=ldap_anon_search`)

```json
{
  "directory-policy": {
    "check": "ldap_anon_search",
    "endpoint_ip": "127.0.0.1",
    "endpoint_port": 389,
    "policy_id": "corp-ldap-acl-v1",
    "vantage_class": "internal",
    "disallow_anonymous_read": true,
    "base_domain": "example.com",
    "container_ou": "users",
    "entry_rdn_value": "alice",
    "protected_attribute": "mail"
  }
}
```

The module builds the controlled entry DN (`cn=alice,ou=users,dc=example,dc=com`
above) and sends one anonymous LDAPv3 `typesOnly` baseObject search for the
protected attribute over cleartext TCP through `ldap.anon_search`.

- A successful search that returns the entry with the protected attribute
  reports `SCRIBE-DIRECTORY-POLICY-LDAP-ANON-SEARCH` (severity `medium`). The
  attribute name is recorded; values, DNs and diagnostics are never retained.
- `insufficientAccessRights`, `noSuchObject`, and an entry without the
  attribute are clean (`not_vulnerable`).
- Malformed or incomplete replies are `unknown`. Root DSE attributes
  (`supportedSASLMechanisms`, `namingContexts`) and IP-literal base domains are
  `unknown` before any dial: Root DSE metadata alone is insufficient evidence.
- TLS endpoints, a wrong endpoint, `disallow_anonymous_read` other than `true`,
  or mixed SASL PLAIN arguments send nothing.
- On a scanner without `ldap.anon_search`, the module stays admissible and its
  SASL PLAIN check keeps working; `check=ldap_anon_search` fails closed with a
  capability denial before any dial and records nothing.

## Verification

Run the saved-profile fixtures against a Community scanner checkout that
registers `ldap.rootdse` and `ldap.anon_search` (app-scanner#58):

```sh
python3 scribe/tests/directory-policy/verify_profile.py /path/to/app-scanner
```

Run the fail-closed fixtures (SASL PLAIN check plus anonymous-search zero-dial
denial) against a scanner without `ldap.anon_search`:

```sh
python3 scribe/tests/directory-policy/verify_profile.py --fail-closed /path/to/app-scanner-main
```

The fixture runs over loopback and captures the serialized sourced-host
submission. It checks the sole LDAP request, the selected port, exact VID,
metadata types, and rejection of profile and wire evidence that do not meet
the policy predicate.
