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

Run the saved-profile fixture against a Community scanner checkout that
supports both admitted profile policy arguments and `ldap.rootdse`.

```sh
python3 scribe/tests/directory-policy/verify_profile.py /path/to/app-scanner
```

The fixture runs over loopback and captures the serialized sourced-host
submission. It checks the sole LDAP request, the selected port, exact VID,
metadata types, and rejection of profile and wire evidence that do not meet
the policy predicate.
