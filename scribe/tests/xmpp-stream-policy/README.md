# xmpp-stream-policy

Native Sirius Scribe module covering the two `xmpp-stream-policy` catalog conditions:

| Condition ID | Local finding ID | Evidence class | Positive predicate |
| --- | --- | --- | --- |
| `SCRIBE-XMPP-STREAM-POLICY-NO-TLS` | `no-tls` | `policy` | Complete unauthenticated plaintext XMPP stream features omit STARTTLS under explicit policy (`require_starttls=true`, `policy_id`, `vantage_class`). Excludes direct-TLS listeners. |
| `SCRIBE-XMPP-STREAM-POLICY-PLAIN` | `plain` | `prerequisite` | Complete unauthenticated plaintext XMPP stream features advertise SASL `PLAIN`. Excludes direct-TLS listeners; never authenticates (`impact_demonstrated=false`). |

## Live acquisition and safety invariants

- Connects once to the single selected TCP endpoint via the bounded Go `xmpp.features` capability (`encoding/xml`, 64 KiB read cap, strict XML, DTD/entity directives rejected, external references never resolved).
- Sends only one RFC 6120 `<stream:stream>` header for the resolved `c2s` (`jabber:client`) or `s2s` (`jabber:server`) role and stops reading immediately once `</stream:features>` or `</stream:error>` closes.
- Never sends credentials, authenticates, initiates STARTTLS, follows `see-other-host` or other external identifiers, consults inventory, or evaluates caller-supplied feature data.
- Missing, truncated, oversized, non-XMPP, stream-error, contradictory, or role-mismatched responses yield `unknown` with zero findings.

## Dependencies

- `SiriusScan/scribe`: `capability/xmppcap` (`xmpp.features` registered in `cmd/scribe`).
- `SiriusScan/app-scanner`: `xmpp.features` capability registration in `internal/scribe`.
- Community policy-arg delivery (`require_starttls`, `policy_id`, `vantage_class`, `stream_role`, `xmpp_domain` from scan profiles): `SiriusScan/app-scanner#33` and `SiriusScan/Sirius#231`.

## Verification

```sh
python3 scribe/tests/xmpp-stream-policy/test_xmpp_stream_policy.py --scribe-cli /path/to/scribe
python3 scribe/tests/xmpp-stream-policy/verify_scanner.py /path/to/app-scanner
```
