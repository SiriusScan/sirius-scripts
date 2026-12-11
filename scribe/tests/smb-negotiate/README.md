# smb-negotiate

Native Sirius Scribe module for the `smb-negotiate` collector, implementing the first catalog condition:

| Condition ID | Local finding ID | Evidence class | Positive predicate |
| --- | --- | --- | --- |
| `SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL` | `signing-optional` | `observed` (policy-scoped) | Complete pre-session SMB2/3 NEGOTIATE response on the explicitly selected plaintext TCP endpoint does not set `SMB2_NEGOTIATE_SIGNING_REQUIRED` (`0x0002`) under an active signing policy (`require_signing=true`, `policy_id`, `vantage_class`). |

## Live acquisition and safety invariants

- Connects once to only the explicitly selected plaintext TCP endpoint via the shared bounded Go `smb.negotiate` capability (`github.com/SiriusScan/scribe/capability/smbcap`).
- Sends a single MS-SMB2 Section 2.2.3 pre-session SMB2/3 NEGOTIATE offering dialects `2.0.2`, `2.1`, `3.0`, `3.0.2`, and `3.1.1` with standard SMB 3.1.1 PreauthIntegrity (SHA-512) and Encryption contexts, reads one Direct TCP NetBIOS-framed response (capped at 64 KiB), and immediately closes the connection.
- Never performs login, `SESSION_SETUP`, share listing, `TREE_CONNECT`, relay, downgrade, SMBv1 probing, exploitation, vulnerability reproduction, or connections to additional targets.
- Never uses inventory, snapshots, or caller-supplied evidence. False supplied target labels cannot manufacture or suppress a finding; unknown or caller-supplied evidence arguments are rejected.
- Malformed, partial, truncated, oversized, SMB2 error, unexpected SMBv1, or non-SMB responses yield `unknown` with `observation_complete=false` and zero findings.
- Missing policy (`require_signing`, `policy_id`, or `vantage_class` omitted, or `require_signing=false`) records the live observation with `policy_evaluated=false` and emits zero findings.

## Dialect-specific limits

Every assessment explicitly records `dialect_limits` in `assessment.observations` and `finding.metadata`:

- `smb1_not_probed`: SMBv1 is never probed; SMBv1-only servers yield `unknown`. (`SCRIBE-SMB-NEGOTIATE-SMB1` is outside this slice.)
- `single_negotiated_dialect_only`: only the server's selected SMB2/3 dialect is observed per exchange; signing requirements on unnegotiated older dialects are not inferred.
- `pre_session_negotiate_only`: no `SESSION_SETUP` or `TREE_CONNECT` is performed.
- `session_or_share_encryption_enforcement_unobserved` (SMB 3.x with `encryption_capable=true`): pre-session NEGOTIATE cannot observe whether SMB 3.x session or share-level encryption (`RejectUnencryptedAccess` / `SMB2_SHAREFLAG_ENCRYPT_DATA`) is enforced after authentication.
- `smb3_encryption_not_negotiated` (SMB 3.x with `encryption_capable=false`): the server selected an SMB 3.x dialect without advertising encryption capability in this exchange.
- `smb2_lacks_smb_encryption` (SMB 2.0.2 / 2.1): SMB 2.x dialects do not support SMB encryption.

## Dependencies

- `SiriusScan/scribe`: `capability/smbcap` (`smb.negotiate` registered in `cmd/scribe`).
- `SiriusScan/app-scanner`: thin `smb.negotiate` adapter in `internal/scribe` delegating directly to `scribe/capability/smbcap`.
- Community profile `scribe_policy_args` delivery: `SiriusScan/app-scanner#33` and `SiriusScan/Sirius#231`.

## Verification

```sh
python3 scribe/tests/smb-negotiate/test_smb_negotiate.py --scribe-cli /path/to/scribe
python3 scribe/tests/smb-negotiate/verify_scanner.py /path/to/app-scanner
```
