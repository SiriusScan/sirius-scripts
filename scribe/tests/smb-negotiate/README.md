# smb-negotiate

Native Sirius Scribe module for the `smb-negotiate` collector. Two catalog conditions come from a single ordinary pre-session SMB2/3 NEGOTIATE exchange. A third, `SCRIBE-SMB-NEGOTIATE-SMB1`, comes from an opt-in pre-session SMBv1 COM_NEGOTIATE (`check_smb1=true`):

| Condition ID | Local finding ID | Evidence class | Positive predicate |
| --- | --- | --- | --- |
| `SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL` | `signing-optional` | `observed` (policy-scoped) | Complete pre-session SMB2/3 NEGOTIATE response on the explicitly selected plaintext TCP endpoint does not set `SMB2_NEGOTIATE_SIGNING_REQUIRED` (`0x0002`) under an active signing policy (`require_signing=true`, `policy_id`, `vantage_class`). |
| `SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED` | `smb-encryption-unsupported` | `policy` | Complete pre-session SMB2/3 NEGOTIATE response against a verified full SMB 2.0.2–3.1.1 dialect and cipher offer selects a pre-SMB3 dialect (`2.0.2` or `2.1`) under an active encryption policy (`require_encryption=true`, `encryption_policy_id` or `policy_id`, `vantage_class`). |
| `SCRIBE-SMB-NEGOTIATE-SMB1` | `smb1` | `observed` (opt-in `check_smb1`) | The server accepts a pre-session SMBv1 COM_NEGOTIATE (`0x72`) that offers only the `NT LM 0.12` dialect, selecting dialect index 0 with a success status. Reported at severity `high`. |

## Live acquisition and safety invariants

- Connects once to only the explicitly selected plaintext TCP endpoint via the shared bounded Go `smb.negotiate` capability (`github.com/SiriusScan/scribe/capability/smbcap`).
- Sends a single MS-SMB2 Section 2.2.3 pre-session SMB2/3 NEGOTIATE offering dialects `2.0.2`, `2.1`, `3.0`, `3.0.2`, and `3.1.1`, `SMB2_GLOBAL_CAP_ENCRYPTION` (`0x00000040`), and SMB 3.1.1 PreauthIntegrity (SHA-512) and Encryption (`AES-128-GCM`, `AES-128-CCM`, `AES-256-GCM`, `AES-256-CCM`) contexts, reads one Direct TCP NetBIOS-framed response (capped at 64 KiB), and immediately closes the connection.
- Never performs login, `SESSION_SETUP`, share listing, `TREE_CONNECT`, relay, forced downgrade, dialect enumeration, exploitation, vulnerability reproduction, or connections to additional targets. SMBv1 is probed only by the opt-in check below.
- Never uses inventory, snapshots, or caller-supplied evidence. False supplied target labels cannot manufacture or suppress a finding; unknown or caller-supplied evidence arguments are rejected.
- Signing and encryption policies are evaluated independently on the same single exchange (`require_signing` + `policy_id`; `require_encryption` + `encryption_policy_id` or `policy_id`; `vantage_class`). Missing policy yields `unknown` (`policy_evaluated=false`) with zero findings.
- Malformed, partial, truncated, oversized, SMB2 error, unexpected SMBv1, or non-SMB responses yield `unknown` with `observation_complete=false` and zero findings.

When the signing and encryption policy IDs differ, the assessment records each policy ID beside its own result. The generic `policy_id` and `policy_match` describe a single active policy ID, including a shared policy with both requirements.

## Opt-in SMBv1 check (`check_smb1`)

`SCRIBE-SMB-NEGOTIATE-SMB1` was previously implemented by a separate `smb1-negotiate` module, which emitted `SCRIBE-SMB1-NEGOTIATE-SMB1` (the scanner builds the VID as `SCRIBE-<module id>-<finding id>`). It now lives in `smb-negotiate`, so the record carries the catalog VID.

- `check_smb1` is a boolean policy argument. It is off by default. Without it the module never calls `smb.negotiate_v1`, so existing saved profiles keep one connection per endpoint (`io.max_requests = 1`) and identical results.
- With `check_smb1=true` the module first calls the bounded Go `smb.negotiate_v1` capability (app-scanner#58). That capability opens one connection to the same endpoint, sends one NetBIOS-framed SMBv1 COM_NEGOTIATE offering only `NT LM 0.12`, reads one reply (4 KiB cap) and closes. The SMB2/3 exchange follows on its own connection (`io.max_requests = 2`). Endpoint scope (`endpoint_ip`, `endpoint_port`), dispatch mode and TLS skips apply to both exchanges.
- Results: acceptance gives the `smb1` finding. An SMB2/3 reply to the SMBv1 offer (`smb1_not_accepted_smb2_reply`), dialect rejection or a non-zero status (`smb1_dialect_rejected`) gives `not_matched`. An incomplete, non-SMB or inconsistent reply gives `unknown`. Each outcome is recorded in `assessment.observations.smb1` and `conditions.smb1`. An SMBv1-only server still yields the SMBv1 finding even though its SMB2/3 exchange is inconclusive. When the SMBv1 exchange ran, `dialect_limits` records `smb1_probed_separately` instead of `smb1_not_probed`.
- Scanners without `smb.negotiate_v1`: the module stays admissible. app-scanner reports an unregistered manifest capability in `unsupported_modules` and still runs the module. Profiles without `check_smb1` behave exactly as before. With `check_smb1=true`, the scanner denies the call with a non-suppressible `CapabilityDeniedError` before any connection. The task fails with zero connections and zero records, so it fails closed. A runtime that does not restrict grants (the Scribe CLI) reports `smb1_capability_unavailable`, leaves `conditions.smb1 = "unknown"` and keeps the SMB2/3 results.

## MS-SMB2 dialect-selection rules & evidence limits

Per MS-SMB2 Section 3.3.5.4, a compliant SMB2/3 server MUST select the greatest common dialect between its implemented dialects and the client's offered `Dialects` list.

Every assessment explicitly records `dialect_limits` in `assessment.observations` and `finding.metadata`:

- `smb1_not_probed`: SMBv1 was not probed (`check_smb1` unset), so SMBv1-only servers yield `unknown`. With `check_smb1=true` this becomes `smb1_probed_separately`.
- `single_negotiated_dialect_only`: only the server's selected SMB2/3 dialect is observed per exchange; signing requirements on unnegotiated older dialects are not inferred.
- `pre_session_negotiate_only`: no `SESSION_SETUP` or `TREE_CONNECT` is performed.
- `smb2_lacks_smb_encryption` + `ms_smb2_greatest_common_dialect_assumed` (SMB `2.0.2` / `2.1`): SMB 2.x dialects lack SMB encryption; concluding no SMB 3.x dialect is available relies on MS-SMB2 Section 3.3.5.4 greatest-common-dialect selection against the verified full SMB 2.0.2–3.1.1 client offer.
- `session_or_share_encryption_enforcement_unobserved` (SMB 3.x with `encryption_capable=true`): pre-session NEGOTIATE cannot observe whether SMB 3.x session or share-level encryption (`RejectUnencryptedAccess` / `SMB2_SHAREFLAG_ENCRYPT_DATA`) is enforced after authentication.
- `smb3_encryption_not_negotiated` + `smb3_dialect_present_without_encryption_capability` (+ `smb311_encryption_cipher_none` or `smb311_encryption_context_absent` on SMB `3.1.1`): when an SMB 3.x dialect (`3.0`, `3.0.2`, or `3.1.1`) is negotiated with `encryption_capable=false`, an SMB 3.x dialect IS present (not "only pre-SMB3 dialects"), so `SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED` is NOT emitted; the encryption condition yields `unknown`.
- `partial_client_offer`: if the capability omits any SMB 2.0.2–3.1.1 dialect or SMB 3.1.1 encryption cipher from its offer, `SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED` is inconclusive and never emitted.

## Dependencies

- `SiriusScan/scribe`: `capability/smbcap` (`smb.negotiate` registered in `cmd/scribe`).
- `SiriusScan/app-scanner`: thin `smb.negotiate` adapter in `internal/scribe` delegating directly to `scribe/capability/smbcap` (app-scanner#47).
- `SiriusScan/app-scanner`: `smb.negotiate_v1` (app-scanner#58), needed only for `check_smb1`.
- Community profile `scribe_policy_args` delivery: `SiriusScan/app-scanner#33` and `SiriusScan/Sirius#231`.

## Verification

```sh
python3 scribe/tests/smb-negotiate/test_smb_negotiate.py --scribe-cli /path/to/scribe
# app-scanner main + #47 + #58 (smb.negotiate and smb.negotiate_v1)
python3 scribe/tests/smb-negotiate/verify_scanner.py /path/to/app-scanner
# any app-scanner without smb.negotiate_v1 (main, or main + #47)
python3 scribe/tests/smb-negotiate/verify_scanner.py --fail-closed /path/to/app-scanner
```

`verify_scanner.py` overlays `smb_scanner_integration_test.go` into `internal/scribe` and overlays `smb_profile_policy_test.go` and `smb1_profile_test.go` into `internal/scan`. `TestRegisteredSMBNegotiateSMB1SavedProfile` drives saved profiles through admission, `runScribePhase` and the serialized `POST /host/with-source` body. It asserts the exact VID `SCRIBE-SMB-NEGOTIATE-SMB1` and covers acceptance next to `SIGNING-OPTIONAL`, an SMBv1-only server, an SMB2-only reply, dialect rejection, `STATUS_NOT_SUPPORTED`, non-SMB replies, a default profile with no SMBv1 request, endpoint scope with a decoy, and rejection of a non-boolean `check_smb1`. `--fail-closed` runs `TestSMBNegotiateSMB1FailClosed`.
