# `ssh-algorithms` Scribe module verification

`scribe/ssh-algorithms.lua` initiates one bounded, zero-authentication SSHv2 transport handshake via the narrow Go `ssh.handshake` capability and evaluates live wire facts only (server `SSH_MSG_KEXINIT` offer, strict KEX negotiation state, negotiated transport algorithms, and verified exchanged host public key).

## Supported catalog conditions (8 of 9)

| Catalog ID | Finding ID | Evidence class | Live wire basis |
| --- | --- | --- | --- |
| `SCRIBE-SSH-ALGORITHMS-CBC` | `cbc` | `observed` | CBC-mode cipher in server `encryption_c2s` / `encryption_s2c` offer, with direction recorded |
| `SCRIBE-SSH-ALGORITHMS-WEAK-MAC` | `weak-mac` | `observed` | MD5-based or 96-bit truncated MAC in server `mac_c2s` / `mac_s2c` offer, with direction recorded |
| `SCRIBE-SSH-ALGORITHMS-WEAK-KEX` | `weak-kex` | `observed` | Server `kex_algorithms` intersects RFC 9142 discouraged KEX set (`rfc9142-discouraged-kex-v1`) |
| `SCRIBE-SSH-ALGORITHMS-ARCFOUR-NULL` | `arcfour-null` | `observed` | `arcfour*` or `none` in server `encryption_c2s` / `encryption_s2c` offer, with direction recorded |
| `SCRIBE-SSH-ALGORITHMS-SSH-DSS` | `ssh-dss` | `policy` | `ssh-dss` (or cert variant) in server `server_host_key_algorithms` under named policy (`policy_id`, `vantage_class`) |
| `SCRIBE-SSH-ALGORITHMS-SSH-RSA-SHA1` | `ssh-rsa-sha1` | `policy` | `ssh-rsa` (or cert variant) signature algorithm in server `server_host_key_algorithms`; RSA keys offering only `rsa-sha2-256`/`rsa-sha2-512` do not match |
| `SCRIBE-SSH-ALGORITHMS-SHORT-RSA` | `short-rsa` | `policy` | Verified exchanged RSA host public key modulus strictly under `min_rsa_bits` (default `2048`); key type recorded separately from signature algorithm |
| `CVE-2023-48795` | `review-cve-2023-48795` -> `SIRIUS-REVIEW-CVE-2023-48795` | `prerequisite` | Completed KEX using negotiated `chacha20-poly1305@openssh.com` or `CBC + EtM` without negotiated strict KEX (`strict_kex = false`). Emits `id = "review-cve-2023-48795"`, `severity = "info"`, `review = true`, `related_cve = "CVE-2023-48795"`, `catalog_condition_id = "CVE-2023-48795"`, `prerequisite_met = true`, `impact_demonstrated = false`; maps via the shared per-finding review contract (`app-scanner#36` commit `bff41bb`) to zero-risk informational `SIRIUS-REVIEW-CVE-2023-48795` (`CVEID = ""`, `confidence = 0.3`, `tags = ["scribe", "patch-review"]`), even when emitted alongside a confirmed observed/policy sibling on a `vulnerable` run verdict |

## Explicit gaps

- **`SCRIBE-SSH-ALGORITHMS-SSH1`**: Not emitted. This module performs only a single ordinary SSHv2 transport handshake with no protocol downgrade. `SSH-1.99-*` dual-version banners are recorded only as `observations.dual_version_hint = true`, and `SSH-1.5-*` banners without SSHv1 negotiation yield `unknown` (`inconclusive`).
- **Multi-key servers negotiating non-RSA host keys**: `SCRIBE-SSH-ALGORITHMS-SHORT-RSA` evaluates the verified RSA public key exchanged during the ordinary handshake; if a server offers multiple host key types and negotiates Ed25519 or ECDSA, an unnegotiated secondary RSA host key is not separately probed in this single-handshake check.

## Run verification

```sh
python3 scribe/tests/ssh-algorithms/verify_ssh_algorithms.py /path/to/app-scanner --scribe-cli /path/to/scribe-cli
```
