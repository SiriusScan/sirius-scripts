#!/usr/bin/env python3
"""End-to-end scribe-cli loopback verification for smb-negotiate."""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

SMB2_MAGIC = b"\xfeSMB"
SMB1_MAGIC = b"\xffSMB"
SMB2_FLAGS_SERVER_TO_REDIR = 0x00000001
SMB2_SIGNING_ENABLED = 0x0001
SMB2_SIGNING_REQUIRED = 0x0002
SMB2_GLOBAL_CAP_ENCRYPTION = 0x00000040

DIALECT_202 = 0x0202
DIALECT_210 = 0x0210
DIALECT_300 = 0x0300
DIALECT_302 = 0x0302
DIALECT_311 = 0x0311
DIALECT_WILD = 0x02FF


def preauth_ctx(hash_alg: int = 0x0001) -> tuple[int, bytes]:
    return (0x0001, struct.pack("<HHH", 1, 32, hash_alg) + (b"\xaa" * 32))


def enc_ctx(cipher_id: int = 0x0002) -> tuple[int, bytes]:
    return (0x0002, struct.pack("<HH", 1, cipher_id))


def sign_ctx(alg_id: int = 0x0002) -> tuple[int, bytes]:
    return (0x0008, struct.pack("<HH", 1, alg_id))


def build_negotiate_payload(
    dialect: int,
    security_mode: int,
    capabilities: int = 0,
    status: int = 0,
    sec_buf: bytes = b"",
    contexts: list[tuple[int, bytes]] | None = None,
) -> bytes:
    contexts = contexts or []
    hdr = bytearray(64)
    hdr[0:4] = SMB2_MAGIC
    struct.pack_into("<H", hdr, 4, 64)
    struct.pack_into("<I", hdr, 8, status)
    struct.pack_into("<H", hdr, 12, 0)  # SMB2_NEGOTIATE
    struct.pack_into("<H", hdr, 14, 1)
    struct.pack_into("<I", hdr, 16, SMB2_FLAGS_SERVER_TO_REDIR)
    struct.pack_into("<Q", hdr, 24, 0)

    if status != 0:
        err_body = bytearray(9)
        struct.pack_into("<H", err_body, 0, 9)
        return bytes(hdr) + bytes(err_body)

    fixed = bytearray(64)
    struct.pack_into("<H", fixed, 0, 65)  # StructureSize
    struct.pack_into("<H", fixed, 2, security_mode)
    struct.pack_into("<H", fixed, 4, dialect)
    struct.pack_into("<H", fixed, 6, len(contexts))
    struct.pack_into("<I", fixed, 24, capabilities)
    struct.pack_into("<I", fixed, 28, 8388608)
    struct.pack_into("<I", fixed, 32, 8388608)
    struct.pack_into("<I", fixed, 36, 8388608)

    sec_offset = 128 if sec_buf else 0
    struct.pack_into("<H", fixed, 56, sec_offset)
    struct.pack_into("<H", fixed, 58, len(sec_buf))

    ctx_buf = bytearray()
    ctx_offset = 0
    if contexts:
        cur = 128 + len(sec_buf)
        pad = (8 - (cur % 8)) % 8
        ctx_offset = cur + pad
        for idx, (ctype, cdata) in enumerate(contexts):
            ctx_buf.extend(struct.pack("<HHI", ctype, len(cdata), 0))
            ctx_buf.extend(cdata)
            if idx + 1 < len(contexts):
                rem = len(ctx_buf) % 8
                if rem:
                    ctx_buf.extend(b"\x00" * (8 - rem))
    struct.pack_into("<I", fixed, 60, ctx_offset)

    out = bytearray(hdr)
    out.extend(fixed)
    out.extend(sec_buf)
    if contexts:
        rem = len(out) % 8
        if rem:
            out.extend(b"\x00" * (8 - rem))
        out.extend(ctx_buf)
    return bytes(out)


def frame_netbios(payload: bytes) -> bytes:
    n = len(payload)
    return bytes([0x00, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF]) + payload


class LoopbackServer:
    def __init__(self, wire: bytes, split_at: int | None = None):
        self.wire = wire
        self.split_at = split_at
        self.hits = 0
        self.received: list[bytes] = []
        self.extra_bytes = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> "LoopbackServer":
        self._thread.start()
        return self

    def __exit__(self, *_args) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2.0)
                self.hits += 1
                try:
                    req = conn.recv(4096)
                except OSError:
                    req = b""
                self.received.append(req)
                if self.wire:
                    if self.split_at and 0 < self.split_at < len(self.wire):
                        conn.sendall(self.wire[: self.split_at])
                        time.sleep(0.01)
                        conn.sendall(self.wire[self.split_at :])
                    else:
                        conn.sendall(self.wire)
                # Ensure client closes without sending SESSION_SETUP or a second frame.
                try:
                    tail = conn.recv(4096)
                    self.extra_bytes += len(tail)
                except OSError:
                    pass


def run_cli(
    cli: Path,
    script: Path,
    port: int,
    args: dict | None = None,
    service: str = "",
    product: str = "",
    version: str = "",
    tls: bool = False,
    protocol: str = "tcp",
    allow_nonzero: bool = False,
) -> dict:
    target = {
        "host": "smb.local",
        "ip": "127.0.0.1",
        "port": port,
        "protocol": protocol,
        "state": "open",
        "tls": tls,
    }
    if service:
        target["service"] = service
    if product:
        target["product"] = product
    if version:
        target["version"] = version
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as facts_file:
        json.dump([target], facts_file)
        facts_file.flush()
        cmd = [
            str(cli),
            "--dialect",
            "sirius",
            "--script",
            str(script),
            "--facts",
            facts_file.name,
            "--args",
            json.dumps(args or {}),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=not allow_nonzero)
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 1, f"expected 1 JSON line, got {len(lines)}: {proc.stdout}"
    return json.loads(lines[0])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", type=Path, required=True, help="Path to scribe CLI binary with smb.negotiate")
    args = parser.parse_args()

    tests_dir = Path(__file__).resolve().parent
    catalog_root = tests_dir.parents[2]
    script = catalog_root / "scribe" / "smb-negotiate.lua"
    manifest = json.loads((catalog_root / "scribe" / "manifest.json").read_text(encoding="utf-8"))["modules"]
    entry = manifest.get("smb-negotiate")
    assert entry is not None, "smb-negotiate missing from scribe/manifest.json"
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    assert entry["sha256"] == digest, f"manifest sha256 mismatch: {entry['sha256']} != {digest}"

    # Static CLI check & list-modules
    check_proc = subprocess.run(
        [str(args.scribe_cli), "--dialect", "sirius", "--check", "--script", str(script)],
        capture_output=True, text=True, check=True,
    )
    check_res = json.loads(check_proc.stdout.strip())
    assert check_res["status"] == "checked", check_res

    list_proc = subprocess.run(
        [str(args.scribe_cli), "--dialect", "sirius", "--list-modules", "--script", str(script)],
        capture_output=True, text=True, check=True,
    )
    list_res = json.loads(list_proc.stdout.strip())
    assert list_res["warnings"] == [], list_res

    policy = {"require_signing": True, "policy_id": "corp-smb-signing-v1", "vantage_class": "internal"}
    passed = 0

    # 1. Complete legitimate SMB 3.1.1 response, signing optional -> positive finding + dialect limits
    wire_311_opt = frame_netbios(
        build_negotiate_payload(
            DIALECT_311,
            SMB2_SIGNING_ENABLED,
            sec_buf=b"\x60\x04\x06\x02\x2b\x06",
            contexts=[preauth_ctx(), enc_ctx(0x0002), sign_ctx(0x0002)],
        )
    )
    with LoopbackServer(wire_311_opt, split_at=19) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=policy, service="microsoft-ds")
        assert srv.hits == 1 and srv.extra_bytes == 0
        assert srv.received[0][0:1] == b"\x00" and srv.received[0][4:8] == SMB2_MAGIC
        assert res["status"] == "completed" and res["verdict"] == "vulnerable"
        findings = res["output"]["findings"]
        assert len(findings) == 1
        f = findings[0]
        assert f["id"] == "signing-optional" and f["severity"] == "medium"
        fm = f["metadata"]
        assert fm["dialect"] == "3.1.1" and fm["dialect_revision"] == "0x0311"
        assert fm["signing_enabled"] is True and fm["signing_required"] is False
        assert fm["encryption_capable"] is True and fm["observation_complete"] is True
        assert fm["policy_id"] == "corp-smb-signing-v1" and fm["vantage_class"] == "internal" and fm["policy_match"] is True
        assert fm["preauth_integrity_hash"] == "SHA-512" and fm["encryption_cipher"] == "AES-128-GCM" and fm["signing_algorithm"] == "AES-GMAC"
        assert "smb1_not_probed" in fm["dialect_limits"]
        assert "session_or_share_encryption_enforcement_unobserved" in fm["dialect_limits"]
        passed += 1

    # 2. Complete legitimate SMB 2.1 response, signing disabled (0x0000) -> positive + smb2_lacks_smb_encryption
    wire_21_off = frame_netbios(build_negotiate_payload(DIALECT_210, 0x0000, capabilities=SMB2_GLOBAL_CAP_ENCRYPTION))
    with LoopbackServer(wire_21_off) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=policy)
        assert srv.hits == 1 and res["verdict"] == "vulnerable"
        fm = res["output"]["findings"][0]["metadata"]
        assert fm["dialect"] == "2.1" and fm["signing_enabled"] is False and fm["signing_required"] is False
        assert fm["encryption_capable"] is False and "smb2_lacks_smb_encryption" in fm["dialect_limits"]
        passed += 1

    # 3. Complete legitimate SMB 3.0.2 signing optional, encryption capable
    wire_302_opt = frame_netbios(build_negotiate_payload(DIALECT_302, SMB2_SIGNING_ENABLED, capabilities=SMB2_GLOBAL_CAP_ENCRYPTION))
    with LoopbackServer(wire_302_opt) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=policy)
        fm = res["output"]["findings"][0]["metadata"]
        assert fm["dialect"] == "3.0.2" and fm["encryption_capable"] is True and fm["signing_required"] is False
        passed += 1

    # 4. Signing required (0x0003) -> 0 findings, verdict unknown, outcome not_matched
    wire_311_req = frame_netbios(
        build_negotiate_payload(
            DIALECT_311,
            SMB2_SIGNING_ENABLED | SMB2_SIGNING_REQUIRED,
            contexts=[preauth_ctx(), enc_ctx(0x0004)],
        )
    )
    with LoopbackServer(wire_311_req) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=policy, service="microsoft-ds")
        assert srv.hits == 1 and res["status"] == "completed" and res["verdict"] == "unknown"
        assert not res["output"].get("findings")
        obs = res["output"]["data"]["assessment"]["observations"]
        assert obs["observation_complete"] is True and obs["signing_required"] is True and obs["policy_match"] is False
        assert res["output"]["data"]["assessment"]["outcome"] == "not_matched"
        passed += 1

    # 5. Signing required bit alone (0x0002) -> 0 findings
    wire_202_req = frame_netbios(build_negotiate_payload(DIALECT_202, SMB2_SIGNING_REQUIRED))
    with LoopbackServer(wire_202_req) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=policy)
        assert res["verdict"] == "unknown" and not res["output"].get("findings")
        assert res["output"]["data"]["assessment"]["observations"]["signing_required"] is True
        passed += 1

    # 6. Unknown service label on real SMB signing-optional endpoint -> still detects in permissive mode
    with LoopbackServer(wire_311_opt) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=policy, service="unknown")
        assert srv.hits == 1 and res["verdict"] == "vulnerable" and len(res["output"]["findings"]) == 1
        passed += 1

    # 7. False supplied labels on signing-optional SMB (labeled http/nginx) -> live wire truth wins
    with LoopbackServer(wire_311_opt) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=policy, service="http", product="nginx", version="1.24.0")
        assert srv.hits == 1 and res["verdict"] == "vulnerable" and len(res["output"]["findings"]) == 1
        passed += 1

    # 8. False supplied labels on signing-required SMB (labeled vulnerable Samba) -> 0 findings
    with LoopbackServer(wire_311_req) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=policy, service="microsoft-ds", product="Samba", version="3.0-signing-optional")
        assert srv.hits == 1 and res["verdict"] == "unknown" and not res["output"].get("findings")
        passed += 1

    # 9. Missing policy ({}), require_signing=false, missing policy_id/vantage_class -> 0 findings
    for bad_policy, want_code in [
        ({}, "missing_policy"),
        ({"require_signing": False, "policy_id": "corp-smb-signing-v1", "vantage_class": "internal"}, "signing_not_required_by_policy"),
        ({"require_signing": True, "policy_id": "corp-smb-signing-v1"}, "missing_policy_scope"),
        ({"require_signing": True, "vantage_class": "internal"}, "missing_policy_scope"),
    ]:
        with LoopbackServer(wire_311_opt) as srv:
            res = run_cli(args.scribe_cli, script, srv.port, args=bad_policy, service="microsoft-ds")
            assert srv.hits == 1 and res["status"] == "completed" and res["verdict"] == "unknown"
            assert not res["output"].get("findings")
            assert res["output"]["data"]["reason"]["code"] == want_code
            assert res["output"]["data"]["assessment"]["observations"]["observation_complete"] is True
            assert res["output"]["data"]["assessment"]["observations"]["policy_evaluated"] is False
            passed += 1

    # 10. Malformed, partial, truncated, oversized, SMB1, SMB2 error, non-SMB HTTP/SSH -> unknown, 0 findings
    malformed_cases = [
        ("empty_eof", b"", "empty_response"),
        ("truncated_nb", b"\x00\x00", "truncated_netbios_header"),
        ("truncated_body", wire_21_off[:70], "truncated_response"),
        ("oversized", b"\x00\x02\x00\x00", "frame_too_large"),
        ("http_service", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "invalid_netbios_header"),
        ("ssh_service", b"SSH-2.0-OpenSSH_9.6\r\n", "invalid_netbios_header"),
        ("smb1_reply", frame_netbios(SMB1_MAGIC + b"\x00" * 64), "unexpected_smb1_response"),
        ("smb2_error", frame_netbios(build_negotiate_payload(DIALECT_311, 0, status=0xC00000BB)), "smb2_error_status"),
        ("wildcard_dialect", frame_netbios(build_negotiate_payload(DIALECT_WILD, SMB2_SIGNING_ENABLED)), "unexpected_wildcard_dialect"),
        ("bad_secmode", frame_netbios(build_negotiate_payload(DIALECT_210, 0x0004)), "invalid_security_mode"),
        ("missing_preauth", frame_netbios(build_negotiate_payload(DIALECT_311, SMB2_SIGNING_ENABLED, contexts=[enc_ctx(0x0002)])), "missing_preauth_integrity_context"),
    ]
    for name, wire, want_code in malformed_cases:
        with LoopbackServer(wire) as srv:
            res = run_cli(args.scribe_cli, script, srv.port, args=policy, service="microsoft-ds")
            assert res["status"] == "completed" and res["verdict"] == "unknown", f"{name}: {res}"
            assert not res["output"].get("findings"), f"{name}: unexpected findings"
            assert res["output"]["data"]["reason"]["code"] == want_code, f"{name}: got {res['output']['data']['reason']}"
            assert res["output"]["data"]["assessment"]["observations"]["observation_complete"] is False
            passed += 1

    # 11. Disabled dispatch, TLS target, and endpoint scope mismatch -> skipped with 0 network requests
    with LoopbackServer(wire_311_opt) as srv:
        res_dis = run_cli(args.scribe_cli, script, srv.port, args={**policy, "dispatch_mode": "disabled"})
        assert res_dis["status"] == "skipped" and srv.hits == 0
        res_tls = run_cli(args.scribe_cli, script, srv.port, args=policy, tls=True)
        assert res_tls["status"] == "skipped" and srv.hits == 0
        res_scope = run_cli(args.scribe_cli, script, srv.port, args={**policy, "endpoint_port": srv.port + 1})
        assert res_scope["status"] == "skipped" and srv.hits == 0
        passed += 3

    # 12. Forged caller-supplied evidence args rejected with error and 0 network requests
    with LoopbackServer(wire_311_opt) as srv:
        res_forged = run_cli(
            args.scribe_cli,
            script,
            srv.port,
            args={**policy, "signing_required": False},
            allow_nonzero=True,
        )
        assert res_forged["status"] == "error" and "unsupported argument" in res_forged.get("error", "") and srv.hits == 0
        passed += 1

    # 13. Rank 59 (SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED) independent encryption policy:
    #     - Positive: pre-SMB3 (2.1 and 2.0.2) with signing required -> ONLY smb-encryption-unsupported
    enc_policy = {
        "require_encryption": True,
        "encryption_policy_id": "corp-smb-encryption-v1",
        "vantage_class": "internal",
    }
    wire_21_req = frame_netbios(build_negotiate_payload(DIALECT_210, SMB2_SIGNING_ENABLED | SMB2_SIGNING_REQUIRED))
    with LoopbackServer(wire_21_req) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=enc_policy, service="microsoft-ds")
        assert srv.hits == 1 and srv.extra_bytes == 0
        assert res["status"] == "completed" and res["verdict"] == "vulnerable"
        findings = res["output"]["findings"]
        assert len(findings) == 1
        f = findings[0]
        assert f["id"] == "smb-encryption-unsupported" and f["severity"] == "medium"
        fm = f["metadata"]
        assert fm["evidence_class"] == "policy"
        assert fm["dialect"] == "2.1" and fm["dialect_revision"] == "0x0210"
        assert fm["signing_required"] is True and fm["encryption_capable"] is False
        assert fm["observation_complete"] is True and fm["full_smb3_dialect_offer"] is True
        assert fm["policy_id"] == "corp-smb-encryption-v1" and fm["vantage_class"] == "internal" and fm["policy_match"] is True
        assert "ms_smb2_greatest_common_dialect_assumed" in fm["dialect_limits"]
        assert "smb2_lacks_smb_encryption" in fm["dialect_limits"]
        passed += 1

    # 14. Rank 59 Positive: SMB 2.0.2 with shared policy_id fallback
    enc_shared_policy = {"require_encryption": True, "policy_id": "corp-smb-shared-v1", "vantage_class": "loopback"}
    with LoopbackServer(wire_202_req) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=enc_shared_policy)
        assert srv.hits == 1 and res["verdict"] == "vulnerable"
        f = res["output"]["findings"][0]
        assert f["id"] == "smb-encryption-unsupported"
        assert f["metadata"]["dialect"] == "2.0.2" and f["metadata"]["policy_id"] == "corp-smb-shared-v1"
        passed += 1

    # 15. Rank 59 Negative: SMB 3.1.1 (AES-256-GCM) and SMB 3.0.2 (SMB2_GLOBAL_CAP_ENCRYPTION) -> 0 findings, not_matched
    for wire in (wire_311_req, wire_302_opt):
        with LoopbackServer(wire) as srv:
            res = run_cli(args.scribe_cli, script, srv.port, args=enc_policy)
            assert srv.hits == 1 and res["status"] == "completed" and res["verdict"] == "unknown"
            assert not res["output"].get("findings")
            obs = res["output"]["data"]["assessment"]["observations"]
            assert obs["encryption_capable"] is True and obs["conditions"]["smb_encryption_unsupported"] == "not_matched"
            assert res["output"]["data"]["assessment"]["outcome"] == "not_matched"
            passed += 1

    # 16. Rank 59 Ambiguous / Evidence Limit: SMB 3.x WITHOUT encryption capability -> unknown, 0 findings (NO unsupported finding!)
    wire_311_cipher_none = frame_netbios(
        build_negotiate_payload(DIALECT_311, SMB2_SIGNING_ENABLED | SMB2_SIGNING_REQUIRED, contexts=[preauth_ctx(), enc_ctx(0x0000)])
    )
    wire_311_no_enc_ctx = frame_netbios(
        build_negotiate_payload(DIALECT_311, SMB2_SIGNING_ENABLED | SMB2_SIGNING_REQUIRED, capabilities=SMB2_GLOBAL_CAP_ENCRYPTION, contexts=[preauth_ctx()])
    )
    wire_302_no_enc = frame_netbios(build_negotiate_payload(DIALECT_302, SMB2_SIGNING_ENABLED | SMB2_SIGNING_REQUIRED, capabilities=0))
    for wire, want_limit in (
        (wire_311_cipher_none, "smb311_encryption_cipher_none"),
        (wire_311_no_enc_ctx, "smb311_encryption_context_absent"),
        (wire_302_no_enc, "smb3_dialect_present_without_encryption_capability"),
    ):
        with LoopbackServer(wire) as srv:
            res = run_cli(args.scribe_cli, script, srv.port, args=enc_policy)
            assert srv.hits == 1 and res["status"] == "completed" and res["verdict"] == "unknown"
            assert not res["output"].get("findings")
            obs = res["output"]["data"]["assessment"]["observations"]
            assert obs["observation_complete"] is True and obs["encryption_capable"] is False
            assert obs["conditions"]["smb_encryption_unsupported"] == "unknown"
            assert want_limit in obs["dialect_limits"]
            assert res["output"]["data"]["reason"]["code"] == "smb3_encryption_capability_unconfirmed"
            passed += 1

    # 17. Missing encryption policy scope or require_encryption=false -> 0 findings
    for bad_enc, want_code in (
        ({"require_encryption": False, "encryption_policy_id": "corp-smb-encryption-v1", "vantage_class": "internal"}, "encryption_not_required_by_policy"),
        ({"require_encryption": True, "vantage_class": "internal"}, "missing_policy_scope"),
        ({"require_encryption": True, "encryption_policy_id": "corp-smb-encryption-v1"}, "missing_policy_scope"),
        # Signing-only with encryption_policy_id (without policy_id) must NOT inherit encryption_policy_id
        ({"require_signing": True, "encryption_policy_id": "corp-smb-encryption-v1", "vantage_class": "internal"}, "missing_policy_scope"),
    ):
        with LoopbackServer(wire_21_off) as srv:
            res = run_cli(args.scribe_cli, script, srv.port, args=bad_enc)
            assert srv.hits == 1 and res["verdict"] == "unknown" and not res["output"].get("findings")
            assert res["output"]["data"]["reason"]["code"] == want_code
            passed += 1

    # 18. Cross-condition behavior on a single exchange (both signing + encryption policies active):
    both_policies = {
        "require_signing": True,
        "policy_id": "corp-smb-signing-v1",
        "require_encryption": True,
        "encryption_policy_id": "corp-smb-encryption-v1",
        "vantage_class": "internal",
    }
    # 18a. SMB 2.1 signing optional -> BOTH findings from 1 TCP exchange, with separate policy_ids
    with LoopbackServer(wire_21_off) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=both_policies)
        assert srv.hits == 1 and srv.extra_bytes == 0 and res["verdict"] == "vulnerable"
        by_id = {f["id"]: f for f in res["output"]["findings"]}
        assert set(by_id.keys()) == {"signing-optional", "smb-encryption-unsupported"}
        assert by_id["signing-optional"]["metadata"]["policy_id"] == "corp-smb-signing-v1"
        assert by_id["smb-encryption-unsupported"]["metadata"]["policy_id"] == "corp-smb-encryption-v1"
        passed += 1

    # 18b. SMB 2.1 signing required -> ONLY smb-encryption-unsupported
    with LoopbackServer(wire_21_req) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=both_policies)
        assert srv.hits == 1 and res["verdict"] == "vulnerable"
        assert [f["id"] for f in res["output"]["findings"]] == ["smb-encryption-unsupported"]
        obs = res["output"]["data"]["assessment"]["observations"]
        assert "policy_id" not in obs and "policy_match" not in obs
        assert obs["signing_policy_id"] == both_policies["policy_id"] and obs["signing_policy_match"] is False
        assert obs["encryption_policy_id"] == both_policies["encryption_policy_id"] and obs["encryption_policy_match"] is True
        assert obs["conditions"] == {
            "signing_optional": "not_matched",
            "smb_encryption_unsupported": "matched",
        }
        passed += 1

    # The aggregate is attributable when both requirements belong to the same policy.
    shared_policy = {**both_policies, "encryption_policy_id": both_policies["policy_id"]}
    with LoopbackServer(wire_21_req) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=shared_policy)
        obs = res["output"]["data"]["assessment"]["observations"]
        assert srv.hits == 1 and [f["id"] for f in res["output"]["findings"]] == ["smb-encryption-unsupported"]
        assert obs["policy_id"] == shared_policy["policy_id"] and obs["policy_match"] is True
        assert obs["signing_policy_match"] is False and obs["encryption_policy_match"] is True
        passed += 1

    # 18c. SMB 3.1.1 (AES-128-GCM) signing optional -> ONLY signing-optional
    with LoopbackServer(wire_311_opt) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=both_policies)
        assert srv.hits == 1 and res["verdict"] == "vulnerable"
        assert [f["id"] for f in res["output"]["findings"]] == ["signing-optional"]
        assert res["output"]["data"]["assessment"]["observations"]["conditions"] == {
            "signing_optional": "matched",
            "smb_encryption_unsupported": "not_matched",
        }
        passed += 1

    # 18d. SMB 3.1.1 (CipherId=0, ambiguous encryption) signing optional -> ONLY signing-optional (never unsupported encryption!)
    wire_311_opt_no_enc = frame_netbios(
        build_negotiate_payload(DIALECT_311, SMB2_SIGNING_ENABLED, contexts=[preauth_ctx(), enc_ctx(0x0000)])
    )
    with LoopbackServer(wire_311_opt_no_enc) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=both_policies)
        assert srv.hits == 1 and res["verdict"] == "vulnerable"
        assert [f["id"] for f in res["output"]["findings"]] == ["signing-optional"]
        assert res["output"]["data"]["assessment"]["observations"]["conditions"] == {
            "signing_optional": "matched",
            "smb_encryption_unsupported": "unknown",
        }
        passed += 1

    # 18e. SMB 3.1.1 (AES-256-GCM) signing required -> 0 findings, both satisfied
    with LoopbackServer(wire_311_req) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=both_policies)
        assert srv.hits == 1 and res["verdict"] == "unknown" and not res["output"].get("findings")
        assert res["output"]["data"]["reason"]["code"] == "signing_and_encryption_policies_satisfied"
        passed += 1

    # 19. Default profiles never request the SMBv1 capability: one SMB2 frame, budget 1, no smb1 condition.
    with LoopbackServer(wire_21_off) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=both_policies)
        assert srv.hits == 1 and srv.received[0][4:8] == SMB2_MAGIC
        io_state = res["output"]["data"]["io"]
        assert io_state["max_requests"] == 1 and io_state["requests_attempted"] == 1
        obs = res["output"]["data"]["assessment"]["observations"]
        assert "smb1" not in obs and "smb1" not in obs["conditions"]
        assert "smb1_not_probed" in obs["dialect_limits"]
        passed += 1

    # 20. check_smb1=true on a runtime without smb.negotiate_v1 (this CLI registers only
    #     smb.negotiate): the SMBv1 check stays unknown with no SMBv1 frame sent, and the
    #     existing SMB2/3 findings are unchanged.
    smb1_policy = {**both_policies, "check_smb1": True}
    with LoopbackServer(wire_21_off) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args=smb1_policy)
        assert srv.hits == 1 and srv.received[0][4:8] == SMB2_MAGIC and srv.extra_bytes == 0
        assert res["status"] == "completed" and res["verdict"] == "vulnerable"
        assert sorted(f["id"] for f in res["output"]["findings"]) == ["signing-optional", "smb-encryption-unsupported"]
        obs = res["output"]["data"]["assessment"]["observations"]
        assert obs["conditions"] == {
            "signing_optional": "matched",
            "smb_encryption_unsupported": "matched",
            "smb1": "unknown",
        }
        assert obs["smb1"]["code"] == "smb1_capability_unavailable" and obs["smb1"]["observation_complete"] is False
        assert "smb1_not_probed" in obs["dialect_limits"]
        io_state = res["output"]["data"]["io"]
        assert io_state["max_requests"] == 2 and io_state["requests_attempted"] == 1
        assert res["output"]["data"]["reason"]["code"] == "signing_and_encryption_policy_matched"
        passed += 1

    # 21. check_smb1 alone (no SMB2/3 policy) on that runtime -> unknown, reason names the SMBv1 gap.
    with LoopbackServer(wire_311_opt) as srv:
        res = run_cli(args.scribe_cli, script, srv.port, args={"check_smb1": True})
        assert srv.hits == 1 and res["status"] == "completed" and res["verdict"] == "unknown"
        assert not res["output"].get("findings")
        assert res["output"]["data"]["reason"]["code"] == "smb1_capability_unavailable"
        assert res["output"]["data"]["assessment"]["outcome"] == "inconclusive"
        assert res["output"]["data"]["assessment"]["observations"]["smb2_reason"]["code"] == "missing_policy"
        passed += 1

    # 22. check_smb1 must be a boolean; a non-boolean is rejected before any request.
    with LoopbackServer(wire_311_opt) as srv:
        res_bad = run_cli(args.scribe_cli, script, srv.port, args={**policy, "check_smb1": "yes"}, allow_nonzero=True)
        assert res_bad["status"] == "error" and "check_smb1 must be a boolean" in res_bad.get("error", "") and srv.hits == 0
        passed += 1

    print(f"PASS: {passed} smb-negotiate CLI loopback checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
