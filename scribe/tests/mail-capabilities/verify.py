#!/usr/bin/env python3
"""Loopback verification suite for scribe/mail-capabilities.lua.

Exercises all six catalog conditions against real loopback SMTP, IMAP, POP3,
FTP, SSH, silent, partial, fragmented, and forged-input services using the real
scribe-cli binary and validates the scribe/manifest.json registration.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = REPO_ROOT / "scribe" / "mail-capabilities.lua"
MANIFEST_PATH = REPO_ROOT / "scribe" / "manifest.json"
POLICY_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
POLICY_ARG_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class LoopbackServer:
    """Ephemeral 127.0.0.1 TCP server recording exact connections and commands."""

    def __init__(self, handler: Callable[[socket.socket, list[str]], None]) -> None:
        self._handler = handler
        self._lock = threading.Lock()
        self.connections = 0
        self.commands: list[str] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self.connections += 1
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        cmds: list[str] = []
        try:
            conn.settimeout(2.0)
            self._handler(conn, cmds)
        except OSError:
            pass
        finally:
            with self._lock:
                self.commands.extend(cmds)
            try:
                conn.close()
            except OSError:
                pass

    def reset(self) -> None:
        with self._lock:
            self.connections = 0
            self.commands.clear()

    def stats(self) -> tuple[int, list[str]]:
        with self._lock:
            return self.connections, list(self.commands)

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def read_line(conn: socket.socket) -> str:
    data = bytearray()
    while True:
        chunk = conn.recv(1)
        if not chunk:
            break
        data.extend(chunk)
        if chunk == b"\n" or len(data) > 4096:
            break
    return data.decode("ascii", errors="replace").strip()


def smtp_handler(greeting: bytes, ehlo_reply: bytes, fragmented: bool = False) -> Callable[[socket.socket, list[str]], None]:
    def handle(conn: socket.socket, cmds: list[str]) -> None:
        conn.sendall(greeting)
        cmd = read_line(conn)
        if cmd:
            cmds.append(cmd)
        if fragmented:
            for i in range(len(ehlo_reply)):
                conn.sendall(ehlo_reply[i : i + 1])
        else:
            conn.sendall(ehlo_reply)
        quit_cmd = read_line(conn)
        if quit_cmd:
            cmds.append(quit_cmd)
            conn.sendall(b"221 Bye\r\n")

    return handle


def imap_handler(greeting: bytes, cap_reply: bytes, read_cmd: bool = True) -> Callable[[socket.socket, list[str]], None]:
    def handle(conn: socket.socket, cmds: list[str]) -> None:
        conn.sendall(greeting)
        if not read_cmd:
            return
        cmd = read_line(conn)
        if cmd:
            cmds.append(cmd)
        conn.sendall(cap_reply)
        logout = read_line(conn)
        if logout:
            cmds.append(logout)
            conn.sendall(b"* BYE logout\r\nA002 OK logged out\r\n")

    return handle


def pop3_handler(greeting: bytes, capa_reply: bytes, read_cmd: bool = True) -> Callable[[socket.socket, list[str]], None]:
    def handle(conn: socket.socket, cmds: list[str]) -> None:
        conn.sendall(greeting)
        if not read_cmd:
            return
        cmd = read_line(conn)
        if cmd:
            cmds.append(cmd)
        conn.sendall(capa_reply)
        quit_cmd = read_line(conn)
        if quit_cmd:
            cmds.append(quit_cmd)
            conn.sendall(b"+OK Bye\r\n")

    return handle


def reserve_closed_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_cli(scribe_cli: Path, argv: list[str]) -> tuple[int, list[dict[str, Any]], str]:
    proc = subprocess.run(
        [str(scribe_cli), *argv],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    recs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return proc.returncode, recs, proc.stderr.strip()


def run_cli_facts(scribe_cli: Path, facts: list[dict[str, Any]], extra_argv: list[str]) -> tuple[int, list[dict[str, Any]], str]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
        json.dump(facts, tmp)
        tmp_path = Path(tmp.name)
    try:
        return run_cli(scribe_cli, ["--dialect", "sirius", "--script", str(MODULE_PATH), "--facts", str(tmp_path), *extra_argv])
    finally:
        tmp_path.unlink(missing_ok=True)


def mapped_vid(finding_id: str) -> str:
    return f"SCRIBE-MAIL-CAPABILITIES-{finding_id.upper()}"


def verify_manifest() -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    entry = manifest["modules"]["mail-capabilities"]
    actual_sha = hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest()
    assert entry["id"] == "mail-capabilities"
    assert entry["path"] == "scribe/mail-capabilities.lua"
    assert entry["sha256"] == actual_sha, f"manifest sha256 mismatch: {entry['sha256']} != {actual_sha}"
    assert entry["dialect"] == "sirius"
    assert entry["capabilities"] == ["mail.capabilities"]
    assert entry["enabled_by_default"] is False
    # Validate policy_args schema compatibility with SiriusScan/app-scanner#33.
    policy_args = entry["policy_args"]
    for key, rule in policy_args.items():
        assert POLICY_ARG_NAME_RE.match(key), f"invalid policy_args key {key}"
        rtype = rule["type"]
        assert rtype in {"boolean", "identifier", "enum", "host", "path", "integer"}
        if rtype == "enum":
            assert rule["values"] and all(POLICY_IDENTIFIER_RE.match(v) for v in rule["values"])


def assert_no_auth_or_mail_commands(cmds: list[str]) -> None:
    forbidden = ("AUTH", "LOGIN", "USER", "PASS", "MAIL ", "RCPT ", "DATA", "VRFY", "EXPN")
    for cmd in cmds:
        upper = cmd.upper()
        for bad in forbidden:
            assert not upper.startswith(bad), f"forbidden command sent on wire: {cmd!r}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", required=True, type=Path, help="Path to scribe binary with mail.capabilities")
    args = parser.parse_args()
    cli = args.scribe_cli.resolve()

    verify_manifest()

    rc, recs, err = run_cli(cli, ["--check", "--dialect", "sirius", "--script", str(MODULE_PATH)])
    assert rc == 0 and recs[0]["status"] == "checked", f"--check failed: {rc} {recs} {err}"

    rc, recs, err = run_cli(cli, ["--list-modules", "--dialect", "sirius", "--script", str(MODULE_PATH)])
    assert rc == 0 and recs[0]["match"] == {"protocols": ["tcp"]} and recs[0]["warnings"] == [], f"--list-modules: {recs}"

    servers: list[LoopbackServer] = []
    checks: list[str] = []

    def add_server(handler: Callable[[socket.socket, list[str]], None]) -> LoopbackServer:
        s = LoopbackServer(handler)
        servers.append(s)
        return s

    try:
        # 1. SMTP plaintext with AUTH PLAIN + LOGIN and STARTTLS (fragmented, multi-line 220, secret sentinel in banner)
        smtp_clear_with_starttls = add_server(
            smtp_handler(
                b"220-mail.example.test ESMTP secret=supersecret999 password=hunter2\r\n220 Ready\r\n",
                b"250-mail.example.test Hello\r\n250-AUTH=LOGIN CRAM-MD5\r\n250-AUTH PLAIN PLAIN-CLIENTTOKEN\r\n250 STARTTLS\r\n",
                fragmented=True,
            )
        )
        rc, recs, _ = run_cli_facts(
            cli,
            [{"host": "127.0.0.1", "port": smtp_clear_with_starttls.port, "protocol": "tcp", "state": "open", "service": "http", "product": "ForgedHTTPD", "version": "9.9.9"}],
            ["--args", json.dumps({"require_starttls": True, "policy_id": "rfc8314-v1", "vantage_class": "external", "service_role": "submission"})],
        )
        r = recs[0]
        raw_out = json.dumps(r)
        conns, cmds = smtp_clear_with_starttls.stats()
        assert rc == 0 and r["status"] == "completed" and r["verdict"] == "vulnerable"
        assert conns == 1 and r["output"]["data"]["io"]["requests_attempted"] == 1
        assert_no_auth_or_mail_commands(cmds)
        assert "supersecret999" not in raw_out and "hunter2" not in raw_out
        findings = r["output"]["findings"]
        assert [mapped_vid(f["id"]) for f in findings] == ["SCRIBE-MAIL-CAPABILITIES-SMTP-CLEAR-AUTH"]
        fm = findings[0]["metadata"]
        assert fm["protocol"] == "smtp" and fm["encrypted"] is False and fm["capabilities_complete"] is True
        assert fm["upgrade_offered"] is True and fm["password_mechanisms"] == ["LOGIN", "PLAIN"]
        assert fm["observation_complete"] is True and fm["evidence_class"] == "observed"
        checks.append("M01 SMTP-CLEAR-AUTH positive (fragmented, forged target hints ignored, banner redacted)")

        # 2. SMTP plaintext submission lacking STARTTLS AND advertising AUTH PLAIN -> 2 simultaneous findings
        smtp_both = add_server(
            smtp_handler(
                b"220 submit.example.test ESMTP\r\n",
                b"250-submit.example.test\r\n250-SIZE 10485760\r\n250 AUTH PLAIN\r\n",
            )
        )
        rc, recs, _ = run_cli(
            cli,
            [
                "--dialect", "sirius", "--script", str(MODULE_PATH),
                "--host", "127.0.0.1", "--port", str(smtp_both.port), "--protocol", "tcp",
                "--args", json.dumps({"require_starttls": True, "policy_id": "corp-tls-1", "vantage_class": "external", "service_role": "submission"}),
            ],
        )
        r = recs[0]
        conns, cmds = smtp_both.stats()
        assert rc == 0 and r["verdict"] == "vulnerable" and conns == 1
        assert_no_auth_or_mail_commands(cmds)
        vids = [mapped_vid(f["id"]) for f in r["output"]["findings"]]
        assert vids == ["SCRIBE-MAIL-CAPABILITIES-SMTP-CLEAR-AUTH", "SCRIBE-MAIL-CAPABILITIES-SMTP-NO-STARTTLS"]
        pmeta = r["output"]["findings"][1]["metadata"]
        assert pmeta["policy_id"] == "corp-tls-1" and pmeta["vantage_class"] == "external" and pmeta["policy_match"] is True
        assert pmeta["upgrade_offered"] is False and pmeta["service_role"] == "submission"
        checks.append("M02 SMTP simultaneous CLEAR-AUTH + NO-STARTTLS (2 findings)")

        # 3. SMTP plaintext without STARTTLS & without clear auth:
        #    - submission -> SMTP-NO-STARTTLS positive
        #    - mx / relay -> explicit negative (not_matched)
        #    - omitted or unknown service_role -> unknown (unknown_service_role)
        #    - missing policy_id -> unknown (missing_policy_scope)
        smtp_no_tls_clean_auth = add_server(
            smtp_handler(
                b"220 mail.example.test ESMTP\r\n",
                b"250-auth-plain-starttls.example.test STARTTLS AUTH PLAIN\r\n250-AUTH CRAM-MD5 XOAUTH2 PLAIN-CLIENTTOKEN\r\n250 SIZE 1024\r\n",
            )
        )
        for label, arg_obj, want_verdict, want_outcome, want_vids, want_reason in [
            ("submission", {"require_starttls": True, "policy_id": "p1", "vantage_class": "dmz", "service_role": "submission"}, "vulnerable", "matched", ["SCRIBE-MAIL-CAPABILITIES-SMTP-NO-STARTTLS"], "assessed"),
            ("mx", {"require_starttls": True, "policy_id": "p1", "vantage_class": "dmz", "service_role": "mx"}, "unknown", "not_matched", [], "no_condition_matched"),
            ("relay", {"require_starttls": True, "policy_id": "p1", "vantage_class": "dmz", "service_role": "relay"}, "unknown", "not_matched", [], "no_condition_matched"),
            ("role_omitted", {"require_starttls": True, "policy_id": "p1", "vantage_class": "dmz"}, "unknown", "inconclusive", [], "unknown_service_role"),
            ("role_unknown", {"require_starttls": True, "policy_id": "p1", "vantage_class": "dmz", "service_role": "unknown"}, "unknown", "inconclusive", [], "unknown_service_role"),
            ("missing_scope", {"require_starttls": True, "service_role": "submission"}, "unknown", "inconclusive", [], "missing_policy_scope"),
            ("default_no_policy", {}, "unknown", "not_matched", [], "no_condition_matched"),
        ]:
            smtp_no_tls_clean_auth.reset()
            rc, recs, _ = run_cli(
                cli,
                [
                    "--dialect", "sirius", "--script", str(MODULE_PATH),
                    "--host", "127.0.0.1", "--port", str(smtp_no_tls_clean_auth.port), "--protocol", "tcp",
                    "--args", json.dumps(arg_obj),
                ],
            )
            r = recs[0]
            conns, cmds = smtp_no_tls_clean_auth.stats()
            got_vids = [mapped_vid(f["id"]) for f in r["output"].get("findings", [])]
            assert rc == 0 and conns == 1 and r["verdict"] == want_verdict
            assert r["output"]["data"]["assessment"]["outcome"] == want_outcome
            assert r["output"]["data"]["reason"]["code"] == want_reason
            assert got_vids == want_vids, f"{label}: got {got_vids}, want {want_vids}"
            if got_vids:
                meta = r["output"]["findings"][0]["metadata"]
                assert meta["password_mechanism_count"] == 0 and "password_mechanisms" not in meta
            assert_no_auth_or_mail_commands(cmds)
        checks.append("M03 SMTP line-1 trap, non-password SASL, service_role (submission/mx/relay/unknown), missing policy scope")

        # 4. IMAP plaintext: AUTH=PLAIN + no STARTTLS -> 2 simultaneous findings
        imap_both = add_server(
            imap_handler(
                b"* OK Dovecot ready\r\n",
                b"* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=XOAUTH2\r\nA001 OK Capability completed\r\n",
            )
        )
        rc, recs, _ = run_cli(
            cli,
            [
                "--dialect", "sirius", "--script", str(MODULE_PATH),
                "--host", "127.0.0.1", "--port", str(imap_both.port), "--protocol", "tcp",
                "--args", json.dumps({"require_starttls": True, "policy_id": "imap-tls", "vantage_class": "internal"}),
            ],
        )
        r = recs[0]
        conns, cmds = imap_both.stats()
        assert rc == 0 and r["verdict"] == "vulnerable" and conns == 1
        assert_no_auth_or_mail_commands(cmds)
        vids = [mapped_vid(f["id"]) for f in r["output"]["findings"]]
        assert vids == ["SCRIBE-MAIL-CAPABILITIES-IMAP-CLEAR-AUTH", "SCRIBE-MAIL-CAPABILITIES-IMAP-NO-STARTTLS"]
        assert r["output"]["findings"][0]["metadata"]["prerequisite_met"] is True
        assert r["output"]["findings"][0]["metadata"]["impact_demonstrated"] is False
        assert r["output"]["findings"][1]["metadata"]["policy_match"] is True
        checks.append("M04 IMAP simultaneous CLEAR-AUTH + NO-STARTTLS (2 findings)")

        # 5. IMAP plaintext: STARTTLS present, NO AUTH=PLAIN, NO LOGINDISABLED (LOGIN policy alone must NOT trigger IMAP-CLEAR-AUTH)
        imap_clean = add_server(
            imap_handler(
                b"* OK IMAP ready\r\n",
                b"* CAPABILITY IMAP4rev1 STARTTLS AUTH=SCRAM-SHA-256 AUTH=LOGIN\r\nA001 OK done\r\n",
            )
        )
        rc, recs, _ = run_cli(
            cli,
            [
                "--dialect", "sirius", "--script", str(MODULE_PATH),
                "--host", "127.0.0.1", "--port", str(imap_clean.port), "--protocol", "tcp",
                "--args", json.dumps({"require_starttls": True, "policy_id": "imap-tls", "vantage_class": "internal"}),
            ],
        )
        r = recs[0]
        assert rc == 0 and r["verdict"] == "unknown" and r["output"]["data"]["assessment"]["outcome"] == "not_matched"
        assert r["output"].get("findings", []) == []
        checks.append("M05 IMAP clean negative (STARTTLS present; LOGIN policy alone does not trigger IMAP-CLEAR-AUTH)")

        # 6. POP3 plaintext: USER + SASL PLAIN without STLS -> 2 simultaneous findings
        pop_both = add_server(
            pop3_handler(
                b"+OK POP3 server ready\r\n",
                b"+OK Capability list follows\r\nTOP\r\nUSER\r\nSASL CRAM-MD5 PLAIN\r\n.\r\n",
            )
        )
        rc, recs, _ = run_cli(
            cli,
            [
                "--dialect", "sirius", "--script", str(MODULE_PATH),
                "--host", "127.0.0.1", "--port", str(pop_both.port), "--protocol", "tcp",
                "--args", json.dumps({"require_starttls": True, "policy_id": "pop-tls", "vantage_class": "partner"}),
            ],
        )
        r = recs[0]
        conns, cmds = pop_both.stats()
        assert rc == 0 and r["verdict"] == "vulnerable" and conns == 1
        assert_no_auth_or_mail_commands(cmds)
        vids = [mapped_vid(f["id"]) for f in r["output"]["findings"]]
        assert vids == ["SCRIBE-MAIL-CAPABILITIES-POP-CLEAR-AUTH", "SCRIBE-MAIL-CAPABILITIES-POP-NO-STLS"]
        assert r["output"]["findings"][0]["metadata"]["password_mechanisms"] == ["PLAIN", "USER"]
        assert r["output"]["findings"][0]["metadata"]["prerequisite_met"] is True
        assert r["output"]["findings"][0]["metadata"]["impact_demonstrated"] is False
        assert r["output"]["findings"][1]["metadata"]["policy_match"] is True
        checks.append("M06 POP3 simultaneous CLEAR-AUTH + NO-STLS (2 findings)")

        # 7. POP3 clean negative (STLS present, only SASL CRAM-MD5 EXTERNAL)
        pop_clean = add_server(
            pop3_handler(
                b"+OK POP3 ready\r\n",
                b"+OK\r\nSTLS\r\nSASL CRAM-MD5 EXTERNAL\r\nUIDL\r\n.\r\n",
            )
        )
        rc, recs, _ = run_cli(
            cli,
            [
                "--dialect", "sirius", "--script", str(MODULE_PATH),
                "--host", "127.0.0.1", "--port", str(pop_clean.port), "--protocol", "tcp",
                "--args", json.dumps({"require_starttls": True, "policy_id": "pop-tls", "vantage_class": "partner"}),
            ],
        )
        r = recs[0]
        assert rc == 0 and r["output"]["data"]["assessment"]["outcome"] == "not_matched" and r["output"].get("findings", []) == []
        checks.append("M07 POP3 clean negative (STLS + non-password SASL)")

        # 8. Missing/partial/rejected/non-mail fixtures -> ALL must yield unknown/inconclusive/unavailable with 0 findings
        partial_smtp = add_server(smtp_handler(b"220 m.test\r\n", b"250-m.test\r\n250-AUTH PLAIN\r\n"))
        partial_imap = add_server(imap_handler(b"* OK ready\r\n", b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n"))
        preauth_imap = add_server(imap_handler(b"* PREAUTH already auth\r\n", b"", read_cmd=False))
        err_pop = add_server(pop3_handler(b"+OK old pop3\r\n", b"-ERR CAPA unsupported\r\n"))
        partial_pop = add_server(pop3_handler(b"+OK pop3\r\n", b"+OK\r\nUSER\r\n"))
        ftp_srv = add_server(smtp_handler(b"220 (vsFTPd 3.0.5)\r\n", b"530 Please login with USER and PASS.\r\n"))
        ssh_srv = add_server(lambda c, _: c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n"))
        eof_srv = add_server(lambda c, _: None)
        for label, srv, want_reason in [
            ("partial_smtp", partial_smtp, "capabilities_incomplete"),
            ("partial_imap", partial_imap, "capabilities_incomplete"),
            ("preauth_imap", preauth_imap, "greeting_preauth"),
            ("err_pop", err_pop, "capabilities_rejected"),
            ("partial_pop", partial_pop, "capabilities_incomplete"),
            ("ftp_220", ftp_srv, "capabilities_rejected"),
            ("ssh", ssh_srv, "unrecognized_protocol"),
            ("eof", eof_srv, "greeting_eof"),
        ]:
            rc, recs, _ = run_cli_facts(
                cli,
                [{"host": "127.0.0.1", "port": srv.port, "protocol": "tcp", "state": "open", "service": "smtp", "product": "Postfix", "version": "2.0.0"}],
                ["--args", json.dumps({"require_starttls": True, "policy_id": "p1", "vantage_class": "external", "service_role": "submission"})],
            )
            r = recs[0]
            conns, _ = srv.stats()
            assert rc == 0 and conns == 1 and r["verdict"] == "unknown"
            assert r["output"].get("findings", []) == []
            assert r["output"]["data"]["reason"]["code"] == want_reason, f"{label}: got {r['output']['data']['reason']}"
        checks.append("M08 partial/rejected/PREAUTH/FTP/SSH/EOF all yield unknown with 0 findings (forged Postfix hints ignored)")

        # 9. Forged target.tls=true against plaintext SMTP -> tls_handshake_failed (unavailable/unknown)
        smtp_both.reset()
        rc, recs, _ = run_cli(
            cli,
            [
                "--dialect", "sirius", "--script", str(MODULE_PATH),
                "--host", "127.0.0.1", "--port", str(smtp_both.port), "--protocol", "tcp", "--tls",
            ],
        )
        r = recs[0]
        assert rc == 0 and r["verdict"] == "unknown" and r["output"]["data"]["assessment"]["outcome"] == "unavailable"
        assert r["output"]["data"]["reason"]["code"] == "tls_handshake_failed"
        assert r["output"].get("findings", []) == []
        checks.append("M09 forged target.tls=true on plaintext SMTP yields tls_handshake_failed (0 findings)")

        # 10. Closed port -> transport_error (unavailable/unknown)
        closed_port = reserve_closed_port()
        rc, recs, _ = run_cli(
            cli,
            [
                "--dialect", "sirius", "--script", str(MODULE_PATH),
                "--host", "127.0.0.1", "--port", str(closed_port), "--protocol", "tcp",
            ],
        )
        r = recs[0]
        assert rc == 0 and r["verdict"] == "unknown" and r["output"]["data"]["reason"]["code"] == "transport_error"
        checks.append("M10 closed port yields transport_error (0 findings)")

        # 11. Zero-connection guards: disabled, identity-filtered mismatch, closed state, UDP, forged evidence args
        smtp_both.reset()
        for label, extra, expect_error in [
            ("disabled", ["--args", '{"dispatch_mode":"disabled"}'], False),
            ("id_filter_missing", ["--args", '{"dispatch_mode":"identity-filtered"}'], False),
            ("id_filter_mismatch", ["--service", "http", "--args", '{"dispatch_mode":"identity-filtered"}'], False),
            ("state_closed", ["--state", "closed"], False),
            ("udp", ["--protocol", "udp"], False),
            ("forged_evidence_args", ["--args", '{"protocol":"smtp","password_mechanisms":["PLAIN"],"encrypted":false}'], True),
            ("invalid_policy_id", ["--args", '{"require_starttls":true,"policy_id":"bad:id","vantage_class":"external"}'], True),
            ("invalid_service_role", ["--args", '{"service_role":"admin"}'], True),
        ]:
            smtp_both.reset()
            base_cmd = ["--dialect", "sirius", "--script", str(MODULE_PATH), "--host", "127.0.0.1", "--port", str(smtp_both.port)]
            if "--protocol" not in extra:
                base_cmd.extend(["--protocol", "tcp"])
            rc, recs, _ = run_cli(cli, base_cmd + extra)
            conns, _ = smtp_both.stats()
            assert conns == 0, f"{label} made {conns} connections"
            if expect_error:
                assert rc != 0 and recs[0]["status"] == "error", f"{label}: {rc} {recs}"
            else:
                assert rc == 0 and recs[0]["status"] == "skipped", f"{label}: {rc} {recs}"
        checks.append("M11 zero-connection guards & forged-args rejection (0 connections)")

    finally:
        for s in servers:
            s.close()

    print(f"PASS: {len(checks)}/{len(checks)} mail-capabilities verification groups succeeded")
    for line in checks:
        print(f"  {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
