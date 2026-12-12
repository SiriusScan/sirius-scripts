#!/usr/bin/env python3
"""Loopback verification suite for scribe/xmpp-stream-policy.lua."""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

TESTS_DIR = Path(__file__).resolve().parent
CATALOG_ROOT = TESTS_DIR.parents[2]
MODULE_PATH = CATALOG_ROOT / "scribe" / "xmpp-stream-policy.lua"
MANIFEST_PATH = CATALOG_ROOT / "scribe" / "manifest.json"


class LoopbackResponder:
    """Ephemeral 127.0.0.1 TCP responder with exact connection counting."""

    def __init__(self, handler: Callable[[socket.socket, bytes], None]) -> None:
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.hits = 0
        self.received: list[bytes] = []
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
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            try:
                data = conn.recv(4096)
            except OSError:
                data = b""
            with self._lock:
                self.hits += 1
                self.received.append(data)
            self._handler(conn, data)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def reset(self) -> None:
        with self._lock:
            self.hits = 0
            self.received.clear()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def reserve_closed_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_scribe(scribe_cli: Path, argv: list[str]) -> tuple[int, list[dict[str, Any]], str]:
    proc = subprocess.run(
        [str(scribe_cli), *argv],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return proc.returncode, records, proc.stderr.strip()


def send_and_hold(conn: socket.socket, *chunks: bytes, delay: float = 0.0) -> None:
    for idx, chunk in enumerate(chunks):
        if idx > 0 and delay > 0:
            time.sleep(delay)
        conn.sendall(chunk)
    # Emulate a real persistent XMPP server waiting for client next step.
    try:
        conn.settimeout(0.5)
        while conn.recv(1024):
            pass
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", required=True, type=Path, help="Path to scribe CLI with xmpp.features")
    args = parser.parse_args()
    scribe_cli = args.scribe_cli.resolve()
    if not scribe_cli.is_file():
        parser.error(f"scribe CLI not found at {scribe_cli}")

    passed: list[tuple[str, str]] = []

    def check(cid: str, ok: bool, detail: str) -> None:
        if not ok:
            raise AssertionError(f"[{cid}] FAILED: {detail}")
        passed.append((cid, detail))

    # 1. Manifest registration & SHA-256 + static check
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))["modules"]
    entry = manifest.get("xmpp-stream-policy", {})
    actual_sha = hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest()
    check(
        "M01",
        entry.get("id") == "xmpp-stream-policy"
        and entry.get("path") == "scribe/xmpp-stream-policy.lua"
        and entry.get("sha256") == actual_sha
        and entry.get("capabilities") == ["xmpp.features"]
        and entry.get("enabled_by_default") is False
        and set(entry.get("policy_args", {}).keys()) == {"require_starttls", "policy_id", "vantage_class", "stream_role", "xmpp_domain"},
        "manifest registers xmpp-stream-policy with exact sha256, xmpp.features capability, and policy_args schema",
    )

    rc, recs, _ = run_scribe(scribe_cli, ["--check", "--dialect", "sirius", "--script", str(MODULE_PATH)])
    check("M02", rc == 0 and recs[0]["status"] == "checked", "module passes --check")

    rc, recs, _ = run_scribe(scribe_cli, ["--list-modules", "--dialect", "sirius", "--script", str(MODULE_PATH)])
    check(
        "M03",
        rc == 0 and recs[0]["match"] == {"protocols": ["tcp"]} and recs[0]["warnings"] == [],
        "module passes --list-modules with tcp match and zero warnings",
    )

    # Canary listener that must NEVER be contacted by external references or see-other-host.
    canary = LoopbackResponder(lambda conn, _data: conn.sendall(b"canary"))
    responders: list[LoopbackResponder] = [canary]

    def make_responder(fn: Callable[[socket.socket, bytes], None]) -> LoopbackResponder:
        r = LoopbackResponder(fn)
        responders.append(r)
        return r

    def invoke(port: int, extra: list[str] | None = None, args_obj: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        argv = [
            "--dialect", "sirius",
            "--script", str(MODULE_PATH),
            "--host", "xmpp.example.test",
            "--ip", "127.0.0.1",
            "--port", str(port),
            "--protocol", "tcp",
        ]
        if extra:
            argv.extend(extra)
        if args_obj is not None:
            argv.extend(["--args", json.dumps(args_obj)])
        rc, recs, stderr = run_scribe(scribe_cli, argv)
        assert len(recs) == 1, f"expected 1 record, got {len(recs)} (rc={rc}, stderr={stderr})"
        return rc, recs[0]

    try:
        # 2. Positive PLAIN only (STARTTLS offered, PLAIN advertised on plaintext c2s, no policy)
        r_plain_only = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>",
                b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
                delay=0.015,
            )
        )
        rc, rec = invoke(r_plain_only.port)
        findings = rec["output"].get("findings", [])
        f0 = findings[0] if findings else {}
        meta = f0.get("metadata", {})
        sent = r_plain_only.received[0].decode("utf-8", errors="replace")
        check(
            "P01",
            rc == 0
            and rec["status"] == "completed"
            and rec["verdict"] == "unknown"
            and r_plain_only.hits == 1
            and "xmlns='jabber:client'" in sent
            and "<auth" not in sent
            and "<starttls" not in sent
            and len(findings) == 1
            and f0["id"] == "plain"
            and meta["evidence_class"] == "prerequisite"
            and meta["stream_role"] == "c2s"
            and meta["encrypted"] is False
            and meta["starttls_offered"] is True
            and meta["sasl_mechanisms"] == ["SCRAM-SHA-256", "PLAIN"]
            and meta["sasl_mechanism_count"] == 2
            and meta["prerequisite_met"] is True
            and meta["impact_demonstrated"] is False
            and meta["observation_complete"] is True,
            "plaintext c2s split-packet with STARTTLS + PLAIN emits ONLY plain with exact typed assertions and no credentials sent",
        )

        # 3. Positive NO-TLS only (plaintext c2s omits STARTTLS, offers SCRAM-SHA-256 only, explicit policy)
        r_notls_only = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<s:stream xmlns='jabber:client' xmlns:s='http://etherx.jabber.org/streams' version='1.0'>"
                b"<s:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></s:features>",
            )
        )
        policy = {"require_starttls": True, "policy_id": "corp-xmpp-tls", "vantage_class": "internal"}
        rc, rec = invoke(r_notls_only.port, args_obj=policy)
        findings = rec["output"].get("findings", [])
        f0 = findings[0] if findings else {}
        meta = f0.get("metadata", {})
        check(
            "P02",
            rc == 0
            and rec["status"] == "completed"
            and rec["verdict"] == "vulnerable"
            and len(findings) == 1
            and f0["id"] == "no-tls"
            and meta["evidence_class"] == "policy"
            and meta["stream_role"] == "c2s"
            and meta["encrypted"] is False
            and meta["starttls_offered"] is False
            and meta["sasl_mechanisms"] == ["SCRAM-SHA-256"]
            and meta["policy_id"] == "corp-xmpp-tls"
            and meta["vantage_class"] == "internal"
            and meta["policy_match"] is True
            and meta["observation_complete"] is True,
            "plaintext c2s with alternate prefix omitting STARTTLS under policy emits ONLY no-tls with typed fields",
        )

        # 4. Positive NO-TLS with empty <stream:features/> (no mechanisms -> omit sasl_mechanisms, count=0)
        r_empty_feat = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features/>",
            )
        )
        rc, rec = invoke(r_empty_feat.port, args_obj=policy)
        findings = rec["output"].get("findings", [])
        meta = findings[0]["metadata"] if findings else {}
        check(
            "P03",
            rc == 0
            and len(findings) == 1
            and findings[0]["id"] == "no-tls"
            and "sasl_mechanisms" not in meta
            and meta["sasl_mechanism_count"] == 0,
            "self-closing <stream:features/> emits no-tls without empty-object sasl_mechanisms and sets count=0",
        )

        # 5. Positive BOTH NO-TLS and PLAIN simultaneously
        r_both = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
                b"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            )
        )
        rc, rec = invoke(r_both.port, args_obj=policy)
        findings = rec["output"].get("findings", [])
        ids = [f["id"] for f in findings]
        check("P04", rc == 0 and ids == ["no-tls", "plain"], f"both conditions emit together (ids={ids})")

        # 6. Positive s2s stream role
        r_s2s = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
                b"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>EXTERNAL</mechanism></mechanisms></stream:features>",
            )
        )
        rc, rec = invoke(r_s2s.port, args_obj={**policy, "stream_role": "s2s", "xmpp_domain": "s2s.example.test"})
        findings = rec["output"].get("findings", [])
        sent_s2s = r_s2s.received[0].decode("utf-8", errors="replace")
        check(
            "P05",
            rc == 0
            and "xmlns='jabber:server'" in sent_s2s
            and "to='s2s.example.test'" in sent_s2s
            and len(findings) == 1
            and findings[0]["id"] == "no-tls"
            and findings[0]["metadata"]["stream_role"] == "s2s",
            "s2s stream_role sends jabber:server + xmpp_domain and reports stream_role='s2s'",
        )

        # 7. Negative: missing policy / incomplete policy scope yields unknown for no-tls (0 findings)
        rc, rec = invoke(r_notls_only.port)
        obs = rec["output"]["data"]["assessment"]["observations"]
        check(
            "N01",
            rc == 0
            and not rec["output"].get("findings")
            and obs["conditions"]["no_tls"] == "unknown"
            and rec["output"]["data"]["reason"]["code"] == "policy_not_configured",
            "omitting policy leaves no-tls unknown with 0 findings",
        )
        rc, rec = invoke(r_notls_only.port, args_obj={"require_starttls": True, "policy_id": "corp-xmpp-tls"})
        obs = rec["output"]["data"]["assessment"]["observations"]
        check(
            "N02",
            rc == 0
            and not rec["output"].get("findings")
            and obs["conditions"]["no_tls"] == "unknown"
            and rec["output"]["data"]["reason"]["code"] == "missing_policy_scope",
            "require_starttls without vantage_class leaves no-tls unknown with 0 findings",
        )

        # 8. Negative: clean plaintext (STARTTLS required + SCRAM-SHA-256 only, even with policy)
        r_clean = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
                b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>"
                b"<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>",
            )
        )
        rc, rec = invoke(r_clean.port, args_obj=policy)
        obs = rec["output"]["data"]["assessment"]["observations"]
        check(
            "N03",
            rc == 0
            and rec["status"] == "completed"
            and rec["verdict"] == "unknown"
            and not rec["output"].get("findings")
            and rec["output"]["data"]["assessment"]["outcome"] == "not_matched"
            and obs["conditions"] == {"no_tls": "not_matched", "plain": "not_matched"},
            "clean STARTTLS + SCRAM-SHA-256 server yields not_matched and 0 findings",
        )

        # 9. Negative: commented-out & wrong-namespace traps
        r_comments = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
                b"<stream:features>"
                b"<!-- <starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/> -->"
                b"<!-- <mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms> -->"
                b"<mechanisms xmlns='http://example.invalid/fake'><mechanism>PLAIN</mechanism></mechanisms>"
                b"<starttls xmlns='http://example.invalid/fake'/>"
                b"</stream:features>",
            )
        )
        rc, rec = invoke(r_comments.port, args_obj=policy)
        findings = rec["output"].get("findings", [])
        check(
            "N04",
            rc == 0 and [f["id"] for f in findings] == ["no-tls"],
            "commented/wrong-ns PLAIN ignored and commented/wrong-ns starttls not treated as offered",
        )

        # 10. Truncated stream mid-features -> unknown, 0 findings
        r_trunc = make_responder(
            lambda conn, _: conn.sendall(
                b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
                b"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism>"
            )
        )
        rc, rec = invoke(r_trunc.port, args_obj=policy)
        check(
            "E01",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "truncated_xml",
            "truncated XML stream mid-features yields truncated_xml and 0 findings",
        )

        # 11. Oversized stream (>64 KiB read cap) -> unknown, 0 findings
        r_big = make_responder(
            lambda conn, _: conn.sendall(
                b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
                b"<stream:features><pad>" + (b"A" * 70000) + b"</pad></stream:features>"
            )
        )
        rc, rec = invoke(r_big.port, args_obj=policy)
        check(
            "E02",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "response_exceeds_limit",
            "oversized stream (>64 KiB) capped cleanly with 0 findings",
        )

        # 12. DOCTYPE / XXE external entity reference -> rejected, canary 0 hits
        canary.reset()
        xxe_payload = (
            f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1:{canary.port}/xxe">]>'
            f"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
            f"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>&xxe;</mechanism></mechanisms></stream:features>"
        ).encode("utf-8")
        r_xxe = make_responder(lambda conn, _: conn.sendall(xxe_payload))
        rc, rec = invoke(r_xxe.port, args_obj=policy)
        check(
            "E03",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "xml_directive_forbidden"
            and canary.hits == 0,
            "DOCTYPE/XXE directive rejected cleanly with 0 canary hits and 0 findings",
        )

        # 13. Stream error see-other-host -> inconclusive, canary 0 hits
        canary.reset()
        err_payload = (
            f"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
            f"<stream:error><see-other-host xmlns='urn:ietf:params:xml:ns:xmpp-streams'>127.0.0.1:{canary.port}</see-other-host></stream:error></stream:stream>"
        ).encode("utf-8")
        r_err = make_responder(lambda conn, _: conn.sendall(err_payload))
        rc, rec = invoke(r_err.port, args_obj=policy)
        check(
            "E04",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "xmpp_stream_error"
            and rec["output"]["data"]["assessment"]["observations"]["stream_error"] == "see-other-host"
            and canary.hits == 0,
            "see-other-host stream error never followed (0 canary hits) and emits 0 findings",
        )

        # 14. Contradictory features (<required/> + <optional/>) -> unknown, 0 findings
        r_contra = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
                b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/><optional/></starttls>"
                b"<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            )
        )
        rc, rec = invoke(r_contra.port, args_obj=policy)
        check(
            "C01",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "contradictory_features",
            "contradictory starttls (<required/> and <optional/>) yields contradictory_features and 0 findings",
        )

        # 15. Contradictory live stream role (requested c2s, server returned jabber:server) -> unknown, 0 findings
        rc, rec = invoke(r_s2s.port, args_obj={**policy, "stream_role": "c2s"})
        check(
            "C02",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "stream_role_mismatch",
            "live stream role mismatch yields stream_role_mismatch and 0 findings",
        )

        # 16. Missing stream content namespace -> stream_role_unconfirmed, 0 findings
        r_no_ns = make_responder(
            lambda conn, _: send_and_hold(
                conn,
                b"<stream xmlns='http://etherx.jabber.org/streams' version='1.0'><features/></stream>",
            )
        )
        rc, rec = invoke(r_no_ns.port, args_obj=policy)
        check(
            "C03",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "stream_role_unconfirmed",
            "missing jabber:client/jabber:server namespace yields stream_role_unconfirmed and 0 findings",
        )

        # 17. Contradictory target hints (service=xmpp-client on port=5269, no args.stream_role) -> 0 requests, 0 findings
        rc, rec = invoke(5269, extra=["--service", "xmpp-client"], args_obj=policy)
        check(
            "C04",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "contradictory_stream_role_hints"
            and rec["output"]["data"]["io"]["requests_attempted"] == 0,
            "contradictory target service/port stream role hints yield unknown with 0 network requests",
        )

        # 18. Non-XMPP HTTP responder -> not_xmpp_stream, 0 findings
        r_http = make_responder(lambda conn, _: conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
        rc, rec = invoke(r_http.port, args_obj=policy)
        check(
            "C05",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "not_xmpp_stream",
            "non-XMPP HTTP responder yields not_xmpp_stream and 0 findings",
        )

        # 19. Forged caller-supplied feature data rejected before dialing (0 hits)
        r_clean.reset()
        rc, rec = invoke(r_clean.port, args_obj={"starttls_offered": False, "sasl_mechanisms": ["PLAIN"]})
        check(
            "G01",
            rc != 0 and rec["status"] == "error" and "unsupported argument" in rec.get("error", "") and r_clean.hits == 0,
            "caller-supplied feature args rejected before dialing (0 hits)",
        )

        # 20. Forged target hints against closed port -> transport_error, 0 findings
        closed_port = reserve_closed_port()
        rc, rec = invoke(closed_port, extra=["--service", "xmpp-client", "--product", "ejabberd"], args_obj=policy)
        check(
            "G02",
            rc == 0
            and not rec["output"].get("findings")
            and rec["output"]["data"]["reason"]["code"] == "transport_error"
            and rec["output"]["data"]["assessment"]["outcome"] == "unavailable",
            "closed port with forged XMPP hints yields unavailable/transport_error and 0 findings",
        )

        # 21. Dispatch guards (disabled, identity-filtered mismatch, closed state, udp) -> 0 hits
        r_both.reset()
        rc, rec = invoke(r_both.port, args_obj={"dispatch_mode": "disabled"})
        check("G03", rc == 0 and rec["status"] == "skipped" and r_both.hits == 0, "disabled mode skips with 0 hits")

        rc, rec = invoke(r_both.port, extra=["--service", "http"], args_obj={"dispatch_mode": "identity-filtered"})
        check("G04", rc == 0 and rec["status"] == "skipped" and r_both.hits == 0, "identity-filtered http skips with 0 hits")

        rc, rec = invoke(r_both.port, extra=["--state", "closed"])
        check("G05", rc == 0 and rec["status"] == "skipped" and r_both.hits == 0, "closed state skips with 0 hits")

        rc, recs, _ = run_scribe(
            scribe_cli,
            ["--dialect", "sirius", "--script", str(MODULE_PATH), "--host", "127.0.0.1", "--port", str(r_both.port), "--protocol", "udp"],
        )
        check("G06", rc == 0 and recs[0]["status"] == "skipped" and r_both.hits == 0, "udp target skips with 0 hits")

    finally:
        for r in responders:
            r.close()

    print(f"PASS: {len(passed)}/{len(passed)} xmpp-stream-policy loopback checks succeeded")
    for cid, detail in passed:
        print(f"  [{cid}] {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
