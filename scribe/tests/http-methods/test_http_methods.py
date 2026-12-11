#!/usr/bin/env python3
"""Loopback-only synthetic fixture test suite for scribe/http-methods.lua.

Runs strictly against 127.0.0.1 ephemeral ports with zero external targets.
Supports SCRIBE_CLI env override (defaults to ../scribe-cli).
"""

from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True

TEST_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[2]
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-methods.lua"
SPEC_PATH = TEST_DIR / "http-methods.spec.lua"
FIXTURES_PATH = TEST_DIR / "fixtures.json"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


def reserve_closed_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class SyntheticHTTPServer:
    """Minimal raw-socket loopback HTTP/1.1 fixture server with exact wire counting."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[dict] = []
        self._active_fixture: dict | None = None
        self._raw_payload: bytes | None = None
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(64)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def set_fixture(self, fixture: dict | None, *, raw_payload: bytes | None = None) -> None:
        with self.lock:
            self._active_fixture = fixture
            self._raw_payload = raw_payload
            self.connections = 0
            self.requests.clear()

    def reset_counts(self) -> None:
        with self.lock:
            self.connections = 0
            self.requests.clear()

    def snapshot(self) -> tuple[int, list[dict]]:
        with self.lock:
            return self.connections, list(self.requests)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.connections += 1
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    return
                if not chunk:
                    return
                data += chunk
            head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
            lines = head.split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ")
            method = parts[0] if len(parts) > 0 else ""
            raw_target = parts[1] if len(parts) > 1 else ""
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append({"method": method, "path": raw_target, "headers": headers})
                fixture = self._active_fixture
                raw_payload = self._raw_payload

            if raw_payload is not None:
                conn.sendall(raw_payload)
                return

            if fixture is None:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return

            body_bytes = fixture.get("body", "").encode("utf-8")
            header_lines = [f"HTTP/1.1 {fixture['status']} {fixture['reason']}"]
            for name, value in fixture.get("headers", []):
                header_lines.append(f"{name}: {value}")
            header_lines.append(f"Content-Length: {len(body_bytes)}")
            header_lines.append("Connection: close")
            payload = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1")
            if method != "HEAD":
                payload += body_bytes
            conn.sendall(payload)


class HttpMethodsScribeTest(unittest.TestCase):
    server: SyntheticHTTPServer
    secondary_server: SyntheticHTTPServer
    fixtures: dict[str, dict]

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
            cls.fixtures = json.load(fh)["fixtures"]
        cls.secondary_server = SyntheticHTTPServer()
        cls.secondary_server.start()
        cls.server = SyntheticHTTPServer()
        cls.server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls.secondary_server.stop()

    def setUp(self) -> None:
        self.server.set_fixture(self.fixtures["normal_basic_head"])
        self.secondary_server.reset_counts()

    def run_scribe(self, extra_args: list[str], expect_rc: int = 0) -> tuple[str, str, list[dict]]:
        cmd = [
            str(SCRIBE_CLI),
            "--dialect",
            "sirius",
            "--script",
            str(SCRIPT_PATH),
            *extra_args,
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            expect_rc,
            f"unexpected rc={proc.returncode} for {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}",
        )
        records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        return proc.stdout, proc.stderr, records

    def run_against_target(
        self,
        *,
        script_args: dict | None = None,
        service: str | None = "http",
        product: str | None = None,
        state: str = "open",
        protocol: str = "tcp",
        port: int | None = None,
        extra_cli: list[str] | None = None,
        expect_rc: int = 0,
    ) -> tuple[dict, str, str, int, list[dict]]:
        cli = [
            "--host",
            "127.0.0.1",
            "--port",
            str(self.server.port if port is None else port),
            "--protocol",
            protocol,
        ]
        if service is not None:
            cli.extend(["--service", service])
        if product is not None:
            cli.extend(["--product", product])
        if state:
            cli.extend(["--state", state])
        if script_args is not None:
            cli.extend(["--args", json.dumps(script_args)])
        if extra_cli:
            cli.extend(extra_cli)
        stdout, stderr, records = self.run_scribe(cli, expect_rc=expect_rc)
        self.assertEqual(len(records), 1, f"expected 1 record, got {len(records)}: {stdout}")
        conns, reqs = self.server.snapshot()
        return records[0], stdout, stderr, conns, reqs

    def assert_single_passive_request(
        self, conns: int, reqs: list[dict], expected_method: str = "HEAD"
    ) -> None:
        self.assertEqual(conns, 1, f"expected 1 TCP connection, got {conns}")
        self.assertEqual(len(reqs), 1, f"expected strictly 1 HTTP request, got {len(reqs)}")
        req = reqs[0]
        self.assertEqual(req["method"], expected_method)
        self.assertEqual(req["path"], "/", f"request path must stay fixed at '/', got {req['path']!r}")
        for forbidden in (
            "authorization",
            "proxy-authorization",
            "cookie",
            "origin",
            "x-api-key",
            "x-auth-token",
            "x-test",
        ):
            self.assertNotIn(forbidden, req["headers"], f"forbidden outbound header sent: {forbidden}")

    def assert_inventory_and_no_leaks(
        self, record: dict, combined_output: str, forbidden: list[str]
    ) -> None:
        self.assertEqual(record.get("verdict"), "unknown")
        output = record.get("output") or {}
        self.assertEqual(output.get("findings") or [], [])
        if record.get("status") == "completed":
            data = output["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "http-methods")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertLessEqual(data["io"]["requests_attempted"], 1)
            obs = data["assessment"]["observations"]
            self.assertEqual(obs["request_path"], "/")
            self.assertFalse(obs["credentials_sent"])
            self.assertFalse(obs["options_sent"])
            for key in ("headers", "raw_headers", "response_headers", "cookie", "cookies", "authorization", "body"):
                self.assertNotIn(key, obs)
        for secret in forbidden:
            self.assertNotIn(secret, combined_output, f"sensitive/raw value leaked: {secret!r}")

    def obs(self, record: dict) -> dict:
        return record["output"]["data"]["assessment"]["observations"]

    def test_01_reproducible_compose_check_and_list_modules(self) -> None:
        composed = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(composed, actual, "scribe/http-methods.lua drifted from compose.py output")

        stdout_c, _, recs_c = self.run_scribe(["--check"])
        self.assertEqual(len(recs_c), 1, stdout_c)
        self.assertEqual(recs_c[0].get("status"), "checked")

        stdout_l, _, recs_l = self.run_scribe(["--list-modules"])
        self.assertEqual(len(recs_l), 1, stdout_l)
        self.assertEqual(recs_l[0].get("dialect"), "sirius")
        self.assertEqual(recs_l[0].get("match"), {"protocols": ["tcp"]})
        self.assertEqual(recs_l[0].get("warnings"), [])

    def test_02_normal_head_get_case_sensitivity_405_and_empty(self) -> None:
        # Default HEAD / with standard methods and distracting headers/cookies/Public
        self.server.set_fixture(self.fixtures["normal_basic_head"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "PUBLIC_SECRET_TOKEN",
                "NORMAL_HEAD_COOKIE_SECRET",
                "NORMAL_AUTH_SECRET",
                "SERVER_BANNER_SECRET",
                "RAW_HEADER_SECRET_01",
                "BODY_SECRET_SHOULD_NEVER_APPEAR",
                "Set-Cookie",
                "WWW-Authenticate",
                "PUT",
                "DELETE",
            ],
        )
        data = rec["output"]["data"]
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "allow_metadata_observed")
        o = self.obs(rec)
        self.assertEqual(o["method"], "HEAD")
        self.assertEqual(o["http_status"], 200)
        self.assertTrue(o["allow_present"])
        self.assertFalse(o["allow_truncated"])
        self.assertEqual(o["advertised_policy"], "observed")
        self.assertEqual(o["standard_methods"], ["GET", "HEAD", "OPTIONS", "POST"])
        self.assertEqual(o["categories"], ["safe_read", "write"])
        self.assertEqual(o["category_counts"], {"safe_read": 3, "write": 1})
        self.assertEqual(o["counts"]["standard_methods"], 4)
        self.assertEqual(o["counts"]["suppressed_tokens"], 0)

        # Explicit GET / with all 5 standard categories — still verdict unknown, 0 findings
        self.server.set_fixture(self.fixtures["normal_all_categories_get"])
        rec, out, err, conns, reqs = self.run_against_target(script_args={"method": "GET"})
        self.assert_single_passive_request(conns, reqs, "GET")
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            ["GET_COOKIE_SECRET_99", "Z2V0OnNlY3JldA==", "GET_BODY_SECRET_TOKEN_XYZ"],
        )
        o = self.obs(rec)
        self.assertEqual(o["method"], "GET")
        self.assertEqual(o["advertised_policy"], "observed")
        self.assertEqual(o["categories"], ["safe_read", "write", "diagnostic", "tunnel", "webdav"])
        self.assertEqual(
            o["category_counts"],
            {"safe_read": 3, "write": 4, "diagnostic": 1, "tunnel": 1, "webdav": 2},
        )
        self.assertEqual(o["counts"]["standard_methods"], 11)

        # Case sensitivity and nonstandard/secret suppression
        self.server.set_fixture(self.fixtures["normal_case_and_nonstandard"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            ["X-CUSTOM-SECRET-999", "BEARER_INTERNAL_TOKEN", "CASE_COOKIE_SECRET", "Post"],
        )
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        self.assertEqual(o["standard_methods"], ["DELETE", "GET", "HEAD"])
        self.assertNotIn("POST", o["standard_methods"])
        self.assertEqual(o["counts"]["standard_methods"], 3)
        self.assertEqual(o["counts"]["case_mismatch_tokens"], 2)
        self.assertEqual(o["counts"]["nonstandard_tokens"], 2)
        self.assertEqual(o["counts"]["suppressed_tokens"], 4)
        self.assertIn("allow_case_mismatch_tokens", o["diagnostics"])
        self.assertIn("allow_nonstandard_tokens", o["diagnostics"])

        # 405 Method Not Allowed with Allow: strictly 1 HEAD request (no fallback retry)
        self.server.set_fixture(self.fixtures["normal_405_with_allow"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_405_COOKIE", "405_BODY_SECRET"])
        o = self.obs(rec)
        self.assertEqual(o["http_status"], 405)
        self.assertTrue(o["method_not_allowed"])
        self.assertEqual(o["advertised_policy"], "observed")
        self.assertEqual(o["standard_methods"], ["GET", "POST"])

        # Empty Allow header
        self.server.set_fixture(self.fixtures["normal_empty_allow"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_EMPTY_COOKIE"])
        o = self.obs(rec)
        self.assertTrue(o["allow_present"])
        self.assertEqual(o["advertised_policy"], "empty")
        self.assertEqual(o["counts"]["total_tokens"], 0)
        self.assertNotIn("standard_methods", o)

        # Only case-variant and nonstandard tokens
        self.server.set_fixture(self.fixtures["normal_nonstandard_only"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_CUSTOM_VERB", "SECRET_NS_COOKIE"])
        o = self.obs(rec)
        self.assertEqual(o["advertised_policy"], "nonstandard_only")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(o["counts"]["standard_methods"], 0)
        self.assertEqual(o["counts"]["case_mismatch_tokens"], 2)
        self.assertEqual(o["counts"]["nonstandard_tokens"], 1)
        self.assertEqual(o["counts"]["suppressed_tokens"], 3)

    def test_03_missing_allow_reports_unknown_advertised_policy(self) -> None:
        self.server.set_fixture(self.fixtures["missing_allow"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "PUBLIC_ONLY_SECRET",
                "MISSING_ALLOW_COOKIE_SECRET",
                "MISSING_SERVER_SECRET",
                "MISSING_BODY_SECRET",
                "PUT",
                "DELETE",
            ],
        )
        data = rec["output"]["data"]
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["assessment"]["confidence"], "none")
        self.assertEqual(data["reason"]["code"], "allow_header_absent")
        o = self.obs(rec)
        self.assertFalse(o["allow_present"])
        self.assertEqual(o["advertised_policy"], "unknown")
        self.assertEqual(o["counts"]["allow_lines"], 0)
        self.assertNotIn("standard_methods", o)

    def test_04_malformed_allow_and_non_http_response(self) -> None:
        # Malformed syntax + embedded secret strings
        self.server.set_fixture(self.fixtures["malformed_syntax_secrets"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            ["SECRET_JWT_TOKEN_123", "SUPER_SECRET_PW", "/admin", "MALFORMED_COOKIE_SECRET"],
        )
        o = self.obs(rec)
        self.assertEqual(o["advertised_policy"], "malformed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "allow_header_malformed")
        self.assertEqual(o["counts"]["malformed_tokens"], 3)
        self.assertEqual(o["counts"]["suppressed_tokens"], 3)
        self.assertEqual(o["counts"]["standard_methods"], 0)

        # Mixed valid and malformed tokens
        self.server.set_fixture(self.fixtures["malformed_mixed_valid_invalid"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_MIXED_TOKEN"])
        o = self.obs(rec)
        self.assertEqual(o["advertised_policy"], "malformed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(o["standard_methods"], ["GET", "HEAD"])
        self.assertEqual(o["counts"]["malformed_tokens"], 1)

        # Raw non-UTF-8 bytes in Allow header (rejected cleanly at Scribe capability boundary)
        raw_bad_utf8 = (
            b"HTTP/1.1 200 OK\r\n"
            b"Allow: GET, \xff\xfeRAW_NONUTF8_SECRET\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        self.server.set_fixture(None, raw_payload=raw_bad_utf8)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["RAW_NONUTF8_SECRET"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(rec["output"]["data"]["io"]["requests_failed"], 1)
        self.assertEqual(self.obs(rec)["advertised_policy"], "unavailable")

        # Valid UTF-8 non-ASCII token in Allow (not a valid RFC 9110 tchar token)
        raw_utf8_nonascii = (
            "HTTP/1.1 200 OK\r\n"
            "Allow: GET, caf\u00e9_UTF8_SECRET\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("utf-8")
        self.server.set_fixture(None, raw_payload=raw_utf8_nonascii)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["UTF8_SECRET", "caf"])
        o = self.obs(rec)
        self.assertEqual(o["advertised_policy"], "malformed")
        self.assertEqual(o["standard_methods"], ["GET"])
        self.assertEqual(o["counts"]["malformed_tokens"], 1)

        # Non-HTTP banner (must not echo raw banner bytes in error detail)
        self.server.set_fixture(None, raw_payload=b"SSH-2.0-OpenSSH_9.6_BANNER_SECRET\r\n")
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(conns, 1)
        self.assert_inventory_and_no_leaks(rec, out + err, ["BANNER_SECRET", "OpenSSH_9.6"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(rec)["advertised_policy"], "unavailable")

    def test_05_duplicate_repeated_lines_and_truncated_headers(self) -> None:
        # Repeated Allow header lines + duplicate tokens + empty item
        self.server.set_fixture(self.fixtures["duplicate_repeated_lines"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["DUP_COOKIE_SECRET"])
        o = self.obs(rec)
        self.assertEqual(o["advertised_policy"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        self.assertEqual(o["standard_methods"], ["GET", "HEAD", "OPTIONS", "POST", "PUT"])
        self.assertEqual(o["categories"], ["safe_read", "write"])
        self.assertEqual(o["category_counts"], {"safe_read": 3, "write": 2})
        self.assertEqual(o["counts"]["allow_lines"], 3)
        self.assertEqual(o["counts"]["empty_items"], 1)
        self.assertEqual(o["counts"]["total_tokens"], 8)
        self.assertEqual(o["counts"]["standard_methods"], 5)
        self.assertEqual(o["counts"]["duplicate_standard_tokens"], 3)
        self.assertIn("allow_repeated_lines", o["diagnostics"])
        self.assertIn("allow_duplicate_tokens", o["diagnostics"])

        # Truncated single Allow line (> 512 bytes)
        long_allow = "GET, HEAD, " + ("POST, " * 90) + "SECRET_OVER_512_TAIL"
        self.assertGreater(len(long_allow), 512)
        self.server.set_fixture(
            {"status": 200, "reason": "OK", "headers": [["Allow", long_allow]], "body": ""}
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_OVER_512_TAIL"])
        o = self.obs(rec)
        self.assertTrue(o["allow_truncated"])
        self.assertEqual(o["advertised_policy"], "truncated")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "allow_header_truncated")
        self.assertEqual(o["counts"]["truncated_fragments"], 1)
        self.assertIn("allow_header_truncated", o["diagnostics"])

        # Truncated repeated Allow lines (> 16 lines)
        many_headers = [["Allow", "GET"] for _ in range(16)] + [
            ["Allow", "SECRET_LINE_17"],
            ["Allow", "SECRET_LINE_18"],
        ]
        self.server.set_fixture({"status": 200, "reason": "OK", "headers": many_headers, "body": ""})
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_LINE_17", "SECRET_LINE_18"])
        o = self.obs(rec)
        self.assertTrue(o["allow_truncated"])
        self.assertEqual(o["advertised_policy"], "truncated")
        self.assertEqual(o["counts"]["allow_lines"], 16)
        self.assertIn("allow_header_truncated", o["diagnostics"])
        self.assertIn("allow_repeated_lines", o["diagnostics"])

    def test_06_denied_and_redirect_not_followed(self) -> None:
        # 401 Unauthorized without Allow
        self.server.set_fixture(self.fixtures["denied_401_no_allow"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            ["SECRET_401_REALM", "SECRET_401_ERR", "SECRET_401_COOKIE", "DENIED_401_BODY_SECRET"],
        )
        o = self.obs(rec)
        self.assertTrue(o["auth_challenge"])
        self.assertFalse(o["allow_present"])
        self.assertEqual(o["advertised_policy"], "unknown")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "auth_challenge_allow_absent")

        # 403 Forbidden without Allow
        self.server.set_fixture(self.fixtures["denied_403_no_allow"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_403_COOKIE", "DENIED_403_BODY_SECRET"])
        o = self.obs(rec)
        self.assertTrue(o["access_denied"])
        self.assertFalse(o["allow_present"])
        self.assertEqual(o["advertised_policy"], "unknown")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "access_denied_allow_absent")

        # 407 Proxy Authentication Required WITH Allow
        self.server.set_fixture(self.fixtures["denied_407_with_allow"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["SECRET_407_PROXY", "SECRET_407_COOKIE", "DENIED_407_BODY_SECRET"]
        )
        o = self.obs(rec)
        self.assertTrue(o["auth_challenge"])
        self.assertTrue(o["allow_present"])
        self.assertEqual(o["advertised_policy"], "observed")
        self.assertEqual(o["standard_methods"], ["CONNECT", "GET"])
        self.assertEqual(o["categories"], ["safe_read", "tunnel"])

        # 302 Redirect to secondary loopback server WITHOUT Allow (zero hits on secondary)
        self.secondary_server.reset_counts()
        self.server.set_fixture(
            {
                "status": 302,
                "reason": "Found",
                "headers": [
                    ["Location", f"http://127.0.0.1:{self.secondary_server.port}/login?next=SECRET_REDIR_302"],
                    ["Set-Cookie", "redir=SECRET_REDIR_COOKIE"],
                ],
                "body": "",
            }
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        sec_conns, sec_reqs = self.secondary_server.snapshot()
        self.assertEqual(sec_conns, 0, "redirects must never be followed")
        self.assertEqual(sec_reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_REDIR_302", "SECRET_REDIR_COOKIE"])
        o = self.obs(rec)
        self.assertTrue(o["redirect_not_followed"])
        self.assertFalse(o["allow_present"])
        self.assertEqual(o["advertised_policy"], "unknown")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "redirect_not_followed_allow_absent")

        # 301 Redirect WITH Allow (still zero hits on secondary)
        self.secondary_server.reset_counts()
        self.server.set_fixture(
            {
                "status": 301,
                "reason": "Moved Permanently",
                "headers": [
                    ["Location", f"http://127.0.0.1:{self.secondary_server.port}/v2?k=SECRET_REDIR_301"],
                    ["Allow", "GET, HEAD"],
                ],
                "body": "",
            }
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_passive_request(conns, reqs, "HEAD")
        sec_conns, _ = self.secondary_server.snapshot()
        self.assertEqual(sec_conns, 0, "redirects must never be followed")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_REDIR_301"])
        o = self.obs(rec)
        self.assertTrue(o["redirect_not_followed"])
        self.assertTrue(o["allow_present"])
        self.assertEqual(o["advertised_policy"], "observed")
        self.assertEqual(o["standard_methods"], ["GET", "HEAD"])

    def test_07_permissive_unknown_conflicting_off_port_and_confidence_facts(self) -> None:
        # Missing service, unknown service, conflicting service/product on nonstandard port,
        # plus --strict-identification flag (inventory verdict stays unknown).
        cases = [
            ("missing_service", "", None, []),
            ("unknown_service", "unknown", None, []),
            ("conflicting_ssh", "ssh", "openssh", []),
            ("strict_id_flag", "ssh", "openssh", ["--strict-identification"]),
        ]
        for label, svc, prod, extra in cases:
            with self.subTest(label=label):
                self.server.set_fixture(self.fixtures["normal_basic_head"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, product=prod, extra_cli=extra
                )
                self.assertEqual(rec["status"], "completed")
                self.assert_single_passive_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, ["PUBLIC_SECRET_TOKEN"])
                self.assertEqual(self.obs(rec)["advertised_policy"], "observed")

        # --facts batch exercising confidence field + closed TCP port
        closed_port = reserve_closed_tcp_port()
        self.server.set_fixture(self.fixtures["normal_basic_head"])
        facts = [
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "http",
                "product": "nginx",
                "confidence": 0.95,
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "",
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "ssh",
                "product": "openssh",
                "confidence": 0.99,
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": closed_port,
                "protocol": "tcp",
                "service": "http",
                "state": "open",
            },
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            facts_file = pathlib.Path(tmpdir) / "facts.json"
            facts_file.write_text(json.dumps(facts), encoding="utf-8")
            out, err, records = self.run_scribe(
                [
                    "--facts",
                    str(facts_file),
                    "--args",
                    json.dumps({"skip_conflicting_product_at": 0.9}),
                ]
            )
        self.assertEqual(len(records), 4)
        conns, reqs = self.server.snapshot()
        self.assertEqual(conns, 3)
        self.assertEqual(len(reqs), 3)
        for req in reqs:
            self.assertEqual(req["method"], "HEAD")
            self.assertEqual(req["path"], "/")
        by_key = {(r["target"]["port"], r["target"].get("service", "")): r for r in records}
        for svc in ("http", "", "ssh"):
            r = by_key[(self.server.port, svc)]
            self.assertEqual(r["status"], "completed")
            self.assert_inventory_and_no_leaks(r, out + err, ["NORMAL_HEAD_COOKIE_SECRET"])
            self.assertEqual(self.obs(r)["advertised_policy"], "observed")
        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(refused["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(refused)["advertised_policy"], "unavailable")
        self.assertEqual(refused["output"]["data"]["io"]["requests_attempted"], 1)

    def test_08_disabled_identity_filtered_and_invalid_args_zero_wire(self) -> None:
        # 1. dispatch_mode = "disabled" -> zero wire
        self.server.set_fixture(self.fixtures["normal_basic_head"])
        rec, out, err, conns, reqs = self.run_against_target(script_args={"dispatch_mode": "disabled"})
        self.assertEqual(rec["status"], "skipped")
        self.assertEqual(conns, 0)
        self.assertEqual(reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, [])

        # 2. dispatch_mode = "identity-filtered" with missing or conflicting service -> zero wire
        for label, svc in (("missing", ""), ("unknown", "unknown"), ("mismatch", "ssh")):
            with self.subTest(strict_skip=label):
                self.server.set_fixture(self.fixtures["normal_basic_head"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, script_args={"dispatch_mode": "identity-filtered"}
                )
                self.assertEqual(rec["status"], "skipped")
                self.assertEqual(conns, 0, f"strict skip ({label}) must send 0 connections")
                self.assertEqual(reqs, [])

        # 3. dispatch_mode = "identity-filtered" with matching service -> runs 1 HEAD /
        self.server.set_fixture(self.fixtures["normal_basic_head"])
        rec, out, err, conns, reqs = self.run_against_target(
            service="http", script_args={"dispatch_mode": "identity-filtered"}
        )
        self.assertEqual(rec["status"], "completed")
        self.assert_single_passive_request(conns, reqs, "HEAD")
        self.assertEqual(rec["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")

        # 4. Non-runnable states, UDP, port 0 -> zero wire
        for label, kwargs in (
            ("closed_state", {"state": "closed"}),
            ("filtered_state", {"state": "filtered"}),
            ("udp_transport", {"protocol": "udp"}),
            ("port_zero", {"port": 0}),
        ):
            with self.subTest(guard_skip=label):
                self.server.set_fixture(self.fixtures["normal_basic_head"])
                rec, out, err, conns, reqs = self.run_against_target(**kwargs)
                self.assertIn(rec["status"], ("skipped", "excluded"))
                self.assertEqual(conns, 0, f"{label} must send 0 connections")
                self.assertEqual(reqs, [])

        # 5. Disallowed methods, paths, active NSE flags, custom headers, credentials -> error with 0 wire
        bad_args_cases = [
            ("options_method", {"method": "OPTIONS"}),
            ("post_method", {"method": "POST"}),
            ("put_method", {"method": "PUT"}),
            ("delete_method", {"method": "DELETE"}),
            ("alt_path", {"path": "/admin"}),
            ("nse_url_path", {"http-methods.url-path": "/website"}),
            ("nse_retest", {"http-methods.retest": True}),
            ("retest", {"retest": True}),
            ("nse_test_all", {"http-methods.test-all": True}),
            ("custom_headers", {"headers": {"X-Custom": "SECRET_HEADER_ARG"}}),
            ("cookie_arg", {"cookie": "SECRET_COOKIE_ARG"}),
            ("bad_cutoff", {"skip_conflicting_product_at": 0}),
        ]
        for label, bad_args in bad_args_cases:
            with self.subTest(bad_arg=label):
                self.server.set_fixture(self.fixtures["normal_basic_head"])
                rec, out, err, conns, reqs = self.run_against_target(script_args=bad_args, expect_rc=1)
                self.assertEqual(rec["status"], "error", f"{label} should error in validate_args")
                self.assertEqual(conns, 0, f"{label} must fail with 0 TCP connections")
                self.assertEqual(reqs, [])
                self.assert_inventory_and_no_leaks(
                    rec, out + err, ["SECRET_HEADER_ARG", "SECRET_COOKIE_ARG"]
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
