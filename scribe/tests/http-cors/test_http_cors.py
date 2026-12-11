#!/usr/bin/env python3
"""Loopback-only synthetic fixture test suite for scribe/http-cors.lua.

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
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-cors.lua"
SPEC_PATH = TEST_DIR / "http-cors.spec.lua"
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

    def __init__(self, fixtures: dict[str, dict], secondary_port: int | None = None) -> None:
        self.fixtures = fixtures
        self.secondary_port = secondary_port
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[dict] = []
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
            path = raw_target.split("?", 1)[0]
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append({"method": method, "path": raw_target, "headers": headers})

            if path == "/redirect-login-cross-port" and self.secondary_port is not None:
                resp = (
                    "HTTP/1.1 302 Found\r\n"
                    f"Location: http://127.0.0.1:{self.secondary_port}/login?next=SECRET_REDIRECT_NEXT\r\n"
                    "Set-Cookie: session=REDIRECT_LOGIN_COOKIE_SECRET\r\n"
                    "Content-Length: 0\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                conn.sendall(resp)
                return

            if path == "/malformed-non-utf8":
                raw_resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Access-Control-Allow-Origin: https://invalid-origin-sentinel\xff\xfe.example\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: close\r\n\r\n"
                    + (b"" if method == "HEAD" else b"ok")
                )
                conn.sendall(raw_resp)
                return

            if path == "/truncated-origin-512":
                long_origin = "https://" + ("a" * 520) + ".trunc-secret.example"
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    f"Access-Control-Allow-Origin: {long_origin}\r\n"
                    "Content-Length: 2\r\n"
                    "Connection: close\r\n\r\n"
                    + ("" if method == "HEAD" else "ok")
                ).encode("ascii")
                conn.sendall(resp)
                return

            if path == "/truncated-headers-17-lines":
                header_lines = ["HTTP/1.1 200 OK", "Access-Control-Allow-Origin: https://trunc-lines.example"]
                for idx in range(18):
                    header_lines.append(f"Access-Control-Allow-Headers: X-Trunc-Secret-{idx}")
                header_lines.extend(["Content-Length: 2", "Connection: close"])
                payload = ("\r\n".join(header_lines) + "\r\n\r\n" + ("" if method == "HEAD" else "ok")).encode("ascii")
                conn.sendall(payload)
                return

            fixture = self.fixtures.get(path)
            if fixture is None:
                body = b"Not Found"
                resp = (
                    b"HTTP/1.1 404 Not Found\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + (b"" if method == "HEAD" else body)
                )
                conn.sendall(resp)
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


class HttpCorsScribeTest(unittest.TestCase):
    server: SyntheticHTTPServer
    secondary_server: SyntheticHTTPServer
    fixtures: dict[str, dict]

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
            cls.fixtures = json.load(fh)["fixtures"]
        cls.secondary_server = SyntheticHTTPServer({})
        cls.secondary_server.start()
        cls.server = SyntheticHTTPServer(cls.fixtures, secondary_port=cls.secondary_server.port)
        cls.server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls.secondary_server.stop()

    def setUp(self) -> None:
        self.server.reset_counts()
        self.secondary_server.reset_counts()

    def run_scribe(self, extra_args: list[str], expect_rc: int = 0) -> tuple[str, list[dict]]:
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
        return proc.stdout, records

    def assert_passive_request_hygiene(self, requests: list[dict], expected_method: str | None = None) -> None:
        self.assertEqual(len(requests), 1, f"expected strictly 1 request, got {len(requests)}")
        req = requests[0]
        self.assertIn(req["method"], ("GET", "HEAD"))
        if expected_method is not None:
            self.assertEqual(req["method"], expected_method)
        hdrs = req["headers"]
        for forbidden in (
            "origin",
            "access-control-request-method",
            "access-control-request-headers",
            "authorization",
            "proxy-authorization",
            "cookie",
        ):
            self.assertNotIn(forbidden, hdrs, f"forbidden outbound header sent: {forbidden}")

    def assert_inventory_and_privacy(
        self,
        record: dict,
        raw_stdout: str,
        forbidden_substrings: list[str],
    ) -> None:
        self.assertEqual(record.get("verdict"), "unknown")
        output = record.get("output") or {}
        self.assertEqual(output.get("findings") or [], [])
        if record.get("status") == "completed":
            data = output["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "http-cors")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertEqual(data["io"]["requests_attempted"], 1)
            obs = data["assessment"]["observations"]
            self.assertEqual(obs["requests_sent"], 1)
            self.assertFalse(obs["credentials_sent"])
            self.assertFalse(obs["origin_header_sent"])
        for secret in forbidden_substrings:
            self.assertNotIn(secret, raw_stdout, f"sensitive string leaked into output: {secret}")

    def extract_obs(self, record: dict) -> dict:
        return record["output"]["data"]["assessment"]["observations"]

    def run_against_fixture(
        self,
        path: str | None = None,
        *,
        method: str | None = None,
        extra_script_args: dict | None = None,
        service: str | None = "http",
        product: str | None = None,
        state: str = "open",
    ) -> tuple[dict, str, int, list[dict]]:
        script_args: dict = {}
        if path is not None:
            script_args["path"] = path
        if method is not None:
            script_args["method"] = method
        if extra_script_args:
            script_args.update(extra_script_args)
        cli = [
            "--host",
            "127.0.0.1",
            "--port",
            str(self.server.port),
            "--protocol",
            "tcp",
            "--state",
            state,
            "--args",
            json.dumps(script_args),
        ]
        if service is not None:
            cli.extend(["--service", service])
        if product is not None:
            cli.extend(["--product", product])
        stdout, records = self.run_scribe(cli)
        self.assertEqual(len(records), 1)
        conns, reqs = self.server.snapshot()
        return records[0], stdout, conns, reqs

    def test_01_compose_byte_reproduction_check_and_list_modules(self) -> None:
        expected = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(actual, expected, "scribe/http-cors.lua drifted from compose.py output")

        _, check_records = self.run_scribe(["--check"])
        self.assertEqual(check_records[0]["status"], "checked")

        _, mod_records = self.run_scribe(["--list-modules"])
        self.assertEqual(len(mod_records), 1)
        self.assertEqual(mod_records[0]["dialect"], "sirius")
        self.assertEqual(mod_records[0]["warnings"], [])
        self.assertEqual(mod_records[0]["match"], {"protocols": ["tcp"]})

    def test_02_positive_root_get_head_alias_and_query_privacy(self) -> None:
        # Default GET / (no path arg)
        rec, stdout, conns, reqs = self.run_against_fixture(None)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(conns, 1)
        self.assert_passive_request_hygiene(reqs, "GET")
        self.assertEqual(reqs[0]["path"], "/")
        self.assert_inventory_and_privacy(rec, stdout, self.fixtures["/"]["forbidden_in_output"])

        data = rec["output"]["data"]
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        obs = self.extract_obs(rec)
        self.assertEqual(obs["cors_state"], "observed")
        self.assertTrue(obs["cors_headers_present"])
        self.assertFalse(obs["wildcard_with_credentials_declared"])
        self.assertEqual(obs["vary_origin_state"], "present")
        self.assertEqual(obs["counts"]["standard_headers_present"], 6)
        self.assertEqual(obs["counts"]["standard_headers_absent"], 0)
        self.assertEqual(obs["counts"]["valid_headers"], 6)
        self.assertEqual(obs["counts"]["wildcard_headers"], 0)
        self.assertEqual(obs["counts"]["duplicate_headers"], 0)
        self.assertEqual(obs["counts"]["invalid_headers"], 0)
        self.assertEqual(obs["counts"]["truncated_headers"], 0)
        self.assertEqual(obs["cors_fields"]["allow_origin"]["category"], "specific_origin")
        self.assertEqual(obs["cors_fields"]["allow_credentials"]["category"], "true")
        self.assertEqual(obs["cors_fields"]["allow_methods"]["category"], "includes_non_safelisted")
        self.assertEqual(obs["cors_fields"]["allow_methods"]["safelisted_count"], 2)
        self.assertEqual(obs["cors_fields"]["allow_methods"]["non_safelisted_count"], 2)
        self.assertEqual(obs["cors_fields"]["allow_headers"]["item_count"], 2)
        self.assertEqual(obs["cors_fields"]["expose_headers"]["item_count"], 2)
        self.assertEqual(obs["cors_fields"]["max_age"]["seconds"], 600)

        # HEAD /
        self.server.reset_counts()
        rec_h, stdout_h, conns_h, reqs_h = self.run_against_fixture(None, method="HEAD")
        self.assertEqual(rec_h["status"], "completed")
        self.assertEqual(conns_h, 1)
        self.assert_passive_request_hygiene(reqs_h, "HEAD")
        self.assert_inventory_and_privacy(rec_h, stdout_h, self.fixtures["/"]["forbidden_in_output"])
        self.assertEqual(self.extract_obs(rec_h)["cors_state"], "observed")

        # NSE path alias + query token stripped from output
        self.server.reset_counts()
        rec_q, stdout_q, conns_q, reqs_q = self.run_against_fixture(
            None,
            extra_script_args={"http-cors.path": "/?token=QUERY_SECRET_TOKEN_999"},
        )
        self.assertEqual(rec_q["status"], "completed")
        self.assertEqual(conns_q, 1)
        self.assert_passive_request_hygiene(reqs_q, "GET")
        self.assert_inventory_and_privacy(
            rec_q,
            stdout_q,
            self.fixtures["/"]["forbidden_in_output"] + ["QUERY_SECRET_TOKEN_999"],
        )
        self.assertEqual(self.extract_obs(rec_q)["checked_path"], "/")

    def test_03_positive_null_wildcard_and_wildcard_with_credentials_non_leak(self) -> None:
        # Null origin + safelisted methods + max-age 0
        rec_n, stdout_n, _, reqs_n = self.run_against_fixture("/positive-null-origin")
        self.assert_passive_request_hygiene(reqs_n, "GET")
        self.assert_inventory_and_privacy(rec_n, stdout_n, [])
        obs_n = self.extract_obs(rec_n)
        self.assertEqual(obs_n["cors_state"], "observed")
        self.assertEqual(obs_n["cors_fields"]["allow_origin"]["category"], "null_origin")
        self.assertEqual(obs_n["cors_fields"]["allow_methods"]["category"], "safelisted_only")
        self.assertEqual(obs_n["cors_fields"]["max_age"]["category"], "zero")
        self.assertEqual(obs_n["cors_fields"]["max_age"]["seconds"], 0)

        # Wildcard headers
        self.server.reset_counts()
        rec_w, stdout_w, _, reqs_w = self.run_against_fixture("/positive-wildcard")
        self.assert_passive_request_hygiene(reqs_w, "GET")
        self.assert_inventory_and_privacy(
            rec_w, stdout_w, self.fixtures["/positive-wildcard"]["forbidden_in_output"]
        )
        obs_w = self.extract_obs(rec_w)
        self.assertEqual(rec_w["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(obs_w["cors_state"], "wildcard")
        self.assertEqual(obs_w["counts"]["wildcard_headers"], 4)
        self.assertEqual(obs_w["cors_fields"]["allow_origin"]["state"], "wildcard")
        self.assertEqual(obs_w["cors_fields"]["allow_headers"]["category"], "wildcard_with_items")
        self.assertEqual(obs_w["vary_origin_state"], "wildcard")

        # Wildcard + Allow-Credentials: true MUST NOT be treated as a credential leak or vulnerability
        self.server.reset_counts()
        rec_wc, stdout_wc, _, reqs_wc = self.run_against_fixture("/wildcard-with-credentials")
        self.assert_passive_request_hygiene(reqs_wc, "GET")
        self.assert_inventory_and_privacy(
            rec_wc, stdout_wc, self.fixtures["/wildcard-with-credentials"]["forbidden_in_output"]
        )
        data_wc = rec_wc["output"]["data"]
        self.assertEqual(data_wc["assessment"]["verdict"], "unknown")
        self.assertEqual(data_wc["assessment"]["outcome"], "observed")
        self.assertEqual(data_wc["reason"]["code"], "cors_wildcard_with_credentials_declared")
        self.assertIn("not treated as a credential leak", data_wc["assessment"]["summary"].lower())
        obs_wc = self.extract_obs(rec_wc)
        self.assertTrue(obs_wc["wildcard_with_credentials_declared"])
        self.assertEqual(obs_wc["cors_state"], "wildcard")

        # Nonstandard Access-Control-* header only
        self.server.reset_counts()
        rec_ns, stdout_ns, _, reqs_ns = self.run_against_fixture("/nonstandard-cors-only")
        self.assert_passive_request_hygiene(reqs_ns, "GET")
        self.assert_inventory_and_privacy(
            rec_ns, stdout_ns, self.fixtures["/nonstandard-cors-only"]["forbidden_in_output"]
        )
        obs_ns = self.extract_obs(rec_ns)
        self.assertTrue(obs_ns["cors_headers_present"])
        self.assertEqual(obs_ns["counts"]["other_cors_headers"], 1)
        self.assertEqual(obs_ns["counts"]["standard_headers_present"], 0)

    def test_04_absent_and_negative_responses(self) -> None:
        for path, expected_vary in (
            ("/absent-plain", "absent"),
            ("/absent-vary-origin-only", "present"),
            ("/absent-404", "absent"),
        ):
            with self.subTest(path=path):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.run_against_fixture(path)
                self.assertEqual(conns, 1)
                self.assert_passive_request_hygiene(reqs, "GET")
                self.assert_inventory_and_privacy(
                    rec, stdout, self.fixtures[path]["forbidden_in_output"]
                )
                data = rec["output"]["data"]
                self.assertEqual(data["assessment"]["outcome"], "not_matched")
                self.assertEqual(data["reason"]["code"], "no_cors_headers")
                obs = self.extract_obs(rec)
                self.assertEqual(obs["cors_state"], "absent")
                self.assertFalse(obs["cors_headers_present"])
                self.assertEqual(obs["counts"]["standard_headers_absent"], 6)
                self.assertEqual(obs["vary_origin_state"], expected_vary)

    def test_05_login_and_redirect_responses(self) -> None:
        # Cross-port 302 redirect without CORS headers -> never followed, 0 connections to secondary
        rec_r, stdout_r, conns_r, reqs_r = self.run_against_fixture("/redirect-login-cross-port")
        sec_conns, sec_reqs = self.secondary_server.snapshot()
        self.assertEqual(conns_r, 1)
        self.assertEqual(sec_conns, 0, "redirect must never be followed")
        self.assertEqual(sec_reqs, [])
        self.assert_passive_request_hygiene(reqs_r, "GET")
        self.assert_inventory_and_privacy(
            rec_r,
            stdout_r,
            ["SECRET_REDIRECT_NEXT", "REDIRECT_LOGIN_COOKIE_SECRET"],
        )
        self.assertEqual(rec_r["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec_r["output"]["data"]["reason"]["code"], "redirect_not_followed")
        obs_r = self.extract_obs(rec_r)
        self.assertTrue(obs_r["redirect_not_followed"])
        self.assertEqual(obs_r["cors_state"], "absent")

        # 302 redirect carrying a valid CORS header -> observed, redirect still not followed
        self.server.reset_counts()
        rec_rc, stdout_rc, conns_rc, reqs_rc = self.run_against_fixture("/redirect-with-cors")
        self.assertEqual(conns_rc, 1)
        self.assert_passive_request_hygiene(reqs_rc, "GET")
        self.assert_inventory_and_privacy(
            rec_rc, stdout_rc, self.fixtures["/redirect-with-cors"]["forbidden_in_output"]
        )
        self.assertEqual(rec_rc["output"]["data"]["assessment"]["outcome"], "observed")
        obs_rc = self.extract_obs(rec_rc)
        self.assertTrue(obs_rc["redirect_not_followed"])
        self.assertEqual(obs_rc["cors_state"], "observed")

        # 401 login challenge without CORS headers
        self.server.reset_counts()
        rec_401, stdout_401, conns_401, reqs_401 = self.run_against_fixture("/login-401")
        self.assertEqual(conns_401, 1)
        self.assert_passive_request_hygiene(reqs_401, "GET")
        self.assert_inventory_and_privacy(
            rec_401, stdout_401, self.fixtures["/login-401"]["forbidden_in_output"]
        )
        self.assertEqual(rec_401["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec_401["output"]["data"]["reason"]["code"], "auth_challenge_no_cors")
        self.assertTrue(self.extract_obs(rec_401)["auth_challenge"])

        # 200 HTML login form containing fake CORS text in body
        self.server.reset_counts()
        rec_form, stdout_form, conns_form, reqs_form = self.run_against_fixture("/login-html-200")
        self.assertEqual(conns_form, 1)
        self.assert_passive_request_hygiene(reqs_form, "GET")
        self.assert_inventory_and_privacy(
            rec_form, stdout_form, self.fixtures["/login-html-200"]["forbidden_in_output"]
        )
        self.assertEqual(rec_form["output"]["data"]["assessment"]["outcome"], "not_matched")
        self.assertEqual(self.extract_obs(rec_form)["cors_state"], "absent")

    def test_list_headers_combine_across_lines(self) -> None:
        for path, key, items, repeats in (
            ("/duplicate-methods-lines", "allow_methods", 3, 0),
            ("/duplicate-headers-items", "allow_headers", 2, 1),
            ("/invalid-methods-empty-slot", "allow_methods", 2, 0),
        ):
            with self.subTest(path=path):
                self.server.reset_counts()
                rec, stdout, connections, requests = self.run_against_fixture(path)
                self.assertEqual(connections, 1)
                self.assert_passive_request_hygiene(requests, "GET")
                self.assert_inventory_and_privacy(rec, stdout, self.fixtures[path]["forbidden_in_output"])
                field = self.extract_obs(rec)["cors_fields"][key]
                self.assertEqual(field["state"], "valid")
                self.assertEqual(field["item_count"], items)
                self.assertEqual(field["duplicate_item_count"], repeats)

    def test_06_malformed_duplicate_and_truncated_headers(self) -> None:
        invalid_paths = [
            "/invalid-origin-no-scheme",
            "/invalid-origin-empty",
            "/invalid-origin-trailing-slash",
            "/invalid-origin-userinfo",
            "/invalid-origin-bad-port",
            "/invalid-credentials-false",
            "/invalid-max-age",
            "/invalid-headers-space",
        ]
        for path in invalid_paths:
            with self.subTest(invalid_path=path):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.run_against_fixture(path)
                self.assertEqual(conns, 1)
                self.assert_passive_request_hygiene(reqs, "GET")
                forbidden = self.fixtures.get(path, {}).get("forbidden_in_output", [])
                self.assert_inventory_and_privacy(rec, stdout, forbidden)
                data = rec["output"]["data"]
                self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                self.assertEqual(data["reason"]["code"], "cors_header_invalid")
                obs = self.extract_obs(rec)
                self.assertEqual(obs["cors_state"], "invalid")
                self.assertGreaterEqual(obs["counts"]["invalid_headers"], 1)

        # Non-UTF-8 raw header bytes are rejected cleanly at Scribe's capability boundary
        self.server.reset_counts()
        rec_u, stdout_u, conns_u, reqs_u = self.run_against_fixture("/malformed-non-utf8")
        self.assertEqual(conns_u, 1)
        self.assert_passive_request_hygiene(reqs_u, "GET")
        self.assert_inventory_and_privacy(rec_u, stdout_u, ["invalid-origin-sentinel", ".example"])
        self.assertEqual(rec_u["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(rec_u["output"]["data"]["io"]["requests_failed"], 1)
        self.assertEqual(self.extract_obs(rec_u)["cors_state"], "request_failed")

        duplicate_cases = [
            ("/duplicate-origin-lines", "allow_origin", "duplicate_lines"),
            ("/duplicate-origin-folded", "allow_origin", "duplicate_folded"),
            ("/duplicate-credentials-lines", "allow_credentials", "duplicate_lines"),
        ]
        for path, field_name, expected_cat in duplicate_cases:
            with self.subTest(duplicate_path=path):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.run_against_fixture(path)
                self.assertEqual(conns, 1)
                self.assert_passive_request_hygiene(reqs, "GET")
                self.assert_inventory_and_privacy(
                    rec, stdout, self.fixtures[path]["forbidden_in_output"]
                )
                data = rec["output"]["data"]
                self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                self.assertEqual(data["reason"]["code"], "cors_header_duplicate")
                obs = self.extract_obs(rec)
                self.assertEqual(obs["cors_state"], "duplicate")
                self.assertEqual(obs["cors_fields"][field_name]["state"], "duplicate")
                self.assertEqual(obs["cors_fields"][field_name]["category"], expected_cat)

        # Truncation (>512-byte value cap and >16-line header count cap)
        for path, field_name, forbidden in (
            ("/truncated-origin-512", "allow_origin", ["trunc-secret.example", "aaaaaaaaaa"]),
            ("/truncated-headers-17-lines", "allow_headers", ["X-Trunc-Secret-", "trunc-lines.example"]),
        ):
            with self.subTest(truncated_path=path):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.run_against_fixture(path)
                self.assertEqual(conns, 1)
                self.assert_passive_request_hygiene(reqs, "GET")
                self.assert_inventory_and_privacy(rec, stdout, forbidden)
                data = rec["output"]["data"]
                self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                self.assertEqual(data["reason"]["code"], "cors_header_truncated")
                obs = self.extract_obs(rec)
                self.assertEqual(obs["cors_state"], "truncated")
                self.assertEqual(obs["cors_fields"][field_name]["state"], "truncated")
                self.assertGreaterEqual(obs["counts"]["truncated_headers"], 1)

    def test_07_unknown_conflicting_off_port_and_dispatch_modes(self) -> None:
        # Default permissive runs on unknown, missing, and conflicting service/product on off-port
        for service, product in (
            (None, None),
            ("unknown", None),
            ("ssh", "openssh"),
            ("custom-proto", "unrelated-vendor"),
        ):
            with self.subTest(permissive_service=service, product=product):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.run_against_fixture(
                    "/", service=service, product=product
                )
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(conns, 1)
                self.assert_passive_request_hygiene(reqs, "GET")
                self.assert_inventory_and_privacy(
                    rec, stdout, self.fixtures["/"]["forbidden_in_output"]
                )
                self.assertEqual(self.extract_obs(rec)["cors_state"], "observed")

                # Same identity under opt-in identity-filtered skips with 0 connections
                self.server.reset_counts()
                strict, stdout_s, conns_s, reqs_s = self.run_against_fixture(
                    "/",
                    service=service,
                    product=product,
                    extra_script_args={"dispatch_mode": "identity-filtered"},
                )
                self.assertEqual(strict["status"], "skipped")
                self.assert_inventory_and_privacy(strict, stdout_s, [])
                self.assertEqual(conns_s, 0, "identity-filtered skip must make 0 TCP connections")
                self.assertEqual(reqs_s, [])

        # Known HTTP service on nonstandard ephemeral port runs under identity-filtered
        self.server.reset_counts()
        rec_http, stdout_http, conns_http, reqs_http = self.run_against_fixture(
            "/",
            service="http-alt",
            extra_script_args={"dispatch_mode": "identity-filtered"},
        )
        self.assertEqual(rec_http["status"], "completed")
        self.assertEqual(conns_http, 1)
        self.assert_passive_request_hygiene(reqs_http, "GET")
        self.assert_inventory_and_privacy(
            rec_http, stdout_http, self.fixtures["/"]["forbidden_in_output"]
        )

    def test_08_zero_wire_skips_and_invalid_args(self) -> None:
        skip_cases = [
            ("dispatch-disabled", ["--host", "127.0.0.1", "--port", str(self.server.port), "--service", "http", "--args", '{"dispatch_mode":"disabled"}']),
            ("udp-transport", ["--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "udp", "--service", "http", "--state", "open"]),
            ("closed-state", ["--host", "127.0.0.1", "--port", str(self.server.port), "--service", "http", "--state", "closed"]),
            ("filtered-state", ["--host", "127.0.0.1", "--port", str(self.server.port), "--service", "http", "--state", "filtered"]),
            ("host-only-port-0", ["--host", "127.0.0.1", "--port", "0", "--service", "http"]),
        ]
        for label, cli_args in skip_cases:
            with self.subTest(skip=label):
                self.server.reset_counts()
                stdout, records = self.run_scribe(cli_args)
                conns, reqs = self.server.snapshot()
                self.assertEqual(records[0]["status"], "skipped")
                self.assert_inventory_and_privacy(records[0], stdout, [])
                self.assertEqual(conns, 0, f"{label} must make 0 TCP connections")
                self.assertEqual(reqs, [])

        # --plan mode makes 0 connections
        self.server.reset_counts()
        _, plan_records = self.run_scribe(
            ["--plan", "--host", "127.0.0.1", "--port", str(self.server.port), "--service", "http"]
        )
        conns_p, reqs_p = self.server.snapshot()
        self.assertEqual(conns_p, 0)
        self.assertEqual(reqs_p, [])
        self.assertEqual(len(plan_records), 1)

        # Invalid/active-probing args fail before any connection and do not echo arg secrets
        bad_arg_cases = [
            ("options-method", {"method": "OPTIONS"}, []),
            ("post-method", {"method": "POST"}, []),
            ("origin-arg", {"origin": "https://evil-arg-secret.example"}, ["evil-arg-secret.example"]),
            ("nse-origin-arg", {"http-cors.origin": "https://evil-nse-secret.example"}, ["evil-nse-secret.example"]),
            ("headers-arg", {"headers": {"Origin": "https://evil-hdr-secret.example"}}, ["evil-hdr-secret.example"]),
            ("methods-arg", {"methods": ["GET", "PUT"]}, []),
            ("credentials-arg", {"credentials": True}, []),
            ("invalid-dispatch-mode", {"dispatch_mode": "unsafe"}, []),
            ("absolute-url-path", {"path": "http://127.0.0.1/"}, []),
            ("authority-path", {"path": "//127.0.0.1/"}, []),
            ("fragment-path", {"path": "/#frag"}, []),
            ("conflicting-path-alias", {"path": "/", "http-cors.path": "/other"}, []),
            ("invalid-cutoff", {"skip_conflicting_product_at": 0}, []),
        ]
        for label, bad_args, forbidden in bad_arg_cases:
            with self.subTest(bad_args=label):
                self.server.reset_counts()
                stdout_e, records_e = self.run_scribe(
                    [
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(self.server.port),
                        "--service",
                        "http",
                        "--args",
                        json.dumps(bad_args),
                    ],
                    expect_rc=1,
                )
                conns_e, reqs_e = self.server.snapshot()
                self.assertEqual(records_e[0]["status"], "error")
                self.assert_inventory_and_privacy(records_e[0], stdout_e, forbidden)
                self.assertEqual(conns_e, 0, f"{label} must fail with 0 TCP connections")
                self.assertEqual(reqs_e, [])

    def test_09_facts_batch_confidence_and_connection_refused(self) -> None:
        closed_port = reserve_closed_tcp_port()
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
        with tempfile.TemporaryDirectory() as temp_dir:
            facts_file = pathlib.Path(temp_dir) / "facts.json"
            facts_file.write_text(json.dumps(facts), encoding="utf-8")
            stdout, records = self.run_scribe(
                [
                    "--facts",
                    str(facts_file),
                    "--args",
                    json.dumps({"path": "/wildcard-with-credentials", "skip_conflicting_product_at": 0.9}),
                ]
            )

        self.assertEqual(len(records), 4)
        conns, reqs = self.server.snapshot()
        self.assertEqual(conns, 3)
        self.assertEqual(len(reqs), 3)
        for req in reqs:
            self.assertEqual(req["method"], "GET")
            self.assertNotIn("origin", req["headers"])
            self.assertNotIn("cookie", req["headers"])
        for rec in records:
            self.assert_inventory_and_privacy(
                rec, stdout, self.fixtures["/wildcard-with-credentials"]["forbidden_in_output"]
            )

        by_key = {(r["target"]["port"], r["target"].get("service", "")): r for r in records}
        for svc in ("http", "", "ssh"):
            rec = by_key[(self.server.port, svc)]
            self.assertEqual(rec["status"], "completed")
            self.assertTrue(self.extract_obs(rec)["wildcard_with_credentials_declared"])

        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(refused["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.extract_obs(refused)["cors_state"], "request_failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
