#!/usr/bin/env python3
"""Synthetic fixture test suite for scribe/http-bigip-cookie.lua using ../scribe-cli.

Runs strictly against loopback 127.0.0.1 ephemeral ports with zero external
targets and exact HTTP wire request counting. Verifies:
  1. Static check (--check), metadata lint (--list-modules), and exact
     composition parity with scribe/authoring/observation_template.lua.
  2. Positive BIG-IP IPv4 cookie decoding (single, multi, quoted, partition
     name, custom path, NSE path alias, mixed response) with zero raw cookie
     value retention and zero Cookie/Authorization request headers sent.
  3. Negative responses (empty, unrelated cookies excluded, identity-only
     Server: BigIP with no cookie, soft-404 HTML body containing cookie text).
  4. Lookalike & unrecognized responses (non-BIGipServer names, wrong case,
     prefix-spoofed names, bad reserved suffix, extra segments, IPv4/port
     overflow, zero IP/port, leading zeros, encrypted "!..." cookies, K6917
     IPv6/route-domain variants, non-UTF-8 bytes).
  5. Truncation responses (syntactic partial values, empty value, unterminated
     quote, ObservationCore 512-byte header-line cap, ObservationCore 16-header
     count cap).
  6. No-follow redirect behavior (same-host 302, cross-target 302 against a
     second loopback server, 302 carrying a BIG-IP cookie directly).
  7. Missing identity & unknown service on nonstandard ephemeral port
     (permissive default runs with 1 wire request).
  8. Zero-request skips (dispatch_mode=disabled, explicit strict
     dispatch_mode=identity-filtered on missing/non-HTTP/conflicting product,
     closed/filtered state, UDP, port 0, --plan, invalid/cross-target path
     args, conflicting path aliases).
  9. Bounded connection-refused failure.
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
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-bigip-cookie.lua"
SPEC_PATH = TEST_DIR / "http-bigip-cookie.spec.lua"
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
            path = parts[1] if len(parts) > 1 else ""
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append({"method": method, "path": path, "headers": headers})

            if path == "/redirect-cross-target" and self.secondary_port is not None:
                resp = (
                    "HTTP/1.1 302 Found\r\n"
                    f"Location: http://127.0.0.1:{self.secondary_port}/should-never-be-fetched\r\n"
                    "Content-Length: 0\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                conn.sendall(resp)
                return

            if path == "/truncated-header-512":
                long_name = "BIGipServer" + ("a" * 500)
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    f"Set-Cookie: {long_name}=1677787402.36895.0000; Path=/\r\n"
                    "Content-Length: 2\r\n"
                    "Connection: close\r\n\r\n"
                    "ok"
                ).encode("ascii")
                conn.sendall(resp)
                return

            if path == "/truncated-header-value-512":
                long_val = "1677787402." + ("9" * 520)
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    f"Set-Cookie: BIGipServerLongVal={long_val}\r\n"
                    "Content-Length: 2\r\n"
                    "Connection: close\r\n\r\n"
                    "ok"
                ).encode("ascii")
                conn.sendall(resp)
                return

            if path == "/truncated-header-count":
                hdrs = ["HTTP/1.1 200 OK"]
                for i in range(1, 17):
                    hdrs.append(f"Set-Cookie: unrelated_{i}=SECRET_UNRELATED_{i}; Path=/")
                hdrs.append("Set-Cookie: BIGipServerHiddenPool=1677787402.36895.0000; Path=/")
                hdrs.append("Content-Length: 2")
                hdrs.append("Connection: close")
                resp = ("\r\n".join(hdrs) + "\r\n\r\nok").encode("ascii")
                conn.sendall(resp)
                return

            if path == "/malformed-non-utf8":
                raw_resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Set-Cookie: BIGipServerBadBytes=1677\xff\xfe; Path=/\r\n"
                    b"Content-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
                conn.sendall(raw_resp)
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
            header_lines = [
                f"HTTP/1.1 {fixture['status']} {fixture['reason']}",
            ]
            for name, value in fixture.get("headers", []):
                header_lines.append(f"{name}: {value}")
            header_lines.append(f"Content-Length: {len(body_bytes)}")
            header_lines.append("Connection: close")
            payload = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1")
            if method != "HEAD":
                payload += body_bytes
            conn.sendall(payload)


class HttpBigipCookieScribeTest(unittest.TestCase):
    primary: SyntheticHTTPServer
    secondary: SyntheticHTTPServer
    fixtures: dict[str, dict]

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
            cls.fixtures = json.load(fh)["fixtures"]
        cls.secondary = SyntheticHTTPServer({})
        cls.secondary.start()
        cls.primary = SyntheticHTTPServer(cls.fixtures, secondary_port=cls.secondary.port)
        cls.primary.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.primary.stop()
        cls.secondary.stop()

    def setUp(self) -> None:
        self.primary.reset_counts()
        self.secondary.reset_counts()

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

    def assert_no_cookies_or_auth_sent(self, reqs: list[dict]) -> None:
        for req in reqs:
            self.assertNotIn("cookie", req["headers"])
            self.assertNotIn("authorization", req["headers"])
            self.assertNotIn("proxy-authorization", req["headers"])

    # 1. Static check, module metadata, and composition parity
    def test_01_static_check_list_modules_and_composition_parity(self) -> None:
        self.run_scribe(["--check"])
        _, modules = self.run_scribe(["--list-modules"])
        self.assertEqual(len(modules), 1)
        self.assertEqual(modules[0]["dialect"], "sirius")
        self.assertEqual(modules[0]["match"], {"protocols": ["tcp"]})
        self.assertEqual(modules[0]["warnings"], [])

        expected = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(actual, expected, "scribe/http-bigip-cookie.lua drifted from spec + ObservationCore")

    # 2. Positive single BIG-IP cookie + unrelated exclusion + raw value omission
    def test_02_positive_single_cookie_and_no_raw_retention(self) -> None:
        stdout, records = self.run_scribe(
            ["--host", "127.0.0.1", "--port", str(self.primary.port), "--service", "http"]
        )
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["verdict"], "unknown")
        self.assertNotIn("findings", rec.get("output", {}))

        data = rec["output"]["data"]
        self.assertEqual(data["module"]["id"], "http-bigip-cookie")
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["identity"]["observed"]["product"], "F5 BIG-IP")
        self.assertEqual(data["identity"]["observed"]["service"], "http")
        self.assertEqual(data["identity"]["observed"]["confidence"], "high")
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "bigip_cookie_decoded")
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["requests_succeeded"], 1)

        obs = data["assessment"]["observations"]
        self.assertEqual(obs["checked_path"], "/")
        self.assertEqual(obs["http_status"], 200)
        self.assertFalse(obs["redirect_not_followed"])
        self.assertFalse(obs["cookies_sent"])
        self.assertEqual(obs["set_cookie_header_count"], 2)
        self.assertFalse(obs["set_cookie_header_truncated"])
        self.assertEqual(obs["unrelated_excluded_count"], 1)
        self.assertEqual(obs["bigip_entries_seen"], 1)
        self.assertEqual(obs["decoded_count"], 1)
        self.assertEqual(obs["truncated_count"], 0)
        self.assertEqual(obs["unrecognized_count"], 0)
        self.assertEqual(obs["address_scopes"], {"rfc1918_private": 1})
        self.assertTrue(obs["internal_address_disclosed"])
        for private_field in ("web_pool", "10.1.1.100", "disclosed_endpoints"):
            self.assertNotIn(private_field, stdout)

        # Raw cookie values, unrelated cookies, and response body secrets must never appear
        self.assertNotIn("1677787402.36895.0000", stdout)
        self.assertNotIn("SUPER_SECRET_SESSION_9999", stdout)
        self.assertNotIn("JSESSIONID", stdout)
        self.assertNotIn("DO_NOT_ECHO_BODY", stdout)

        conns, reqs = self.primary.snapshot()
        self.assertEqual(conns, 1)
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["method"], "GET")
        self.assertEqual(reqs[0]["path"], "/")
        self.assert_no_cookies_or_auth_sent(reqs)

    # 3. Positive multi-cookie (partition, quoted, documentation scope, duplicate name) + path args
    def test_03_positive_multi_quoted_and_path_aliases(self) -> None:
        stdout, records = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--service",
                "http",
                "--args",
                json.dumps({"path": "/multi"}),
            ]
        )
        obs = records[0]["output"]["data"]["assessment"]["observations"]
        self.assertEqual(obs["decoded_count"], 3)
        self.assertIn("duplicate_bigip_cookie_name", obs["diagnostics"])
        self.assertEqual(obs["address_scopes"], {"rfc1918_private": 2, "documentation": 1})
        for value in ("app_pool", "192.168.10.25", "198.51.100.42", "10.1.1.100"):
            self.assertNotIn(value, stdout)
        self.assertNotIn("420128960.47873.0000", stdout)
        self.assertNotIn("711209926.64288.0000", stdout)

        self.primary.reset_counts()
        stdout_alias, records_alias = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"http-bigip-cookie.path": "/custom-app"}),
            ]
        )
        obs_alias = records_alias[0]["output"]["data"]["assessment"]["observations"]
        self.assertEqual(obs_alias["checked_path"], "/custom-app")
        self.assertEqual(obs_alias["address_scopes"], {"rfc1918_private": 1})
        self.assertNotIn("172.16.0.5", stdout_alias)
        self.assertNotIn("83890348.20480.0000", stdout_alias)
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["path"], "/custom-app")

    # 4. Mixed response: valid + truncated + encrypted + unrelated in one response
    def test_04_mixed_decoded_truncated_unrecognized_and_unrelated(self) -> None:
        stdout, records = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/mixed"}),
            ]
        )
        data = records[0]["output"]["data"]
        self.assertEqual(records[0]["verdict"], "unknown")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        obs = data["assessment"]["observations"]
        self.assertEqual(obs["unrelated_excluded_count"], 1)
        self.assertEqual(obs["bigip_entries_seen"], 3)
        self.assertEqual(obs["decoded_count"], 1)
        self.assertEqual(obs["truncated_count"], 1)
        self.assertEqual(obs["unrecognized_count"], 1)
        self.assertTrue(obs["internal_address_disclosed"])
        self.assertEqual(
            obs["non_decoded_entries"],
            [
                {
                    "status": "truncated",
                    "detail_code": "truncated_missing_reserved_suffix",
                },
                {
                    "status": "unrecognized",
                    "detail_code": "encrypted_or_opaque_value",
                },
            ],
        )
        self.assertNotIn("MIXED_UNRELATED_SECRET_42", stdout)
        self.assertNotIn("MIXED_ENCRYPTED_SECRET_999", stdout)
        self.assertNotIn("1677787402.36895", stdout)
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

    # 5. Negative fixtures (empty, unrelated only, identity-only, soft-404 body)
    def test_05_negative_fixtures_and_no_verdict_from_identity_alone(self) -> None:
        for path, expected_unrelated in [
            ("/negative-empty", 0),
            ("/negative-unrelated", 3),
            ("/negative-soft-404-body", 0),
        ]:
            with self.subTest(path=path):
                self.primary.reset_counts()
                stdout, records = self.run_scribe(
                    [
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(self.primary.port),
                        "--service",
                        "http",
                        "--args",
                        json.dumps({"path": path}),
                    ]
                )
                rec = records[0]
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                data = rec["output"]["data"]
                self.assertEqual(data["assessment"]["outcome"], "not_matched")
                self.assertEqual(data["reason"]["code"], "no_bigip_cookie")
                self.assertNotIn("product", data["identity"]["observed"])
                obs = data["assessment"]["observations"]
                self.assertEqual(obs["decoded_count"], 0)
                self.assertEqual(obs["unrelated_excluded_count"], expected_unrelated)
                self.assertNotIn("UNRELATED_SECRET", stdout)
                self.assertNotIn("JSESSIONID", stdout)
                self.assertNotIn("BIGipServerbody_pool", stdout)
                _, reqs = self.primary.snapshot()
                self.assertEqual(len(reqs), 1)

        # Identity-only server: Server: BigIP header + supplied --product "F5 BIG-IP", NO cookie
        self.primary.reset_counts()
        _, records = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--service",
                "http",
                "--product",
                "F5 BIG-IP",
                "--args",
                json.dumps({"path": "/negative-identity-only"}),
            ]
        )
        rec = records[0]
        self.assertEqual(rec["verdict"], "unknown")
        self.assertNotIn("findings", rec.get("output", {}))
        data = rec["output"]["data"]
        self.assertEqual(data["identity"]["supplied"]["product"], "F5 BIG-IP")
        self.assertNotIn("product", data["identity"]["observed"])
        self.assertEqual(data["assessment"]["outcome"], "not_matched")
        self.assertEqual(data["reason"]["code"], "no_bigip_cookie")
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

    # 6. Lookalike cookie names & unrecognized / encrypted / out-of-range values
    def test_06_lookalikes_and_unrecognized_values(self) -> None:
        stdout, records = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/lookalike-names"}),
            ]
        )
        data = records[0]["output"]["data"]
        self.assertEqual(records[0]["verdict"], "unknown")
        self.assertEqual(data["assessment"]["outcome"], "not_matched")
        obs = data["assessment"]["observations"]
        self.assertEqual(obs["unrelated_excluded_count"], 4)
        self.assertEqual(obs["bigip_entries_seen"], 0)
        self.assertEqual(obs["decoded_count"], 0)
        self.assertNotIn("fake_BIGipServerPool", stdout)
        self.assertNotIn("1677787402.36895.0000", stdout)
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

        self.primary.reset_counts()
        stdout_vals, records_vals = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/lookalike-values"}),
            ]
        )
        data_vals = records_vals[0]["output"]["data"]
        self.assertEqual(records_vals[0]["verdict"], "unknown")
        self.assertEqual(data_vals["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data_vals["reason"]["code"], "bigip_cookie_unrecognized")
        self.assertNotIn("product", data_vals["identity"]["observed"])
        obs_vals = data_vals["assessment"]["observations"]
        self.assertEqual(obs_vals["decoded_count"], 0)
        self.assertEqual(obs_vals["truncated_count"], 0)
        self.assertEqual(obs_vals["unrecognized_count"], 11)
        self.assertCountEqual(
            [e["detail_code"] for e in obs_vals["non_decoded_entries"]],
            [
                "invalid_reserved_suffix",
                "unrecognized_format",
                "ipv4_out_of_range",
                "port_out_of_range",
                "zero_address_or_port",
                "non_canonical_integer",
                "encrypted_or_opaque_value",
                "unsupported_k6917_variant",
                "unsupported_k6917_variant",
                "malformed_cookie_value",
                "invalid_cookie_name",
            ],
        )
        self.assertNotIn("SECRET_ENCRYPTED_PAYLOAD_XYZ123", stdout_vals)
        self.assertNotIn("vi20010db8", stdout_vals)
        self.assertNotIn("rd5o0000", stdout_vals)
        self.assertNotIn("BadName", stdout_vals)
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

        # Non-UTF-8 raw bytes in header: host http.get bridge rejects cleanly as bounded transport_error
        self.primary.reset_counts()
        _, records_bad = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/malformed-non-utf8"}),
            ]
        )
        self.assertEqual(records_bad[0]["status"], "completed")
        self.assertEqual(records_bad[0]["verdict"], "unknown")
        data_bad = records_bad[0]["output"]["data"]
        self.assertEqual(data_bad["assessment"]["outcome"], "unavailable")
        self.assertEqual(data_bad["reason"]["code"], "transport_error")
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

    # 7. Truncation (syntactic value truncation, 512-byte line cap, 16-header count cap)
    def test_07_truncation_cases(self) -> None:
        # 7a. Syntactic truncations
        stdout, records = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/truncated-values"}),
            ]
        )
        data = records[0]["output"]["data"]
        self.assertEqual(records[0]["verdict"], "unknown")
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["reason"]["code"], "bigip_cookie_truncated")
        obs = data["assessment"]["observations"]
        self.assertEqual(obs["decoded_count"], 0)
        self.assertEqual(obs["truncated_count"], 6)
        self.assertEqual(obs["unrecognized_count"], 0)
        self.assertCountEqual(
            [e["detail_code"] for e in obs["non_decoded_entries"]],
            [
                "truncated_missing_reserved_suffix",
                "truncated_missing_reserved_suffix",
                "truncated_reserved_suffix",
                "truncated_missing_port_and_reserved",
                "unterminated_quoted_value",
                "empty_cookie_value",
            ],
        )
        self.assertNotIn("1677787402", stdout)
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

        # 7b. ObservationCore 512-byte line truncation (name cut off before '=')
        self.primary.reset_counts()
        _, records_512 = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/truncated-header-512"}),
            ]
        )
        data_512 = records_512[0]["output"]["data"]
        self.assertEqual(data_512["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data_512["reason"]["code"], "bigip_cookie_truncated")
        obs_512 = data_512["assessment"]["observations"]
        self.assertTrue(obs_512["set_cookie_header_truncated"])
        self.assertEqual(obs_512["truncated_count"], 1)
        self.assertEqual(obs_512["non_decoded_entries"][0]["detail_code"], "header_line_truncated")
        self.assertNotIn("name", obs_512["non_decoded_entries"][0])
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

        # 7c. ObservationCore 512-byte line truncation inside value
        self.primary.reset_counts()
        _, records_val512 = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/truncated-header-value-512"}),
            ]
        )
        obs_val512 = records_val512[0]["output"]["data"]["assessment"]["observations"]
        self.assertTrue(obs_val512["set_cookie_header_truncated"])
        self.assertEqual(obs_val512["truncated_count"], 1)
        self.assertEqual(obs_val512["non_decoded_entries"][0]["detail_code"], "header_line_truncated")
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

        # 7d. ObservationCore 16-header count cap drops #17 BIGipServer cookie -> inconclusive
        self.primary.reset_counts()
        stdout_cnt, records_cnt = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/truncated-header-count"}),
            ]
        )
        data_cnt = records_cnt[0]["output"]["data"]
        self.assertEqual(data_cnt["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data_cnt["reason"]["code"], "set_cookie_truncated")
        obs_cnt = data_cnt["assessment"]["observations"]
        self.assertTrue(obs_cnt["set_cookie_header_truncated"])
        self.assertEqual(obs_cnt["set_cookie_header_count"], 16)
        self.assertEqual(obs_cnt["unrelated_excluded_count"], 16)
        self.assertEqual(obs_cnt["decoded_count"], 0)
        self.assertNotIn("SECRET_UNRELATED", stdout_cnt)
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

    # 8. No-follow redirect behavior (same-host, cross-target, and 302 with cookie)
    def test_08_no_follow_redirects_and_no_cross_target_requests(self) -> None:
        # 8a. Cross-target 302 -> primary gets 1 request, secondary gets 0
        _, records = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/redirect-cross-target"}),
            ]
        )
        data = records[0]["output"]["data"]
        self.assertEqual(records[0]["verdict"], "unknown")
        self.assertEqual(data["assessment"]["outcome"], "not_matched")
        self.assertEqual(data["reason"]["code"], "no_bigip_cookie_on_redirect")
        obs = data["assessment"]["observations"]
        self.assertEqual(obs["http_status"], 302)
        self.assertTrue(obs["redirect_not_followed"])
        self.assertEqual(obs["decoded_count"], 0)
        p_conns, p_reqs = self.primary.snapshot()
        s_conns, s_reqs = self.secondary.snapshot()
        self.assertEqual(p_conns, 1)
        self.assertEqual(len(p_reqs), 1)
        self.assertEqual(p_reqs[0]["path"], "/redirect-cross-target")
        self.assertEqual(s_conns, 0)
        self.assertEqual(len(s_reqs), 0)

        # 8b. Same-host 302 pointing to / (which has a BIG-IP cookie) -> MUST NOT follow
        self.primary.reset_counts()
        _, records_same = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/redirect-same-host"}),
            ]
        )
        obs_same = records_same[0]["output"]["data"]["assessment"]["observations"]
        self.assertTrue(obs_same["redirect_not_followed"])
        self.assertEqual(obs_same["decoded_count"], 0)
        _, p_reqs = self.primary.snapshot()
        self.assertEqual(len(p_reqs), 1)
        self.assertEqual(p_reqs[0]["path"], "/redirect-same-host")

        # 8c. 302 carrying a BIG-IP cookie directly -> decoded on the 302 without following Location
        self.primary.reset_counts()
        _, records_302 = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps({"path": "/redirect-with-cookie"}),
            ]
        )
        data_302 = records_302[0]["output"]["data"]
        self.assertEqual(data_302["assessment"]["outcome"], "observed")
        obs_302 = data_302["assessment"]["observations"]
        self.assertEqual(obs_302["http_status"], 302)
        self.assertTrue(obs_302["redirect_not_followed"])
        self.assertEqual(obs_302["decoded_count"], 1)
        self.assertNotIn("redir_pool", json.dumps(obs_302))
        _, p_reqs = self.primary.snapshot()
        self.assertEqual(len(p_reqs), 1)
        self.assertEqual(p_reqs[0]["path"], "/redirect-with-cookie")

    # 9. Missing identity & unknown service on nonstandard port (permissive default)
    def test_09_missing_identity_and_unknown_service_nonstandard_port(self) -> None:
        # No --service, no --product on ephemeral nonstandard port
        _, records = self.run_scribe(["--host", "127.0.0.1", "--port", str(self.primary.port)])
        rec = records[0]
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["verdict"], "unknown")
        data = rec["output"]["data"]
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertNotIn("service", data["identity"]["supplied"])
        self.assertNotIn("product", data["identity"]["supplied"])
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["observations"]["decoded_count"], 1)
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

        # Explicit --service unknown on ephemeral nonstandard port
        self.primary.reset_counts()
        _, records_unk = self.run_scribe(
            ["--host", "127.0.0.1", "--port", str(self.primary.port), "--service", "unknown"]
        )
        self.assertEqual(records_unk[0]["status"], "completed")
        self.assertEqual(records_unk[0]["output"]["data"]["assessment"]["outcome"], "observed")
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

        # Permissive default runs even when backend product is nginx (BIG-IP proxying nginx)
        self.primary.reset_counts()
        _, records_be = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--service",
                "http",
                "--product",
                "nginx",
            ]
        )
        self.assertEqual(records_be[0]["status"], "completed")
        self.assertEqual(records_be[0]["output"]["data"]["assessment"]["outcome"], "observed")
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)

    # 10. Zero-request skips (disabled, explicit strict filters, states, UDP, port 0, --plan, bad args)
    def test_10_zero_request_skips_and_strict_filters(self) -> None:
        skip_cases = [
            (
                "disabled_mode",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.primary.port),
                    "--service",
                    "http",
                    "--args",
                    json.dumps({"dispatch_mode": "disabled"}),
                ],
            ),
            (
                "identity_filtered_missing_identity",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.primary.port),
                    "--args",
                    json.dumps({"dispatch_mode": "identity-filtered"}),
                ],
            ),
            (
                "identity_filtered_non_http_service",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.primary.port),
                    "--service",
                    "ssh",
                    "--args",
                    json.dumps({"dispatch_mode": "identity-filtered"}),
                ],
            ),
            (
                "identity_filtered_conflicting_product",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.primary.port),
                    "--service",
                    "http",
                    "--product",
                    "nginx",
                    "--args",
                    json.dumps({"dispatch_mode": "identity-filtered"}),
                ],
            ),
            (
                "closed_state",
                ["--host", "127.0.0.1", "--port", str(self.primary.port), "--state", "closed"],
            ),
            (
                "filtered_state",
                ["--host", "127.0.0.1", "--port", str(self.primary.port), "--state", "filtered"],
            ),
            (
                "udp_protocol",
                ["--host", "127.0.0.1", "--port", str(self.primary.port), "--protocol", "udp"],
            ),
            (
                "port_zero",
                ["--host", "127.0.0.1", "--port", "0"],
            ),
        ]
        for label, cli_args in skip_cases:
            with self.subTest(case=label):
                self.primary.reset_counts()
                _, records = self.run_scribe(cli_args)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["status"], "skipped")
                self.assertEqual(records[0]["verdict"], "unknown")
                conns, reqs = self.primary.snapshot()
                self.assertEqual(conns, 0, f"{label} made unexpected TCP connection")
                self.assertEqual(len(reqs), 0, f"{label} sent unexpected HTTP request")

        # Explicit identity-filtered DOES run when service/product match
        for label, cli_args in [
            (
                "identity_filtered_http_service",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.primary.port),
                    "--service",
                    "http",
                    "--args",
                    json.dumps({"dispatch_mode": "identity-filtered"}),
                ],
            ),
            (
                "identity_filtered_bigip_product",
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.primary.port),
                    "--service",
                    "http",
                    "--product",
                    "F5 BIG-IP",
                    "--args",
                    json.dumps({"dispatch_mode": "identity-filtered"}),
                ],
            ),
        ]:
            with self.subTest(case=label):
                self.primary.reset_counts()
                _, records = self.run_scribe(cli_args)
                self.assertEqual(records[0]["status"], "completed")
                self.assertEqual(records[0]["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")
                self.assertEqual(records[0]["output"]["data"]["assessment"]["outcome"], "observed")
                _, reqs = self.primary.snapshot()
                self.assertEqual(len(reqs), 1)

        # --plan mode sends zero requests
        self.primary.reset_counts()
        _, plan_records = self.run_scribe(
            ["--plan", "--host", "127.0.0.1", "--port", str(self.primary.port)]
        )
        self.assertGreaterEqual(len(plan_records), 1)
        conns, reqs = self.primary.snapshot()
        self.assertEqual(conns, 0)
        self.assertEqual(len(reqs), 0)

        # Invalid/cross-target path arguments and invalid cutoff fail validation before any wire traffic
        bad_arg_cases = [
            {"path": f"http://127.0.0.1:{self.secondary.port}/"},
            {"path": "//127.0.0.1/evil"},
            {"path": "/bad#fragment"},
            {"path": "/bad path"},
            {"path": ""},
            {"path": "/a", "http-bigip-cookie.path": "/b"},
            {"skip_conflicting_product_at": 0},
            {"skip_conflicting_product_at": 1.5},
        ]
        for bad_args in bad_arg_cases:
            with self.subTest(bad_args=bad_args):
                self.primary.reset_counts()
                self.secondary.reset_counts()
                _, records = self.run_scribe(
                    [
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(self.primary.port),
                        "--args",
                        json.dumps(bad_args),
                    ],
                    expect_rc=1,
                )
                self.assertEqual(records[0]["status"], "error")
                self.assertEqual(records[0]["verdict"], "unknown")
                self.assertEqual(self.primary.snapshot()[0], 0)
                self.assertEqual(self.secondary.snapshot()[0], 0)

    # 11. Credential/cookie arg isolation: never send cookies or auth headers
    def test_11_credential_and_cookie_arg_isolation(self) -> None:
        stdout, records = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.primary.port),
                "--args",
                json.dumps(
                    {
                        "cookie": "BIGipServerClient=SHOULD_NEVER_BE_SENT",
                        "authorization": "Bearer NEVER_SEND_ME",
                        "password": "NEVER_SEND_PW",
                    }
                ),
            ]
        )
        self.assertEqual(records[0]["status"], "completed")
        self.assertNotIn("SHOULD_NEVER_BE_SENT", stdout)
        self.assertNotIn("NEVER_SEND_ME", stdout)
        self.assertNotIn("NEVER_SEND_PW", stdout)
        _, reqs = self.primary.snapshot()
        self.assertEqual(len(reqs), 1)
        self.assert_no_cookies_or_auth_sent(reqs)

    # 12. Connection refused bounded failure
    def test_12_connection_refused_bounded_failure(self) -> None:
        closed_port = reserve_closed_tcp_port()
        _, records = self.run_scribe(["--host", "127.0.0.1", "--port", str(closed_port)])
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["verdict"], "unknown")
        data = rec["output"]["data"]
        self.assertEqual(data["assessment"]["outcome"], "unavailable")
        self.assertEqual(data["reason"]["code"], "transport_error")
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["requests_failed"], 1)
        self.assertEqual(data["io"]["requests_succeeded"], 0)

    # 13. Multi-target --facts batch: open unknown runs once, closed & UDP send zero
    def test_13_facts_batch_mixed_endpoints(self) -> None:
        facts = [
            {
                "host": "127.0.0.1",
                "port": self.primary.port,
                "protocol": "tcp",
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": self.primary.port,
                "protocol": "tcp",
                "state": "closed",
            },
            {
                "host": "127.0.0.1",
                "port": self.primary.port,
                "protocol": "udp",
                "state": "open",
            },
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            facts_path = pathlib.Path(tmpdir) / "facts.json"
            facts_path.write_text(json.dumps(facts), encoding="utf-8")
            _, records = self.run_scribe(["--facts", str(facts_path)])
        self.assertEqual(len(records), 3)
        completed = [r for r in records if r["status"] == "completed"]
        skipped = [r for r in records if r["status"] == "skipped"]
        self.assertEqual(len(completed), 1)
        self.assertEqual(len(skipped), 2)
        self.assertEqual(completed[0]["verdict"], "unknown")
        self.assertEqual(completed[0]["output"]["data"]["assessment"]["outcome"], "observed")
        conns, reqs = self.primary.snapshot()
        self.assertEqual(conns, 1)
        self.assertEqual(len(reqs), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
