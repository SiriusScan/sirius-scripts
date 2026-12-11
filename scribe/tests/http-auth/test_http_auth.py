#!/usr/bin/env python3
"""Synthetic fixture test suite for scribe/http-auth.lua using ../scribe-cli.

Runs strictly against loopback 127.0.0.1 ephemeral ports with zero external
targets. Verifies:
  1. Static check (--check), metadata lint (--list-modules), and exact
     composition parity with scribe/authoring/observation_template.lua.
  2. Normal 401/407 challenge observation (GET, HEAD, NSE path alias, cred-arg
     isolation).
  3. Multiple challenge schemes (multi-header lines, comma-folded single line,
     token68 omission, quoted commas/escapes, multi-Digest + Bearer).
  4. Public and non-challenge responses (200 OK, 403 Forbidden, 302 no-redirect).
  5. Malformed and ambiguous challenge headers (missing header, unterminated
     quote, missing scheme, empty header, empty param value, missing comma,
     partial multi-line failure, duplicate param, unquoted nonce, 200 with
     stray WWW-Authenticate, invalid UTF-8 header bytes).
  6. Unknown service / nonstandard port handling (default permissive dispatch,
     explicit strict zero-wire skip, and known HTTP service on a
     nonstandard ephemeral port).
  7. Zero-wire skip (non-HTTP service, UDP protocol, closed/filtered state,
     port 0, dispatch_mode=disabled, --plan mode, and invalid args).
  8. Multi-target --facts batch and connection-refused bounded failure.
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


TEST_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[2]
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-auth.lua"
SPEC_PATH = TEST_DIR / "http-auth.spec.lua"
FIXTURES_PATH = TEST_DIR / "fixtures.json"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


class SyntheticHTTPServer:
    """Minimal raw-socket loopback HTTP/1.1 fixture server with wire counting."""

    def __init__(self, fixtures: dict[str, dict]) -> None:
        self.fixtures = fixtures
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

            if path == "/malformed-non-utf8":
                raw_resp = (
                    b"HTTP/1.1 401 Unauthorized\r\n"
                    b"WWW-Authenticate: Basic realm=\"Bad\xff\xfeBytes\"\r\n"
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


class HttpAuthScribeTest(unittest.TestCase):
    server: SyntheticHTTPServer
    fixtures: dict[str, dict]

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
            cls.fixtures = json.load(fh)["fixtures"]
        cls.fixtures["/long-challenge"] = {
            "status": 401,
            "reason": "Unauthorized",
            "headers": [["WWW-Authenticate", "Negotiate " + "A" * 700]],
        }
        cls.server = SyntheticHTTPServer(cls.fixtures)
        cls.server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()

    def setUp(self) -> None:
        self.server.reset_counts()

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

    def assert_no_credentials_sent(self, requests: list[dict]) -> None:
        for req in requests:
            hdrs = req["headers"]
            for forbidden in ("authorization", "proxy-authorization", "cookie"):
                self.assertNotIn(forbidden, hdrs, f"credential header sent: {forbidden}")

    def assert_observer_invariants(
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
            self.assertEqual(data["module"]["id"], "http-auth")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertEqual(data["io"]["requests_attempted"], 1)
        for secret in forbidden_substrings:
            self.assertNotIn(secret, raw_stdout, f"secret leaked into output: {secret}")

    def extract_obs(self, record: dict) -> dict:
        return record["output"]["data"]["assessment"]["observations"]

    def run_against_fixture(
        self,
        path: str,
        *,
        method: str | None = None,
        extra_script_args: dict | None = None,
        service: str | None = "http",
        state: str = "open",
    ) -> tuple[dict, str, list[dict]]:
        script_args: dict = {"path": path}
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
        stdout, records = self.run_scribe(cli)
        self.assertEqual(len(records), 1)
        rec = records[0]
        _, reqs = self.server.snapshot()
        return rec, stdout, reqs

    def test_01_static_check_list_modules_and_template_parity(self) -> None:
        _, check_records = self.run_scribe(["--check"])
        self.assertEqual(check_records[0]["status"], "checked")

        _, mod_records = self.run_scribe(["--list-modules"])
        self.assertEqual(len(mod_records), 1)
        self.assertEqual(mod_records[0]["dialect"], "sirius")
        self.assertEqual(mod_records[0]["warnings"], [])
        self.assertIsNotNone(mod_records[0]["match"])

        # Verify zero drift from scribe/authoring/observation_template.lua + http-auth.spec.lua
        expected = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(actual, expected, "scribe/http-auth.lua drifted from compose.py output")

    def test_02_normal_basic_get_and_head(self) -> None:
        rec, stdout, reqs = self.run_against_fixture("/normal-basic")
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["method"], "GET")
        self.assertEqual(reqs[0]["path"], "/normal-basic")
        self.assert_no_credentials_sent(reqs)
        self.assert_observer_invariants(
            rec, stdout, self.fixtures["/normal-basic"]["forbidden_in_output"]
        )
        data = rec["output"]["data"]
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["io"]["requests_succeeded"], 1)
        obs = self.extract_obs(rec)
        self.assertEqual(obs["requests_sent"], 1)
        self.assertFalse(obs["credentials_sent"])
        self.assertEqual(obs["method"], "GET")
        self.assertEqual(obs["status"], 401)
        self.assertTrue(obs["auth_required"])
        self.assertEqual(obs["challenge_scope"], "origin")
        self.assertEqual(obs["challenge_header"], "www-authenticate")
        self.assertEqual(obs["challenge_state"], "observed")
        self.assertEqual(obs["schemes"], ["Basic"])
        self.assertEqual(obs["challenge_count"], 1)
        self.assertEqual(
            obs["challenges"][0]["params"],
            {"realm": "Admin Console", "charset": "UTF-8"},
        )
        self.assertFalse(obs["challenges"][0]["has_token68"])

        # HEAD method: strictly 1 HEAD call, 0 GET calls
        self.server.reset_counts()
        rec_h, stdout_h, reqs_h = self.run_against_fixture("/normal-basic", method="HEAD")
        self.assertEqual(rec_h["status"], "completed")
        self.assertEqual(len(reqs_h), 1)
        self.assertEqual(reqs_h[0]["method"], "HEAD")
        self.assert_no_credentials_sent(reqs_h)
        self.assert_observer_invariants(
            rec_h, stdout_h, self.fixtures["/normal-basic"]["forbidden_in_output"]
        )
        obs_h = self.extract_obs(rec_h)
        self.assertEqual(obs_h["method"], "HEAD")
        self.assertEqual(obs_h["schemes"], ["Basic"])

    def test_03_nse_path_alias_and_cred_args_ignored(self) -> None:
        stdout, records = self.run_scribe(
            [
                "--host",
                "127.0.0.1",
                "--port",
                str(self.server.port),
                "--service",
                "http",
                "--args",
                json.dumps(
                    {
                        "http-auth.path": "/normal-basic",
                        "username": "SECRET_USER_NEVER_SEND",
                        "password": "SECRET_PASS_NEVER_SEND",
                        "authorization": "Basic U0VDUkVUX0FVVEg=",
                        "token": "SECRET_TOKEN_NEVER_SEND",
                    }
                ),
            ]
        )
        _, reqs = self.server.snapshot()
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["path"], "/normal-basic")
        self.assert_no_credentials_sent(reqs)
        self.assert_observer_invariants(
            records[0],
            stdout,
            [
                "SECRET_USER_NEVER_SEND",
                "SECRET_PASS_NEVER_SEND",
                "U0VDUkVUX0FVVEg=",
                "SECRET_TOKEN_NEVER_SEND",
                *self.fixtures["/normal-basic"]["forbidden_in_output"],
            ],
        )

    def test_04_normal_proxy_407(self) -> None:
        rec, stdout, reqs = self.run_against_fixture("/normal-proxy-407", service="http-proxy")
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(len(reqs), 1)
        self.assert_no_credentials_sent(reqs)
        self.assert_observer_invariants(rec, stdout, [])
        obs = self.extract_obs(rec)
        self.assertEqual(obs["status"], 407)
        self.assertTrue(obs["auth_required"])
        self.assertEqual(obs["challenge_scope"], "proxy")
        self.assertEqual(obs["challenge_header"], "proxy-authenticate")
        self.assertEqual(obs["challenge_state"], "observed")
        self.assertEqual(obs["schemes"], ["Basic"])
        self.assertEqual(obs["challenges"][0]["params"]["realm"], "Corp Proxy")

    def test_05_multiple_challenges_multi_header_lines(self) -> None:
        rec, stdout, reqs = self.run_against_fixture("/multi-header-lines")
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(len(reqs), 1)
        self.assert_no_credentials_sent(reqs)
        self.assert_observer_invariants(
            rec, stdout, self.fixtures["/multi-header-lines"]["forbidden_in_output"]
        )
        obs = self.extract_obs(rec)
        self.assertEqual(obs["challenge_state"], "observed")
        self.assertEqual(obs["header_count"], 4)
        self.assertEqual(obs["challenge_count"], 4)
        self.assertEqual(obs["schemes"], ["Negotiate", "NTLM", "Digest", "Basic"])
        digest = obs["challenges"][2]
        self.assertEqual(digest["scheme"], "Digest")
        self.assertEqual(digest["params"]["realm"], "example.com")
        self.assertEqual(digest["params"]["qop"], "auth,auth-int")
        self.assertEqual(digest["params"]["algorithm"], "SHA-256")
        self.assertEqual(digest["params"]["stale"], "false")
        self.assertEqual(digest["params"]["domain"], "/admin https://internal.test/api")
        self.assertEqual(digest["omitted_params"], ["nonce", "opaque"])
        self.assertIn("sanitized_domain_uri", obs["diagnostics"])
        self.assertGreaterEqual(obs["omitted_secret_count"], 3)

    def test_06_multiple_challenges_folded_single_line(self) -> None:
        rec, stdout, reqs = self.run_against_fixture("/multi-folded-single-line")
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(len(reqs), 1)
        self.assert_no_credentials_sent(reqs)
        self.assert_observer_invariants(
            rec, stdout, self.fixtures["/multi-folded-single-line"]["forbidden_in_output"]
        )
        obs = self.extract_obs(rec)
        self.assertEqual(obs["challenge_state"], "observed")
        self.assertEqual(obs["header_count"], 1)
        self.assertEqual(obs["challenge_count"], 4)
        self.assertEqual(obs["schemes"], ["Negotiate", "NTLM", "Digest", "Basic"])
        self.assertTrue(obs["challenges"][0]["has_token68"])
        self.assertFalse(obs["challenges"][1]["has_token68"])
        self.assertEqual(obs["challenges"][2]["params"]["realm"], 'corp, "east"')
        self.assertEqual(obs["challenges"][2]["params"]["qop"], "auth, auth-int")
        self.assertEqual(obs["challenges"][2]["params"]["algorithm"], "MD5-sess")
        self.assertEqual(obs["challenges"][2]["omitted_params"], ["nonce"])
        self.assertEqual(obs["challenges"][3]["params"]["realm"], "Fallback")
        self.assertEqual(obs["omitted_secret_count"], 2)

    def test_07_multiple_digest_algorithms_and_bearer(self) -> None:
        rec, stdout, reqs = self.run_against_fixture("/multi-digest-and-bearer")
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(len(reqs), 1)
        self.assert_observer_invariants(
            rec, stdout, self.fixtures["/multi-digest-and-bearer"]["forbidden_in_output"]
        )
        obs = self.extract_obs(rec)
        self.assertEqual(obs["challenge_state"], "observed")
        self.assertEqual(obs["challenge_count"], 3)
        self.assertEqual(obs["schemes"], ["Digest", "Bearer"])
        self.assertEqual(obs["challenges"][0]["params"]["algorithm"], "SHA-256")
        self.assertEqual(obs["challenges"][0]["params"]["userhash"], "true")
        self.assertEqual(obs["challenges"][1]["params"]["algorithm"], "MD5")
        bearer = obs["challenges"][2]
        self.assertEqual(bearer["scheme"], "Bearer")
        self.assertEqual(
            bearer["params"],
            {"realm": "api.internal", "scope": "read write", "error": "invalid_token"},
        )
        self.assertEqual(bearer["omitted_params"], ["error_description", "secret"])

    def test_08_public_and_non_challenge_responses(self) -> None:
        for path, expected_status in (
            ("/public-200", 200),
            ("/forbidden-403", 403),
            ("/redirect-302", 302),
        ):
            with self.subTest(path=path):
                self.server.reset_counts()
                rec, stdout, reqs = self.run_against_fixture(path)
                self.assertEqual(rec["status"], "completed")
                # Strictly 1 wire call even on 302 redirect (redirects never followed).
                self.assertEqual(len(reqs), 1)
                self.assert_no_credentials_sent(reqs)
                self.assert_observer_invariants(rec, stdout, [])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
                obs = self.extract_obs(rec)
                self.assertEqual(obs["status"], expected_status)
                self.assertFalse(obs["auth_required"])
                self.assertEqual(obs["challenge_scope"], "none")
                self.assertEqual(obs["challenge_state"], "not_challenged")
                self.assertEqual(obs["challenge_count"], 0)
                self.assertNotIn("challenges", obs)

    def test_09_malformed_and_ambiguous_headers(self) -> None:
        cases = [
            ("/missing-header-401", "missing_header", "missing_www_authenticate_header", 0),
            ("/malformed-unterminated", "malformed", "unterminated_quoted_string", 0),
            ("/malformed-no-scheme", "malformed", "missing_auth_scheme", 0),
            ("/malformed-empty", "malformed", "empty_challenge_header", 0),
            ("/malformed-empty-value", "malformed", "empty_param_value", 0),
            ("/malformed-missing-comma", "malformed", "missing_comma_separator", 0),
            ("/malformed-partial-multi", "malformed", "unterminated_quoted_string", 1),
            ("/ambiguous-dup-param", "ambiguous", "duplicate_auth_param", 1),
            ("/ambiguous-unquoted-nonce", "ambiguous", "nonstandard_unquoted_param_value", 1),
            ("/ambiguous-200-with-header", "ambiguous", "challenge_header_without_401_or_407", 1),
        ]
        for path, expected_state, expected_diag, expected_count in cases:
            with self.subTest(path=path):
                self.server.reset_counts()
                rec, stdout, reqs = self.run_against_fixture(path)
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(len(reqs), 1)
                self.assert_no_credentials_sent(reqs)
                self.assert_observer_invariants(
                    rec, stdout, self.fixtures[path]["forbidden_in_output"]
                )
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                obs = self.extract_obs(rec)
                self.assertEqual(obs["challenge_state"], expected_state)
                self.assertEqual(obs["challenge_count"], expected_count)
                self.assertIn(expected_diag, obs["diagnostics"])
                if path == "/ambiguous-dup-param":
                    self.assertEqual(obs["challenges"][0]["params"]["realm"], "First")
                if path == "/ambiguous-unquoted-nonce":
                    self.assertEqual(obs["challenges"][0]["omitted_params"], ["nonce"])
                    self.assertEqual(obs["challenges"][0]["params"]["realm"], "Router")
                if path == "/ambiguous-200-with-header":
                    self.assertFalse(obs["auth_required"])
                    self.assertEqual(obs["challenges"][0]["omitted_params"], ["token"])

    def test_truncated_challenge_is_inconclusive(self) -> None:
        rec, stdout, requests = self.run_against_fixture("/long-challenge")
        self.assertEqual(len(requests), 1)
        self.assert_observer_invariants(rec, stdout, ["A" * 32])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertIn("challenge_header_truncated", self.extract_obs(rec)["diagnostics"])

    def test_10_malformed_non_utf8_header_bytes(self) -> None:
        # Scribe's JSON-compatible capability boundary rejects non-UTF-8 strings
        # returned by http.get before entering Lua; ObservationCore catches the
        # transport failure cleanly and http-auth reports request_failed with
        # strictly 1 bounded wire call and zero leaked header bytes.
        rec, stdout, reqs = self.run_against_fixture("/malformed-non-utf8")
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(len(reqs), 1)
        self.assert_no_credentials_sent(reqs)
        self.assert_observer_invariants(rec, stdout, ["Bad"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(rec["output"]["data"]["io"]["requests_failed"], 1)
        obs = self.extract_obs(rec)
        self.assertEqual(obs["challenge_state"], "request_failed")
        self.assertIn("http_request_failed", obs["diagnostics"])
        self.assertEqual(obs["requests_sent"], 1)
        self.assertNotIn("status", obs)

    def test_11_unknown_service_nonstandard_port(self) -> None:
        for service in (None, "unknown", "unexpected-label"):
            with self.subTest(service=service):
                self.server.reset_counts()
                rec, stdout, requests = self.run_against_fixture("/normal-basic", service=service)
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(len(requests), 1)
                self.assert_no_credentials_sent(requests)
                self.assertEqual(self.extract_obs(rec)["schemes"], ["Basic"])
                self.server.reset_counts()
                strict, _, requests = self.run_against_fixture(
                    "/normal-basic", service=service, extra_script_args={"dispatch_mode": "identity-filtered"})
                self.assertEqual(strict["status"], "skipped")
                self.assertEqual(requests, [])

        # 4) Known HTTP service on same nonstandard ephemeral port -> runs, 1 wire call
        self.server.reset_counts()
        rec3, stdout3, reqs3 = self.run_against_fixture("/normal-basic", service="http")
        self.assertEqual(rec3["status"], "completed")
        self.assertEqual(len(reqs3), 1)
        self.assert_observer_invariants(
            rec3, stdout3, self.fixtures["/normal-basic"]["forbidden_in_output"]
        )
        self.assertEqual(self.extract_obs(rec3)["schemes"], ["Basic"])

    def test_12_zero_wire_skips_and_invalid_args(self) -> None:
        skip_cases = [
            ("strict-non-http-ssh", ["--args", '{"dispatch_mode":"identity-filtered"}', "--host", "127.0.0.1", "--port", str(self.server.port), "--service", "ssh", "--state", "open"]),
            ("udp-transport", ["--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "udp", "--service", "http", "--state", "open"]),
            ("closed-state", ["--host", "127.0.0.1", "--port", str(self.server.port), "--service", "http", "--state", "closed"]),
            ("filtered-state", ["--host", "127.0.0.1", "--port", str(self.server.port), "--service", "http", "--state", "filtered"]),
            ("host-only-port-0", ["--host", "127.0.0.1", "--port", "0", "--service", "http"]),
            ("dispatch-disabled", ["--host", "127.0.0.1", "--port", str(self.server.port), "--service", "http", "--args", '{"dispatch_mode":"disabled"}']),
        ]
        for label, cli_args in skip_cases:
            with self.subTest(case=label):
                self.server.reset_counts()
                stdout, records = self.run_scribe(cli_args)
                conns, reqs = self.server.snapshot()
                self.assertEqual(records[0]["status"], "skipped")
                self.assert_observer_invariants(records[0], stdout, [])
                self.assertEqual(conns, 0, f"{label} must make 0 TCP connections")
                self.assertEqual(len(reqs), 0)

        # --plan mode must also make 0 wire connections
        self.server.reset_counts()
        _, plan_records = self.run_scribe(
            ["--plan", "--host", "127.0.0.1", "--port", str(self.server.port), "--service", "http"]
        )
        conns_p, reqs_p = self.server.snapshot()
        self.assertEqual(conns_p, 0)
        self.assertEqual(len(reqs_p), 0)
        self.assertEqual(len(plan_records), 1)

        # Invalid method, invalid dispatch_mode, and non-origin paths fail before any wire call
        for label, bad_args in (
            ("disallowed-method-post", {"method": "POST", "path": "/normal-basic"}),
            ("invalid-dispatch-mode", {"dispatch_mode": "unsafe", "path": "/normal-basic"}),
            ("absolute-url-path", {"path": "http://127.0.0.1/normal-basic"}),
            ("authority-prefix-path", {"path": "//127.0.0.1/normal-basic"}),
            ("fragment-path", {"path": "/normal-basic#frag"}),
        ):
            with self.subTest(case=label):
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
                self.assert_observer_invariants(records_e[0], stdout_e, [])
                self.assertEqual(conns_e, 0, f"{label} must fail before wire call")
                self.assertEqual(len(reqs_e), 0)

    def test_13_facts_batch_and_connection_refused(self) -> None:
        # Allocate and immediately close an ephemeral port to test connection refused
        # cleanly without touching any external target.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()

        facts = [
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "service": "http", "state": "open"},
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "service": "", "state": "open"},
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "service": "ssh", "state": "open"},
            {"host": "127.0.0.1", "port": closed_port, "protocol": "tcp", "service": "http", "state": "open"},
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            facts_file = pathlib.Path(temp_dir) / "facts.json"
            facts_file.write_text(json.dumps(facts), encoding="utf-8")
            stdout, records = self.run_scribe(
                [
                    "--facts",
                    str(facts_file),
                    "--args",
                    json.dumps({"path": "/multi-header-lines"}),
                ]
            )

        self.assertEqual(len(records), 4)
        _, reqs = self.server.snapshot()
        # All three live endpoints are eligible in permissive mode.
        self.assertEqual(len(reqs), 3)
        self.assert_no_credentials_sent(reqs)
        for rec in records:
            self.assert_observer_invariants(
                rec, stdout, self.fixtures["/multi-header-lines"]["forbidden_in_output"]
            )

        by_key = {(r["target"]["port"], r["target"].get("service", "")): r for r in records}
        live_http = by_key[(self.server.port, "http")]
        self.assertEqual(live_http["status"], "completed")
        self.assertEqual(self.extract_obs(live_http)["challenge_state"], "observed")
        self.assertEqual(
            self.extract_obs(live_http)["schemes"],
            ["Negotiate", "NTLM", "Digest", "Basic"],
        )

        self.assertEqual(by_key[(self.server.port, "")]["status"], "completed")
        self.assertEqual(by_key[(self.server.port, "ssh")]["status"], "completed")

        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(refused["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.extract_obs(refused)["challenge_state"], "request_failed")
        self.assertEqual(self.extract_obs(refused)["requests_sent"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
