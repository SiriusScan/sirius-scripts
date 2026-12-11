#!/usr/bin/env python3
"""Synthetic loopback regression suite for scribe/hadoop-tasktracker-info.lua.

Executes exclusively against ephemeral 127.0.0.1 loopback servers using the real
../scribe-cli binary. Verifies:
  1. Static check (--check), metadata lint (--list-modules), --plan zero-wire,
     and byte-for-byte reproducible composition via scribe/authoring/compose.py.
  2. Positive corroborated TaskTracker matches (0.20.1, 1.2.1, no-builder, and
     large truncated task table) with strict privacy filtering (no cluster nodes,
     job/task contents, log paths/tokens, usernames, or cookies leaked).
  3. Negative responses (HTTP 404 even with supplied Hadoop identity, generic
     HTML, Hadoop JobTracker daemon page, JSON, empty, binary, partial marker).
  4. Soft-404 responses (generic and tricky TaskTracker-mentioning soft-404).
  5. Truncated, denied (403), auth challenges (401, login redirect, 200 login
     wall), and generic redirects (302 never followed).
  6. Nonstandard service, unknown fingerprint, nonstandard port (default
     permissive), non-HTTP banner, and --strict-identification independence.
  7. Disabled and strict (identity-filtered) zero-wire behavior, non-runnable
     endpoint guards, invalid args, credential arg isolation, and connection
     refused.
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
SCRIPT_PATH = REPO_ROOT / "scribe" / "hadoop-tasktracker-info.lua"
SPEC_PATH = TEST_DIR / "hadoop-tasktracker-info.spec.lua"
FIXTURES_PATH = TEST_DIR / "fixtures.json"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.dont_write_bytecode = True
sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


class SyntheticHTTPServer:
    """Ephemeral 127.0.0.1 raw-socket HTTP/1.1 fixture server with wire counting."""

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

    def _send_http(
        self,
        conn: socket.socket,
        status: int,
        reason: str,
        headers: list[tuple[str, str]],
        body_bytes: bytes,
    ) -> None:
        lines = [f"HTTP/1.1 {status} {reason}"]
        for k, v in headers:
            lines.append(f"{k}: {v}")
        lines.append(f"Content-Length: {len(body_bytes)}")
        lines.append("Connection: close")
        payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body_bytes
        conn.sendall(payload)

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

            if path == "/truncated-before-markers":
                padding = "<!-- " + ("A" * 18000) + " -->"
                body = (
                    "<html><title>tracker_trunc01.internal Task Tracker Status</title><body>"
                    + padding
                    + "<b>Version:</b> 0.20.1, abcdef1234<br><b>Compiled:</b> Wed May 11 22:33:44 PDT 2011 by bob<br>"
                    + "<h2>Running tasks</h2></body></html>"
                ).encode("utf-8")
                self._send_http(conn, 200, "OK", [("Content-Type", "text/html")], body)
                return

            if path == "/truncated-after-markers":
                rows = "".join(
                    f"<tr><td>attempt_20261210_9999_m_{i:06d}_0</td><td>RUNNING</td><td>50%</td><td>/user/secret_worker_{i}/job</td></tr>\n"
                    for i in range(250)
                )
                body = (
                    "<html><title>tracker_big02.corp.internal:10.55.66.77:50060 Task Tracker Status</title><body>"
                    "<h1>tracker_big02.corp.internal:10.55.66.77:50060 Task Tracker Status</h1>"
                    "<img src=\"/static/hadoop-logo.jpg\"/><br>"
                    "<b>Version:</b> 1.2.1, r1503152<br>"
                    "<b>Compiled:</b> Mon Jul 22 15:23:09 UTC 2013 by bigbuilduser from internal-branch<br>"
                    "<h2>Running tasks</h2><table><tr><td>Task Attempts</td><td>Status</td><td>Progress</td><td>Errors</td></tr>"
                    + rows
                    + "</table><h2>Local Logs</h2><a href=\"/logs/\">Log</a></body></html>"
                ).encode("utf-8")
                self._send_http(conn, 200, "OK", [("Content-Type", "text/html")], body)
                return

            if path == "/binary-control-200":
                body = b"\x00\x01\x02\x03\x04\x05\x06\x07\x00Task Tracker Status"
                self._send_http(conn, 200, "OK", [("Content-Type", "text/html")], body)
                return

            if path == "/binary-non-utf8-200":
                body = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x01\x02\x03\x00Task Tracker Status"
                self._send_http(conn, 200, "OK", [("Content-Type", "text/html")], body)
                return

            fixture = self.fixtures.get(path)
            if fixture is None:
                self._send_http(conn, 404, "Not Found", [("Content-Type", "text/plain")], b"Not Found")
                return

            body_bytes = fixture.get("body", "").encode("utf-8")
            hdrs = [(k, v) for k, v in fixture.get("headers", [])]
            self._send_http(conn, fixture["status"], fixture["reason"], hdrs, body_bytes)


class NonHttpBannerServer:
    """Ephemeral 127.0.0.1 TCP server returning a non-HTTP protocol banner."""

    def __init__(self, banner: bytes = b"SSH-2.0-OpenSSH_9.6\r\n") -> None:
        self.banner = banner
        self.lock = threading.Lock()
        self.connections = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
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
            with conn:
                try:
                    conn.sendall(self.banner)
                except OSError:
                    pass


MEASURED_RUNS: list[tuple[str, int, str, str, str]] = []


class HadoopTaskTrackerInfoTest(unittest.TestCase):
    server: SyntheticHTTPServer
    non_http_server: NonHttpBannerServer
    fixtures: dict[str, dict]

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
            cls.fixtures = json.load(fh)["fixtures"]
        cls.server = SyntheticHTTPServer(cls.fixtures)
        cls.server.start()
        cls.non_http_server = NonHttpBannerServer()
        cls.non_http_server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls.non_http_server.stop()

    def setUp(self) -> None:
        self.server.reset_counts()
        self.non_http_server.reset_counts()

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

    def exec_target(
        self,
        *,
        port: int | None = None,
        protocol: str = "tcp",
        service: str | None = None,
        product: str | None = None,
        state: str = "open",
        args_obj: dict | None = None,
        extra_cli: list[str] | None = None,
        expect_rc: int = 0,
    ) -> tuple[dict, str, int, list[dict]]:
        target_port = self.server.port if port is None else port
        cli = [
            "--host",
            "127.0.0.1",
            "--port",
            str(target_port),
            "--protocol",
            protocol,
        ]
        if service is not None:
            cli.extend(["--service", service])
        if product is not None:
            cli.extend(["--product", product])
        if state:
            cli.extend(["--state", state])
        if args_obj is not None:
            cli.extend(["--args", json.dumps(args_obj)])
        if extra_cli:
            cli.extend(extra_cli)
        stdout, records = self.run_scribe(cli, expect_rc=expect_rc)
        self.assertEqual(len(records), 1, f"expected 1 JSONL record, got {records}")
        conns, reqs = self.server.snapshot()
        return records[0], stdout, conns, reqs

    def assert_no_credentials_sent(self, reqs: list[dict]) -> None:
        for req in reqs:
            hdrs = req["headers"]
            for forbidden in ("authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"):
                self.assertNotIn(forbidden, hdrs, f"credential header unexpectedly sent: {forbidden}")

    def assert_inventory_invariants(
        self,
        rec: dict,
        raw_stdout: str,
        forbidden_substrings: list[str],
    ) -> None:
        # Validated policy or CVE verdict is strictly independent of service identity.
        self.assertEqual(rec.get("verdict"), "unknown")
        output = rec.get("output") or {}
        self.assertEqual(output.get("findings") or [], [])
        if rec.get("status") == "completed":
            data = output["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "hadoop-tasktracker-info")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertEqual(data["io"]["requests_attempted"], 1)
        for secret in forbidden_substrings:
            self.assertNotIn(secret, raw_stdout, f"sensitive sentinel leaked into output: {secret!r}")

    def test_01_static_check_list_modules_plan_and_byte_reproducible_composition(self) -> None:
        _, check_records = self.run_scribe(["--check"])
        self.assertEqual(len(check_records), 1)
        self.assertEqual(check_records[0]["status"], "checked")

        _, list_records = self.run_scribe(["--list-modules"])
        self.assertEqual(len(list_records), 1)
        self.assertEqual(list_records[0]["dialect"], "sirius")
        self.assertEqual(list_records[0]["match"], {"protocols": ["tcp"]})
        self.assertEqual(list_records[0]["warnings"], [])

        _, plan_records = self.run_scribe(
            ["--plan", "--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "tcp"]
        )
        conns, reqs = self.server.snapshot()
        self.assertEqual(len(plan_records), 1)
        self.assertEqual(plan_records[0]["status"], "skipped")
        self.assertEqual(conns, 0)
        self.assertEqual(reqs, [])

        # Byte-for-byte reproducible composition check against compose.py + ObservationCore.
        spec_source = SPEC_PATH.read_text(encoding="utf-8")
        expected_a = compose.compose_source(spec_source)
        expected_b = compose.compose_source(spec_source)
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(expected_a, expected_b)
        self.assertEqual(actual, expected_a, "scribe/hadoop-tasktracker-info.lua drifted from compose.py output")

    def test_02_matched_classic_tasktracker_and_privacy(self) -> None:
        rec, stdout, conns, reqs = self.exec_target(service="hadoop-tasktracker")
        data = rec["output"]["data"]
        obs = data["assessment"]["observations"]
        MEASURED_RUNS.append(("matched_classic_0.20.1", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))

        self.assertEqual(conns, 1)
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["method"], "GET")
        self.assertEqual(reqs[0]["path"], "/tasktracker.jsp")
        self.assert_no_credentials_sent(reqs)
        self.assert_inventory_invariants(rec, stdout, self.fixtures["/tasktracker.jsp"]["forbidden_in_output"])

        self.assertEqual(rec["status"], "completed")
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["assessment"]["outcome"], "matched")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "observation_only")
        self.assertEqual(data["io"]["requests_succeeded"], 1)

        observed = data["identity"]["observed"]
        self.assertEqual(observed["service"], "hadoop-tasktracker")
        self.assertEqual(observed["product"], "Apache Hadoop")
        self.assertEqual(observed["version"], "0.20.1")
        self.assertEqual(observed["confidence"], "high")

        self.assertEqual(obs["checked_path"], "/tasktracker.jsp")
        self.assertEqual(obs["http_status"], 200)
        self.assertEqual(obs["classification"], "tasktracker_status")
        self.assertEqual(obs["version"], "0.20.1")
        self.assertEqual(obs["revision"], "f415ef415ef415ef415ef415ef415ef415ef415e")
        self.assertEqual(obs["compiled_date"], "Wed May 11 22:33:44 PDT 2011")
        self.assertTrue(obs["compiled_builder_omitted"])
        self.assertTrue(obs["local_logs_link_present"])
        self.assertTrue(obs["running_tasks_section_present"])
        self.assertTrue(obs["non_running_tasks_section_present"])
        self.assertTrue(obs["running_jobs_tasks_section_present"])
        self.assertFalse(obs["body_truncated"])

    def test_03_matched_hadoop_121_and_no_builder_variants(self) -> None:
        rec, stdout, conns, reqs = self.exec_target(args_obj={"path": "/matched-hadoop-121"})
        data = rec["output"]["data"]
        obs = data["assessment"]["observations"]
        MEASURED_RUNS.append(("matched_hadoop_1.2.1", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))

        self.assertEqual(conns, 1)
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["path"], "/matched-hadoop-121")
        self.assert_no_credentials_sent(reqs)
        self.assert_inventory_invariants(rec, stdout, self.fixtures["/matched-hadoop-121"]["forbidden_in_output"])
        self.assertEqual(data["assessment"]["outcome"], "matched")
        self.assertEqual(data["identity"]["observed"]["version"], "1.2.1")
        self.assertEqual(obs["version"], "1.2.1")
        self.assertEqual(obs["revision"], "r1503152")
        self.assertEqual(obs["compiled_date"], "2013-07-22T15:23:09Z")
        self.assertTrue(obs["compiled_builder_omitted"])
        self.assertTrue(obs["local_logs_link_present"])

        self.server.reset_counts()
        rec2, stdout2, conns2, reqs2 = self.exec_target(args_obj={"path": "/matched-no-builder"})
        data2 = rec2["output"]["data"]
        obs2 = data2["assessment"]["observations"]
        MEASURED_RUNS.append(("matched_no_builder", len(reqs2), rec2["status"], rec2["verdict"], data2["assessment"]["outcome"]))
        self.assertEqual(conns2, 1)
        self.assertEqual(len(reqs2), 1)
        self.assert_inventory_invariants(rec2, stdout2, [])
        self.assertEqual(data2["assessment"]["outcome"], "matched")
        self.assertEqual(obs2["version"], "1.0.4")
        self.assertNotIn("revision", obs2)
        self.assertEqual(obs2["compiled_date"], "Mon Jan 10 08:00:00 UTC 2011")
        self.assertFalse(obs2["compiled_builder_omitted"])
        self.assertFalse(obs2["local_logs_link_present"])

    def test_04_negative_responses_and_supplied_identity_independence(self) -> None:
        # 404 with supplied hadoop-tasktracker + Apache Hadoop MUST NOT echo supplied identity into observed.
        rec, stdout, conns, reqs = self.exec_target(
            service="hadoop-tasktracker",
            product="Apache Hadoop",
            args_obj={"path": "/negative-404"},
        )
        data = rec["output"]["data"]
        obs = data["assessment"]["observations"]
        MEASURED_RUNS.append(("negative_404_supplied_hadoop", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
        self.assertEqual(conns, 1)
        self.assertEqual(len(reqs), 1)
        self.assert_inventory_invariants(rec, stdout, [])
        self.assertEqual(data["assessment"]["outcome"], "not_matched")
        self.assertEqual(obs["classification"], "not_found")
        self.assertEqual(data["reason"]["code"], "not_found")
        self.assertEqual(data["identity"]["supplied"]["service"], "hadoop-tasktracker")
        self.assertEqual(data["identity"]["supplied"]["product"], "Apache Hadoop")
        self.assertEqual(data["identity"]["observed"]["service"], "http")
        self.assertNotIn("product", data["identity"]["observed"])

        negative_cases = [
            ("/negative-generic-200", "not_matched", "not_tasktracker", []),
            ("/negative-jobtracker-200", "not_matched", "not_tasktracker", self.fixtures["/negative-jobtracker-200"]["forbidden_in_output"]),
            ("/negative-json-200", "not_matched", "non_html_content_type", []),
            ("/negative-empty-200", "not_matched", "empty_response", []),
            ("/binary-control-200", "not_matched", "non_text_body", []),
            ("/binary-non-utf8-200", "unavailable", "request_failed", []),
            ("/partial-uncorroborated", "inconclusive", "insufficient_corroboration", []),
        ]
        for path, expected_outcome, expected_cls, forbidden in negative_cases:
            with self.subTest(path=path):
                self.server.reset_counts()
                rec_n, stdout_n, conns_n, reqs_n = self.exec_target(
                    service="http",
                    product="Apache Hadoop",
                    args_obj={"path": path},
                )
                data_n = rec_n["output"]["data"]
                obs_n = data_n["assessment"]["observations"]
                MEASURED_RUNS.append((f"neg:{path.lstrip('/')}", len(reqs_n), rec_n["status"], rec_n["verdict"], data_n["assessment"]["outcome"]))
                self.assertEqual(conns_n, 1)
                self.assertEqual(len(reqs_n), 1)
                self.assert_no_credentials_sent(reqs_n)
                self.assert_inventory_invariants(rec_n, stdout_n, forbidden)
                self.assertEqual(data_n["assessment"]["outcome"], expected_outcome)
                self.assertEqual(obs_n["classification"], expected_cls)
                self.assertNotIn("product", data_n["identity"]["observed"])
                self.assertNotEqual(data_n["identity"]["observed"].get("service"), "hadoop-tasktracker")

    def test_05_soft_404_responses(self) -> None:
        for path in ("/soft-404-generic", "/soft-404-tricky"):
            with self.subTest(path=path):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.exec_target(
                    service="hadoop-tasktracker",
                    product="Apache Hadoop",
                    args_obj={"path": path},
                )
                data = rec["output"]["data"]
                obs = data["assessment"]["observations"]
                MEASURED_RUNS.append((f"soft404:{path.lstrip('/')}", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assertEqual(conns, 1)
                self.assertEqual(len(reqs), 1)
                self.assert_no_credentials_sent(reqs)
                self.assert_inventory_invariants(rec, stdout, self.fixtures[path]["forbidden_in_output"])
                self.assertEqual(data["assessment"]["outcome"], "not_matched")
                self.assertEqual(obs["classification"], "soft_404")
                self.assertEqual(data["reason"]["code"], "soft_404")
                self.assertNotIn("product", data["identity"]["observed"])

    def test_06_truncated_denied_auth_and_no_redirect_following(self) -> None:
        # 1) Truncated before corroborating markers -> inconclusive / truncated_response
        rec_t, stdout_t, conns_t, reqs_t = self.exec_target(args_obj={"path": "/truncated-before-markers"})
        data_t = rec_t["output"]["data"]
        obs_t = data_t["assessment"]["observations"]
        MEASURED_RUNS.append(("truncated_before_markers", len(reqs_t), rec_t["status"], rec_t["verdict"], data_t["assessment"]["outcome"]))
        self.assertEqual(conns_t, 1)
        self.assertEqual(len(reqs_t), 1)
        self.assert_inventory_invariants(rec_t, stdout_t, ["tracker_trunc01.internal", "bob", "abcdef1234"])
        self.assertEqual(data_t["assessment"]["outcome"], "inconclusive")
        self.assertEqual(obs_t["classification"], "truncated_response")
        self.assertTrue(obs_t["body_truncated"])
        self.assertEqual(data_t["reason"]["code"], "truncated_response")

        # 2) Truncated AFTER top corroborating markers (large running-tasks table) -> matched, zero task rows leaked
        self.server.reset_counts()
        rec_m, stdout_m, conns_m, reqs_m = self.exec_target(args_obj={"path": "/truncated-after-markers"})
        data_m = rec_m["output"]["data"]
        obs_m = data_m["assessment"]["observations"]
        MEASURED_RUNS.append(("truncated_after_markers", len(reqs_m), rec_m["status"], rec_m["verdict"], data_m["assessment"]["outcome"]))
        self.assertEqual(conns_m, 1)
        self.assertEqual(len(reqs_m), 1)
        self.assert_inventory_invariants(
            rec_m,
            stdout_m,
            [
                "big02.corp.internal",
                "10.55.66.77",
                "bigbuilduser",
                "internal-branch",
                "attempt_20261210_9999_m_000000_0",
                "secret_worker_0",
            ],
        )
        self.assertEqual(data_m["assessment"]["outcome"], "matched")
        self.assertTrue(obs_m["body_truncated"])
        self.assertEqual(obs_m["version"], "1.2.1")
        self.assertEqual(obs_m["revision"], "r1503152")
        self.assertEqual(obs_m["compiled_date"], "Mon Jul 22 15:23:09 UTC 2013")
        self.assertTrue(obs_m["compiled_builder_omitted"])

        # 3) Denied (403), Auth (401, 200 login wall), Redirects (302 login & generic — strictly 1 request, never followed)
        denied_auth_cases = [
            ("/denied-403", "access_denied", "access_denied"),
            ("/auth-401", "auth_required", "auth_required"),
            ("/redirect-302-login", "auth_required", "auth_required"),
            ("/redirect-302-generic", "redirect", "redirect_not_followed"),
            ("/login-wall-200", "auth_required", "auth_required"),
        ]
        for path, expected_cls, expected_reason in denied_auth_cases:
            with self.subTest(path=path):
                self.server.reset_counts()
                rec_d, stdout_d, conns_d, reqs_d = self.exec_target(args_obj={"path": path})
                data_d = rec_d["output"]["data"]
                obs_d = data_d["assessment"]["observations"]
                MEASURED_RUNS.append((f"denied_auth:{path.lstrip('/')}", len(reqs_d), rec_d["status"], rec_d["verdict"], data_d["assessment"]["outcome"]))
                self.assertEqual(conns_d, 1)
                self.assertEqual(len(reqs_d), 1, f"{path} must never follow redirects or issue follow-up requests")
                self.assert_no_credentials_sent(reqs_d)
                self.assert_inventory_invariants(rec_d, stdout_d, self.fixtures[path]["forbidden_in_output"])
                self.assertEqual(data_d["assessment"]["outcome"], "inconclusive")
                self.assertEqual(obs_d["classification"], expected_cls)
                self.assertEqual(data_d["reason"]["code"], expected_reason)

    def test_07_nonstandard_service_unknown_fingerprint_and_nonstandard_port(self) -> None:
        self.assertNotEqual(self.server.port, 50060)

        # Default permissive mode runs with empty service, unknown service, and nonstandard service names.
        for label, service_arg, extra_cli in [
            ("permissive_missing_service_offport", None, []),
            ("permissive_unknown_service_offport", "unknown", []),
            ("permissive_nonstandard_service", "custom-hadoop-portal", []),
            ("permissive_strict_id_cli_flag", "custom-hadoop-portal", ["--strict-identification"]),
        ]:
            with self.subTest(case=label):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.exec_target(service=service_arg, extra_cli=extra_cli)
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assertEqual(conns, 1)
                self.assertEqual(len(reqs), 1)
                self.assertEqual(reqs[0]["path"], "/tasktracker.jsp")
                self.assert_no_credentials_sent(reqs)
                self.assert_inventory_invariants(rec, stdout, self.fixtures["/tasktracker.jsp"]["forbidden_in_output"])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(data["assessment"]["outcome"], "matched")
                self.assertEqual(data["identity"]["observed"]["service"], "hadoop-tasktracker")
                self.assertEqual(data["identity"]["observed"]["product"], "Apache Hadoop")
                if service_arg is None:
                    self.assertNotIn("service", data["identity"]["supplied"])
                else:
                    self.assertEqual(data["identity"]["supplied"]["service"], service_arg)

        # Non-HTTP banner on nonstandard service in permissive mode -> bounded 1 attempt, unavailable, no false positive.
        rec_b, stdout_b, _, _ = self.exec_target(port=self.non_http_server.port, service="custom-banner")
        data_b = rec_b["output"]["data"]
        MEASURED_RUNS.append(("permissive_non_http_banner", self.non_http_server.connections, rec_b["status"], rec_b["verdict"], data_b["assessment"]["outcome"]))
        self.assertEqual(self.non_http_server.connections, 1)
        self.assert_inventory_invariants(rec_b, stdout_b, [])
        self.assertEqual(rec_b["status"], "completed")
        self.assertEqual(data_b["assessment"]["outcome"], "unavailable")
        self.assertEqual(data_b["io"]["requests_failed"], 1)

    def test_08_disabled_strict_zero_wire_guards_and_cred_arg_isolation(self) -> None:
        zero_wire_skip_cases = [
            ("disabled_mode", dict(service="hadoop-tasktracker", args_obj={"dispatch_mode": "disabled"}), "code=dispatch_disabled"),
            ("strict_missing_service", dict(service=None, args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_missing"),
            ("strict_unknown_service", dict(service="unknown", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_missing"),
            ("strict_nonstandard_service", dict(service="custom-hadoop-portal", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("strict_ssh_service", dict(service="ssh", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("strict_conflicting_product", dict(service="http", product="nginx", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("udp_protocol", dict(service="http", protocol="udp"), ""),
            ("closed_state", dict(service="http", state="closed"), "code=endpoint_closed"),
            ("filtered_state", dict(service="http", state="filtered"), "code=endpoint_filtered"),
            ("closed_filtered_state", dict(service="http", state="closed|filtered"), "code=endpoint_closed_or_filtered"),
            ("port_zero", dict(service="http", port=0), "code=invalid_port"),
        ]
        for label, kwargs, expected_log in zero_wire_skip_cases:
            with self.subTest(case=label):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.exec_target(**kwargs)
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], "skipped"))
                self.assertEqual(conns, 0, f"{label} unexpectedly opened a TCP connection")
                self.assertEqual(reqs, [], f"{label} unexpectedly sent HTTP requests: {reqs}")
                self.assertEqual(rec["status"], "skipped")
                self.assert_inventory_invariants(rec, stdout, [])
                if expected_log:
                    self.assertIn(expected_log, rec["output"].get("logs", ""))

        # Strict (identity-filtered) mode DOES run when declared service or product matches.
        for label, kwargs in [
            ("strict_matched_service", dict(service="hadoop-tasktracker", args_obj={"dispatch_mode": "identity-filtered"})),
            ("strict_matched_product", dict(product="Apache Hadoop", args_obj={"dispatch_mode": "identity-filtered"})),
        ]:
            with self.subTest(case=label):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.exec_target(**kwargs)
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assertEqual(conns, 1)
                self.assertEqual(len(reqs), 1)
                self.assert_inventory_invariants(rec, stdout, self.fixtures["/tasktracker.jsp"]["forbidden_in_output"])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")
                self.assertEqual(data["assessment"]["outcome"], "matched")

        # Invalid arguments fail cleanly before touching the wire.
        for label, bad_args in [
            ("invalid_abs_url_path", {"path": "http://127.0.0.1/tasktracker.jsp"}),
            ("invalid_authority_path", {"path": "//127.0.0.1/tasktracker.jsp"}),
            ("invalid_fragment_path", {"path": "/tasktracker.jsp#frag"}),
            ("invalid_dispatch_mode", {"dispatch_mode": "aggressive"}),
        ]:
            with self.subTest(case=label):
                self.server.reset_counts()
                rec_e, stdout_e, conns_e, reqs_e = self.exec_target(args_obj=bad_args, expect_rc=1)
                MEASURED_RUNS.append((label, len(reqs_e), rec_e["status"], rec_e["verdict"], "error"))
                self.assertEqual(conns_e, 0)
                self.assertEqual(reqs_e, [])
                self.assertEqual(rec_e["status"], "error")
                self.assert_inventory_invariants(rec_e, stdout_e, [])

        # Credential-like args are ignored: zero credential headers sent and zero echoed into output.
        self.server.reset_counts()
        rec_c, stdout_c, conns_c, reqs_c = self.exec_target(
            args_obj={
                "username": "SECRET_ARG_USER",
                "password": "SECRET_ARG_PASS",
                "authorization": "Basic U0VDUkVUX0FVVEg=",
                "token": "SECRET_ARG_TOKEN",
            }
        )
        self.assertEqual(conns_c, 1)
        self.assertEqual(len(reqs_c), 1)
        self.assert_no_credentials_sent(reqs_c)
        self.assert_inventory_invariants(
            rec_c,
            stdout_c,
            [
                "SECRET_ARG_USER",
                "SECRET_ARG_PASS",
                "U0VDUkVUX0FVVEg=",
                "SECRET_ARG_TOKEN",
                *self.fixtures["/tasktracker.jsp"]["forbidden_in_output"],
            ],
        )

        # Connection refused on a closed ephemeral loopback port -> bounded 1 attempt, unavailable.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        rec_r, stdout_r, _, _ = self.exec_target(port=closed_port, service="hadoop-tasktracker")
        data_r = rec_r["output"]["data"]
        MEASURED_RUNS.append(("connection_refused", 1, rec_r["status"], rec_r["verdict"], data_r["assessment"]["outcome"]))
        self.assertEqual(rec_r["status"], "completed")
        self.assert_inventory_invariants(rec_r, stdout_r, [])
        self.assertEqual(data_r["assessment"]["outcome"], "unavailable")
        self.assertEqual(data_r["io"]["requests_attempted"], 1)
        self.assertEqual(data_r["io"]["requests_failed"], 1)

    def test_09_facts_batch_strict_and_permissive_isolation(self) -> None:
        facts = [
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "service": "hadoop-tasktracker", "state": "open"},
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "service": "custom-portal", "state": "open"},
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "service": "ssh", "state": "open"},
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "service": "http", "state": "closed"},
        ]
        with tempfile.TemporaryDirectory(prefix="tt-facts-") as tmp:
            facts_file = pathlib.Path(tmp) / "facts.json"
            facts_file.write_text(json.dumps(facts), encoding="utf-8")

            # Strict identity-filtered batch: only hadoop-tasktracker hits the wire (1 request total).
            stdout_s, recs_s = self.run_scribe(
                ["--facts", str(facts_file), "--args", json.dumps({"dispatch_mode": "identity-filtered"})]
            )
            conns_s, reqs_s = self.server.snapshot()
            MEASURED_RUNS.append(("facts_batch_strict", len(reqs_s), "batch", "unknown", "1_matched_3_skipped"))
            self.assertEqual(len(recs_s), 4)
            self.assertEqual(conns_s, 1)
            self.assertEqual(len(reqs_s), 1)
            self.assert_no_credentials_sent(reqs_s)
            for rec in recs_s:
                self.assert_inventory_invariants(rec, stdout_s, self.fixtures["/tasktracker.jsp"]["forbidden_in_output"])

            by_svc = {(r["target"].get("service", ""), r["target"].get("state", "")): r for r in recs_s}
            self.assertEqual(by_svc[("hadoop-tasktracker", "open")]["status"], "completed")
            self.assertEqual(by_svc[("hadoop-tasktracker", "open")]["output"]["data"]["assessment"]["outcome"], "matched")
            self.assertEqual(by_svc[("custom-portal", "open")]["status"], "skipped")
            self.assertEqual(by_svc[("ssh", "open")]["status"], "skipped")
            self.assertEqual(by_svc[("http", "closed")]["status"], "skipped")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HadoopTaskTrackerInfoTest)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print("\nMeasured loopback requests per scenario:")
    for name, count, status, verdict, outcome in MEASURED_RUNS:
        print(f"  {name:38s} requests={count} status={status:9s} verdict={verdict:8s} outcome={outcome}")
    raise SystemExit(0 if result.wasSuccessful() else 1)
