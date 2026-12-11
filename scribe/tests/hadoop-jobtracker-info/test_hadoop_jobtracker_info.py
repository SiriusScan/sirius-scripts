#!/usr/bin/env python3
"""Synthetic loopback verification suite for scribe/hadoop-jobtracker-info.lua.

Runs exclusively against ephemeral 127.0.0.1 loopback servers using SCRIBE_CLI
(defaulting to ../scribe-cli). Never contacts external hosts.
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
SCRIPT_PATH = REPO_ROOT / "scribe" / "hadoop-jobtracker-info.lua"
SPEC_PATH = TEST_DIR / "hadoop-jobtracker-info.spec.lua"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.dont_write_bytecode = True
sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


POSITIVE_CLASSIC_HTML = """<!DOCTYPE html>
<html>
<head>
<title>jt01.corp.internal Hadoop Map/Reduce Administration</title>
<link rel="stylesheet" type="text/css" href="/static/hadoop.css">
</head>
<body>
<h1>jt01.corp.internal Hadoop Map/Reduce Administration</h1>
<b>State:</b> RUNNING<br>
<b>Started:</b> Wed May 11 22:33:44 PDT 2011, bob<br>
<b>Version:</b> 0.20.2, f415ef415ef415ef415ef415ef415ef415ef415e<br>
<b>Compiled:</b> Wed May 11 22:33:44 PDT 2011 by bob from internal-release-branch<br>
<b>Identifier:</b> 201111031342<br>
<hr>
<h2>Cluster Summary (Heap Size is 128 MB/966.69 MB)</h2>
<table border="1" cellpadding="5" cellspacing="0">
<tr><th>Running Map Tasks</th><th>Running Reduce Tasks</th><th>Total Submissions</th><th>Nodes</th><th>Occupied Map Slots</th><th>Occupied Reduce Slots</th><th>Map Task Capacity</th><th>Reduce Task Capacity</th><th>Avg. Tasks/Node</th><th>Blacklisted Nodes</th></tr>
<tr><td>2</td><td>1</td><td>15</td><td><a href="machines.jsp?type=active">4</a></td><td>2</td><td>1</td><td>8</td><td>8</td><td>4.00</td><td>0</td></tr>
</table>
<hr>
<h2 id="scheduling_info">Scheduling Information</h2>
<table><tr><td>default</td><td>RUNNING</td></tr></table>
<hr>
<h2 id="running_jobs">Running Jobs</h2>
<table>
<tr><td><b>Jobid</b></td><td><b>Priority</b></td><td><b>User</b></td><td><b>Name</b></td></tr>
<tr><td><a href="jobdetails.jsp?jobid=job_201111031342_0001">job_201111031342_0001</a></td><td>NORMAL</td><td>alice.secret</td><td>payroll_etl_2026</td></tr>
</table>
<hr>
<h2 id="completed_jobs">Completed Jobs</h2>
<table>
<tr><td>job_201111031342_0000</td><td>carol_ops</td><td>customer_pii_export</td></tr>
</table>
<hr>
<h2 id="retired_jobs">Retired Jobs</h2>
<p>tracker1.cluster.internal:50060 10.88.77.66:50060</p>
<hr>
<h2 id="failed_jobs">Failed Jobs</h2>
<p>none</p>
<hr>
<h2 id="local_logs">Local Logs</h2>
<a href="/logs/secret-jt/?token=sentinel_log_token">Log</a> directory, <a href="jobhistoryhome.jsp">Job Tracker History</a>
<hr>
<a href="http://hadoop.apache.org/core">Hadoop</a>, 2011.<br>
</body>
</html>
"""

CLASSIC_FORBIDDEN = [
    "jt01.corp.internal",
    "tracker1.cluster.internal",
    "10.88.77.66",
    "50060",
    "bob",
    "alice.secret",
    "carol_ops",
    "payroll_etl_2026",
    "customer_pii_export",
    "job_201111031342_0001",
    "job_201111031342_0000",
    "201111031342",
    "f415ef415ef415ef415ef415ef415ef415ef415e",
    "internal-release-branch",
    "sentinel_log_token",
    "/logs/secret-jt",
    "sentinel_cookie_never_leak",
]

POSITIVE_NO_VALID_VERSION_HTML = """<html>
<head><title>login-jt02.corp.internal Hadoop Map/Reduce Administration</title></head>
<body>
<h1>login-jt02.corp.internal Hadoop Map/Reduce Administration</h1>
<strong>State:</strong> INITIALIZING<br>
<strong>Version:</strong> custom-by-dave-host, deadbeef<br>
<h2>Cluster Summary</h2>
<h2>Running Jobs</h2>
</body>
</html>
"""

POSITIVE_HADOOP_121_HTML = """<html>
<head><title>mr-master.internal Hadoop Map/Reduce Administration</title></head>
<body>
<h1>mr-master.internal Hadoop Map/Reduce Administration</h1>
<strong>Version:</strong> 1.2.1, r1503152<br/>
<h2>Cluster Summary (Heap Size is 256 MB/1024 MB)</h2>
<table><tr><th>Running Map Tasks</th><th>Running Reduce Tasks</th><th>Total Submissions</th></tr></table>
<h2>Running Jobs</h2>
<h2>Local Logs</h2>
<a href="logs/">Log</a> directory, <a href="jobhistory.jsp?pageno=-1">History</a>
</body>
</html>
"""

CROSS_TASKTRACKER_HTML = """<html>
<title>tracker_w07.corp.internal:10.99.88.77:50060 Task Tracker Status</title>
<body>
<h1>tracker_w07.corp.internal:10.99.88.77:50060 Task Tracker Status</h1>
<b>Version:</b> 0.20.1, f415ef415ef415ef415ef415ef415ef415ef415e<br>
<b>Compiled:</b> Wed May 11 22:33:44 PDT 2011 by bob from unknown<br>
<h2>Running tasks</h2>
<h2>Non-Running Tasks</h2>
<h2>Local Logs</h2>
<a href="/logs/">Log</a> directory
</body>
</html>
"""

CROSS_NAMENODE_HTML = """<html>
<head><title>Hadoop NameNode nn01.corp.internal:8020</title></head>
<body>
<h1>NameNode 'nn01.corp.internal:8020'</h1>
<b>Started:</b> Wed May 11 22:33:44 PDT 2011<br>
<b>Version:</b> 1.2.1, r1503152<br>
<b>Compiled:</b> Mon Jul 22 15:23:09 UTC 2013 by hortonfo<br>
<h2>Cluster Summary</h2>
<table><tr><td>Live Nodes</td><td>4</td></tr><tr><td>Dead Nodes</td><td>0</td></tr></table>
<a href="browseDirectory.jsp">Browse the filesystem</a>
<h2>Local Logs</h2>
<a href="/logs/">Log</a> directory
<a href="http://hadoop.apache.org/core">Hadoop</a>
</body>
</html>
"""

CROSS_DATANODE_HTML = """<html>
<head><title>Hadoop DFSDirectoryListing</title></head>
<body>
<h1>Contents of directory /</h1>
<form action="browseDirectory.jsp"><input name="dir" value="/"></form>
<a href="dfshealth.jsp">Go back to DFS home</a>
<h2>Local logs</h2><a href="/logs/">Log</a> directory
</body>
</html>
"""

CROSS_YARN_RM_HTML = """<html>
<head><title>All Applications</title></head>
<body>
<h1>All Applications</h1>
<h2>Cluster Metrics</h2>
<table><tr><th>Apps Submitted</th><th>Apps Running</th><th>Active Nodes</th></tr></table>
</body>
</html>
"""

CROSS_APACHE_STATUS_HTML = """<html>
<head><title>Apache Status</title></head>
<body>
<h1>Apache Server Status for web01.internal (via 10.1.2.3)</h1>
<dl><dt>Server Version: Apache/2.4.58</dt><dt>Server MPM: event</dt></dl>
</body>
</html>
"""

SOFT_404_TRICKY_HTML = """<html>
<head><title>404 Not Found - Hadoop Map/Reduce Administration</title></head>
<body>
<h1>Error 404: Page Not Found</h1>
<p>Cannot GET /jobtracker.jsp</p>
<b>Version:</b> 0.20.2, deadbeef<br>
<h2>Cluster Summary</h2>
<h2>Running Jobs</h2>
</body>
</html>
"""

LOGIN_WALL_200_HTML = """<html>
<head><title>Sign In - Hadoop Map/Reduce Administration</title></head>
<body>
<h1>Sign In</h1>
<form action="/login" method="post">
<input type="text" name="username">
<input type="password" name="password">
</form>
<h2>Cluster Summary</h2>
<h2>Running Jobs</h2>
</body>
</html>
"""

PARTIAL_UNCORROBORATED_HTML = """<html>
<head><title>Hadoop Map/Reduce Administration</title></head>
<body><p>Maintenance placeholder page.</p></body>
</html>
"""

TRUNCATED_BEFORE_HTML = (
    "<html><head><title>jt-trunc.internal Hadoop Map/Reduce Administration</title></head><body>"
    + "<!-- " + ("P" * 18000) + " -->"
    + "<b>Version:</b> 0.20.2, abcdef1234<br><h2>Cluster Summary</h2><h2>Running Jobs</h2></body></html>"
)

TRUNCATED_AFTER_HTML = (
    "<html><head><title>jt-big.corp.internal Hadoop Map/Reduce Administration</title></head><body>"
    "<h1>jt-big.corp.internal Hadoop Map/Reduce Administration</h1>"
    "<b>State:</b> RUNNING<br>"
    "<b>Version:</b> 1.2.1, r1503152<br>"
    "<b>Compiled:</b> Mon Jul 22 15:23:09 UTC 2013 by bigbuilder<br>"
    "<h2>Cluster Summary</h2>"
    "<table><tr><th>Running Map Tasks</th><th>Running Reduce Tasks</th></tr></table>"
    "<h2>Running Jobs</h2><table>"
    + "".join(
        f"<tr><td>job_20261210_{i:04d}</td><td>secret_user_{i}</td><td>secret_job_name_{i}</td></tr>\n"
        for i in range(250)
    )
    + "</table><h2>Local Logs</h2><a href=\"/logs/\">Log</a></body></html>"
)

_TRUNC_MID_PREFIX = (
    "<html><head><title>Hadoop Map/Reduce Administration</title></head><body>"
    "<h1>Hadoop Map/Reduce Administration</h1>"
    "<h2>Cluster Summary</h2><h2>Running Jobs</h2>"
)
TRUNCATED_MID_VERSION_HTML = (
    _TRUNC_MID_PREFIX
    + "<!-- " + ("Z" * (16384 - len(_TRUNC_MID_PREFIX) - 24)) + " -->"
    + "<b>Version:</b> 1.2.1, r1503152<br></body></html>"
)


class LoopbackHTTPServer:
    """Ephemeral 127.0.0.1 raw-socket HTTP/1.1 fixture server with wire counting."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[dict] = []
        self.status = 200
        self.reason = "OK"
        self.headers: list[tuple[str, str]] = [("Content-Type", "text/html; charset=utf-8")]
        self.body: bytes = b""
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

    def configure(
        self,
        *,
        status: int = 200,
        reason: str = "OK",
        headers: list[tuple[str, str]] | None = None,
        body: str | bytes = "",
    ) -> None:
        with self.lock:
            self.connections = 0
            self.requests.clear()
            self.status = status
            self.reason = reason
            self.headers = (
                list(headers)
                if headers is not None
                else [("Content-Type", "text/html; charset=utf-8")]
            )
            self.body = body.encode("utf-8") if isinstance(body, str) else body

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
            req_headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    req_headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append({"method": method, "path": path, "headers": req_headers})
                status, reason = self.status, self.reason
                headers = list(self.headers)
                body = self.body

            resp_lines = [f"HTTP/1.1 {status} {reason}"]
            for k, v in headers:
                resp_lines.append(f"{k}: {v}")
            resp_lines.append(f"Content-Length: {len(body)}")
            resp_lines.append("Connection: close")
            payload = ("\r\n".join(resp_lines) + "\r\n\r\n").encode("latin-1") + body
            conn.sendall(payload)


class NonHttpBannerServer:
    """Ephemeral 127.0.0.1 TCP server returning a non-HTTP banner."""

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


class HadoopJobTrackerInfoTest(unittest.TestCase):
    server: LoopbackHTTPServer
    non_http_server: NonHttpBannerServer

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        cls.server = LoopbackHTTPServer()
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
            "--dialect", "sirius",
            "--script", str(SCRIPT_PATH),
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
        cli = [
            "--host", "127.0.0.1",
            "--port", str(self.server.port if port is None else port),
            "--protocol", protocol,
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

    def assert_single_fixed_get(self, conns: int, reqs: list[dict]) -> None:
        self.assertEqual(conns, 1)
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["method"], "GET")
        self.assertEqual(reqs[0]["path"], "/jobtracker.jsp")
        hdrs = reqs[0]["headers"]
        for forbidden in ("authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"):
            self.assertNotIn(forbidden, hdrs)

    def assert_invariants(self, rec: dict, stdout: str, forbidden: list[str]) -> None:
        self.assertEqual(rec.get("verdict"), "unknown")
        output = rec.get("output") or {}
        self.assertEqual(output.get("findings") or [], [])
        if rec.get("status") == "completed":
            data = output["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "hadoop-jobtracker-info")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertEqual(data["io"]["requests_attempted"], 1)
        for secret in forbidden:
            self.assertNotIn(secret, stdout, f"sensitive sentinel leaked: {secret!r}")

    def test_01_reproducible_compose_check_list_and_plan(self) -> None:
        _, check_recs = self.run_scribe(["--check"])
        self.assertEqual(len(check_recs), 1)
        self.assertEqual(check_recs[0]["status"], "checked")

        _, list_recs = self.run_scribe(["--list-modules"])
        self.assertEqual(len(list_recs), 1)
        self.assertEqual(list_recs[0]["dialect"], "sirius")
        self.assertEqual(list_recs[0]["match"], {"protocols": ["tcp"]})
        self.assertEqual(list_recs[0]["warnings"], [])

        _, plan_recs = self.run_scribe(
            ["--plan", "--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "tcp"]
        )
        conns, reqs = self.server.snapshot()
        self.assertEqual(len(plan_recs), 1)
        self.assertEqual(plan_recs[0]["status"], "skipped")
        self.assertEqual((conns, reqs), (0, []))

        spec_src = SPEC_PATH.read_text(encoding="utf-8")
        composed_a = compose.compose_source(spec_src)
        composed_b = compose.compose_source(spec_src)
        self.assertEqual(composed_a, composed_b)
        self.assertEqual(SCRIPT_PATH.read_text(encoding="utf-8"), composed_a)

    def test_02_positive_classic_variants_and_privacy(self) -> None:
        self.server.configure(
            status=200,
            headers=[
                ("Content-Type", "text/html; charset=utf-8"),
                ("Server", "Jetty(6.1.26)"),
                ("Set-Cookie", "JSESSIONID=sentinel_cookie_never_leak; HttpOnly"),
            ],
            body=POSITIVE_CLASSIC_HTML,
        )
        rec, stdout, conns, reqs = self.exec_target(service="hadoop-jobtracker")
        data = rec["output"]["data"]
        obs = data["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_classic_0.20.2", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))

        self.assert_single_fixed_get(conns, reqs)
        self.assert_invariants(rec, stdout, CLASSIC_FORBIDDEN)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "observation_only")

        observed = data["identity"]["observed"]
        self.assertEqual(observed["service"], "hadoop-jobtracker")
        self.assertEqual(observed["product"], "Apache Hadoop")
        self.assertEqual(observed["version"], "0.20.2")
        self.assertEqual(observed["confidence"], "high")

        self.assertEqual(obs["checked_path"], "/jobtracker.jsp")
        self.assertEqual(obs["classification"], "jobtracker_status")
        self.assertEqual(obs["version"], "0.20.2")
        self.assertEqual(obs["sections_detected_count"], 7)
        self.assertTrue(obs["cluster_summary_section"])
        self.assertTrue(obs["scheduling_info_section"])
        self.assertTrue(obs["running_jobs_section"])
        self.assertTrue(obs["completed_jobs_section"])
        self.assertTrue(obs["retired_jobs_section"])
        self.assertTrue(obs["failed_jobs_section"])
        self.assertTrue(obs["local_logs_section"])
        self.assertTrue(obs["local_logs_link_present"])
        self.assertTrue(obs["job_history_link_present"])
        self.assertTrue(obs["tasktracker_nodes_link_present"])
        self.assertFalse(obs["body_truncated"])

        # Hadoop 1.2.1 with <strong> tags
        self.server.configure(status=200, body=POSITIVE_HADOOP_121_HTML)
        rec2, stdout2, conns2, reqs2 = self.exec_target()
        data2 = rec2["output"]["data"]
        MEASURED_RUNS.append(("positive_hadoop_1.2.1", len(reqs2), rec2["status"], rec2["verdict"], data2["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns2, reqs2)
        self.assert_invariants(rec2, stdout2, ["mr-master.internal", "r1503152"])
        self.assertEqual(data2["assessment"]["outcome"], "observed")
        self.assertEqual(data2["identity"]["observed"]["version"], "1.2.1")
        self.assertTrue(data2["assessment"]["observations"]["job_history_link_present"])

        # Invalid/non-numeric version omitted; login-prefixed hostname does not falsely trigger login wall
        self.server.configure(status=200, body=POSITIVE_NO_VALID_VERSION_HTML)
        rec3, stdout3, conns3, reqs3 = self.exec_target()
        data3 = rec3["output"]["data"]
        MEASURED_RUNS.append(("positive_no_valid_version", len(reqs3), rec3["status"], rec3["verdict"], data3["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns3, reqs3)
        self.assert_invariants(rec3, stdout3, ["login-jt02.corp.internal", "dave", "deadbeef", "custom-by-dave-host"])
        self.assertEqual(data3["assessment"]["outcome"], "observed")
        self.assertEqual(data3["identity"]["observed"]["product"], "Apache Hadoop")
        self.assertNotIn("version", data3["identity"]["observed"])
        self.assertNotIn("version", data3["assessment"]["observations"])

    def test_03_negative_and_soft_404_cases(self) -> None:
        cases = [
            ("neg_404_supplied_jt", 404, [("Content-Type", "text/html")], "<html><title>404</title></html>", "not_matched", "not_found", []),
            ("neg_generic_200", 200, [("Content-Type", "text/html")], "<html><title>Portal</title><body><h1>Welcome</h1></body></html>", "not_matched", "not_jobtracker", []),
            ("neg_soft_404_tricky", 200, [("Content-Type", "text/html")], SOFT_404_TRICKY_HTML, "not_matched", "soft_404", ["deadbeef"]),
            ("neg_json_200", 200, [("Content-Type", "application/json")], '{"title":"Hadoop Map/Reduce Administration"}', "not_matched", "non_html_content_type", []),
            ("neg_empty_200", 200, [("Content-Type", "text/html")], "  \r\n ", "not_matched", "empty_response", []),
            ("neg_binary_200", 200, [("Content-Type", "text/html")], b"\x00\x01\x02\x03\x04\x05\x00Hadoop Map/Reduce Administration", "not_matched", "non_text_body", []),
            ("neg_partial_heading_only", 200, [("Content-Type", "text/html")], PARTIAL_UNCORROBORATED_HTML, "inconclusive", "insufficient_corroboration", []),
        ]
        for label, status, hdrs, body, exp_outcome, exp_cls, forbidden in cases:
            with self.subTest(case=label):
                self.server.configure(status=status, headers=hdrs, body=body)
                rec, stdout, conns, reqs = self.exec_target(service="hadoop-jobtracker", product="Apache Hadoop")
                data = rec["output"]["data"]
                obs = data["assessment"]["observations"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, forbidden)
                self.assertEqual(data["assessment"]["outcome"], exp_outcome)
                self.assertEqual(obs["classification"], exp_cls)
                self.assertNotIn("product", data["identity"]["observed"])
                self.assertNotEqual(data["identity"]["observed"].get("service"), "hadoop-jobtracker")

    def test_04_cross_product_rejection(self) -> None:
        cross_cases = [
            ("cross_tasktracker", CROSS_TASKTRACKER_HTML, ["tracker_w07.corp.internal", "10.99.88.77", "bob"]),
            ("cross_namenode", CROSS_NAMENODE_HTML, ["nn01.corp.internal", "hortonfo"]),
            ("cross_datanode", CROSS_DATANODE_HTML, []),
            ("cross_yarn_rm", CROSS_YARN_RM_HTML, []),
            ("cross_apache_status", CROSS_APACHE_STATUS_HTML, ["web01.internal", "10.1.2.3"]),
        ]
        for label, html, forbidden in cross_cases:
            with self.subTest(case=label):
                self.server.configure(status=200, body=html)
                rec, stdout, conns, reqs = self.exec_target(service="http", product="Apache Hadoop")
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, forbidden)
                self.assertEqual(data["assessment"]["outcome"], "not_matched")
                self.assertEqual(data["assessment"]["observations"]["classification"], "not_jobtracker")
                self.assertNotIn("product", data["identity"]["observed"])

    def test_05_login_auth_denied_and_no_redirect_follow(self) -> None:
        auth_cases = [
            ("auth_401", 401, [("WWW-Authenticate", 'Basic realm="SentinelJTRealm"')], "Auth required", "auth_required", "auth_required", ["SentinelJTRealm"]),
            ("denied_403", 403, [("Content-Type", "text/html")], "<html>Denied for secret_admin_user</html>", "access_denied", "access_denied", ["secret_admin_user"]),
            ("redirect_302_login", 302, [("Location", "https://sso.sentinel.internal/auth/login?next=%2Fjobtracker.jsp&user=erin.secret")], "Moved", "auth_required", "auth_required", ["sso.sentinel.internal", "erin.secret"]),
            ("redirect_302_generic", 302, [("Location", "http://jt02.cluster.internal:50030/jobtracker.jsp")], "Moved", "redirect", "redirect_not_followed", ["jt02.cluster.internal"]),
            ("login_wall_200", 200, [("Content-Type", "text/html")], LOGIN_WALL_200_HTML, "auth_required", "auth_required", []),
        ]
        for label, status, hdrs, body, exp_cls, exp_reason, forbidden in auth_cases:
            with self.subTest(case=label):
                self.server.configure(status=status, headers=hdrs, body=body)
                rec, stdout, conns, reqs = self.exec_target()
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, forbidden)
                self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                self.assertEqual(data["assessment"]["observations"]["classification"], exp_cls)
                self.assertEqual(data["reason"]["code"], exp_reason)

    def test_06_truncated_responses(self) -> None:
        # 1) Truncated before corroboration -> inconclusive
        self.server.configure(status=200, body=TRUNCATED_BEFORE_HTML)
        rec, stdout, conns, reqs = self.exec_target()
        data = rec["output"]["data"]
        MEASURED_RUNS.append(("truncated_before_markers", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns, reqs)
        self.assert_invariants(rec, stdout, ["jt-trunc.internal", "abcdef1234"])
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["assessment"]["observations"]["classification"], "truncated_response")
        self.assertTrue(data["assessment"]["observations"]["body_truncated"])

        # 2) Truncated after top corroboration (large running jobs table) -> observed, zero job rows leaked
        self.server.configure(status=200, body=TRUNCATED_AFTER_HTML)
        rec2, stdout2, conns2, reqs2 = self.exec_target()
        data2 = rec2["output"]["data"]
        MEASURED_RUNS.append(("truncated_after_markers", len(reqs2), rec2["status"], rec2["verdict"], data2["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns2, reqs2)
        self.assert_invariants(rec2, stdout2, ["jt-big.corp.internal", "bigbuilder", "job_20261210_0000", "secret_user_0", "secret_job_name_0"])
        self.assertEqual(data2["assessment"]["outcome"], "observed")
        self.assertTrue(data2["assessment"]["observations"]["body_truncated"])
        self.assertEqual(data2["identity"]["observed"]["version"], "1.2.1")

        # 3) Truncated mid-version -> observed from sections, partial version omitted
        self.server.configure(status=200, body=TRUNCATED_MID_VERSION_HTML)
        rec3, stdout3, conns3, reqs3 = self.exec_target()
        data3 = rec3["output"]["data"]
        MEASURED_RUNS.append(("truncated_mid_version", len(reqs3), rec3["status"], rec3["verdict"], data3["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns3, reqs3)
        self.assert_invariants(rec3, stdout3, ["r1503152"])
        self.assertEqual(data3["assessment"]["outcome"], "observed")
        self.assertTrue(data3["assessment"]["observations"]["body_truncated"])
        self.assertNotIn("version", data3["identity"]["observed"])

    def test_07_permissive_unknown_conflicting_offport_and_transport_errors(self) -> None:
        self.assertNotEqual(self.server.port, 50030)
        for label, svc, prod, extra in [
            ("permissive_missing_offport", None, None, []),
            ("permissive_unknown_offport", "unknown", None, []),
            ("permissive_conflicting_svc", "ssh", None, []),
            ("permissive_conflicting_prod", "http", "nginx", []),
            ("permissive_strict_id_flag", "custom-portal", "nginx", ["--strict-identification"]),
        ]:
            with self.subTest(case=label):
                self.server.configure(status=200, body=POSITIVE_CLASSIC_HTML)
                rec, stdout, conns, reqs = self.exec_target(service=svc, product=prod, extra_cli=extra)
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, CLASSIC_FORBIDDEN)
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
                self.assertEqual(data["assessment"]["outcome"], "observed")
                self.assertEqual(data["identity"]["observed"]["product"], "Apache Hadoop")

        # Non-HTTP banner -> 1 bounded attempt, unavailable
        rec_b, stdout_b, _, _ = self.exec_target(port=self.non_http_server.port, service="custom-banner")
        data_b = rec_b["output"]["data"]
        MEASURED_RUNS.append(("non_http_banner", self.non_http_server.connections, rec_b["status"], rec_b["verdict"], data_b["assessment"]["outcome"]))
        self.assertEqual(self.non_http_server.connections, 1)
        self.assert_invariants(rec_b, stdout_b, [])
        self.assertEqual(data_b["assessment"]["outcome"], "unavailable")

        # Connection refused -> 1 bounded attempt, unavailable
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        rec_r, stdout_r, _, _ = self.exec_target(port=closed_port, service="hadoop-jobtracker")
        data_r = rec_r["output"]["data"]
        MEASURED_RUNS.append(("connection_refused", 1, rec_r["status"], rec_r["verdict"], data_r["assessment"]["outcome"]))
        self.assert_invariants(rec_r, stdout_r, [])
        self.assertEqual(data_r["assessment"]["outcome"], "unavailable")
        self.assertEqual(data_r["io"]["requests_failed"], 1)

    def test_08_strict_disabled_guards_invalid_args_and_confidence_filter(self) -> None:
        self.server.configure(status=200, body=POSITIVE_CLASSIC_HTML)
        zero_wire_skips = [
            ("disabled_mode", dict(service="hadoop-jobtracker", args_obj={"dispatch_mode": "disabled"}), "code=dispatch_disabled"),
            ("strict_missing_service", dict(service=None, args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_missing"),
            ("strict_unknown_service", dict(service="unknown", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_missing"),
            ("strict_ssh_service", dict(service="ssh", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("strict_conflicting_product", dict(service="http", product="nginx", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("udp_protocol", dict(service="http", protocol="udp"), ""),
            ("closed_state", dict(service="http", state="closed"), "code=endpoint_closed"),
            ("filtered_state", dict(service="http", state="filtered"), "code=endpoint_filtered"),
            ("port_zero", dict(service="http", port=0), "code=invalid_port"),
        ]
        for label, kwargs, expected_log in zero_wire_skips:
            with self.subTest(case=label):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.exec_target(**kwargs)
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], "skipped"))
                self.assertEqual((conns, reqs), (0, []), f"{label} touched wire")
                self.assertEqual(rec["status"], "skipped")
                self.assert_invariants(rec, stdout, [])
                if expected_log:
                    self.assertIn(expected_log, rec["output"].get("logs", ""))

        # Strict identity-filtered runs on matching service/product (including Jetty)
        for label, kwargs in [
            ("strict_matched_service", dict(service="hadoop-jobtracker", args_obj={"dispatch_mode": "identity-filtered"})),
            ("strict_matched_product", dict(product="Apache Hadoop", args_obj={"dispatch_mode": "identity-filtered"})),
            ("strict_matched_jetty", dict(service="http", product="Jetty", args_obj={"dispatch_mode": "identity-filtered"})),
        ]:
            with self.subTest(case=label):
                self.server.configure(status=200, body=POSITIVE_CLASSIC_HTML)
                rec, stdout, conns, reqs = self.exec_target(**kwargs)
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, CLASSIC_FORBIDDEN)
                self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")
                self.assertEqual(data["assessment"]["outcome"], "observed")

        # Unsupported/invalid args rejected before dialing (zero wire, zero secret echo)
        for label, bad_args, forbidden in [
            ("reject_path_override", {"path": "/machines.jsp"}, []),
            ("reject_userinfo_arg", {"userinfo": True}, []),
            ("reject_cred_args", {"username": "SECRET_USER", "password": "SECRET_PASS"}, ["SECRET_USER", "SECRET_PASS"]),
            ("reject_bad_dispatch_mode", {"dispatch_mode": "aggressive"}, []),
        ]:
            with self.subTest(case=label):
                self.server.reset_counts()
                rec, stdout, conns, reqs = self.exec_target(args_obj=bad_args, expect_rc=1)
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], "error"))
                self.assertEqual((conns, reqs), (0, []))
                self.assertEqual(rec["status"], "error")
                self.assert_invariants(rec, stdout, forbidden)

        # Confidence-gated skip_conflicting_product_at via --facts
        reports_confidence = False
        with tempfile.TemporaryDirectory(prefix="jt-conf-") as tmp:
            facts_path = pathlib.Path(tmp) / "facts.json"
            for label, prod, score in [
                ("conf_weak_conflict", "nginx", 0.4),
                ("conf_strong_conflict", "nginx", 0.95),
                ("conf_strong_matching", "Apache Hadoop", 0.95),
            ]:
                self.server.configure(status=200, body=POSITIVE_CLASSIC_HTML)
                facts_path.write_text(json.dumps([{
                    "host": "127.0.0.1",
                    "port": self.server.port,
                    "protocol": "tcp",
                    "service": "http",
                    "product": prod,
                    "confidence": score,
                    "state": "open",
                }]), encoding="utf-8")
                stdout, recs = self.run_scribe([
                    "--facts", str(facts_path),
                    "--args", json.dumps({"skip_conflicting_product_at": 0.9}),
                ])
                conns, reqs = self.server.snapshot()
                rec = recs[0]
                if label == "conf_weak_conflict" and rec["status"] == "completed":
                    reports_confidence = rec["output"]["data"]["identity"]["supplied"].get("confidence") == score
                expect_skip = (label == "conf_strong_conflict") and reports_confidence
                outcome = "skipped" if rec["status"] == "skipped" else rec["output"]["data"]["assessment"]["outcome"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], outcome))
                self.assertEqual(rec["status"], "skipped" if expect_skip else "completed")
                self.assertEqual((conns, len(reqs)), (0, 0) if expect_skip else (1, 1))
                self.assert_invariants(rec, stdout, CLASSIC_FORBIDDEN)
                if expect_skip:
                    self.assertIn("code=conflicting_product", rec["output"].get("logs", ""))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HadoopJobTrackerInfoTest)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print(f"\nSCRIBE_CLI={SCRIBE_CLI}")
    print("Measured loopback requests per scenario:")
    for name, count, status, verdict, outcome in MEASURED_RUNS:
        print(f"  {name:30s} requests={count} status={status:9s} verdict={verdict:8s} outcome={outcome}")
    raise SystemExit(0 if result.wasSuccessful() else 1)
