#!/usr/bin/env python3
"""Synthetic loopback verification suite for scribe/flume-master-info.lua.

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
SCRIPT_PATH = REPO_ROOT / "scribe" / "flume-master-info.lua"
SPEC_PATH = TEST_DIR / "flume-master-info.spec.lua"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.dont_write_bytecode = True
sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


POSITIVE_CLASSIC_HTML = """<!DOCTYPE html>
<html>
<head>
  <title>Flume Master: master01.corp.internal:35871</title>
  <link rel="stylesheet" type="text/css" href="/flume.css" />
</head>
<body>
<h1>Flume Master</h1>
<div class="menu">
  <a href="flumemaster.jsp">Master</a> |
  <a href="masterconfig.jsp">Config</a> |
  <a href="mastercommand.jsp">Command</a> |
  <a href="masterenv.jsp?token=secret_env_tok">Environment</a> |
  <a href="masterstaticconfig.jsp?token=secret_cfg_tok">Static Configuration</a>
</div>
<b>Version:</b> 0.9.4-cdh3u3, r9876543210<br/>
<b>Compiled:</b> Fri Oct 14 10:22:11 PDT 2011 by flume_build_bob<br/>
<b>ServerID:</b> 42817<br/>

<h2>Node status</h2>
<table>
  <tr><th>Logical Node</th><th>Physical Node</th><th>Host</th><th>State</th></tr>
  <tr><td>logical_payments_node</td><td>phys_node_99</td><td>collector-east-01.corp.internal</td><td>ACTIVE</td></tr>
  <tr><td>logical_audit_node</td><td>phys_node_100</td><td>10.88.77.66</td><td>IDLE</td></tr>
</table>

<h2>Node configuration</h2>
<table>
  <tr><th>Node</th><th>Flow</th><th>Source</th><th>Sink</th></tr>
  <tr>
    <td>logical_payments_node</td>
    <td>payments-flow-prod</td>
    <td>tail("/var/log/payroll.log")</td>
    <td>collectorSink("hdfs://nn01.corp.internal:8020/hbase-secret", "Dhbase.zookeeper.quorum=zk01.corp.internal")</td>
  </tr>
</table>

<h2>Command history</h2>
<table>
  <tr><th>Command ID</th><th>State</th><th>Command</th></tr>
  <tr><td>1001</td><td>SUCCEEDED</td><td>config [logical_payments_node tail("/var/log/payroll.log")]</td></tr>
</table>
</body>
</html>
"""

CLASSIC_FORBIDDEN = [
    "master01.corp.internal",
    "collector-east-01.corp.internal",
    "10.88.77.66",
    "logical_payments_node",
    "logical_audit_node",
    "phys_node_99",
    "phys_node_100",
    "42817",
    "cdh3u3",
    "r9876543210",
    "flume_build_bob",
    "payments-flow-prod",
    "payroll.log",
    "collectorSink",
    "nn01.corp.internal",
    "/hbase-secret",
    "zk01.corp.internal",
    "secret_env_tok",
    "secret_cfg_tok",
    "masterenv.jsp",
    "masterstaticconfig.jsp",
    "sentinel_cookie_never_leak",
]

POSITIVE_NUMERIC_TABLE_HTML = """<html>
<head><title>Flume Master: login-fm02.corp.internal:35871</title></head>
<body>
<h1>Flume Master</h1>
<table>
  <tr><th>Version:</th><td>0.9.4</td></tr>
  <tr><th>Compiled:</th><td>Wed May 11 22:33:44 PDT 2011 by release_alice</td></tr>
</table>
<p>ServerID: 7712</p>
<h2>Physical/Logical Node mapping</h2>
<table>
  <tr><th>Logical Node</th><th>Physical Node</th><th>Host</th></tr>
  <tr><td>lnode-alpha</td><td>pnode-beta</td><td>node2.corp.internal</td></tr>
</table>
</body>
</html>
"""

POSITIVE_ARBITRARY_SUFFIX_HTML = """<html>
<head><title>Apache Flume Master</title></head>
<body>
<h1>Apache Flume Master</h1>
<a href="flumemaster.jsp">Status</a>
<a href="masterconfig.jsp">Config</a>
<a href="mastercommand.jsp">Command</a>
<b>Version:</b> 0.9.4-corp-dave-secret, rdeadbeef99<br/>
<b>Compiled:</b> Thu Jan 01 00:00:00 UTC 2012 by dave_secret<br/>
<b>ServerID:</b> 9001<br/>
</body>
</html>
"""

POSITIVE_UNTRUSTED_VERSION_HTML = """<html>
<head><title>Flume Master</title></head>
<body>
<h1>Flume Master</h1>
<a href="flumemaster.jsp">Status</a>
<a href="masterconfig.jsp">Config</a>
<b>Version:</b> custom-by-eve-host, r11111<br/>
<b>Compiled:</b> Thu Jan 01 00:00:00 UTC 2012 by eve<br/>
<b>ServerID:</b> 12<br/>
<h2>Node status</h2>
</body>
</html>
"""

POSITIVE_IPV4_VERSION_HTML = """<html>
<head><title>Flume Master</title></head>
<body>
<h1>Flume Master</h1>
<a href="flumemaster.jsp">Status</a>
<a href="masterconfig.jsp">Config</a>
<b>Version:</b> 10.20.30.40<br/>
<b>ServerID:</b> 5<br/>
<h2>Node status</h2>
</body>
</html>
"""

POSITIVE_NO_VERSION_HTML = """<html>
<head><title>Flume Master</title></head>
<body>
<h1>Flume Master</h1>
<a href="flumemaster.jsp">Master</a>
<a href="masterconfig.jsp">Config</a>
<h2>Node status</h2>
<table><tr><th>Logical Node</th><th>Physical Node</th></tr></table>
</body>
</html>
"""

LOOKALIKE_FLUME_AGENT_HTML = """<html>
<head>
  <title>Flume Agent: agent01.corp.internal:35862</title>
  <link rel="stylesheet" type="text/css" href="/flume.css" />
</head>
<body>
<h1>Flume Agent</h1>
<a href="flumeagent.jsp">Agent</a>
<a href="agentenv.jsp">Environment</a>
<a href="agentstaticconfig.jsp">Static Configuration</a>
<b>Version:</b> 0.9.4-cdh3u3, r9876543210<br/>
<b>Compiled:</b> Fri Oct 14 10:22:11 PDT 2011 by flume<br/>
<h2>Logical Nodes</h2>
<table><tr><td>agent-logical-1</td></tr></table>
</body>
</html>
"""

LOOKALIKE_FLUME_NODE_HTML = """<html>
<head><title>Flume Node (connected to Flume Master)</title></head>
<body>
<h1>Flume Node</h1>
<a href="flumenode.jsp">Node</a>
<a href="agentmetrics.jsp">Metrics</a>
<b>Version:</b> 0.9.4<br/>
<h2>Node status</h2>
</body>
</html>
"""

LOOKALIKE_FLUME_COLLECTOR_HTML = """<html>
<head><title>Flume Collector</title></head>
<body>
<h1>Flume Collector</h1>
<b>Version:</b> 0.9.4<br/>
<b>Compiled:</b> Fri Oct 14 10:22:11 PDT 2011<br/>
</body>
</html>
"""

LOOKALIKE_HBASE_MASTER_HTML = """<html>
<head><title>HBase Master: hb01.corp.internal:60000</title></head>
<body>
<h1>Master: hb01.corp.internal:60000</h1>
<b>Version:</b> 0.90.1, r1070708<br/>
<b>Compiled:</b> Wed May 11 22:33:44 PDT 2011, bob<br/>
<h2>Master Attributes</h2>
<h2>Region Servers</h2>
</body>
</html>
"""

LOOKALIKE_HADOOP_NAMENODE_HTML = """<html>
<head><title>Hadoop NameNode nn01.corp.internal:8020</title></head>
<body>
<h1>NameNode 'nn01.corp.internal:8020'</h1>
<b>Version:</b> 1.2.1, r1503152<br/>
<b>Compiled:</b> Mon Jul 22 15:23:09 UTC 2013 by hortonmu<br/>
<h2>Cluster Summary</h2>
</body>
</html>
"""

SINGLE_HEADING_DECOY_HTML = """<html>
<head><title>Flume Master</title></head>
<body>
<h1>Flume Master</h1>
<p>Internal runbook notes for operators.</p>
</body>
</html>
"""

GENERIC_NEGATIVE_HTML = """<html>
<head><title>Welcome to nginx</title></head>
<body>
<h1>Welcome to nginx!</h1>
<p>This portal mentions Flume Master in documentation prose only.</p>
</body>
</html>
"""

SOFT_404_HTML = """<html>
<head><title>404 Not Found - Flume Master</title></head>
<body>
<h1>404 Not Found</h1>
<p>The requested URL /flumemaster.jsp was not found on this server.</p>
</body>
</html>
"""

LOGIN_WALL_HTML = """<html>
<head><title>Flume Master</title></head>
<body>
<h1>Sign In</h1>
<form action="/sso/login" method="POST">
  <input type="text" name="username" />
  <input type="password" name="password" />
</form>
</body>
</html>
"""

MEASURED_RUNS: list[tuple[str, int, str, str, str]] = []


class LoopbackHTTPServer:
    """Minimal raw-socket HTTP/1.1 loopback server that counts exact wire requests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._status = 200
        self._reason = "OK"
        self._headers: list[tuple[str, str]] = [("Content-Type", "text/html; charset=utf-8")]
        self._body: bytes = b""
        self.connections = 0
        self.requests: list[dict] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def configure(
        self,
        *,
        status: int = 200,
        reason: str | None = None,
        headers: list[tuple[str, str]] | None = None,
        body: str | bytes = "",
    ) -> None:
        with self._lock:
            self._status = status
            self._reason = reason or {
                200: "OK", 301: "Moved Permanently", 302: "Found",
                401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
                405: "Method Not Allowed", 407: "Proxy Authentication Required",
                410: "Gone", 503: "Service Unavailable",
            }.get(status, "Status")
            self._headers = list(headers) if headers is not None else [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Set-Cookie", "JSESSIONID=sentinel_cookie_never_leak; HttpOnly"),
            ]
            self._body = body.encode("utf-8") if isinstance(body, str) else body
            self.connections = 0
            self.requests = []

    def reset_counts(self) -> None:
        with self._lock:
            self.connections = 0
            self.requests = []

    def snapshot(self) -> tuple[int, list[dict]]:
        with self._lock:
            return self.connections, list(self.requests)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                with self._lock:
                    self.connections += 1
                    status = self._status
                    reason = self._reason
                    headers = list(self._headers)
                    body = self._body
                raw = b""
                try:
                    while b"\r\n\r\n" not in raw and len(raw) < 16384:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        raw += chunk
                except OSError:
                    pass
                if raw:
                    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin1", errors="replace")
                    lines = head.split("\r\n")
                    parts = lines[0].split(" ") if lines else []
                    req_headers = {}
                    for line in lines[1:]:
                        if ":" in line:
                            k, v = line.split(":", 1)
                            req_headers[k.strip().lower()] = v.strip()
                    with self._lock:
                        self.requests.append({
                            "method": parts[0] if len(parts) > 0 else "",
                            "path": parts[1] if len(parts) > 1 else "",
                            "headers": req_headers,
                        })
                resp_lines = [f"HTTP/1.1 {status} {reason}"]
                has_cl = any(k.lower() == "content-length" for k, _ in headers)
                for k, v in headers:
                    resp_lines.append(f"{k}: {v}")
                if not has_cl:
                    resp_lines.append(f"Content-Length: {len(body)}")
                resp_lines.append("Connection: close")
                payload = ("\r\n".join(resp_lines) + "\r\n\r\n").encode("latin1") + body
                try:
                    conn.sendall(payload)
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class NonHTTPBannerServer:
    """Raw TCP server that emits a non-HTTP SSH banner and closes."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self.connections = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._sock.settimeout(0.2)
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
            with conn:
                self.connections += 1
                try:
                    conn.sendall(b"SSH-2.0-OpenSSH_9.3\r\n")
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class FlumeMasterInfoTest(unittest.TestCase):
    server: LoopbackHTTPServer
    non_http_server: NonHTTPBannerServer

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.exists():
            raise RuntimeError(f"SCRIBE_CLI not found: {SCRIBE_CLI}")
        cls.server = LoopbackHTTPServer()
        cls.non_http_server = NonHTTPBannerServer()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.close()
        cls.non_http_server.close()

    def run_scribe(self, extra_args: list[str], expect_rc: int = 0) -> tuple[str, list[dict]]:
        cmd = [
            str(SCRIBE_CLI),
            "--dialect", "sirius",
            "--script", str(SCRIPT_PATH),
            *extra_args,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=20)
        self.assertEqual(
            proc.returncode, expect_rc,
            f"CLI exit {proc.returncode} != {expect_rc}\nCMD: {cmd}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        return proc.stdout, records

    def exec_target(
        self,
        *,
        port: int | None = None,
        protocol: str = "tcp",
        service: str | None = "flume-master",
        product: str | None = None,
        state: str = "open",
        args_obj: dict | None = None,
        extra_cli: list[str] | None = None,
        expect_rc: int = 0,
    ) -> tuple[dict, str, int, list[dict]]:
        target_port = self.server.port if port is None else port
        cli = [
            "--host", "127.0.0.1",
            "--port", str(target_port),
            "--protocol", protocol,
            "--state", state,
        ]
        if service is not None:
            cli.extend(["--service", service])
        if product is not None:
            cli.extend(["--product", product])
        if args_obj is not None:
            cli.extend(["--args", json.dumps(args_obj)])
        if extra_cli:
            cli.extend(extra_cli)
        stdout, recs = self.run_scribe(cli, expect_rc=expect_rc)
        self.assertEqual(len(recs), 1, f"Expected 1 result record, got {len(recs)}: {stdout}")
        conns, reqs = self.server.snapshot()
        return recs[0], stdout, conns, reqs

    def assert_single_fixed_get(self, conns: int, reqs: list[dict]) -> None:
        self.assertEqual(conns, 1, f"Expected 1 TCP connection, got {conns}")
        self.assertEqual(len(reqs), 1, f"Expected 1 HTTP request, got {len(reqs)}: {reqs}")
        self.assertEqual(reqs[0]["method"], "GET")
        self.assertEqual(reqs[0]["path"], "/flumemaster.jsp")
        for forbidden_hdr in ("authorization", "proxy-authorization", "cookie", "x-api-key"):
            self.assertNotIn(forbidden_hdr, reqs[0]["headers"])

    def assert_invariants(self, rec: dict, stdout: str, forbidden: list[str]) -> None:
        self.assertEqual(rec["verdict"], "unknown")
        out = rec.get("output") or {}
        self.assertFalse(out.get("findings"), f"Inventory module must emit zero findings: {out}")
        for secret in forbidden:
            self.assertNotIn(secret, stdout, f"Forbidden sentinel leaked in output: {secret!r}")
        if rec["status"] == "completed":
            data = out["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "flume-master-info")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertIn("supplied", data["identity"])
            self.assertIn("observed", data["identity"])
            self.assertLessEqual(data["io"]["requests_attempted"], 1)

    def test_01_byte_parity_check_and_list_modules(self) -> None:
        expected = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(actual, expected, "scribe/flume-master-info.lua diverges from compose.py output")

        chk_out, chk_recs = self.run_scribe(["--check"])
        self.assertEqual(len(chk_recs), 1, chk_out)
        self.assertEqual(chk_recs[0]["status"], "checked")

        lst_out, lst_recs = self.run_scribe(["--list-modules"])
        self.assertEqual(len(lst_recs), 1, lst_out)
        self.assertEqual(lst_recs[0]["dialect"], "sirius")
        self.assertEqual(lst_recs[0]["match"], {"protocols": ["tcp"]})
        self.assertEqual(lst_recs[0].get("warnings") or [], [])

    def test_02_genuine_positive_and_no_raw_leaks(self) -> None:
        # 1. Classic Flume Master with distro suffix, revision, ServerID, nodes, flows, ZK/HBase refs
        self.server.configure(status=200, body=POSITIVE_CLASSIC_HTML)
        rec, stdout, conns, reqs = self.exec_target()
        data = rec["output"]["data"]
        obs = data["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_classic", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns, reqs)
        self.assert_invariants(rec, stdout, CLASSIC_FORBIDDEN)
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(obs["classification"], "flume_master_status")
        self.assertEqual(obs["flume_version"], "0.9.4")
        self.assertTrue(obs["version_suffix_omitted"])
        self.assertTrue(obs["master_menu_present"])
        self.assertTrue(obs["master_status_section_present"])
        self.assertTrue(obs["master_server_id_label_present"])
        self.assertEqual(data["identity"]["observed"]["service"], "flume-master")
        self.assertEqual(data["identity"]["observed"]["product"], "Apache Flume")
        self.assertEqual(data["identity"]["observed"]["version"], "0.9.4")
        self.assertEqual(data["identity"]["observed"]["confidence"], "high")

        # 2. Pure numeric version in table + login-prefixed hostname + plain ServerID
        self.server.configure(status=200, body=POSITIVE_NUMERIC_TABLE_HTML)
        rec2, stdout2, conns2, reqs2 = self.exec_target()
        data2 = rec2["output"]["data"]
        obs2 = data2["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_table_numeric", len(reqs2), rec2["status"], rec2["verdict"], data2["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns2, reqs2)
        self.assert_invariants(rec2, stdout2, ["login-fm02.corp.internal", "release_alice", "7712", "lnode-alpha", "pnode-beta", "node2.corp.internal"])
        self.assertEqual(data2["assessment"]["outcome"], "observed")
        self.assertEqual(obs2["flume_version"], "0.9.4")
        self.assertNotIn("version_suffix_omitted", obs2)
        self.assertTrue(obs2["master_server_id_label_present"])

        # 3. Arbitrary private build suffix stripped to numeric public version only
        self.server.configure(status=200, body=POSITIVE_ARBITRARY_SUFFIX_HTML)
        rec3, stdout3, conns3, reqs3 = self.exec_target()
        data3 = rec3["output"]["data"]
        obs3 = data3["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_arbitrary_suffix", len(reqs3), rec3["status"], rec3["verdict"], data3["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns3, reqs3)
        self.assert_invariants(rec3, stdout3, ["corp-dave-secret", "rdeadbeef99", "dave_secret", "9001"])
        self.assertEqual(data3["assessment"]["outcome"], "observed")
        self.assertEqual(obs3["flume_version"], "0.9.4")
        self.assertTrue(obs3["version_suffix_omitted"])

        # 4. Non-numeric version, IPv4-shaped version, and absent version -> corroborated without version
        for label, html, forbidden in [
            ("positive_non_numeric_ver", POSITIVE_UNTRUSTED_VERSION_HTML, ["custom-by-eve-host", "r11111", "eve"]),
            ("positive_ipv4_ver_rejected", POSITIVE_IPV4_VERSION_HTML, ["10.20.30.40"]),
            ("positive_no_version", POSITIVE_NO_VERSION_HTML, []),
        ]:
            with self.subTest(case=label):
                self.server.configure(status=200, body=html)
                r, so, c, q = self.exec_target()
                d = r["output"]["data"]
                MEASURED_RUNS.append((label, len(q), r["status"], r["verdict"], d["assessment"]["outcome"]))
                self.assert_single_fixed_get(c, q)
                self.assert_invariants(r, so, forbidden)
                self.assertEqual(d["assessment"]["outcome"], "observed")
                self.assertEqual(d["identity"]["observed"]["product"], "Apache Flume")
                self.assertNotIn("version", d["identity"]["observed"])
                self.assertNotIn("flume_version", d["assessment"]["observations"])

    def test_03_denied_auth_walls_and_redirects_never_followed(self) -> None:
        cases = [
            (
                "http_401_unknown_header_values", 401,
                [("Content-Type", "application/privatebuild"), ("WWW-Authenticate", "privatebuild")],
                "", "auth_required", "auth_required", ["privatebuild"],
            ),
            (
                "http_401_basic", 401,
                [("Content-Type", "text/html"), ("WWW-Authenticate", 'Basic realm="secret-flume-realm"')],
                "<html>Unauthorized</html>", "auth_required", "auth_required", ["secret-flume-realm"],
            ),
            (
                "http_407_proxy", 407,
                [("Content-Type", "text/html"), ("Proxy-Authenticate", 'Digest nonce="secret-proxy-nonce"')],
                "<html>Proxy Auth Required</html>", "auth_required", "auth_required", ["secret-proxy-nonce"],
            ),
            (
                "http_403_denied", 403,
                [("Content-Type", "text/html")],
                "<html>Forbidden for user_secret_403</html>", "access_denied", "access_denied", ["user_secret_403"],
            ),
            (
                "http_200_login_wall", 200,
                [("Content-Type", "text/html")],
                LOGIN_WALL_HTML, "auth_required", "auth_required", ["/sso/login"],
            ),
            (
                "http_200_auth_hdr", 200,
                [("Content-Type", "text/html"), ("WWW-Authenticate", "Negotiate secret_nego_tok")],
                POSITIVE_CLASSIC_HTML, "auth_required", "auth_required", ["secret_nego_tok", "master01.corp.internal"],
            ),
            (
                "redirect_302_not_followed", 302,
                [("Location", "http://internal-other.corp:35871/flumemaster.jsp?token=secret_redir_tok")],
                "", "redirect", "redirect_not_followed", ["internal-other.corp", "secret_redir_tok"],
            ),
            (
                "redirect_301_login_not_followed", 301,
                [("Location", "https://sso.corp.internal/login?returnUrl=/flumemaster.jsp&tok=secret_sso")],
                "", "auth_required", "auth_required", ["sso.corp.internal", "secret_sso"],
            ),
        ]
        for label, status, headers, body, expected_class, expected_reason, forbidden in cases:
            with self.subTest(case=label):
                self.server.configure(status=status, headers=headers, body=body)
                rec, stdout, conns, reqs = self.exec_target()
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, forbidden)
                self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                self.assertEqual(data["assessment"]["observations"]["classification"], expected_class)
                self.assertEqual(data["reason"]["code"], expected_reason)
                self.assertNotIn("product", data["identity"]["observed"])

    def test_04_generic_negative_and_non_master_lookalikes(self) -> None:
        cases = [
            ("http_404", 404, [("Content-Type", "text/html")], "<html>Not Found</html>", "not_found", []),
            ("http_405", 405, [("Content-Type", "text/html")], "Method Not Allowed", "not_found", []),
            ("http_410", 410, [("Content-Type", "text/html")], "Gone", "not_found", []),
            ("empty_200", 200, [("Content-Type", "text/html")], "", "empty_response", []),
            ("binary_200", 200, [("Content-Type", "text/html")], b"\x00\x01\x02\x03\x04PNG\x00binary", "non_text_body", []),
            ("json_200", 200, [("Content-Type", "application/json")], '{"title":"Flume Master","secret":"json_tok"}', "non_html_content_type", ["json_tok"]),
            ("generic_negative", 200, [("Content-Type", "text/html")], GENERIC_NEGATIVE_HTML, "not_flume_master", []),
            ("comment_example", 200, [("Content-Type", "text/html")], "<!--" + POSITIVE_CLASSIC_HTML + "-->", "not_flume_master", CLASSIC_FORBIDDEN),
            ("script_example", 200, [("Content-Type", "text/html")], "<script>" + POSITIVE_CLASSIC_HTML + "</script>", "not_flume_master", CLASSIC_FORBIDDEN),
            ("soft_404", 200, [("Content-Type", "text/html")], SOFT_404_HTML, "soft_404", []),
            ("lookalike_flume_agent", 200, [("Content-Type", "text/html")], LOOKALIKE_FLUME_AGENT_HTML, "non_master_lookalike", ["agent01.corp.internal", "agent-logical-1", "cdh3u3"]),
            ("lookalike_flume_node", 200, [("Content-Type", "text/html")], LOOKALIKE_FLUME_NODE_HTML, "non_master_lookalike", []),
            ("lookalike_flume_collector", 200, [("Content-Type", "text/html")], LOOKALIKE_FLUME_COLLECTOR_HTML, "non_master_lookalike", []),
            ("lookalike_hbase_master", 200, [("Content-Type", "text/html")], LOOKALIKE_HBASE_MASTER_HTML, "non_master_lookalike", ["hb01.corp.internal"]),
            ("lookalike_hadoop_nn", 200, [("Content-Type", "text/html")], LOOKALIKE_HADOOP_NAMENODE_HTML, "non_master_lookalike", ["nn01.corp.internal", "hortonmu"]),
        ]
        for label, status, headers, body, expected_class, forbidden in cases:
            with self.subTest(case=label):
                self.server.configure(status=status, headers=headers, body=body)
                rec, stdout, conns, reqs = self.exec_target()
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, forbidden)
                self.assertEqual(data["assessment"]["outcome"], "not_matched")
                self.assertEqual(data["assessment"]["observations"]["classification"], expected_class)
                self.assertNotIn("product", data["identity"]["observed"])

    def test_05_truncation_and_inconclusive(self) -> None:
        # 1. Unexpected HTTP 503 -> inconclusive
        self.server.configure(status=503, body="Service Unavailable")
        rec, stdout, conns, reqs = self.exec_target()
        data = rec["output"]["data"]
        MEASURED_RUNS.append(("http_503", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns, reqs)
        self.assert_invariants(rec, stdout, [])
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["reason"]["code"], "unexpected_http_status")

        # 2. Flume Master title/heading only, lacking independent page structure -> inconclusive
        self.server.configure(status=200, body=SINGLE_HEADING_DECOY_HTML)
        rec_d, stdout_d, conns_d, reqs_d = self.exec_target()
        data_d = rec_d["output"]["data"]
        MEASURED_RUNS.append(("single_heading_inconclusive", len(reqs_d), rec_d["status"], rec_d["verdict"], data_d["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns_d, reqs_d)
        self.assert_invariants(rec_d, stdout_d, [])
        self.assertEqual(data_d["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data_d["reason"]["code"], "insufficient_corroboration")
        self.assertNotIn("product", data_d["identity"]["observed"])

        # 3. Truncated before corroboration (> 16384 bytes padding before markers) -> inconclusive
        padded_before = "<html><head><!-- " + ("A" * 17000) + " --></head>" + POSITIVE_CLASSIC_HTML
        self.server.configure(status=200, body=padded_before)
        rec_t1, stdout_t1, conns_t1, reqs_t1 = self.exec_target()
        data_t1 = rec_t1["output"]["data"]
        MEASURED_RUNS.append(("truncated_before_markers", len(reqs_t1), rec_t1["status"], rec_t1["verdict"], data_t1["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns_t1, reqs_t1)
        self.assert_invariants(rec_t1, stdout_t1, CLASSIC_FORBIDDEN)
        self.assertEqual(data_t1["assessment"]["outcome"], "inconclusive")
        self.assertTrue(data_t1["assessment"]["observations"]["body_truncated"])
        self.assertEqual(data_t1["reason"]["code"], "truncated_response")

        # 4. Truncated after corroboration right mid-version -> observed, version omitted!
        prefix = (
            "<html><head><title>Flume Master</title></head><body>"
            "<h1>Flume Master</h1>"
            '<a href="flumemaster.jsp">Master</a><a href="masterconfig.jsp">Config</a>'
            "<h2>Node status</h2><!-- "
        )
        ver_frag = " --><b>Version:</b> 0.9.4"
        pad_len = 16384 - len(prefix) - len(ver_frag)
        mid_ver_body = prefix + ("X" * pad_len) + ver_frag + "9-corp-secret, r1503152</body></html>"
        self.assertEqual(len(prefix) + pad_len + len(ver_frag), 16384)
        self.server.configure(status=200, body=mid_ver_body)
        rec_t2, stdout_t2, conns_t2, reqs_t2 = self.exec_target()
        data_t2 = rec_t2["output"]["data"]
        obs_t2 = data_t2["assessment"]["observations"]
        MEASURED_RUNS.append(("truncated_mid_version", len(reqs_t2), rec_t2["status"], rec_t2["verdict"], data_t2["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns_t2, reqs_t2)
        self.assert_invariants(rec_t2, stdout_t2, ["corp-secret", "r1503152"])
        self.assertEqual(data_t2["assessment"]["outcome"], "observed")
        self.assertTrue(obs_t2["body_truncated"])
        self.assertNotIn("version", data_t2["identity"]["observed"])
        self.assertNotIn("flume_version", obs_t2)

        # 5. Truncated well after complete version -> observed with validated version
        padded_after = POSITIVE_CLASSIC_HTML + ("<!-- " + ("Z" * 18000) + " -->")
        self.server.configure(status=200, body=padded_after)
        rec_t3, stdout_t3, conns_t3, reqs_t3 = self.exec_target()
        data_t3 = rec_t3["output"]["data"]
        MEASURED_RUNS.append(("truncated_after_version", len(reqs_t3), rec_t3["status"], rec_t3["verdict"], data_t3["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns_t3, reqs_t3)
        self.assert_invariants(rec_t3, stdout_t3, CLASSIC_FORBIDDEN)
        self.assertEqual(data_t3["assessment"]["outcome"], "observed")
        self.assertTrue(data_t3["assessment"]["observations"]["body_truncated"])
        self.assertEqual(data_t3["identity"]["observed"]["version"], "0.9.4")

    def test_06_missing_conflicting_offport_and_transport_errors(self) -> None:
        self.assertNotEqual(self.server.port, 35871)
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
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
                self.assertEqual(data["assessment"]["outcome"], "observed")
                self.assertEqual(data["identity"]["observed"]["product"], "Apache Flume")
                # Supplied identity remains separate from observed identity
                if prod:
                    self.assertEqual(data["identity"]["supplied"]["product"], prod)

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
        rec_r, stdout_r, _, _ = self.exec_target(port=closed_port, service="flume-master")
        data_r = rec_r["output"]["data"]
        MEASURED_RUNS.append(("connection_refused", 1, rec_r["status"], rec_r["verdict"], data_r["assessment"]["outcome"]))
        self.assert_invariants(rec_r, stdout_r, [])
        self.assertEqual(data_r["assessment"]["outcome"], "unavailable")
        self.assertEqual(data_r["io"]["requests_failed"], 1)

    def test_07_disabled_filtered_invalid_args_and_confidence_cutoff(self) -> None:
        self.server.configure(status=200, body=POSITIVE_CLASSIC_HTML)
        zero_wire_skips = [
            ("disabled_mode", dict(service="flume-master", args_obj={"dispatch_mode": "disabled"}), "code=dispatch_disabled"),
            ("filtered_missing_service", dict(service=None, args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_missing"),
            ("filtered_unknown_service", dict(service="unknown", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_missing"),
            ("filtered_ssh_service", dict(service="ssh", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("filtered_conflicting_prod", dict(service="http", product="nginx", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("udp_transport_skip", dict(service="http", protocol="udp"), ""),
            ("closed_state_skip", dict(service="http", state="closed"), "code=endpoint_closed"),
            ("filtered_state_skip", dict(service="http", state="filtered"), "code=endpoint_filtered"),
            ("port_zero_skip", dict(service="http", port=0), "code=invalid_port"),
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

        # Identity-filtered runs on matching service/product
        for label, kwargs in [
            ("filtered_matched_svc", dict(service="flume-master", args_obj={"dispatch_mode": "identity-filtered"})),
            ("filtered_matched_prod", dict(product="Apache Flume", args_obj={"dispatch_mode": "identity-filtered"})),
            ("filtered_matched_cloudera", dict(product="Cloudera Flume", args_obj={"dispatch_mode": "identity-filtered"})),
            ("filtered_matched_jetty", dict(service="http", product="Jetty", args_obj={"dispatch_mode": "identity-filtered"})),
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

        # Invalid/unsupported args rejected with 0 wire traffic and zero secret echo
        for label, bad_args, forbidden in [
            ("reject_path_override", {"path": "/masterenv.jsp"}, []),
            ("reject_crawl_arg", {"follow_links": True}, []),
            ("reject_cred_args", {"username": "SECRET_USER_99", "password": "SECRET_PASS_99"}, ["SECRET_USER_99", "SECRET_PASS_99"]),
            ("reject_bad_dispatch", {"dispatch_mode": "aggressive"}, []),
            ("reject_bad_cutoff", {"skip_conflicting_product_at": 1.5}, []),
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
        with tempfile.TemporaryDirectory(prefix="flume-conf-") as tmp:
            facts_path = pathlib.Path(tmp) / "facts.json"
            for label, prod, score in [
                ("conf_weak_conflict", "nginx", 0.4),
                ("conf_strong_conflict", "nginx", 0.95),
                ("conf_strong_matching", "Apache Flume", 0.95),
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
                elif reports_confidence:
                    self.assertEqual(rec["output"]["data"]["identity"]["supplied"]["confidence"], score)
                    self.assertEqual(rec["output"]["data"]["identity"]["observed"]["confidence"], "high")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(FlumeMasterInfoTest)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print(f"\nSCRIBE_CLI={SCRIBE_CLI}")
    print("Measured loopback requests per scenario:")
    for name, count, status, verdict, outcome in MEASURED_RUNS:
        print(f"  {name:34s} requests={count} status={status:9s} verdict={verdict:8s} outcome={outcome}")
    raise SystemExit(0 if result.wasSuccessful() else 1)
