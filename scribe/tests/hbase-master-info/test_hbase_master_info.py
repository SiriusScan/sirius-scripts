#!/usr/bin/env python3
"""Synthetic loopback verification suite for scribe/hbase-master-info.lua.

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
SCRIPT_PATH = REPO_ROOT / "scribe" / "hbase-master-info.lua"
SPEC_PATH = TEST_DIR / "hbase-master-info.spec.lua"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.dont_write_bytecode = True
sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


POSITIVE_CLASSIC_HTML = """<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"
  "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta http-equiv="Content-Type" content="text/html;charset=UTF-8"/>
  <title>HBase Master: master01.corp.internal:60000</title>
  <link rel="stylesheet" type="text/css" href="/static/hbase.css" />
</head>
<body>
<a id="logo" href="http://hbase.apache.org/"><img src="/static/hbase_logo_med.gif" alt="HBase Logo" /></a>
<h1 id="page_title">Master: master01.corp.internal:60000</h1>
<p id="links_menu"><a href="/logs/secret-master/?token=sentinel_log_token">Local logs</a>, <a href="/stacks">Thread Dump</a>, <a href="/logLevel">Log Level</a></p>
<hr id="head_rule" />

<h2>Master Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th><th>Description</th></tr>
<tr><td>HBase Version</td><td>0.90.1, r1070708</td><td>HBase version and svn revision</td></tr>
<tr><td>HBase Compiled</td><td>Wed May 11 22:33:44 PDT 2011, bob</td><td>When HBase version was compiled and by whom</td></tr>
<tr><td>Hadoop Version</td><td>0.20  f415ef415ef415ef415ef415ef415ef415ef415e</td><td>Hadoop version and svn revision</td></tr>
<tr><td>Hadoop Compiled</td><td>Wed May 11 22:33:44 PDT 2011, hbase_svc_user</td><td>When Hadoop version was compiled and by whom</td></tr>
<tr><td>HBase Root Directory</td><td>hdfs://master01.corp.internal:8020/hbase-prod-secret</td><td>Location of HBase home directory</td></tr>
<tr><td>Load average</td><td>0.12</td><td>Average number of regions per regionserver.</td></tr>
<tr><td>Zookeeper Quorum</td><td>zk01.corp.internal:2181,zk02.corp.internal:2181</td><td>For more, see <a href="/zk.jsp">zk dump</a>.</td></tr>
<tr><td>Zookeeper Base Path</td><td>/hbase-env-secret</td><td>Root node of this cluster in ZK.</td></tr>
<tr><td>HBase Cluster ID</td><td>cluster-uuid-secret-999</td><td>Unique cluster identifier</td></tr>
<tr><td>Coprocessors</td><td>[org.corp.SecretCoprocessor]</td><td>Loaded coprocessors</td></tr>
</table>

<h2>Catalog Tables</h2>
<table>
<tr><th>Table</th><th>Description</th></tr>
<tr><td><a href="table.jsp?name=-ROOT-">-ROOT-</a></td><td>The -ROOT- table holds references to all .META. regions.</td></tr>
<tr><td><a href="table.jsp?name=.META.">.META.</a></td><td>The .META. table holds references to all User Table regions</td></tr>
</table>

<h2>User Tables</h2>
<table>
<tr><th>Table</th><th>Description</th></tr>
<tr><td><a href="table.jsp?name=payroll_records">payroll_records</a></td><td>Payroll table</td></tr>
<tr><td><a href="table.jsp?name=customer_pii">customer_pii</a></td><td>Customer PII</td></tr>
</table>

<h2>Region Servers</h2>
<table>
<tr><th>Address</th><th>Start Code</th><th>Load</th></tr>
<tr><td><a href="http://region1.corp.internal:60030/">region1.corp.internal:60030</a></td><td>1305178424000</td><td>requests=0, regions=2, usedHeap=31, maxHeap=991</td></tr>
<tr><td><a href="http://10.88.77.66:60030/">10.88.77.66:60030</a></td><td>1305178425000</td><td>requests=4, regions=5, usedHeap=64, maxHeap=991</td></tr>
</table>
</body>
</html>
"""

CLASSIC_FORBIDDEN = [
    "master01.corp.internal",
    "region1.corp.internal",
    "10.88.77.66",
    "60030",
    "zk01.corp.internal",
    "zk02.corp.internal",
    "2181",
    "bob",
    "hbase_svc_user",
    "r1070708",
    "f415ef415ef415ef415ef415ef415ef415ef415e",
    "/hbase-prod-secret",
    "/hbase-env-secret",
    "cluster-uuid-secret-999",
    "SecretCoprocessor",
    "-ROOT-",
    ".META.",
    "payroll_records",
    "customer_pii",
    "sentinel_log_token",
    "/logs/secret-master",
    "sentinel_cookie_never_leak",
]

POSITIVE_HBASE2_HTML = """<!DOCTYPE html>
<html>
<head>
  <title>Master: hbase-m02.corp.internal</title>
  <link href="/static/hbase.css" rel="stylesheet">
</head>
<body>
<h1>Master <small>hbase-m02.corp.internal,16000,1700000000000</small></h1>
<h2>Region Servers</h2>
<table><tr><td>rs-prod-01.corp.internal:16030</td></tr></table>
<h2>Backup Masters</h2>
<table><tr><td>backup-m03.corp.internal:16010</td></tr></table>
<h2>Dead Region Servers</h2>
<table><tr><td>dead-rs-09.corp.internal:16030</td></tr></table>
<h2>Software Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th><th>Description</th></tr>
<tr><td>HBase Version</td><td>2.4.17, rabcdef0123456789</td><td>HBase version and revision</td></tr>
<tr><td>HBase Compiled</td><td>Thu Apr 13 12:00:00 UTC 2023, releasebot</td><td>When HBase version was compiled</td></tr>
<tr><td>HBase Root Directory</td><td>hdfs://nn01.corp.internal:8020/hbase</td><td>Root dir</td></tr>
<tr><td>Hadoop Version</td><td>3.2.4, r9876543210</td><td>Hadoop version</td></tr>
<tr><td>Hadoop Compiled</td><td>2022-07-12T11:58Z, hadoopbot</td><td>When Hadoop was compiled</td></tr>
<tr><td>Average load</td><td>14.50</td><td>Average load</td></tr>
<tr><td>ZooKeeper Quorum</td><td>zk-prod.corp.internal:2181</td><td>ZK servers</td></tr>
</table>
</body>
</html>
"""

POSITIVE_SUFFIX_AND_UNTRUSTED_VERSION_HTML = """<html>
<head><title>HBase Master: login-hb02.corp.internal:60000</title></head>
<body>
<h1>Master: login-hb02.corp.internal:60000</h1>
<h2>Master Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th></tr>
<tr><td>HBase Version</td><td>0.94.15-cdh4.7.0, rdeadbeef</td></tr>
<tr><td>Hadoop Version</td><td>0.20.2-corp-dave-secret, r11111</td></tr>
<tr><td>HBase Root Directory</td><td>file:///tmp/hbase-dave/hbase</td></tr>
<tr><td>Load average</td><td>NaN</td></tr>
</table>
<h2>Region Servers</h2>
</body>
</html>
"""

POSITIVE_UNTRUSTED_HBASE_VERSION_HTML = """<html>
<head><title>HBase Master: auth-hb03.corp.internal:60000</title></head>
<body>
<h1>Master: auth-hb03.corp.internal:60000</h1>
<h2>Master Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th></tr>
<tr><td>HBase Version</td><td>custom-by-eve-host, deadbeef</td></tr>
<tr><td>HBase Compiled</td><td>Wed May 11 22:33:44 PDT 2011, eve</td></tr>
<tr><td>HBase Root Directory</td><td>hdfs://nn-secret.internal:8020/hbase</td></tr>
</table>
<h2>Catalog Tables</h2>
</body>
</html>
"""

OTHER_REGIONSERVER_HTML = """<html>
<head>
  <title>HBase Region Server: rs01.corp.internal:60020</title>
  <link rel="stylesheet" type="text/css" href="/static/hbase.css" />
</head>
<body>
<h1>Region Server: rs01.corp.internal:60020</h1>
<p><a href="http://master01.corp.internal:60010/master.jsp">Master</a></p>
<h2>Region Server Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th><th>Description</th></tr>
<tr><td>HBase Version</td><td>0.90.1, r1070708</td><td>HBase version and svn revision</td></tr>
<tr><td>HBase Compiled</td><td>Wed May 11 22:33:44 PDT 2011, bob</td><td>When compiled</td></tr>
<tr><td>Metrics</td><td>requests=12, regions=8, stores=10, usedHeap=128, maxHeap=1024</td><td>RS metrics</td></tr>
<tr><td>Zookeeper Quorum</td><td>zk01.corp.internal:2181</td><td>ZK servers</td></tr>
</table>
<h2>Online Regions</h2>
<table><tr><td>secret_orders,,1305178424000</td></tr></table>
</body>
</html>
"""

OTHER_REGIONSERVER_NOSPACE_HTML = """<html>
<head><title>HBase RegionServer: rs02.corp.internal:16020</title></head>
<body>
<h1>RegionServer: rs02.corp.internal:16020</h1>
<h2>RegionServer Attributes</h2>
<table>
<tr><td>HBase Version</td><td>2.4.17, rabcdef</td></tr>
<tr><td>Metrics</td><td>requests=0, regions=2</td></tr>
</table>
<h2>Online Regions</h2>
</body>
</html>
"""

OTHER_THRIFT_HTML = """<html>
<head><title>HBase Thrift Server</title></head>
<body>
<h1>Thrift Server</h1>
<h2>Thrift Attributes</h2>
<table>
<tr><td>HBase Version</td><td>1.4.13, r123456</td></tr>
<tr><td>HBase Compiled</td><td>Tue Jan 10 10:00:00 UTC 2020, thriftbot</td></tr>
<tr><td>Zookeeper Quorum</td><td>zk01.corp.internal:2181</td></tr>
</table>
</body>
</html>
"""

OTHER_REST_HTML = """<html>
<head><title>HBase REST Server</title></head>
<body>
<h1>REST Server</h1>
<h2>REST Attributes</h2>
<table>
<tr><td>HBase Version</td><td>1.4.13, r123456</td></tr>
<tr><td>Zookeeper Quorum</td><td>zk01.corp.internal:2181</td></tr>
</table>
</body>
</html>
"""

CROSS_NAMENODE_HTML = """<html>
<head><title>Hadoop NameNode nn01.corp.internal:8020</title></head>
<body>
<h1>NameNode 'nn01.corp.internal:8020'</h1>
<b>Version:</b> 1.2.1, r1503152<br>
<h2>Cluster Summary</h2>
<table><tr><td>Live Nodes</td><td>4</td></tr></table>
</body>
</html>
"""

CROSS_JOBTRACKER_HTML = """<html>
<head><title>jt01.corp.internal Hadoop Map/Reduce Administration</title></head>
<body>
<h1>jt01.corp.internal Hadoop Map/Reduce Administration</h1>
<b>Version:</b> 0.20.2, r911707<br>
<h2>Cluster Summary</h2>
<h2>Running Jobs</h2>
</body>
</html>
"""

LOOKALIKE_WIKI_HTML = """<html>
<head><title>Operations Wiki - HBase Master Guide</title></head>
<body>
<h1>Internal Documentation</h1>
<p>Apache HBase Master serves /master.jsp on port 60010 and shows HBase Version 0.90.1 and Region Servers.</p>
</body>
</html>
"""

SOFT_404_TRICKY_HTML = """<html>
<head><title>404 Not Found - HBase Master</title></head>
<body>
<h1>Error 404: Page Not Found</h1>
<p>Cannot GET /master.jsp</p>
<h2>Master Attributes</h2>
<table><tr><td>HBase Version</td><td>0.90.1, deadbeef</td></tr></table>
<h2>Region Servers</h2>
</body>
</html>
"""

LOGIN_WALL_200_HTML = """<html>
<head><title>Sign In - HBase Master</title></head>
<body>
<h1>Sign In</h1>
<form action="/login" method="post">
<input type="text" name="username">
<input type="password" name="password">
</form>
<h2>Master Attributes</h2>
<h2>Region Servers</h2>
</body>
</html>
"""

PARTIAL_UNCORROBORATED_HTML = """<html>
<head><title>HBase Master: m01.corp.internal:60000</title></head>
<body><p>Master initializing, please wait.</p></body>
</html>
"""

TRUNCATED_BEFORE_HTML = (
    "<html><head><title>HBase Master: hb-trunc.corp.internal:60000</title></head><body>"
    + "<!-- " + ("P" * 18000) + " -->"
    + "<h2>Master Attributes</h2><table><tr><td>HBase Version</td><td>0.90.1, abcdef1234</td></tr></table>"
    + "<h2>Region Servers</h2></body></html>"
)

TRUNCATED_AFTER_HTML = (
    "<html><head><title>HBase Master: hb-big.corp.internal:60000</title></head><body>"
    "<h1>Master: hb-big.corp.internal:60000</h1>"
    "<h2>Master Attributes</h2>"
    "<table>"
    "<tr><th>Attribute Name</th><th>Value</th></tr>"
    "<tr><td>HBase Version</td><td>0.94.18, r1577788</td></tr>"
    "<tr><td>HBase Compiled</td><td>Mon Jul 22 15:23:09 UTC 2013, bigbuilder</td></tr>"
    "<tr><td>Hadoop Version</td><td>1.2.1, r1503152</td></tr>"
    "<tr><td>HBase Root Directory</td><td>hdfs://nn-big.corp.internal:8020/hbase</td></tr>"
    "<tr><td>Load average</td><td>3.25</td></tr>"
    "<tr><td>Zookeeper Quorum</td><td>zk-big.corp.internal:2181</td></tr>"
    "</table>"
    "<h2>User Tables</h2><table>"
    + "".join(
        f"<tr><td>secret_user_table_{i:04d}</td><td>owner_secret_{i}</td></tr>\n"
        for i in range(250)
    )
    + "</table><h2>Region Servers</h2><table>"
    + "".join(
        f"<tr><td>rs-secret-{i:03d}.corp.internal:60030</td></tr>\n"
        for i in range(50)
    )
    + "</table></body></html>"
)

_TRUNC_MID_PREFIX = (
    "<html><head><title>HBase Master: hb-mid.corp.internal:60000</title></head><body>"
    "<h1>Master: hb-mid.corp.internal:60000</h1>"
    "<h2>Catalog Tables</h2><h2>Region Servers</h2><h2>Master Attributes</h2><table>"
)
TRUNCATED_MID_VERSION_HTML = (
    _TRUNC_MID_PREFIX
    + "<!-- " + ("Z" * (16384 - len(_TRUNC_MID_PREFIX) - 44)) + " -->"
    + "<tr><td>HBase Version</td><td>2.4.17, r1503152</td></tr></table></body></html>"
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


class HBaseMasterInfoTest(unittest.TestCase):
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
        self.assertEqual(reqs[0]["path"], "/master.jsp")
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
            self.assertEqual(data["module"]["id"], "hbase-master-info")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertEqual(data["io"]["requests_attempted"], 1)
        for secret in forbidden:
            self.assertNotIn(secret, stdout, f"private sentinel leaked: {secret!r}")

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

    def test_02_positive_classic_modern_and_privacy(self) -> None:
        self.server.configure(
            status=200,
            headers=[
                ("Content-Type", "text/html; charset=utf-8"),
                ("Server", "Jetty(6.1.26)"),
                ("Set-Cookie", "JSESSIONID=sentinel_cookie_never_leak; HttpOnly"),
            ],
            body=POSITIVE_CLASSIC_HTML,
        )
        rec, stdout, conns, reqs = self.exec_target(service="hbase-master")
        data = rec["output"]["data"]
        obs = data["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_classic_0.90.1", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))

        self.assert_single_fixed_get(conns, reqs)
        self.assert_invariants(rec, stdout, CLASSIC_FORBIDDEN)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "observation_only")

        observed = data["identity"]["observed"]
        self.assertEqual(observed["service"], "hbase-master")
        self.assertEqual(observed["product"], "Apache HBase")
        self.assertEqual(observed["version"], "0.90.1")
        self.assertEqual(observed["confidence"], "high")

        self.assertEqual(obs["checked_path"], "/master.jsp")
        self.assertEqual(obs["classification"], "hbase_master_status")
        self.assertEqual(obs["hbase_version"], "0.90.1")
        self.assertEqual(obs["hadoop_version"], "0.20")
        self.assertTrue(obs["master_attributes_section"])
        self.assertTrue(obs["catalog_tables_section"])
        self.assertTrue(obs["user_tables_section"])
        self.assertTrue(obs["region_servers_section"])
        self.assertFalse(obs["body_truncated"])

        # Modern HBase 2.x master page
        self.server.configure(status=200, body=POSITIVE_HBASE2_HTML)
        rec2, stdout2, conns2, reqs2 = self.exec_target()
        data2 = rec2["output"]["data"]
        obs2 = data2["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_hbase_2.4.17", len(reqs2), rec2["status"], rec2["verdict"], data2["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns2, reqs2)
        self.assert_invariants(
            rec2,
            stdout2,
            [
                "hbase-m02.corp.internal",
                "rs-prod-01.corp.internal",
                "backup-m03.corp.internal",
                "dead-rs-09.corp.internal",
                "nn01.corp.internal",
                "zk-prod.corp.internal",
                "releasebot",
                "hadoopbot",
                "rabcdef0123456789",
                "r9876543210",
            ],
        )
        self.assertEqual(data2["assessment"]["outcome"], "observed")
        self.assertEqual(data2["identity"]["observed"]["version"], "2.4.17")
        self.assertEqual(obs2["hbase_version"], "2.4.17")
        self.assertEqual(obs2["hadoop_version"], "3.2.4")
        self.assertTrue(obs2["software_attributes_section"])
        self.assertTrue(obs2["region_servers_section"])
        self.assertTrue(obs2["backup_masters_section"])
        self.assertTrue(obs2["dead_region_servers_section"])

        # Safe public suffix accepted; untrusted suffix omitted; login-prefixed hostname does not trigger login wall
        self.server.configure(status=200, body=POSITIVE_SUFFIX_AND_UNTRUSTED_VERSION_HTML)
        rec3, stdout3, conns3, reqs3 = self.exec_target()
        data3 = rec3["output"]["data"]
        obs3 = data3["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_suffix_filter", len(reqs3), rec3["status"], rec3["verdict"], data3["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns3, reqs3)
        self.assert_invariants(rec3, stdout3, ["login-hb02.corp.internal", "dave", "rdeadbeef", "corp-dave-secret", "/tmp/hbase-dave"])
        self.assertEqual(data3["assessment"]["outcome"], "observed")
        self.assertEqual(data3["identity"]["observed"]["version"], "0.94.15-cdh4.7.0")
        self.assertEqual(obs3["hbase_version"], "0.94.15-cdh4.7.0")
        self.assertNotIn("hadoop_version", obs3)

        # Untrusted HBase version omitted cleanly while structure still corroborates Master
        self.server.configure(status=200, body=POSITIVE_UNTRUSTED_HBASE_VERSION_HTML)
        rec4, stdout4, conns4, reqs4 = self.exec_target()
        data4 = rec4["output"]["data"]
        obs4 = data4["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_no_valid_ver", len(reqs4), rec4["status"], rec4["verdict"], data4["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns4, reqs4)
        self.assert_invariants(rec4, stdout4, ["auth-hb03.corp.internal", "eve", "deadbeef", "custom-by-eve-host", "nn-secret.internal"])
        self.assertEqual(data4["assessment"]["outcome"], "observed")
        self.assertEqual(data4["identity"]["observed"]["product"], "Apache HBase")
        self.assertNotIn("version", data4["identity"]["observed"])
        self.assertNotIn("hbase_version", obs4)

    def test_master_with_region_server_hostname_and_metrics(self) -> None:
        body = POSITIVE_CLASSIC_HTML.replace("master01.corp.internal", "regionserver-01.example")
        body = body.replace("<h2>Master Attributes</h2>", "<h2>Online Regions</h2><h2>Master Attributes</h2>")
        body = body.replace("<tr><td>Load average", "<tr><td>Metrics</td><td>regions=8</td></tr><tr><td>Load average", 1)
        self.server.configure(status=200, body=body)
        rec, stdout, connections, requests = self.exec_target()
        self.assert_single_fixed_get(connections, requests)
        self.assert_invariants(rec, stdout, ["regionserver-01.example"])
        self.assertEqual(rec["output"]["data"]["identity"]["observed"].get("service"), "hbase-master")

    def test_03_lookalike_and_other_hbase_components(self) -> None:
        other_hbase_cases = [
            ("other_regionserver", OTHER_REGIONSERVER_HTML, ["rs01.corp.internal", "master01.corp.internal", "zk01.corp.internal", "bob", "secret_orders", "r1070708"]),
            ("other_regionserver_nospace", OTHER_REGIONSERVER_NOSPACE_HTML, ["rs02.corp.internal", "rabcdef"]),
            ("other_thrift_server", OTHER_THRIFT_HTML, ["thriftbot", "zk01.corp.internal", "r123456"]),
            ("other_rest_server", OTHER_REST_HTML, ["zk01.corp.internal", "r123456"]),
        ]
        for label, html, forbidden in other_hbase_cases:
            with self.subTest(case=label):
                self.server.configure(status=200, body=html)
                rec, stdout, conns, reqs = self.exec_target(service="http", product="Apache HBase")
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, forbidden)
                self.assertEqual(data["assessment"]["outcome"], "not_matched")
                self.assertEqual(data["assessment"]["observations"]["classification"], "other_hbase_component")
                self.assertNotIn("product", data["identity"]["observed"])
                self.assertNotEqual(data["identity"]["observed"].get("service"), "hbase-master")

        lookalike_and_neg_cases = [
            ("cross_namenode", 200, [("Content-Type", "text/html")], CROSS_NAMENODE_HTML, "not_matched", "not_hbase_master", ["nn01.corp.internal", "r1503152"]),
            ("cross_jobtracker", 200, [("Content-Type", "text/html")], CROSS_JOBTRACKER_HTML, "not_matched", "not_hbase_master", ["jt01.corp.internal", "r911707"]),
            ("lookalike_wiki", 200, [("Content-Type", "text/html")], LOOKALIKE_WIKI_HTML, "not_matched", "not_hbase_master", []),
            ("neg_soft_404_tricky", 200, [("Content-Type", "text/html")], SOFT_404_TRICKY_HTML, "not_matched", "soft_404", ["deadbeef"]),
            ("neg_partial_heading", 200, [("Content-Type", "text/html")], PARTIAL_UNCORROBORATED_HTML, "inconclusive", "insufficient_corroboration", ["m01.corp.internal"]),
            ("neg_404", 404, [("Content-Type", "text/html")], "<html><title>404</title></html>", "not_matched", "not_found", []),
            ("neg_generic_200", 200, [("Content-Type", "text/html")], "<html><title>Portal</title><body><h1>Welcome</h1></body></html>", "not_matched", "not_hbase_master", []),
            ("neg_json_200", 200, [("Content-Type", "application/json")], '{"title":"HBase Master: host:60000"}', "not_matched", "non_html_content_type", []),
            ("neg_empty_200", 200, [("Content-Type", "text/html")], "  \r\n ", "not_matched", "empty_response", []),
            ("neg_binary_200", 200, [("Content-Type", "text/html")], b"\x00\x01\x02\x03\x04\x05\x00HBase Master", "not_matched", "non_text_body", []),
            ("neg_503", 503, [("Content-Type", "text/html")], "<html><body>Service Unavailable</body></html>", "inconclusive", "unexpected_status", []),
        ]
        for label, status, hdrs, body, exp_outcome, exp_cls, forbidden in lookalike_and_neg_cases:
            with self.subTest(case=label):
                self.server.configure(status=status, headers=hdrs, body=body)
                rec, stdout, conns, reqs = self.exec_target(service="hbase-master", product="Apache HBase")
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_invariants(rec, stdout, forbidden)
                self.assertEqual(data["assessment"]["outcome"], exp_outcome)
                self.assertEqual(data["assessment"]["observations"]["classification"], exp_cls)
                self.assertNotIn("product", data["identity"]["observed"])
                self.assertNotEqual(data["identity"]["observed"].get("service"), "hbase-master")

    def test_04_denied_login_and_redirect_no_follow(self) -> None:
        auth_cases = [
            ("auth_401", 401, [("WWW-Authenticate", 'Basic realm="SentinelHBaseRealm"')], "Auth required", "auth_required", "auth_required", ["SentinelHBaseRealm"]),
            ("auth_407", 407, [("Proxy-Authenticate", 'Negotiate realm="ProxySecretRealm"')], "Proxy auth required", "auth_required", "auth_required", ["ProxySecretRealm"]),
            ("denied_403", 403, [("Content-Type", "text/html")], "<html>Denied for secret_admin_user</html>", "access_denied", "access_denied", ["secret_admin_user"]),
            ("redirect_302_login", 302, [("Location", "https://sso.sentinel.internal/auth/login?next=%2Fmaster.jsp&user=erin.secret")], "Moved", "auth_required", "auth_required", ["sso.sentinel.internal", "erin.secret"]),
            ("redirect_302_generic", 302, [("Location", "http://master02.cluster.internal:60010/master-status")], "Moved", "redirect", "redirect_not_followed", ["master02.cluster.internal"]),
            ("login_wall_200", 200, [("Content-Type", "text/html")], LOGIN_WALL_200_HTML, "auth_required", "auth_required", []),
            ("auth_header_200", 200, [("Content-Type", "text/html"), ("WWW-Authenticate", 'Basic realm="HeaderSecretRealm"')], POSITIVE_CLASSIC_HTML, "auth_required", "auth_required", ["HeaderSecretRealm", "master01.corp.internal"]),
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

    def test_05_truncated_responses(self) -> None:
        # 1) Truncated before corroboration -> inconclusive
        self.server.configure(status=200, body=TRUNCATED_BEFORE_HTML)
        rec, stdout, conns, reqs = self.exec_target()
        data = rec["output"]["data"]
        MEASURED_RUNS.append(("truncated_before", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns, reqs)
        self.assert_invariants(rec, stdout, ["hb-trunc.corp.internal", "abcdef1234"])
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["assessment"]["observations"]["classification"], "truncated_response")
        self.assertTrue(data["assessment"]["observations"]["body_truncated"])

        # 2) Truncated after top corroboration -> observed, zero table names or peer addresses leaked
        self.server.configure(status=200, body=TRUNCATED_AFTER_HTML)
        rec2, stdout2, conns2, reqs2 = self.exec_target()
        data2 = rec2["output"]["data"]
        obs2 = data2["assessment"]["observations"]
        MEASURED_RUNS.append(("truncated_after", len(reqs2), rec2["status"], rec2["verdict"], data2["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns2, reqs2)
        self.assert_invariants(
            rec2,
            stdout2,
            [
                "hb-big.corp.internal",
                "bigbuilder",
                "nn-big.corp.internal",
                "zk-big.corp.internal",
                "secret_user_table_0000",
                "owner_secret_0",
                "rs-secret-000.corp.internal",
                "r1577788",
                "r1503152",
            ],
        )
        self.assertEqual(data2["assessment"]["outcome"], "observed")
        self.assertTrue(obs2["body_truncated"])
        self.assertEqual(data2["identity"]["observed"]["version"], "0.94.18")
        self.assertEqual(obs2["hbase_version"], "0.94.18")
        self.assertEqual(obs2["hadoop_version"], "1.2.1")

        # 3) Truncated mid-version -> observed from earlier sections, partial version omitted
        self.server.configure(status=200, body=TRUNCATED_MID_VERSION_HTML)
        rec3, stdout3, conns3, reqs3 = self.exec_target()
        data3 = rec3["output"]["data"]
        obs3 = data3["assessment"]["observations"]
        MEASURED_RUNS.append(("truncated_mid_version", len(reqs3), rec3["status"], rec3["verdict"], data3["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns3, reqs3)
        self.assert_invariants(rec3, stdout3, ["hb-mid.corp.internal", "r1503152"])
        self.assertEqual(data3["assessment"]["outcome"], "observed")
        self.assertTrue(obs3["body_truncated"])
        self.assertNotIn("version", data3["identity"]["observed"])
        self.assertNotIn("hbase_version", obs3)

    def test_06_unknown_conflicting_offport_and_transport_errors(self) -> None:
        self.assertNotIn(self.server.port, (60010, 16010))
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
                self.assertEqual(data["identity"]["observed"]["product"], "Apache HBase")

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
        rec_r, stdout_r, _, _ = self.exec_target(port=closed_port, service="hbase-master")
        data_r = rec_r["output"]["data"]
        MEASURED_RUNS.append(("connection_refused", 1, rec_r["status"], rec_r["verdict"], data_r["assessment"]["outcome"]))
        self.assert_invariants(rec_r, stdout_r, [])
        self.assertEqual(data_r["assessment"]["outcome"], "unavailable")
        self.assertEqual(data_r["io"]["requests_failed"], 1)

    def test_07_filtered_disabled_transport_skip_invalid_args_and_confidence(self) -> None:
        self.server.configure(status=200, body=POSITIVE_CLASSIC_HTML)
        zero_wire_skips = [
            ("disabled_mode", dict(service="hbase-master", args_obj={"dispatch_mode": "disabled"}), "code=dispatch_disabled"),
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
            ("filtered_matched_svc", dict(service="hbase-master", args_obj={"dispatch_mode": "identity-filtered"})),
            ("filtered_matched_prod", dict(product="Apache HBase", args_obj={"dispatch_mode": "identity-filtered"})),
            ("filtered_matched_nse_prod", dict(product="Apache Hadoop Hbase", args_obj={"dispatch_mode": "identity-filtered"})),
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

        # Unsupported/invalid args rejected before dialing (zero wire, zero secret echo)
        for label, bad_args, forbidden in [
            ("reject_path_override", {"path": "/zk.jsp"}, []),
            ("reject_crawl_arg", {"follow_links": True}, []),
            ("reject_cred_args", {"username": "SECRET_USER", "password": "SECRET_PASS"}, ["SECRET_USER", "SECRET_PASS"]),
            ("reject_bad_dispatch", {"dispatch_mode": "aggressive"}, []),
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
        with tempfile.TemporaryDirectory(prefix="hbase-conf-") as tmp:
            facts_path = pathlib.Path(tmp) / "facts.json"
            for label, prod, score in [
                ("conf_weak_conflict", "nginx", 0.4),
                ("conf_strong_conflict", "nginx", 0.95),
                ("conf_strong_matching", "Apache HBase", 0.95),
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
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HBaseMasterInfoTest)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print(f"\nSCRIBE_CLI={SCRIBE_CLI}")
    print("Measured loopback requests per scenario:")
    for name, count, status, verdict, outcome in MEASURED_RUNS:
        print(f"  {name:30s} requests={count} status={status:9s} verdict={verdict:8s} outcome={outcome}")
    raise SystemExit(0 if result.wasSuccessful() else 1)
