#!/usr/bin/env python3
"""Loopback integration and regeneration tests for scribe/hbase-region-info.lua."""

from __future__ import annotations

import argparse
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

TEST_DIR = Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[2]
SPEC_PATH = TEST_DIR / "hbase-region-info.spec.lua"
MODULE_PATH = REPO_ROOT / "scribe" / "hbase-region-info.lua"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
DEFAULT_SCRIBE_CLI = Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.dont_write_bytecode = True
sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


POSITIVE_LEGACY_RS_HTML = """<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html;charset=UTF-8"/>
<title>HBase Region Server: rs07.secret.internal:60020</title>
<link rel="stylesheet" type="text/css" href="/static/hbase.css" />
</head>
<body>
<a id="logo" href="http://wiki.apache.org/lucene-hadoop/Hbase"><img src="/static/hbase_logo_med.gif" alt="HBase Logo" title="HBase Logo" /></a>
<h1 id="page_title">Region Server: rs07.secret.internal:60020</h1>
<p id="links_menu"><a href="/logs/">Local logs</a>, <a href="/stacks">Thread Dump</a>, <a href="/logLevel">Log Level</a></p>
<hr id="head_rule" />
<h2>Region Server Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th><th>Description</th></tr>
<tr><td>HBase Version</td><td>0.90.1, r1066353</td><td>HBase version and revision</td></tr>
<tr><td>HBase Compiled</td><td>Wed May 11 22:33:44 PDT 2011, bob</td><td>When HBase version was compiled and by whom</td></tr>
<tr><td>Metrics</td><td>requests=42, regions=7, stores=14, storefiles=21, storefileIndexSize=3, memstoreSize=16, compactionQueueSize=1, flushQueueSize=0, usedHeap=512, maxHeap=2048, blockCacheSize=128, blockCacheFree=256, blockCacheCount=99, blockCacheHitCount=800, blockCacheMissCount=200, blockCacheEvictedCount=5, blockCacheHitRatio=80, blockCacheHitCachingRatio=85</td><td>RegionServer Metrics</td></tr>
<tr><td>Zookeeper Quorum</td><td>zk1.secret.internal:2181,zk2.secret.internal:2181</td><td>Addresses of all registered ZK quorum servers</td></tr>
<tr><td>Coprocessors</td><td>[com.corp.SecretCoprocessor]</td><td>Coprocessors currently loaded</td></tr>
<tr><td>RS Start Time</td><td>Thu May 12 01:02:03 PDT 2011</td><td>Date stamp of when this region server was started</td></tr>
<tr><td>HBase Master</td><td>master01.secret.internal:60010</td><td>Server name of HBase Master</td></tr>
</table>
<h2>Online Regions</h2>
<table>
<tr><th>Region Name</th><th>Start Key</th><th>End Key</th><th>Metrics</th></tr>
<tr><td>secret_customer_ledger,rowkey-ssn-999,1305152024000.abcdef123456.</td><td>rowkey-ssn-999</td><td>rowkey-ssn-999z</td><td>stores=2, storefiles=3</td></tr>
<tr><td>pii_accounts,,1305152024999.fedcba654321.</td><td></td><td></td><td>stores=1, storefiles=1</td></tr>
</table>
<p>Local data path: /var/hbase/data/secret_customer_ledger</p>
</body>
</html>
"""

POSITIVE_MODERN_RS_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>HBase Region Server: rs-modern02.corp.internal,16020,1709200000000</title>
  <link href="/static/css/bootstrap.min.css" rel="stylesheet">
  <link href="/static/css/hbase.css" rel="stylesheet">
</head>
<body>
<div class="navbar navbar-fixed-top">
  <a class="brand" href="/rs-status"><img src="/static/hbase_logo_small.png" alt="HBase Logo"/></a>
  <ul class="nav">
    <li class="active"><a href="/">Home</a></li>
    <li><a href="/logs/">Local Logs</a></li>
    <li><a href="/logLevel">Log Level</a></li>
    <li><a href="/dump">Debug Dump</a></li>
    <li><a href="/jmx">Metrics Dump</a></li>
    <li><a href="/conf">HBase Configuration</a></li>
  </ul>
</div>
<div class="container">
  <div class="page-header">
    <h1>RegionServer <small>rs-modern02.corp.internal,16020,1709200000000</small></h1>
  </div>
  <section>
    <h2>Server Metrics</h2>
    <div id="tab_baseStats">
      <table class="table table-striped">
        <thead>
          <tr><th>Requests Per Second</th><th>Num. Regions</th><th>Block locality</th><th>Slow WAL Append Count</th></tr>
        </thead>
        <tbody>
          <tr><td>128</td><td>19</td><td>99.5</td><td>2</td></tr>
        </tbody>
      </table>
    </div>
    <div id="tab_memoryStats"><table class="table"><tr><th>Used Heap</th></tr><tr><td>1024MB</td></tr></table></div>
    <div id="tab_requestStats"><table class="table"><tr><th>Read Count</th></tr><tr><td>500</td></tr></table></div>
    <div id="tab_storeStats"><table class="table"><tr><th>Storefiles</th></tr><tr><td>33</td></tr></table></div>
    <div id="tab_queueStats"><table class="table"><tr><th>Compaction Queue</th></tr><tr><td>0</td></tr></table></div>
  </section>
  <section>
    <h2>Tasks</h2>
    <table class="table"><tr><th>Start Time</th><th>Description</th><th>State</th></tr>
    <tr><td>1709200001000</td><td>Compacting /hdfs/secret_payroll_table/region1</td><td>RUNNING</td></tr></table>
  </section>
  <section>
    <h2>Regions</h2>
    <table class="table"><tr><th>Name</th><th>Read Requests</th></tr>
    <tr><td>secret_payroll_table,emp-key-42,1709200002000.deadbeef01.</td><td>77</td></tr></table>
  </section>
  <section>
    <h2>Replication Status</h2>
    <table class="table"><tr><th>Peer</th><th>Age</th></tr><tr><td>dr-peer.corp.internal</td><td>0</td></tr></table>
  </section>
  <section>
    <h2>Block Cache</h2>
    <table class="table"><tr><th>L1</th><th>Size</th></tr><tr><td>LRU</td><td>512</td></tr></table>
  </section>
  <section>
    <h2>Software Attributes</h2>
    <table id="attributes_table" class="table table-striped">
      <tr><th>Attribute Name</th><th>Value</th><th>Description</th></tr>
      <tr><td>HBase Version</td><td>2.5.8, r9a8b7c6d5e4f3a2b1c0d</td><td>HBase version and revision</td></tr>
      <tr><td>HBase Compiled</td><td>Thu Feb 29 12:00:00 UTC 2024, jenkins</td><td>When HBase version was compiled and by whom</td></tr>
      <tr><td>HBase Source Checksum</td><td>0123456789abcdef0123456789abcdef</td><td>HBase source MD5 checksum</td></tr>
      <tr><td>Hadoop Version</td><td>3.3.6, rabcdef123456</td><td>Hadoop version and revision</td></tr>
      <tr><td>Zookeeper Quorum</td><td>zk-a.corp.internal:2181,zk-b.corp.internal:2181</td><td>Addresses of all registered ZK quorum servers</td></tr>
      <tr><td>Coprocessors</td><td>[org.corp.InternalAuditCoprocessor]</td><td>Coprocessors loaded</td></tr>
      <tr><td>RS Start Time</td><td>Thu Feb 29 12:05:00 UTC 2024</td><td>Start timestamp</td></tr>
      <tr><td>HBase Master</td><td><a href="http://master-modern.corp.internal:16010/master-status">master-modern.corp.internal:16010</a></td><td>Server name of HBase Master</td></tr>
    </table>
  </section>
</div>
</body>
</html>
"""

POSITIVE_MALFORMED_VERSION_RS_HTML = """<html>
<head><title>HBase Region Server: rs99.internal:60020</title></head>
<body>
<h1>Region Server: rs99.internal:60020</h1>
<h2>Region Server Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th></tr>
<tr><td>HBase Version</td><td>10.99.88.77</td></tr>
<tr><td>Hadoop Version</td><td>not-a-version.internal</td></tr>
<tr><td>HBase Compiled</td><td>Wed May 11 22:33:44 PDT 2011, buildbot</td></tr>
<tr><td>Metrics</td><td>requests=5, regions=2, stores=4, storefiles=6, usedHeap=64, maxHeap=512</td></tr>
<tr><td>Zookeeper Quorum</td><td>zk.secret.internal:2181</td></tr>
</table>
</body>
</html>
"""

NEGATIVE_HBASE_MASTER_LEGACY_HTML = """<?xml version="1.0" encoding="UTF-8" ?>
<html>
<head>
<title>HBase Master: master01.secret.internal:60000</title>
<link rel="stylesheet" type="text/css" href="/static/hbase.css" />
</head>
<body>
<a id="logo" href="http://wiki.apache.org/lucene-hadoop/Hbase"><img src="/static/hbase_logo_med.gif" alt="HBase Logo" /></a>
<h1>Master: master01.secret.internal:60000</h1>
<h2>Master Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th><th>Description</th></tr>
<tr><td>HBase Version</td><td>0.90.1, r1066353</td><td>HBase version and revision</td></tr>
<tr><td>HBase Compiled</td><td>Wed May 11 22:33:44 PDT 2011, bob</td><td>Compile info</td></tr>
<tr><td>HBase Root Directory</td><td>hdfs://nn01.secret.internal:8020/hbase-prod</td><td>Location of HBase home directory</td></tr>
<tr><td>Hadoop Version</td><td>0.20.2, rf415ef41</td><td>Hadoop version</td></tr>
<tr><td>Load average</td><td>0.12</td><td>Average number of regions per regionserver</td></tr>
<tr><td>Zookeeper Quorum</td><td>zk1.secret.internal:2181</td><td>Addresses of all registered ZK quorum servers</td></tr>
</table>
<h2>Catalog Tables</h2>
<table><tr><th>Table</th></tr><tr><td>-ROOT-</td></tr><tr><td>.META.</td></tr></table>
<h2>User Tables</h2>
<table><tr><th>Name</th></tr><tr><td>secret_finance_table</td></tr></table>
<h2>Region Servers</h2>
<table>
<tr><th>Address</th><th>Start Code</th><th>Load</th></tr>
<tr><td><a href="http://region1.secret.internal:60030/rs-status">region1.secret.internal:60020</a></td><td>1305152024000</td><td>requests=0, regions=2</td></tr>
</table>
</body>
</html>
"""

NEGATIVE_HBASE_MASTER_MODERN_HTML = """<!DOCTYPE html>
<html>
<head>
<title>Master: master-modern.secret.internal:16000</title>
<link href="/static/css/hbase.css" rel="stylesheet">
</head>
<body>
<a class="brand" href="/master-status"><img src="/static/hbase_logo_small.png" alt="HBase Logo"/></a>
<h1>Master <small>master-modern.secret.internal,16000,1709200000000</small></h1>
<h2>Region Servers</h2>
<table><tr><th>ServerName</th></tr><tr><td><a href="http://rs1.secret.internal:16030/rs-status">rs1.secret.internal,16020</a></td></tr></table>
<h2>Backup Masters</h2>
<table><tr><th>ServerName</th></tr><tr><td>master-bak.secret.internal</td></tr></table>
<h2>Software Attributes</h2>
<table>
<tr><th>Attribute Name</th><th>Value</th></tr>
<tr><td>HBase Version</td><td>2.5.8, rdeadbeef</td></tr>
<tr><td>HBase Root Directory</td><td>hdfs://nameservice1/hbase-secret</td></tr>
<tr><td>HBase Master Start Time</td><td>Thu Feb 29 12:00:00 UTC 2024</td></tr>
<tr><td>Is Active Master</td><td>true</td></tr>
<tr><td>Zookeeper Quorum</td><td>zk-prod.secret.internal:2181</td></tr>
</table>
</body>
</html>
"""

GENERIC_200_HTML = """<!DOCTYPE html>
<html>
<head><title>Corporate Status Portal</title></head>
<body><h1>Welcome</h1><p>Internal application dashboard.</p></body>
</html>
"""

SOFT_404_HTML = """<!DOCTYPE html>
<html>
<head><title>404 Not Found</title></head>
<body>
<h1>Error 404 - Page Not Found</h1>
<p>Cannot GET /rs-status on this server. HBase Region Server endpoint does not exist.</p>
</body>
</html>
"""

AMBIGUOUS_SINGLE_HEADING_HTML = """<!DOCTYPE html>
<html>
<head><title>HBase Region Server Notes</title></head>
<body>
<h1>Region Server Overview</h1>
<p>Architecture notes for engineers.</p>
</body>
</html>
"""

AMBIGUOUS_VERSION_ONLY_HTML = """<!DOCTYPE html>
<html>
<head><title>Release Matrix</title></head>
<body>
<table>
<tr><th>Attribute Name</th><th>Value</th></tr>
<tr><td>HBase Version</td><td>2.5.8</td></tr>
</table>
</body>
</html>
"""

LOGIN_WALL_200_HTML = """<!DOCTYPE html>
<html>
<head><title>HBase Region Server - Sign In</title></head>
<body>
<h1>Sign In</h1>
<form method="POST" action="/sso/login">
  <input type="text" name="username" value="ops.secret" />
  <input type="password" name="password" />
</form>
</body>
</html>
"""

TRUNCATED_CORROBORATED_HTML = (
    "<!DOCTYPE html><html><head><title>HBase Region Server: rs-trunc.secret.internal:60020</title>"
    '<link rel="stylesheet" href="/static/hbase.css"/></head><body>'
    "<h1>Region Server: rs-trunc.secret.internal:60020</h1>"
    "<h2>Region Server Attributes</h2><table>"
    "<tr><td>HBase Version</td><td>2.4.17, r11223344</td></tr>"
    "<tr><td>Metrics</td><td>requests=10, regions=50, stores=100, usedHeap=512, maxHeap=4096</td></tr>"
    "<tr><td>Zookeeper Quorum</td><td>zk-trunc.secret.internal:2181</td></tr>"
    "</table><h2>Online Regions</h2><table>"
    + ("<tr><td>secret_big_table,rowkey_padding_value,123456.abcdef.</td><td>k1</td><td>k2</td></tr>" * 260)
    + "</table></body></html>"
)

TRUNCATED_UNCORROBORATED_HTML = (
    "<!DOCTYPE html><html><head><title>HBase Region Server: rs-pad.secret.internal:60020</title></head><body>"
    + ("<!-- large header padding block -->" * 600)
    + "<h2>Region Server Attributes</h2><table><tr><td>HBase Version</td><td>2.4.17</td></tr></table></body></html>"
)

PARTIAL_UNCLOSED_HTML = (
    "<html><head><title>HBase Region Server: rs-part.secret.internal:60020</title></head>"
    "<body><h1>Region Server: rs-part.secret.internal:60020</h1>"
    "<h2>Region Server Attributes</h2><table><tr><td>HBase Version</td><td>2.5.8"
)


class LoopbackFixtureServer:
    """Ephemeral 127.0.0.1 HTTP server with per-scenario responses and exact call recording."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[tuple[str, str]] = []
        self.status = 200
        self.headers: dict[str, str] = {"Content-Type": "text/html; charset=utf-8"}
        self.body = b""
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def version_string(self) -> str:
                return "Jetty(9.4.53)"

            def do_GET(self) -> None:  # noqa: N802
                with parent.lock:
                    parent.requests.append(("GET", self.path))
                    status = parent.status
                    headers = dict(parent.headers)
                    body = parent.body
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_HEAD(self) -> None:  # noqa: N802
                with parent.lock:
                    parent.requests.append(("HEAD", self.path))
                    status = parent.status
                self.send_response(status)
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def configure(
        self,
        *,
        status: int = 200,
        body: str | bytes = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        with self.lock:
            self.requests.clear()
            self.status = status
            self.body = body.encode("utf-8") if isinstance(body, str) else body
            self.headers = (
                dict(headers)
                if headers is not None
                else {"Content-Type": "text/html; charset=utf-8"}
            )

    def get_requests(self) -> list[tuple[str, str]]:
        with self.lock:
            return list(self.requests)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def run_scribe(scribe_cli: Path, argv: list[str]) -> tuple[int, list[dict[str, Any]], str, str]:
    proc = subprocess.run(
        [str(scribe_cli), *argv],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return proc.returncode, records, proc.stdout, proc.stderr.strip()


def base_args(port: int, **extra: Any) -> list[str]:
    argv = [
        "--dialect", "sirius",
        "--script", str(MODULE_PATH),
        "--host", "127.0.0.1",
        "--port", str(port),
        "--protocol", "tcp",
    ]
    for flag, key in (
        ("--service", "service"),
        ("--product", "product"),
        ("--state", "state"),
    ):
        if extra.get(key) is not None:
            argv.extend([flag, str(extra[key])])
    if extra.get("script_args") is not None:
        argv.extend(["--args", json.dumps(extra["script_args"])])
    return argv


def leaked_tokens(raw_text: str, forbidden: list[str]) -> list[str]:
    lowered = raw_text.lower()
    return [tok for tok in forbidden if tok.lower() in lowered]


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify scribe/hbase-region-info.lua against scribe-cli.")
    parser.add_argument("--scribe-cli", type=Path, default=DEFAULT_SCRIBE_CLI)
    args = parser.parse_args()
    scribe_cli = args.scribe_cli.resolve()
    if not scribe_cli.is_file():
        print(f"ERROR: scribe-cli not found at {scribe_cli}", file=sys.stderr)
        return 2

    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str) -> None:
        results.append((name, ok, detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    # 1. Deterministic composition + CLI static checks
    expected_source = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
    actual_source = MODULE_PATH.read_text(encoding="utf-8")
    check(
        "regen-deterministic",
        expected_source == actual_source,
        f"composed output matches {MODULE_PATH.name} byte-for-byte ({len(actual_source)} chars)",
    )

    rc_chk, _, _, err_chk = run_scribe(
        scribe_cli, ["--check", "--dialect", "sirius", "--script", str(MODULE_PATH)]
    )
    rc_lst, list_recs, _, err_lst = run_scribe(
        scribe_cli, ["--list-modules", "--dialect", "sirius", "--script", str(MODULE_PATH)]
    )
    check(
        "cli-static-check",
        rc_chk == 0
        and rc_lst == 0
        and len(list_recs) == 1
        and list_recs[0].get("dialect") == "sirius"
        and list_recs[0].get("match") == {"protocols": ["tcp"]}
        and list_recs[0].get("warnings") == [],
        f"check rc={rc_chk} list rc={rc_lst} meta={list_recs[0] if list_recs else err_chk or err_lst}",
    )

    srv = LoopbackFixtureServer()
    try:
        # 2. Positive legacy HBase 0.90 /rs-status + strict redaction
        srv.configure(
            status=200,
            body=POSITIVE_LEGACY_RS_HTML,
            headers={
                "Content-Type": "text/html; charset=utf-8",
                "Set-Cookie": "hbase.auth=supersecretcookie; HttpOnly",
            },
        )
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        out = recs[0]["output"]
        data = out["data"]
        obs = data["assessment"]["observations"]
        obs_id = data["identity"]["observed"]
        leaks = leaked_tokens(
            stdout,
            [
                "rs07.secret.internal",
                "zk1.secret.internal",
                "zk2.secret.internal",
                "master01.secret.internal",
                "secret_customer_ledger",
                "pii_accounts",
                "rowkey-ssn-999",
                "/var/hbase/data",
                "r1066353",
                "bob",
                "SecretCoprocessor",
                "supersecretcookie",
                "/logs/",
            ],
        )
        check(
            "positive-legacy-rs",
            rc == 0
            and recs[0]["status"] == "completed"
            and reqs == [("GET", "/rs-status")]
            and recs[0]["verdict"] == "unknown"
            and data["assessment"]["verdict"] == "unknown"
            and not out.get("findings")
            and data["assessment"]["outcome"] == "observed"
            and data["assessment"]["confidence"] == "high"
            and obs_id.get("service") == "hbase-region"
            and obs_id.get("product") == "Apache HBase"
            and obs_id.get("version") == "0.90.1"
            and obs.get("classification") == "hbase_regionserver_status"
            and obs.get("schema_format") == "legacy_jsp"
            and obs.get("hbase_version") == "0.90.1"
            and obs.get("metrics_format") == "legacy_kv"
            and obs.get("metrics", {}).get("requests") == 42
            and obs.get("metrics", {}).get("regions") == 7
            and obs.get("metrics", {}).get("used_heap_mb") == 512
            and obs.get("metrics", {}).get("max_heap_mb") == 2048
            and obs.get("attributes", {}).get("zookeeper_quorum_present") is True
            and obs.get("attributes", {}).get("hbase_master_ref_present") is True
            and data["io"]["requests_attempted"] == 1
            and not leaks,
            f"calls={len(reqs)} ver={obs_id.get('version')} leaks={leaks}",
        )

        # 3. Positive modern HBase 2.x /rs-status + strict redaction
        srv.configure(status=200, body=POSITIVE_MODERN_RS_HTML)
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        out = recs[0]["output"]
        data = out["data"]
        obs = data["assessment"]["observations"]
        obs_id = data["identity"]["observed"]
        leaks = leaked_tokens(
            stdout,
            [
                "rs-modern02.corp.internal",
                "1709200000000",
                "zk-a.corp.internal",
                "zk-b.corp.internal",
                "master-modern.corp.internal",
                "dr-peer.corp.internal",
                "secret_payroll_table",
                "emp-key-42",
                "/hdfs/",
                "r9a8b7c6d5e4f3a2b1c0d",
                "0123456789abcdef",
                "jenkins",
                "InternalAuditCoprocessor",
                "deadbeef01",
            ],
        )
        check(
            "positive-modern-rs",
            rc == 0
            and recs[0]["status"] == "completed"
            and reqs == [("GET", "/rs-status")]
            and recs[0]["verdict"] == "unknown"
            and not out.get("findings")
            and data["assessment"]["outcome"] == "observed"
            and data["assessment"]["confidence"] == "high"
            and obs_id.get("service") == "hbase-region"
            and obs_id.get("product") == "Apache HBase"
            and obs_id.get("version") == "2.5.8"
            and obs.get("schema_format") == "modern_jamon"
            and obs.get("hbase_version") == "2.5.8"
            and obs.get("hadoop_version") == "3.3.6"
            and obs.get("metrics_format") == "base_stats_table"
            and obs.get("metrics", {}).get("requests_per_second") == 128
            and obs.get("metrics", {}).get("regions") == 19
            and obs.get("metrics", {}).get("block_locality") == 99.5
            and obs.get("metrics", {}).get("slow_wal_append_count") == 2
            and not leaks,
            f"calls={len(reqs)} ver={obs_id.get('version')} hadoop={obs.get('hadoop_version')} leaks={leaks}",
        )

        # 4. Positive RS with malformed version (IPv4 / hostname rejected as version)
        srv.configure(status=200, body=POSITIVE_MALFORMED_VERSION_RS_HTML)
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        obs_id = data["identity"]["observed"]
        leaks = leaked_tokens(stdout, ["10.99.88.77", "not-a-version.internal", "rs99.internal", "buildbot", "zk.secret.internal"])
        check(
            "positive-rejects-malformed-version",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "observed"
            and "version" not in obs_id
            and "hbase_version" not in obs
            and "hadoop_version" not in obs
            and not leaks,
            f"calls={len(reqs)} leaks={leaks}",
        )

        # 5. Negative: HBase Master (legacy) served on /rs-status
        srv.configure(status=200, body=NEGATIVE_HBASE_MASTER_LEGACY_HTML)
        rc, recs, stdout, _ = run_scribe(
            scribe_cli, base_args(srv.port, service="hbase-region", product="Apache HBase")
        )
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        obs_id = data["identity"]["observed"]
        leaks = leaked_tokens(
            stdout,
            [
                "master01.secret.internal",
                "nn01.secret.internal",
                "hbase-prod",
                "zk1.secret.internal",
                "secret_finance_table",
                "region1.secret.internal",
                "bob",
                "r1066353",
            ],
        )
        check(
            "negative-hbase-master-legacy",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and recs[0]["verdict"] == "unknown"
            and data["assessment"]["outcome"] == "not_matched"
            and obs.get("classification") == "hbase_master"
            and data["reason"]["code"] == "hbase_master_detected"
            and obs_id.get("confidence") == "none"
            and obs_id.get("service") != "hbase-region"
            and not leaks,
            f"calls={len(reqs)} outcome={data['assessment']['outcome']} reason={data['reason']['code']} leaks={leaks}",
        )

        # 6. Negative: HBase Master (modern) served on /rs-status
        srv.configure(status=200, body=NEGATIVE_HBASE_MASTER_MODERN_HTML)
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        obs_id = data["identity"]["observed"]
        leaks = leaked_tokens(
            stdout,
            [
                "master-modern.secret.internal",
                "master-bak.secret.internal",
                "rs1.secret.internal",
                "nameservice1",
                "hbase-secret",
                "zk-prod.secret.internal",
            ],
        )
        check(
            "negative-hbase-master-modern",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "not_matched"
            and obs.get("classification") == "hbase_master"
            and data["reason"]["code"] == "hbase_master_detected"
            and obs_id.get("confidence") == "none"
            and not leaks,
            f"calls={len(reqs)} reason={data['reason']['code']} leaks={leaks}",
        )

        # Master dashboards can link to a RegionServer and show its aggregate metrics.
        mixed_master = NEGATIVE_HBASE_MASTER_MODERN_HTML.replace(
            "<h2>Backup Masters</h2>",
            '<a href="/rs-status">RegionServer</a><h2>Server Metrics</h2><h2>Online Regions</h2>',
        )
        srv.configure(status=200, body=mixed_master)
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        data = recs[0]["output"]["data"]
        check("master-with-region-metrics", rc == 0 and data["reason"]["code"] == "hbase_master_detected"
              and srv.get_requests() == [("GET", "/rs-status")], data["reason"]["code"])

        srv.configure(status=200, body=POSITIVE_MODERN_RS_HTML.replace("2.5.8", "2.5.8-privateBranch"))
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        data = recs[0]["output"]["data"]
        check("unrecognized-release-suffix", rc == 0 and data["assessment"]["outcome"] == "observed"
              and "version" not in data["identity"]["observed"] and "privateBranch" not in stdout,
              data["assessment"]["outcome"])

        srv.configure(status=401, headers={"Content-Type": "application/privatebuilder", "WWW-Authenticate": "privatebuilder"})
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        obs = recs[0]["output"]["data"]["assessment"]["observations"]
        check("unrecognized-header-tokens", rc == 0 and "privatebuilder" not in stdout
              and obs.get("auth_scheme") == "other" and obs.get("content_type") == "other", str(obs.get("auth_scheme")))

        # 7. Negative: HTTP 404
        srv.configure(status=404, body="<html><title>404</title><body>Not found</body></html>")
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "negative-404",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "not_matched"
            and data["reason"]["code"] == "endpoint_not_found"
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 8. Negative: Soft 404 on HTTP 200
        srv.configure(status=200, body=SOFT_404_HTML)
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "negative-soft-404",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "not_matched"
            and data["reason"]["code"] == "soft_404"
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 9. Negative: Generic 200 HTML even with supplied HBase identity
        srv.configure(status=200, body=GENERIC_200_HTML)
        rc, recs, _, _ = run_scribe(
            scribe_cli, base_args(srv.port, service="hbase-region", product="Apache HBase")
        )
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "negative-generic-200-supplied-id-no-override",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["identity"]["supplied"].get("service") == "hbase-region"
            and data["assessment"]["outcome"] == "not_matched"
            and data["reason"]["code"] == "not_hbase_regionserver"
            and data["identity"]["observed"]["confidence"] == "none"
            and "product" not in data["identity"]["observed"],
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 10. Negative: Non-HTML Content-Type & binary body
        srv.configure(
            status=200,
            body='{"hbase":"2.5.8"}',
            headers={"Content-Type": "application/json"},
        )
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "negative-non-html-json",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "not_matched"
            and data["reason"]["code"] == "non_html_content_type",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        srv.configure(status=200, body=b"\x00\x01\x02\x03BINARY_PAYLOAD\x00\x04\x05\x06")
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "negative-binary-body",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "not_matched"
            and data["reason"]["code"] == "non_text_body",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        srv.configure(status=200, body=b"\x00\x01\x02\xff\xfeINVALID_UTF8_BINARY")
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "negative-non-utf8-binary-body",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "unavailable"
            and data["reason"]["code"] == "transport_error"
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} outcome={data['assessment']['outcome']} reason={data['reason']['code']}",
        )

        # 11. Ambiguous: Single heading without RS schema
        srv.configure(status=200, body=AMBIGUOUS_SINGLE_HEADING_HTML)
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "ambiguous-single-heading",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "insufficient_corroboration"
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 12. Ambiguous: HBase Version table row only without RS identity
        srv.configure(status=200, body=AMBIGUOUS_VERSION_ONLY_HTML)
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "ambiguous-version-only",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "insufficient_corroboration"
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 13. Redirect 302 (generic) — never followed, Location never echoed
        srv.configure(
            status=302,
            body="Found",
            headers={
                "Content-Type": "text/plain",
                "Location": "http://rs-internal.secret.corp:16030/rs-status?token=secret123",
            },
        )
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        leaks = leaked_tokens(stdout, ["rs-internal.secret.corp", "secret123"])
        check(
            "redirect-302-generic",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and obs.get("classification") == "redirect"
            and data["reason"]["code"] == "redirect_not_followed"
            and obs.get("redirect_location_present") is True
            and not leaks,
            f"calls={len(reqs)} reason={data['reason']['code']} leaks={leaks}",
        )

        # 14. Redirect 302 (login/SSO) — never followed, Location never echoed
        srv.configure(
            status=302,
            body="Moved",
            headers={
                "Content-Type": "text/plain",
                "Location": "https://sso.secret.corp/auth/login?next=%2Frs-status&user=erin.secret",
            },
        )
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        leaks = leaked_tokens(stdout, ["sso.secret.corp", "erin.secret"])
        check(
            "redirect-302-login",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and obs.get("classification") == "auth_required"
            and data["reason"]["code"] == "login_redirect"
            and obs.get("login_redirect") is True
            and not leaks,
            f"calls={len(reqs)} reason={data['reason']['code']} leaks={leaks}",
        )

        # 15. Login wall on HTTP 200
        srv.configure(status=200, body=LOGIN_WALL_200_HTML)
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        leaks = leaked_tokens(stdout, ["ops.secret"])
        check(
            "login-wall-200",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and obs.get("classification") == "auth_required"
            and data["reason"]["code"] == "login_page_detected"
            and obs.get("login_form_present") is True
            and data["identity"]["observed"]["confidence"] == "none"
            and not leaks,
            f"calls={len(reqs)} reason={data['reason']['code']} leaks={leaks}",
        )

        # 16. Denied: HTTP 401 with WWW-Authenticate (realm not leaked)
        srv.configure(
            status=401,
            body="Unauthorized",
            headers={
                "Content-Type": "text/plain",
                "WWW-Authenticate": 'Basic realm="hbase-secret-realm"',
            },
        )
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        leaks = leaked_tokens(stdout, ["hbase-secret-realm"])
        check(
            "denied-401",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and obs.get("classification") == "auth_required"
            and data["reason"]["code"] == "authentication_required"
            and obs.get("access_denied") is True
            and obs.get("auth_challenge_present") is True
            and obs.get("auth_scheme") == "basic"
            and obs.get("body_truncated") is False
            and not leaks,
            f"calls={len(reqs)} reason={data['reason']['code']} scheme={obs.get('auth_scheme')} leaks={leaks}",
        )

        # 17. Denied: HTTP 403 (distinct from truncated)
        srv.configure(status=403, body="<html><body>Forbidden</body></html>")
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        check(
            "denied-403",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and obs.get("classification") == "access_denied"
            and data["reason"]["code"] == "access_denied"
            and obs.get("access_denied") is True
            and obs.get("body_truncated") is False,
            f"calls={len(reqs)} reason={data['reason']['code']} access_denied={obs.get('access_denied')}",
        )

        # 18. Truncated (> 16384 bytes, corroborated prefix) — distinct from denied
        srv.configure(status=200, body=TRUNCATED_CORROBORATED_HTML)
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        leaks = leaked_tokens(
            stdout,
            ["rs-trunc.secret.internal", "zk-trunc.secret.internal", "secret_big_table", "rowkey_padding_value", "r11223344"],
        )
        check(
            "truncated-corroborated",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and obs.get("classification") == "truncated_response"
            and data["reason"]["code"] == "response_truncated"
            and obs.get("body_truncated") is True
            and obs.get("complete_status_page") is False
            and not obs.get("access_denied")
            and data["identity"]["observed"]["confidence"] == "low"
            and data["identity"]["observed"].get("service") == "hbase-region"
            and data["identity"]["observed"].get("version") == "2.4.17"
            and not leaks,
            f"calls={len(reqs)} bytes={obs.get('body_bytes')} truncated={obs.get('body_truncated')} leaks={leaks}",
        )

        # 19. Truncated (> 16384 bytes, uncorroborated prefix)
        srv.configure(status=200, body=TRUNCATED_UNCORROBORATED_HTML)
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        leaks = leaked_tokens(stdout, ["rs-pad.secret.internal"])
        check(
            "truncated-uncorroborated",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and obs.get("classification") == "truncated_response"
            and data["reason"]["code"] == "response_truncated"
            and obs.get("body_truncated") is True
            and data["identity"]["observed"]["confidence"] == "none"
            and "service" not in data["identity"]["observed"]
            and not leaks,
            f"calls={len(reqs)} bytes={obs.get('body_bytes')} leaks={leaks}",
        )

        # 20. Partial / unclosed HTML (< 16384 bytes)
        srv.configure(status=200, body=PARTIAL_UNCLOSED_HTML)
        rc, recs, stdout, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        leaks = leaked_tokens(stdout, ["rs-part.secret.internal"])
        check(
            "partial-unclosed-html",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "partial_response"
            and obs.get("partial_response") is True
            and not leaks,
            f"calls={len(reqs)} reason={data['reason']['code']} leaks={leaks}",
        )

        # 21. Empty 200 body & 500 status
        srv.configure(status=200, body="")
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "empty-200-body",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "empty_response_body",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        srv.configure(status=500, body="Internal Server Error")
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "unexpected-500",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "unexpected_http_status",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 22. Unknown identity off-port (default permissive runs cleanly)
        srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        supplied = data["identity"]["supplied"]
        check(
            "unknown-identity-off-port",
            rc == 0
            and srv.port not in (60030, 16030)
            and reqs == [("GET", "/rs-status")]
            and data["module"]["dispatch_mode"] == "permissive"
            and "service" not in supplied
            and "product" not in supplied
            and data["assessment"]["outcome"] == "observed"
            and data["identity"]["observed"]["service"] == "hbase-region",
            f"port={srv.port} calls={len(reqs)} mode={data['module']['dispatch_mode']}",
        )

        # 23. Conflicting service/product label off-port (default permissive still runs)
        srv.configure(status=200, body=POSITIVE_MODERN_RS_HTML)
        rc, recs, _, _ = run_scribe(
            scribe_cli, base_args(srv.port, service="ssh", product="OpenSSH")
        )
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        supplied = data["identity"]["supplied"]
        check(
            "conflicting-label-off-port-permissive",
            rc == 0
            and reqs == [("GET", "/rs-status")]
            and data["module"]["dispatch_mode"] == "permissive"
            and supplied.get("service") == "ssh"
            and supplied.get("product") == "OpenSSH"
            and data["assessment"]["outcome"] == "observed"
            and data["identity"]["observed"]["service"] == "hbase-region",
            f"calls={len(reqs)} supplied={supplied.get('service')}/{supplied.get('product')}",
        )

        # 24. Disabled dispatch -> 0 wire requests
        srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
        rc, recs, _, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="hbase-region", script_args={"dispatch_mode": "disabled"}),
        )
        reqs = srv.get_requests()
        check(
            "zero-wire-disabled",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 25. Strict identity-filtered: missing identity -> 0 wire requests
        srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
        rc, recs, _, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, script_args={"dispatch_mode": "identity-filtered"}),
        )
        reqs = srv.get_requests()
        check(
            "strict-missing-identity-zero-wire",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 26. Strict identity-filtered: mismatched service -> 0 wire requests
        srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
        rc, recs, _, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="ssh", script_args={"dispatch_mode": "identity-filtered"}),
        )
        reqs = srv.get_requests()
        check(
            "strict-mismatch-service-zero-wire",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 27. Strict identity-filtered: conflicting product -> 0 wire requests
        srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
        rc, recs, _, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="http", product="nginx", script_args={"dispatch_mode": "identity-filtered"}),
        )
        reqs = srv.get_requests()
        check(
            "strict-mismatch-product-zero-wire",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 28. Strict identity-filtered: matching service -> runs 1 request and observes
        srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
        rc, recs, _, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="hbase-region", script_args={"dispatch_mode": "identity-filtered"}),
        )
        reqs = srv.get_requests()
        check(
            "strict-matching-service-runs",
            rc == 0
            and recs[0]["status"] == "completed"
            and reqs == [("GET", "/rs-status")]
            and recs[0]["output"]["data"]["module"]["dispatch_mode"] == "identity-filtered"
            and recs[0]["output"]["data"]["assessment"]["outcome"] == "observed",
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 29. Closed endpoint state -> 0 wire requests
        srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
        rc, recs, _, _ = run_scribe(scribe_cli, base_args(srv.port, state="closed"))
        reqs = srv.get_requests()
        check(
            "zero-wire-closed-state",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 30. Unsupported path override arg -> rejected before dialing, 0 wire requests
        srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
        rc, recs, _, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, script_args={"path": "/master-status"}),
        )
        reqs = srv.get_requests()
        check(
            "zero-wire-reject-path-override",
            rc != 0
            and recs[0]["status"] == "error"
            and "unsupported argument" in recs[0].get("error", "")
            and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 31. Optional confidence-gated skip_conflicting_product_at via --facts
        reports_confidence = False
        with tempfile.TemporaryDirectory() as tmp_dir:
            fact_file = Path(tmp_dir) / "facts.json"
            for label, score in (("weak", 0.4), ("strong", 0.95)):
                srv.configure(status=200, body=POSITIVE_LEGACY_RS_HTML)
                fact_file.write_text(
                    json.dumps(
                        [
                            {
                                "host": "127.0.0.1",
                                "port": srv.port,
                                "protocol": "tcp",
                                "service": "http",
                                "product": "nginx",
                                "confidence": score,
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                rc, recs, _, _ = run_scribe(
                    scribe_cli,
                    [
                        "--dialect", "sirius",
                        "--script", str(MODULE_PATH),
                        "--facts", str(fact_file),
                        "--args", json.dumps({"skip_conflicting_product_at": 0.9}),
                    ],
                )
                reqs = srv.get_requests()
                rec = recs[0]
                if label == "weak" and rec["status"] == "completed":
                    reports_confidence = (
                        rec["output"]["data"]["identity"]["supplied"].get("confidence") == score
                    )
                expect_skip = label == "strong" and reports_confidence
                check(
                    f"confidence-filter-{label}",
                    rc == 0
                    and rec["status"] == ("skipped" if expect_skip else "completed")
                    and len(reqs) == (0 if expect_skip else 1),
                    f"score={score} reports_confidence={reports_confidence} status={rec['status']} calls={len(reqs)}",
                )
    finally:
        srv.close()

    failed = [name for name, ok, _ in results if not ok]
    print(f"\nSummary: {len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
