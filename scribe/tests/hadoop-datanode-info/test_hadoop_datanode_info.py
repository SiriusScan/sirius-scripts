#!/usr/bin/env python3
"""Loopback integration and regeneration tests for scribe/hadoop-datanode-info.lua."""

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
SPEC_PATH = TEST_DIR / "hadoop-datanode-info.spec.lua"
MODULE_PATH = REPO_ROOT / "scribe" / "hadoop-datanode-info.lua"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
DEFAULT_SCRIBE_CLI = Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.dont_write_bytecode = True
sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


POSITIVE_FULL_HTML = """<!DOCTYPE html>
<html>
<head><title>Hadoop DFSDirectoryListing</title></head>
<body onload="document.goto.dir.focus()">
<h1>Contents of directory /</h1><hr>
<form name="goto" method="GET" action="browseDirectory.jsp">
Go to directory : <input id="dir" name="dir" type="text" length="10" value="/">
<input id="go" type="submit" value="Go">
</form>
<a href="http://nn-secret.internal:50070/dfshealth.jsp">Go back to DFS home</a>
<hr>
<table>
<tr><th>Name</th><th>Type</th><th>Size</th><th>Replication</th><th>Block Size</th><th>Modification Time</th><th>Permission</th><th>Owner</th><th>Group</th></tr>
<tr><td><a href="browseDirectory.jsp?dir=/user">user</a></td><td>dir</td><td></td><td></td><td></td><td>2026-01-01 00:00</td><td>rwxr-xr-x</td><td>hdfs</td><td>supergroup</td></tr>
<tr><td><a href="browseBlock.jsp?blockId=1">sensitive-payroll.csv</a></td><td>file</td><td>128 B</td><td>3</td><td>64 MB</td><td>2026-01-01 00:01</td><td>rw-r--r--</td><td>alice</td><td>finance</td></tr>
</table>
<hr>
<h2>Local logs</h2>
<a href="/logs/">Log</a> directory
<hr>
<a href='http://hadoop.apache.org/core'>Hadoop</a>, 2012.<br>
</body>
</html>
"""

POSITIVE_EMPTY_HTML = """<html>
<head><title>Hadoop DFSDirectoryListing</title></head>
<body>
<h1>Contents of directory /</h1><hr>
<p>Empty directory</p>
<hr>
<h2>Local logs</h2>
<a href="/logs/">Log</a> directory
<hr>
<a href="https://hadoop.apache.org/">Apache Hadoop</a>, 2015.<br>
</body>
</html>
"""

POSITIVE_EXTERNAL_LOG_HREF_HTML = """<html>
<head><title>Hadoop DFSDirectoryListing</title></head>
<body>
<form method="GET" action="/browseDirectory.jsp"><input name="dir" type="text" value="/"></form>
<h2>Local logs</h2>
<a href="http://evil.example:9999/logs/">Log</a> directory
<a href="http://hadoop.apache.org/core">Hadoop</a>, 2014.<br>
</body>
</html>
"""

GENERIC_200_LOGIN_AND_LOGS_HTML = """<html>
<head><title>Corporate Status Portal</title></head>
<body>
<h2>Local logs</h2>
<a href="/login">Login</a>
<a href="/logs/">Log</a> directory
</body>
</html>
"""

GENERIC_200_HADOOP_DOCS_HTML = """<html>
<head><title>Not Found - Internal Docs</title></head>
<body>
<h1>Page not found</h1>
<p>See <a href="https://hadoop.apache.org/">Hadoop</a> documentation.</p>
</body>
</html>
"""

LOGIN_WALL_200_HTML = """<html>
<head><title>Hadoop DFSDirectoryListing - Sign In</title></head>
<body>
<form method="POST" action="/sso/login">
<input name="user" type="text">
<input name="pass" type="password">
</form>
<h2>Local logs</h2>
<a href="/logs/">Log</a> directory
</body>
</html>
"""

TRUNCATED_CORROBORATED_HTML = (
    "<html><head><title>Hadoop DFSDirectoryListing</title></head><body>"
    '<form method="GET" action="browseDirectory.jsp"><input name="dir" value="/"></form>'
    '<a href="http://nn.internal:50070/dfshealth.jsp">Go back to DFS home</a>'
    "<table><tr><th>Name</th><th>Type</th><th>Size</th><th>Replication</th><th>Block Size</th><th>Permission</th><th>Owner</th><th>Group</th></tr>"
    + ("<tr><td>file</td><td>file</td><td>1 B</td><td>3</td><td>64 MB</td><td>rw-r--r--</td><td>u</td><td>g</td></tr>" * 100)
    + '</table><h2>Local logs</h2><a href="/logs/">Log</a> directory</body></html>'
)

TRUNCATED_UNCORROBORATED_HTML = (
    "<html><head><title>Hadoop DFSDirectoryListing</title></head><body>"
    + ("<!-- padding -->" * 700)
    + '<h2>Local logs</h2><a href="/logs/">Log</a> directory</body></html>'
)

PARTIAL_UNCLOSED_HTML = (
    "<html><head><title>Hadoop DFSDirectoryListing</title></head>"
    "<body><h1>Contents of directory /"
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
                return "Jetty(6.1.26)"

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


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify scribe/hadoop-datanode-info.lua against scribe-cli.")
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

    # 1. Deterministic regeneration + CLI static validation
    expected_source = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
    actual_source = MODULE_PATH.read_text(encoding="utf-8")
    check(
        "regen-deterministic",
        expected_source == actual_source,
        f"composed output matches {MODULE_PATH.name} byte-for-byte ({len(actual_source)} chars)",
    )
    rc_chk, _, err_chk = run_scribe(scribe_cli, ["--check", "--dialect", "sirius", "--script", str(MODULE_PATH)])
    rc_lst, list_recs, err_lst = run_scribe(scribe_cli, ["--list-modules", "--dialect", "sirius", "--script", str(MODULE_PATH)])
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
        # 2. Positive full schema + zero leakage + no default CVE/policy findings
        srv.configure(
            status=200,
            body=POSITIVE_FULL_HTML,
            headers={
                "Content-Type": "text/html; charset=utf-8",
                "Set-Cookie": "hadoop.auth=supersecrettoken; HttpOnly",
            },
        )
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        out = recs[0]["output"]
        data = out["data"]
        obs = data["assessment"]["observations"]
        obs_id = data["identity"]["observed"]
        raw_json = json.dumps(out)
        leaked = any(tok in raw_json for tok in ("nn-secret.internal", "sensitive-payroll.csv", "alice", "supersecrettoken"))
        check(
            "positive-full-schema",
            rc == 0
            and recs[0]["status"] == "completed"
            and reqs == [("GET", "/browseDirectory.jsp")]
            and recs[0]["verdict"] == "unknown"
            and data["assessment"]["verdict"] == "unknown"
            and not out.get("findings")
            and data["assessment"]["outcome"] == "observed"
            and data["assessment"]["confidence"] == "high"
            and obs_id.get("service") == "hadoop-datanode"
            and obs_id.get("product") == "apache hadoop"
            and obs_id.get("confidence") == "high"
            and obs.get("local_log_link_present") is True
            and obs.get("log_directory_path") == "/logs/"
            and obs.get("directory_entry_count") == 2
            and obs.get("browse_form_present") is True
            and obs.get("dfs_home_link_present") is True
            and obs.get("hadoop_footer_present") is True
            and obs.get("footer_year") == 2012
            and obs.get("body_truncated") is False
            and not leaked,
            f"calls={len(reqs)} path={reqs[0][1] if reqs else None} entry_count={obs.get('directory_entry_count')} log={obs.get('log_directory_path')}",
        )

        # 3. Positive minimal / empty directory
        srv.configure(status=200, body=POSITIVE_EMPTY_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        check(
            "positive-empty-dir",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "observed"
            and obs.get("log_directory_path") == "/logs/"
            and obs.get("directory_empty") is True
            and obs.get("directory_entry_count") == 0
            and obs.get("footer_year") == 2015,
            f"calls={len(reqs)} outcome={data['assessment']['outcome']} empty={obs.get('directory_empty')}",
        )

        # 4. External href on Log link is never echoed as a target
        srv.configure(status=200, body=POSITIVE_EXTERNAL_LOG_HREF_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        out = recs[0]["output"]
        obs = out["data"]["assessment"]["observations"]
        check(
            "positive-rejects-external-log-href",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and out["data"]["assessment"]["outcome"] == "observed"
            and obs.get("local_log_link_present") is False
            and "log_directory_path" not in obs
            and "evil.example" not in json.dumps(out),
            f"calls={len(reqs)} log_link_present={obs.get('local_log_link_present')}",
        )

        # 5. Generic 200 with Login + Local logs heading/link (NSE false-positive trap)
        srv.configure(status=200, body=GENERIC_200_LOGIN_AND_LOGS_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        out = recs[0]["output"]
        data = out["data"]
        check(
            "generic-200-login-logs-trap",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and recs[0]["verdict"] == "unknown"
            and data["assessment"]["verdict"] == "unknown"
            and not out.get("findings")
            and data["assessment"]["outcome"] == "not_matched"
            and data["reason"]["code"] == "schema_not_matched"
            and data["identity"]["observed"]["confidence"] == "none"
            and "service" not in data["identity"]["observed"]
            and "product" not in data["identity"]["observed"],
            f"calls={len(reqs)} outcome={data['assessment']['outcome']} reason={data['reason']['code']}",
        )

        # 6. Generic 200 soft-404 mentioning Hadoop
        srv.configure(status=200, body=GENERIC_200_HADOOP_DOCS_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "generic-200-soft-404",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "not_matched"
            and data["identity"]["observed"]["confidence"] == "none"
            and "product" not in data["identity"]["observed"],
            f"calls={len(reqs)} outcome={data['assessment']['outcome']}",
        )

        # 7. Generic 200 non-HTML JSON response
        srv.configure(status=200, body='{"status":"ok"}', headers={"Content-Type": "application/json"})
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "generic-200-non-html",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "not_matched"
            and data["reason"]["code"] == "non_html_response"
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 8. HTTP 404 Not Found (e.g., Hadoop 3.x without JSP)
        srv.configure(status=404, body="<html><body>Not Found</body></html>")
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "http-404-not-found",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "not_matched"
            and data["reason"]["code"] == "endpoint_not_found"
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 9. Denied: HTTP 401 with Negotiate challenge
        srv.configure(
            status=401,
            body="Authentication required",
            headers={"Content-Type": "text/plain", "WWW-Authenticate": "Negotiate"},
        )
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        check(
            "denied-401-auth",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "authentication_required"
            and obs.get("access_denied") is True
            and obs.get("auth_challenge_present") is True
            and data["identity"]["observed"]["confidence"] == "none"
            and "product" not in data["identity"]["observed"],
            f"calls={len(reqs)} status=401 reason={data['reason']['code']}",
        )

        # 10. Denied: HTTP 403 Forbidden
        srv.configure(status=403, body="Forbidden")
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "denied-403-forbidden",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "access_denied"
            and data["assessment"]["observations"].get("access_denied") is True
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} status=403 reason={data['reason']['code']}",
        )

        # 11. Denied / Auth-gated: HTTP 302 redirect (never followed!)
        srv.configure(
            status=302,
            body="",
            headers={"Location": "http://127.0.0.1:" + str(srv.port) + "/login"},
        )
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "denied-302-not-followed",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "redirect_not_followed"
            and data["assessment"]["observations"].get("redirect_location_present") is True
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 12. Denied / Auth-gated: HTTP 200 login form with password input
        srv.configure(status=200, body=LOGIN_WALL_200_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "denied-200-login-form",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "login_page_detected"
            and data["assessment"]["observations"].get("login_form_present") is True
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 13. Partial / Truncated (> 8192 bytes, corroborated prefix)
        srv.configure(status=200, body=TRUNCATED_CORROBORATED_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        check(
            "truncated-corroborated",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "response_truncated"
            and obs.get("body_truncated") is True
            and obs.get("complete_status_page") is False
            and "directory_entry_count" not in obs
            and data["identity"]["observed"]["confidence"] == "low",
            f"calls={len(reqs)} bytes={obs.get('body_bytes')} truncated={obs.get('body_truncated')}",
        )

        # 14. Partial / Truncated (> 8192 bytes, uncorroborated prefix)
        srv.configure(status=200, body=TRUNCATED_UNCORROBORATED_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        obs = data["assessment"]["observations"]
        check(
            "truncated-uncorroborated",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "response_truncated"
            and obs.get("body_truncated") is True
            and data["identity"]["observed"]["confidence"] == "none"
            and "product" not in data["identity"]["observed"],
            f"calls={len(reqs)} bytes={obs.get('body_bytes')} id_conf={data['identity']['observed']['confidence']}",
        )

        # 15. Partial / Unclosed HTML fragment (< 8192 bytes)
        srv.configure(status=200, body=PARTIAL_UNCLOSED_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "partial-unclosed-html",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "partial_response"
            and data["assessment"]["observations"].get("partial_response") is True
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 16. Empty 200 body
        srv.configure(status=200, body="")
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "partial-empty-200",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["assessment"]["outcome"] == "inconclusive"
            and data["reason"]["code"] == "empty_response_body"
            and data["identity"]["observed"]["confidence"] == "none",
            f"calls={len(reqs)} reason={data['reason']['code']}",
        )

        # 17. Missing identity on nonstandard port (permissive default runs cleanly)
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port))
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        supplied = data["identity"]["supplied"]
        check(
            "missing-identity-nonstandard-port",
            rc == 0
            and srv.port not in (50075, 50475, 9864, 9865)
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["module"]["dispatch_mode"] == "permissive"
            and "service" not in supplied
            and "product" not in supplied
            and data["assessment"]["outcome"] == "observed"
            and data["identity"]["observed"]["service"] == "hadoop-datanode",
            f"port={srv.port} calls={len(reqs)} mode={data['module']['dispatch_mode']}",
        )

        # 18. Unfamiliar service/fingerprint on nonstandard port (permissive default still runs)
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="unfamiliar-svc", product="MysteryBox"),
        )
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        supplied = data["identity"]["supplied"]
        check(
            "unfamiliar-fingerprint-permissive",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["module"]["dispatch_mode"] == "permissive"
            and supplied.get("service") == "unfamiliar-svc"
            and supplied.get("product") == "MysteryBox"
            and data["assessment"]["outcome"] == "observed"
            and data["identity"]["observed"]["service"] == "hadoop-datanode",
            f"calls={len(reqs)} supplied={supplied.get('service')}/{supplied.get('product')}",
        )

        # 19. Supplied Hadoop identity does NOT force observed identity on generic 200
        srv.configure(status=200, body=GENERIC_200_LOGIN_AND_LOGS_HTML)
        rc, recs, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="hadoop-datanode", product="Apache Hadoop"),
        )
        reqs = srv.get_requests()
        data = recs[0]["output"]["data"]
        check(
            "supplied-identity-never-infers-observed",
            rc == 0
            and reqs == [("GET", "/browseDirectory.jsp")]
            and data["identity"]["supplied"].get("service") == "hadoop-datanode"
            and data["assessment"]["outcome"] == "not_matched"
            and data["identity"]["observed"]["confidence"] == "none"
            and "product" not in data["identity"]["observed"],
            f"calls={len(reqs)} outcome={data['assessment']['outcome']}",
        )

        # 20. Zero-wire disabled dispatch
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="hadoop-datanode", script_args={"dispatch_mode": "disabled"}),
        )
        reqs = srv.get_requests()
        check(
            "zero-wire-disabled",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 21. Zero-wire identity-filtered with missing identity
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, script_args={"dispatch_mode": "identity-filtered"}),
        )
        reqs = srv.get_requests()
        check(
            "zero-wire-filtered-missing-identity",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 22. Zero-wire identity-filtered with mismatched service
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="ssh", script_args={"dispatch_mode": "identity-filtered"}),
        )
        reqs = srv.get_requests()
        check(
            "zero-wire-filtered-mismatch-service",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 23. Zero-wire identity-filtered with conflicting product
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="http", product="nginx", script_args={"dispatch_mode": "identity-filtered"}),
        )
        reqs = srv.get_requests()
        check(
            "zero-wire-filtered-mismatch-product",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 24. Positive identity-filtered with matching service
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, service="hadoop-datanode", script_args={"dispatch_mode": "identity-filtered"}),
        )
        reqs = srv.get_requests()
        check(
            "filtered-matching-service-runs",
            rc == 0
            and recs[0]["status"] == "completed"
            and reqs == [("GET", "/browseDirectory.jsp")]
            and recs[0]["output"]["data"]["module"]["dispatch_mode"] == "identity-filtered"
            and recs[0]["output"]["data"]["assessment"]["outcome"] == "observed",
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 25. Zero-wire closed endpoint state
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(scribe_cli, base_args(srv.port, state="closed"))
        reqs = srv.get_requests()
        check(
            "zero-wire-closed-state",
            rc == 0 and recs[0]["status"] == "skipped" and len(reqs) == 0,
            f"status={recs[0]['status']} calls={len(reqs)}",
        )

        # 26. Zero-wire unsupported custom path argument rejected before dialing
        srv.configure(status=200, body=POSITIVE_FULL_HTML)
        rc, recs, _ = run_scribe(
            scribe_cli,
            base_args(srv.port, script_args={"path": "/logs/"}),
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

        # 27. Optional confidence-gated skip_conflicting_product_at via --facts
        reports_confidence = False
        with tempfile.TemporaryDirectory() as tmp_dir:
            fact_file = Path(tmp_dir) / "facts.json"
            for label, score in (("weak", 0.4), ("strong", 0.95)):
                srv.configure(status=200, body=POSITIVE_FULL_HTML)
                fact_file.write_text(json.dumps([{
                    "host": "127.0.0.1",
                    "port": srv.port,
                    "protocol": "tcp",
                    "service": "http",
                    "product": "nginx",
                    "confidence": score,
                }]), encoding="utf-8")
                rc, recs, _ = run_scribe(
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
                    reports_confidence = rec["output"]["data"]["identity"]["supplied"].get("confidence") == score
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
