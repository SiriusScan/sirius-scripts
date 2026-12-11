#!/usr/bin/env python3
"""Loopback fixture harness for scribe/http-ls.lua.

Supports SCRIBE_CLI override so the same suite runs against both the standard
scribe-cli and confidence-enabled scribe-cli binaries.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SPEC_PATH = Path(__file__).resolve().parent / "http-ls.spec.lua"
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-ls.lua"
COMPOSE_PATH = REPO_ROOT / "scribe" / "authoring" / "compose.py"
SCRIBE_CLI = Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

APACHE_TABLE_BODY = (
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">\n'
    "<html>\n"
    " <head><title>Index of /</title></head>\n"
    " <body>\n"
    "<h1>Index of /</h1>\n"
    "  <table>\n"
    '   <tr><th><img src="/icons/blank.gif" alt="[ICO]"></th>'
    '<th><a href="?C=N;O=D">Name</a></th>'
    '<th><a href="?C=M;O=A">Last modified</a></th>'
    '<th><a href="?C=S;O=A">Size</a></th>'
    '<th><a href="?C=D;O=A">Description</a></th></tr>\n'
    '   <tr><th colspan="5"><hr></th></tr>\n'
    '<tr><td></td><td><a href="/">Parent Directory</a></td><td>&nbsp;</td><td align="right">  - </td><td>&nbsp;</td></tr>\n'
    '<tr><td></td><td><a href="releases/">releases/</a></td><td align="right">2025-04-10 14:22  </td><td align="right">  - </td><td>&nbsp;</td></tr>\n'
    '<tr><td></td><td><a href="secret-backup.tar.gz?token=apacheSecret999">secret-backup.tar.gz</a></td><td align="right">2025-04-10 14:25  </td><td align="right"> 12M</td><td>&nbsp;</td></tr>\n'
    '<tr><td></td><td><a href="payroll-2026.csv">payroll-2026.csv</a></td><td align="right">2025-04-11 08:15  </td><td align="right">4.2K</td><td>&nbsp;</td></tr>\n'
    '   <tr><th colspan="5"><hr></th></tr>\n'
    "</table>\n"
    "<address>Apache/2.4.58 (Ubuntu) Server at 127.0.0.1 Port 80</address>\n"
    "</body></html>\n"
).encode("utf-8")

NGINX_PRE_BODY = (
    "<html>\n"
    "<head><title>Index of /pub/releases/</title></head>\n"
    "<body>\n"
    "<h1>Index of /pub/releases/</h1><hr><pre><a href=\"../\">../</a>\n"
    '<a href="private_keys/">private_keys/</a>                                      10-Apr-2025 14:22                   -\n'
    '<a href="dump.sql?api_key=nginxSecret42">dump.sql</a>                          10-Apr-2025 14:25             1048576\n'
    '<a href="notes-secret.txt">notes-secret.txt</a>                                11-Apr-2025 09:00                 512\n'
    "</pre><hr></body>\n"
    "</html>\n"
).encode("utf-8")

APACHE_PRE_BODY = (
    "<html><head><title>Index of /files/</title></head>\n"
    "<body><h1>Index of /files/</h1>\n"
    '<pre><a href="?C=N;O=D">Name</a>                    <a href="?C=M;O=A">Last modified</a>      <a href="?C=S;O=A">Size</a><hr>'
    '<a href="/">Parent Directory</a>                             -   \n'
    '<a href="config.env">config.env</a>              2025-04-10 14:25  1.2K  \n'
    '<a href="archive/">archive/</a>                2025-04-10 14:22    -   \n'
    "<hr></pre>\n"
    "</body></html>\n"
).encode("utf-8")

LIGHTTPD_TABLE_BODY = (
    "<!DOCTYPE html>\n"
    "<html><head><title>Index of /</title></head>\n"
    "<body><h2>Index of /</h2><div class=\"list\"><table>\n"
    '<thead><tr><th class="n">Name</th><th class="m">Last Modified</th><th class="s">Size</th><th class="t">Type</th></tr></thead>\n'
    "<tbody>\n"
    '<tr class="d"><td class="n"><a href="../">..</a>/</td><td class="m">&nbsp;</td><td class="s">- &nbsp;</td><td class="t">Directory</td></tr>\n'
    '<tr class="d"><td class="n"><a href="audit_logs/">audit_logs</a>/</td><td class="m">2025-Apr-10 14:22:01</td><td class="s">- &nbsp;</td><td class="t">Directory</td></tr>\n'
    '<tr><td class="n"><a href="credentials.log">credentials.log</a></td><td class="m">2025-Apr-10 14:25:10</td><td class="s">4.5K</td><td class="t">text/plain</td></tr>\n'
    "</tbody></table></div></body></html>\n"
).encode("utf-8")

PYTHON_UL_BODY = (
    "<!DOCTYPE HTML>\n"
    '<html lang="en">\n'
    "<head><meta charset=\"utf-8\"><title>Directory listing for /</title></head>\n"
    "<body>\n"
    "<h1>Directory listing for /</h1>\n"
    "<hr>\n"
    "<ul>\n"
    '<li><a href="id_rsa.pem">id_rsa.pem</a></li>\n'
    '<li><a href="internal_dir/">internal_dir/</a></li>\n'
    "</ul>\n"
    "<hr>\n"
    "</body>\n"
    "</html>\n"
).encode("utf-8")

IIS_PRE_BODY = (
    "<html><head><title>127.0.0.1 - /</title></head>\n"
    "<body><h1>127.0.0.1 - /</h1><hr><pre>\n"
    ' 4/10/2025  2:22 PM        &lt;dir&gt; <a href="/exports/">exports</a>\n'
    ' 4/10/2025  2:25 PM        12345 <a href="/secret-report.csv">secret-report.csv</a>\n'
    "</pre><hr></body></html>\n"
).encode("utf-8")

EMPTY_APACHE_TABLE_BODY = (
    "<html><head><title>Index of /empty/</title></head><body>\n"
    "<h1>Index of /empty/</h1><table>\n"
    '<tr><th><a href="?C=N;O=D">Name</a></th><th><a href="?C=M;O=A">Last modified</a></th><th><a href="?C=S;O=A">Size</a></th></tr>\n'
    '<tr><td><a href="/">Parent Directory</a></td><td>&nbsp;</td><td>-</td></tr>\n'
    "</table></body></html>\n"
).encode("utf-8")

LOOKALIKE_DOCS_BODY = (
    "<!DOCTYPE html>\n"
    "<html><head><title>Index of Documentation</title></head>\n"
    "<body>\n"
    "<h1>Index of Documentation</h1>\n"
    "<p>Welcome to our API index of endpoints and guides.</p>\n"
    "<ul>\n"
    '  <li><a href="secret-doc.pdf">Getting Started</a></li>\n'
    '  <li><a href="api-guide.html">API Reference</a></li>\n'
    "</ul>\n"
    "</body></html>\n"
).encode("utf-8")

LOOKALIKE_PORTAL_BODY = (
    "<!DOCTYPE html>\n"
    "<html><head><title>Index of / - Example Portal</title></head>\n"
    "<body>\n"
    '<nav><a href="/">Home</a> <a href="/about">About</a></nav>\n'
    "<h1>Index of / - Example Portal</h1>\n"
    "<p>Browse our featured articles below.</p>\n"
    "<hr><ul>\n"
    '  <li><a href="portal-secret.html">User Guide</a></li>\n'
    '  <li><a href="pricing.html">Pricing</a></li>\n'
    "</ul><hr>\n"
    "</body></html>\n"
).encode("utf-8")

LOOKALIKE_TABLE_BODY = (
    "<!DOCTYPE html>\n"
    "<html><head><title>Index of /</title></head>\n"
    "<body>\n"
    "<h1>Index of /</h1>\n"
    "<table>\n"
    "  <tr><th>Service</th><th>Owner</th><th>Status</th></tr>\n"
    '  <tr><td><a href="12345">12345</a></td><td>2025-04-10 14:22</td><td>Healthy</td></tr>\n'
    '  <tr><td><a href="billing-secret">Billing</a></td><td>Platform Team</td><td>Healthy</td></tr>\n'
    "</table>\n"
    "</body></html>\n"
).encode("utf-8")

LOGIN_WALL_HTML_BODY = (
    "<!DOCTYPE html>\n"
    "<html><head><title>Sign in - Index of /private/</title></head>\n"
    "<body>\n"
    "<h1>Index of /private/</h1>\n"
    '<form action="/login" method="post">\n'
    '  <input type="text" name="username">\n'
    '  <input type="password" name="password">\n'
    '  <button type="submit">Sign In</button>\n'
    "</form>\n"
    "</body></html>\n"
).encode("utf-8")

JSON_LOOKALIKE_BODY = json.dumps(
    {
        "title": "<title>Index of /</title>",
        "file": "json-secret-file.env",
    }
).encode("utf-8")

TRUNCATED_MID_INDEX_BODY = (
    "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><hr><pre><a href=\"../\">../</a>\n"
    + "".join(
        f'<a href="secret-file-{i:04d}.dat">secret-file-{i:04d}.dat</a>                 10-Apr-2025 14:25             {1000 + i}\n'
        for i in range(300)
    )
    + "</pre><hr></body></html>\n"
).encode("utf-8")

TRUNCATED_BEFORE_CORROB_BODY = (
    "<html><head><title>Index of /</title><style>\n"
    + ("/* padding-comment-block-0123456789abcdef */\n" * 450)
    + "</style></head><body><h1>Index of /</h1><hr><pre>\n"
    + '<a href="late-secret.tar">late-secret.tar</a> 10-Apr-2025 14:25 4096\n'
    + "</pre><hr></body></html>\n"
).encode("utf-8")


class LoopbackServer:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body
        self.requests: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def _send_fixture(self, include_body: bool) -> None:
                with parent._lock:
                    parent.requests.append((self.command, self.path))
                self.send_response_only(parent.status)
                self.send_header("Date", self.date_time_string())
                for key, value in parent.headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(parent.body)))
                self.end_headers()
                if include_body and parent.body:
                    self.wfile.write(parent.body)

            def do_GET(self) -> None:  # noqa: N802
                self._send_fixture(True)

            def do_HEAD(self) -> None:  # noqa: N802
                self._send_fixture(False)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "LoopbackServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()

    def reset(self) -> None:
        with self._lock:
            self.requests.clear()

    def snapshot_requests(self) -> list[tuple[str, str]]:
        with self._lock:
            return list(self.requests)


def run_scribe_raw(extra_args: list[str]) -> tuple[int, list[dict[str, Any]], str]:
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
    records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return proc.returncode, records, proc.stderr


def run_scribe_ok(extra_args: list[str]) -> dict[str, Any]:
    rc, records, stderr = run_scribe_raw(extra_args)
    if rc != 0 or len(records) != 1:
        raise AssertionError(f"expected rc=0 and 1 record; rc={rc} records={records} stderr={stderr}")
    return records[0]


def assert_common_envelope(
    res: dict[str, Any],
    *,
    expected_requests: int,
    forbidden_tokens: tuple[str, ...] = (),
) -> tuple[dict[str, Any], dict[str, Any]]:
    assert res["status"] == "completed", res
    assert res["verdict"] == "unknown", res
    output = res["output"]
    assert output.get("findings") in (None, []), output
    data = output["data"]
    assert data["schema_version"] == 1, data
    assert data["module"]["id"] == "http-ls", data["module"]
    assert data["io"]["max_requests"] == 1, data["io"]
    assert data["io"]["requests_attempted"] == expected_requests, data["io"]
    assert data["assessment"]["verdict"] == "unknown", data["assessment"]
    obs = data["assessment"]["observations"]
    assert obs["inventory_only"] is True, obs
    assert obs["proves_vulnerability"] is False, obs
    assert obs["followed_entries"] is False, obs
    assert obs["downloaded_files"] is False, obs
    assert obs["checksums_computed"] is False, obs

    raw_json = json.dumps(res)
    for token in forbidden_tokens:
        assert token not in raw_json, f"forbidden token {token!r} leaked into output: {raw_json}"
    return data, obs


def run_all() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    def record(name: str, reqs: list[tuple[str, str]], status: str, detail: str) -> None:
        assert len(reqs) <= 1, f"{name} exceeded 1 request: {reqs}"
        results.append({"case": name, "http_requests": len(reqs), "status": status, "detail": detail})

    # 1. Byte-reproducible composition
    with tempfile.TemporaryDirectory() as tmpdir:
        recomposed = Path(tmpdir) / "http-ls.lua"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(COMPOSE_PATH),
                "--spec",
                str(SPEC_PATH),
                "--output",
                str(recomposed),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"compose.py failed: {proc.stdout} {proc.stderr}"
        assert recomposed.read_bytes() == SCRIPT_PATH.read_bytes(), "composed output is not byte-identical to scribe/http-ls.lua"
        record("byte_reproducible_compose", [], "passed", f"{len(SCRIPT_PATH.read_bytes())} bytes")

    # 2. --check and --list-modules
    rc, recs, stderr = run_scribe_raw(["--check"])
    assert rc == 0 and len(recs) == 1 and recs[0].get("status") == "checked", (rc, recs, stderr)
    record("cli_check", [], "checked", "ok")

    rc, recs, stderr = run_scribe_raw(["--list-modules"])
    assert rc == 0 and len(recs) == 1, (rc, recs, stderr)
    assert recs[0].get("warnings") == [], recs[0]
    assert recs[0].get("match") == {"protocols": ["tcp"]}, recs[0]
    record("cli_list_modules", [], "listed", "protocols=[tcp], warnings=0")

    # 3. Positive common indexes
    with LoopbackServer(
        200,
        [("Content-Type", "text/html; charset=ISO-8859-1"), ("Server", "Apache/2.4.58 (Ubuntu)")],
        APACHE_TABLE_BODY,
    ) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
            "--service", "http", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(
            res,
            expected_requests=1,
            forbidden_tokens=("releases", "secret-backup.tar.gz", "apacheSecret999", "payroll-2026.csv"),
        )
        assert data["assessment"]["outcome"] == "observed", data["assessment"]
        assert data["assessment"]["confidence"] == "high", data["assessment"]
        assert obs["classification"] == "directory_index_observed", obs
        assert obs["directory_index_observed"] is True, obs
        assert obs["index_format"] == "html_table_index", obs
        assert obs["requested_root"] is True and obs["custom_path_selected"] is False, obs
        assert obs["counts"] == {
            "entries_total": 3, "file_entries": 2, "directory_entries": 1,
            "parent_links": 1, "dated_entries": 3, "sized_entries": 3,
        }, obs["counts"]
        assert obs["counts_complete"] is True, obs
        assert data["identity"]["observed"]["service"] == "http", data["identity"]["observed"]
        assert data["identity"]["observed"]["product"] == "apache", data["identity"]["observed"]
        assert data["identity"]["observed"]["version"] == "2.4.58", data["identity"]["observed"]
        record("positive_apache_table", reqs, "observed", "3 entries (2f, 1d)")

    # nginx <pre> on custom operator-selected origin-form path (both path and http-ls.url aliases)
    with LoopbackServer(
        200,
        [("Content-Type", "text/html"), ("Server", "nginx/1.25.4")],
        NGINX_PRE_BODY,
    ) as srv:
        for arg_key in ("path", "http-ls.url"):
            srv.reset()
            res = run_scribe_ok([
                "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
                "--service", "http", "--state", "open",
                "--args", json.dumps({arg_key: "/pub/releases/"}),
            ])
            reqs = srv.snapshot_requests()
            assert reqs == [("GET", "/pub/releases/")], reqs
            data, obs = assert_common_envelope(
                res,
                expected_requests=1,
                forbidden_tokens=("private_keys", "dump.sql", "nginxSecret42", "notes-secret.txt", "/pub/releases/"),
            )
            assert data["assessment"]["outcome"] == "observed", data["assessment"]
            assert obs["directory_index_observed"] is True, obs
            assert obs["index_format"] == "pre_index", obs
            assert obs["requested_root"] is False and obs["custom_path_selected"] is True, obs
            assert obs["counts"] == {
                "entries_total": 3, "file_entries": 2, "directory_entries": 1,
                "parent_links": 1, "dated_entries": 3, "sized_entries": 3,
            }, obs["counts"]
            assert data["identity"]["observed"]["product"] == "nginx", data["identity"]["observed"]
            record(f"positive_nginx_pre_{arg_key}", reqs, "observed", "3 entries (2f, 1d) custom path")

    # Apache classic <pre>
    with LoopbackServer(200, [("Content-Type", "text/html")], APACHE_PRE_BODY) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
            "--args", json.dumps({"path": "/files/"}),
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/files/")], reqs
        data, obs = assert_common_envelope(
            res, expected_requests=1, forbidden_tokens=("config.env", "archive", "/files/"),
        )
        assert obs["directory_index_observed"] is True and obs["index_format"] == "pre_index", obs
        assert obs["counts"]["entries_total"] == 2 and obs["counts"]["parent_links"] == 1, obs["counts"]
        record("positive_apache_pre", reqs, "observed", "2 entries (1f, 1d)")

    # lighttpd table
    with LoopbackServer(200, [("Content-Type", "text/html"), ("Server", "lighttpd/1.4.74")], LIGHTTPD_TABLE_BODY) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(
            res, expected_requests=1, forbidden_tokens=("audit_logs", "credentials.log"),
        )
        assert obs["directory_index_observed"] is True and obs["index_format"] == "html_table_index", obs
        assert obs["counts"]["entries_total"] == 2 and obs["counts"]["directory_entries"] == 1 and obs["counts"]["file_entries"] == 1, obs["counts"]
        record("positive_lighttpd_table", reqs, "observed", "2 entries (1f, 1d)")

    # Python http.server <ul>
    with LoopbackServer(200, [("Content-Type", "text/html; charset=utf-8")], PYTHON_UL_BODY) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(
            res, expected_requests=1, forbidden_tokens=("id_rsa.pem", "internal_dir"),
        )
        assert obs["directory_index_observed"] is True and obs["index_format"] == "ul_index", obs
        assert obs["counts"]["entries_total"] == 2 and obs["counts"]["file_entries"] == 1 and obs["counts"]["directory_entries"] == 1, obs["counts"]
        record("positive_python_ul", reqs, "observed", "2 entries (1f, 1d)")

    # IIS <pre>
    with LoopbackServer(200, [("Content-Type", "text/html")], IIS_PRE_BODY) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(
            res, expected_requests=1, forbidden_tokens=("exports", "secret-report.csv"),
        )
        assert obs["directory_index_observed"] is True and obs["index_format"] == "iis_pre_index", obs
        assert obs["counts"]["entries_total"] == 2 and obs["counts"]["directory_entries"] == 1 and obs["counts"]["file_entries"] == 1, obs["counts"]
        record("positive_iis_pre", reqs, "observed", "2 entries (1f, 1d)")

    # Empty Apache index
    with LoopbackServer(200, [("Content-Type", "text/html")], EMPTY_APACHE_TABLE_BODY) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
            "--args", json.dumps({"path": "/empty/"}),
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/empty/")], reqs
        data, obs = assert_common_envelope(res, expected_requests=1, forbidden_tokens=("/empty/",))
        assert obs["directory_index_observed"] is True and obs["counts"]["entries_total"] == 0 and obs["counts"]["parent_links"] == 1, obs
        record("positive_empty_index", reqs, "observed", "0 entries, 1 parent")

    # 4. False-positive lookalikes
    for label, ctype, body, forbidden, expected_cls in (
        ("lookalike_docs", "text/html", LOOKALIKE_DOCS_BODY, ("secret-doc.pdf", "api-guide.html"), "not_directory_index"),
        ("lookalike_portal", "text/html", LOOKALIKE_PORTAL_BODY, ("portal-secret.html", "pricing.html"), "not_directory_index"),
        ("lookalike_table", "text/html", LOOKALIKE_TABLE_BODY, ("billing-secret", "Platform Team"), "not_directory_index"),
        ("lookalike_json", "application/json", JSON_LOOKALIKE_BODY, ("json-secret-file.env",), "non_html_content_type"),
    ):
        with LoopbackServer(200, [("Content-Type", ctype)], body) as srv:
            res = run_scribe_ok([
                "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
            ])
            reqs = srv.snapshot_requests()
            assert reqs == [("GET", "/")], reqs
            data, obs = assert_common_envelope(res, expected_requests=1, forbidden_tokens=forbidden)
            assert data["assessment"]["outcome"] == "not_matched", data["assessment"]
            assert obs["directory_index_observed"] is False, obs
            assert obs["classification"] == expected_cls, obs
            record(label, reqs, "not_matched", expected_cls)

    # 5. Login / Denied / Redirect
    # 401 Unauthorized
    with LoopbackServer(
        401,
        [("Content-Type", "text/html"), ("WWW-Authenticate", 'Basic realm="TopSecretRealm", token="tok401"')],
        b"<html><body>401 Unauthorized</body></html>",
    ) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(
            res, expected_requests=1, forbidden_tokens=("TopSecretRealm", "tok401"),
        )
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "auth_required", obs
        assert obs["auth_schemes"] == ["basic"], obs
        assert obs["directory_index_observed"] is False, obs
        record("denied_401_auth", reqs, "inconclusive", "auth_required (basic)")

    # 403 Forbidden
    with LoopbackServer(403, [("Content-Type", "text/html")], b"<html><body>403 Forbidden</body></html>") as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(res, expected_requests=1)
        assert data["assessment"]["outcome"] == "not_matched", data["assessment"]
        assert obs["classification"] == "access_denied", obs
        assert obs["directory_index_observed"] is False, obs
        record("denied_403_forbidden", reqs, "not_matched", "access_denied")

    # 302 login redirect (must NOT follow redirect or leak Location/credentials/query)
    with LoopbackServer(
        302,
        [("Location", "https://alice:hunter2@127.0.0.1/login?next=/vault&token=redirSecret")],
        b"",
    ) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(
            res, expected_requests=1, forbidden_tokens=("alice", "hunter2", "vault", "redirSecret"),
        )
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "auth_required" and obs["auth_wall_reason"] == "login_redirect", obs
        assert obs["directory_index_observed"] is False, obs
        record("login_302_redirect", reqs, "inconclusive", "login_redirect (not followed)")

    # 200 HTML login wall disguised with "Index of /private/"
    with LoopbackServer(200, [("Content-Type", "text/html")], LOGIN_WALL_HTML_BODY) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(res, expected_requests=1, forbidden_tokens=("/private/",))
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "auth_required" and obs["auth_wall_reason"] == "html_login_form", obs
        assert obs["directory_index_observed"] is False, obs
        record("login_200_html_wall", reqs, "inconclusive", "html_login_form")

    # 6. Truncated cases
    # 6a. Truncated mid-index (corroborated before 16 KiB limit, counts incomplete)
    with LoopbackServer(200, [("Content-Type", "text/html")], TRUNCATED_MID_INDEX_BODY) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(
            res,
            expected_requests=1,
            forbidden_tokens=("secret-file-0000.dat", "secret-file-0001.dat", "secret-file-0299.dat"),
        )
        assert data["assessment"]["outcome"] == "observed", data["assessment"]
        assert data["assessment"]["confidence"] == "medium", data["assessment"]
        assert obs["classification"] == "directory_index_truncated", obs
        assert obs["directory_index_observed"] is True, obs
        assert obs["body_truncated"] is True and obs["counts_complete"] is False, obs
        assert 0 < obs["counts"]["entries_total"] < 300, obs["counts"]
        record("truncated_mid_index", reqs, "observed", f"{obs['counts']['entries_total']}/300 entries before 16KiB cap")

    # 6b. Truncated before corroboration
    with LoopbackServer(200, [("Content-Type", "text/html")], TRUNCATED_BEFORE_CORROB_BODY) as srv:
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(
            res, expected_requests=1, forbidden_tokens=("late-secret.tar", "padding-comment-block"),
        )
        assert data["assessment"]["outcome"] == "inconclusive", data["assessment"]
        assert obs["classification"] == "truncated_inconclusive", obs
        assert obs["directory_index_observed"] is False, obs
        assert obs["body_truncated"] is True and obs["counts_complete"] is False, obs
        assert data["reason"]["code"] == "response_truncated", data["reason"]
        record("truncated_before_corroboration", reqs, "inconclusive", "response_truncated")

    # 7. Unknown-service, mislabelled, and off-port TCP endpoints (default permissive + identity separation)
    with LoopbackServer(
        200,
        [("Content-Type", "text/html"), ("Server", "nginx/1.25.4")],
        NGINX_PRE_BODY,
    ) as srv:
        # 7a. Missing/unknown service on nonstandard ephemeral port
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(res, expected_requests=1, forbidden_tokens=("dump.sql", "nginxSecret42"))
        assert "service" not in data["identity"]["supplied"], data["identity"]["supplied"]
        assert data["identity"]["observed"]["service"] == "http", data["identity"]["observed"]
        assert data["identity"]["observed"]["product"] == "nginx", data["identity"]["observed"]
        assert obs["directory_index_observed"] is True, obs
        record("unknown_service_off_port", reqs, "observed", f"port={srv.port}")

        # 7b. Mislabelled service/product on off-port TCP endpoint (supplied != wire)
        srv.reset()
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
            "--service", "ssh", "--product", "OpenSSH", "--state", "open",
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(res, expected_requests=1, forbidden_tokens=("dump.sql", "nginxSecret42"))
        assert data["identity"]["supplied"]["service"] == "ssh", data["identity"]["supplied"]
        assert data["identity"]["supplied"]["product"] == "OpenSSH", data["identity"]["supplied"]
        assert data["identity"]["observed"]["service"] == "http", data["identity"]["observed"]
        assert data["identity"]["observed"]["product"] == "nginx", data["identity"]["observed"]
        assert obs["directory_index_observed"] is True, obs
        record("mislabelled_service_off_port", reqs, "observed", "supplied=ssh/OpenSSH, wire=http/nginx")

        # 8. Optional strict (identity-filtered) and disabled cases + template controls
        # 8a. Disabled -> zero requests
        srv.reset()
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
            "--service", "http", "--state", "open",
            "--args", json.dumps({"dispatch_mode": "disabled"}),
        ])
        reqs = srv.snapshot_requests()
        assert len(reqs) == 0, reqs
        assert res["status"] == "skipped", res
        record("dispatch_disabled", reqs, "skipped", "0 requests")

        # 8b. Strict identity-filtered with unknown service -> zero requests
        srv.reset()
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
            "--state", "open",
            "--args", json.dumps({"dispatch_mode": "identity-filtered"}),
        ])
        reqs = srv.snapshot_requests()
        assert len(reqs) == 0, reqs
        assert res["status"] == "skipped", res
        record("strict_unknown_service_skip", reqs, "skipped", "0 requests")

        # 8c. Strict identity-filtered with non-HTTP service -> zero requests
        srv.reset()
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
            "--service", "ssh", "--state", "open",
            "--args", json.dumps({"dispatch_mode": "identity-filtered"}),
        ])
        reqs = srv.snapshot_requests()
        assert len(reqs) == 0, reqs
        assert res["status"] == "skipped", res
        record("strict_mismatch_service_skip", reqs, "skipped", "0 requests")

        # 8d. Strict identity-filtered with matching HTTP service -> 1 request
        srv.reset()
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
            "--service", "http", "--state", "open",
            "--args", json.dumps({"dispatch_mode": "identity-filtered"}),
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        data, obs = assert_common_envelope(res, expected_requests=1, forbidden_tokens=("dump.sql",))
        assert data["module"]["dispatch_mode"] == "identity-filtered", data["module"]
        assert obs["directory_index_observed"] is True, obs
        record("strict_matching_service_run", reqs, "observed", "identity-filtered ran")

        # 8e. Template control skip_conflicting_product_at + supplied confidence separation via --facts
        with tempfile.TemporaryDirectory() as tmpdir:
            fact_file = Path(tmpdir) / "facts.json"
            fact_file.write_text(
                json.dumps([{
                    "host": "127.0.0.1",
                    "port": srv.port,
                    "protocol": "tcp",
                    "service": "http",
                    "product": "custom-proxy",
                    "state": "open",
                    "confidence": 0.95,
                }]),
                encoding="utf-8",
            )
            srv.reset()
            res = run_scribe_ok([
                "--facts", str(fact_file),
                "--args", json.dumps({"skip_conflicting_product_at": 0.9}),
            ])
            reqs = srv.snapshot_requests()
            assert reqs == [("GET", "/")], reqs
            data, obs = assert_common_envelope(res, expected_requests=1, forbidden_tokens=("dump.sql",))
            supplied_conf = data["identity"]["supplied"].get("confidence")
            assert supplied_conf in (None, 0.95), data["identity"]["supplied"]
            assert data["identity"]["supplied"].get("product") == "custom-proxy", data["identity"]["supplied"]
            assert data["identity"]["observed"].get("product") == "nginx", data["identity"]["observed"]
            record(
                "template_confidence_facts",
                reqs,
                "observed",
                f"supplied.confidence={supplied_conf!r}",
            )

        # 9. Unsupported checksum mode & invalid args rejected BEFORE I/O (zero requests)
        invalid_arg_cases = [
            ("reject_checksum_true", {"checksum": True}),
            ("reject_nse_checksum_true", {"http-ls.checksum": True}),
            ("reject_ls_checksum_true", {"ls.checksum": True}),
            ("reject_checksum_string", {"checksum": "sha1"}),
            ("reject_maxdepth", {"maxdepth": 2}),
            ("reject_recursive", {"recursive": True}),
            ("reject_follow_redirects", {"follow_redirects": True}),
            ("reject_absolute_url", {"path": "http://127.0.0.1/"}),
            ("reject_protocol_relative", {"path": "//127.0.0.1/"}),
            ("reject_query_in_path", {"path": "/pub/?token=secret"}),
            ("reject_fragment_in_path", {"path": "/pub/#frag"}),
            ("reject_conflicting_aliases", {"path": "/a/", "url": "/b/"}),
            ("reject_bad_cutoff_zero", {"skip_conflicting_product_at": 0}),
            ("reject_bad_cutoff_gt1", {"skip_conflicting_product_at": 1.5}),
        ]
        for label, bad_args in invalid_arg_cases:
            srv.reset()
            rc, recs, _stderr = run_scribe_raw([
                "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
                "--service", "http", "--state", "open",
                "--args", json.dumps(bad_args),
            ])
            reqs = srv.snapshot_requests()
            assert len(reqs) == 0, f"{label} sent network request(s): {reqs}"
            assert rc != 0 and recs and recs[0].get("status") == "error", (label, rc, recs)
            record(label, reqs, "rejected_pre_io", "0 requests")

        # Explicitly disabled checksum=false is accepted
        srv.reset()
        res = run_scribe_ok([
            "--host", "127.0.0.1", "--port", str(srv.port), "--protocol", "tcp",
            "--service", "http", "--state", "open",
            "--args", json.dumps({"checksum": False}),
        ])
        reqs = srv.snapshot_requests()
        assert reqs == [("GET", "/")], reqs
        assert_common_envelope(res, expected_requests=1, forbidden_tokens=("dump.sql",))
        record("accept_checksum_false", reqs, "observed", "1 request")

    return results


def main() -> int:
    results = run_all()
    print(json.dumps({
        "scribe_cli": str(SCRIBE_CLI),
        "script": str(SCRIPT_PATH),
        "cases_passed": len(results),
        "max_http_requests": max((r["http_requests"] for r in results), default=0),
        "results": results,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
