#!/usr/bin/env python3
"""Synthetic loopback verification for scribe/http-apache-server-status.lua."""

import http.server
import json
import os
import pathlib
import subprocess
import sys
import threading
import unittest

TESTS_DIR = pathlib.Path(__file__).resolve().parent
SCRIBE_DIR = TESTS_DIR.parents[1]
REPO_ROOT = SCRIBE_DIR.parent
MODULE_PATH = SCRIBE_DIR / "http-apache-server-status.lua"
SPEC_PATH = TESTS_DIR / "http-apache-server-status.spec.lua"
FIXTURES_DIR = TESTS_DIR / "fixtures"
AUTHORING_DIR = SCRIBE_DIR / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))
SCRIBE_GO_DIR = REPO_ROOT.parent / "scribe"


def scribe_cmd(*extra_args: str) -> list[str]:
    if SCRIBE_CLI.is_file() and os.access(SCRIBE_CLI, os.X_OK):
        return [str(SCRIBE_CLI), *extra_args]
    return ["go", "run", "./cmd/scribe", *extra_args]


def run_scribe(extra_args: list[str]) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    cmd = scribe_cmd(*extra_args)
    cwd = str(SCRIBE_GO_DIR) if cmd[0] == "go" else str(REPO_ROOT)
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    records = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return proc, records


class LoopbackFixtureServer:
    """Single-purpose synthetic loopback HTTP fixture with request counting."""

    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.requests: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with outer._lock:
                    outer.requests.append((self.command, self.path))
                self.send_response(outer.status)
                for k, v in outer.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(outer.body)))
                self.end_headers()
                self.wfile.write(outer.body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        self._server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )

    def __enter__(self) -> "LoopbackFixtureServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


MEASURED_REQUESTS: list[tuple[str, int, str, str, str]] = []


class TestHttpApacheServerStatus(unittest.TestCase):
    def _exec(
        self,
        server: LoopbackFixtureServer | None,
        *,
        host: str | None = None,
        port: int | None = None,
        service: str = "http",
        product: str = "",
        protocol: str = "tcp",
        state: str = "open",
        args_obj: dict | None = None,
        allow_nonzero: bool = False,
    ) -> dict:
        target_host = host if host is not None else (server.host if server else "127.0.0.1")
        target_port = port if port is not None else (server.port if server else 0)
        cli_args = [
            "--dialect",
            "sirius",
            "--script",
            str(MODULE_PATH),
            "--host",
            target_host,
            "--port",
            str(target_port),
            "--protocol",
            protocol,
        ]
        if service:
            cli_args.extend(["--service", service])
        if product:
            cli_args.extend(["--product", product])
        if state:
            cli_args.extend(["--state", state])
        if args_obj is not None:
            cli_args.extend(["--args", json.dumps(args_obj)])

        proc, records = run_scribe(cli_args)
        if not allow_nonzero:
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(len(records), 1, msg=f"expected 1 JSONL record, got {records} stderr={proc.stderr}")
        return records[0]

    def test_01_native_compile_list_modules_plan_and_composition(self) -> None:
        proc, records = run_scribe(
            ["--check", "--dialect", "sirius", "--script", str(MODULE_PATH)]
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["status"], "checked")

        proc_list, list_records = run_scribe(
            ["--list-modules", "--dialect", "sirius", "--script", str(MODULE_PATH)]
        )
        self.assertEqual(proc_list.returncode, 0, msg=proc_list.stderr)
        self.assertEqual(len(list_records), 1)
        self.assertEqual(list_records[0]["dialect"], "sirius")
        self.assertEqual(list_records[0]["match"], {"protocols": ["tcp"]})
        self.assertEqual(list_records[0]["warnings"], [])

        proc_plan, plan_records = run_scribe(
            [
                "--plan",
                "--dialect",
                "sirius",
                "--script",
                str(MODULE_PATH),
                "--host",
                "127.0.0.1",
                "--port",
                "18080",
                "--protocol",
                "tcp",
            ]
        )
        self.assertEqual(proc_plan.returncode, 0, msg=proc_plan.stderr)
        self.assertEqual(len(plan_records), 1)
        self.assertEqual(plan_records[0]["status"], "skipped")

        # Verify module stays byte-for-byte in sync with scribe/authoring/compose.py + spec.
        prev_bytecode = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(AUTHORING_DIR))
        try:
            import compose  # type: ignore

            expected = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        finally:
            sys.path.remove(str(AUTHORING_DIR))
            sys.dont_write_bytecode = prev_bytecode
        self.assertEqual(MODULE_PATH.read_text(encoding="utf-8"), expected)

    def test_02_positive_extended_status_no_sensitive_collection(self) -> None:
        body = (FIXTURES_DIR / "positive_extended.html").read_bytes()
        with LoopbackFixtureServer(
            200,
            body,
            {"Content-Type": "text/html; charset=ISO-8859-1", "Server": "Apache/2.4.58 (Ubuntu)"},
        ) as srv:
            rec = self._exec(srv, service="http", product="Apache httpd", args_obj={"require_private_status": True})
            out = rec["output"]
            data = out["data"]
            MEASURED_REQUESTS.append(
                ("positive_extended_html", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "vulnerable")
            self.assertEqual(data["assessment"]["outcome"], "matched")
            self.assertEqual(data["assessment"]["observations"]["classification"], "exposed")
            self.assertEqual(data["assessment"]["observations"]["format"], "html")
            self.assertTrue(data["assessment"]["observations"]["extended_status_headers_detected"])
            self.assertEqual(data["identity"]["observed"]["product"], "Apache httpd")
            self.assertEqual(data["io"]["requests_attempted"], 1)
            self.assertEqual(data["io"]["requests_succeeded"], 1)
            self.assertEqual(len(out["findings"]), 1)
            finding = out["findings"][0]
            self.assertEqual(finding["id"], "http-apache-server-status-exposed")
            self.assertEqual(finding["severity"], "medium")

            # Ensure zero collection of requested URLs, user names, client IPs, or VHosts.
            serialized = json.dumps(rec)
            for forbidden in [
                "10.99.88.77",
                "198.51.100.42",
                "203.0.113.9",
                "alice.secretuser",
                "sentinel123",
                "/private/admin",
                "secret-vhost.internal",
                "sentinel-vhost.internal",
                "portal.internal",
            ]:
                self.assertNotIn(forbidden, serialized, msg=f"leaked sensitive string: {forbidden}")

    def test_03_positive_basic_status_no_crawl(self) -> None:
        body = (FIXTURES_DIR / "positive_basic.html").read_bytes()
        with LoopbackFixtureServer(200, body, {"Content-Type": "text/html"}) as srv:
            rec = self._exec(srv, service="http", args_obj={"require_private_status": True})
            out = rec["output"]
            data = out["data"]
            MEASURED_REQUESTS.append(
                ("positive_basic_html", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "vulnerable")
            self.assertEqual(data["assessment"]["outcome"], "matched")
            self.assertFalse(data["assessment"]["observations"]["extended_status_headers_detected"])
            self.assertEqual(len(out["findings"]), 1)
            self.assertEqual(out["findings"][0]["severity"], "low")
            serialized = json.dumps(rec)
            self.assertNotIn("10.10.10.20", serialized)
            self.assertNotIn("basic-host.internal", serialized)

    def test_04_positive_auto_plain_text_via_explicit_path(self) -> None:
        body = (FIXTURES_DIR / "positive_auto.txt").read_bytes()
        with LoopbackFixtureServer(200, body, {"Content-Type": "text/plain; charset=ISO-8859-1"}) as srv:
            rec = self._exec(srv, service="http", args_obj={"path": "/server-status?auto", "require_private_status": True})
            out = rec["output"]
            data = out["data"]
            MEASURED_REQUESTS.append(
                ("positive_auto_txt", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status?auto")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "vulnerable")
            self.assertEqual(data["assessment"]["outcome"], "matched")
            self.assertEqual(data["assessment"]["observations"]["format"], "auto")
            self.assertEqual(len(out["findings"]), 1)
            self.assertNotIn("sentinel-auto-host.internal", json.dumps(rec))

    def test_05_negative_404_and_403_with_apache_metadata(self) -> None:
        # Known service/product metadata + Server: Apache header alone must NEVER imply exposure.
        for code, label in [(404, "negative_404_apache_meta"), (403, "negative_403_apache_meta")]:
            with LoopbackFixtureServer(
                code,
                f"<html><body>HTTP {code}</body></html>".encode(),
                {"Content-Type": "text/html", "Server": "Apache/2.4.58 (Ubuntu)"},
            ) as srv:
                rec = self._exec(srv, service="http", product="Apache httpd")
                data = rec["output"]["data"]
                MEASURED_REQUESTS.append(
                    (label, len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
                )
                self.assertEqual(srv.requests, [("GET", "/server-status")])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                self.assertEqual(data["assessment"]["outcome"], "not_matched")
                self.assertEqual(data["assessment"]["observations"]["classification"], "not_exposed")
                self.assertEqual(data["reason"]["code"], "endpoint_not_exposed")
                # Supplied product must NOT be promoted to observed product.
                self.assertEqual(data["identity"]["supplied"].get("product"), "Apache httpd")
                self.assertNotIn("product", data["identity"]["observed"])
                self.assertEqual(rec["output"].get("findings") or [], [])

        with LoopbackFixtureServer(404, b"Not Found", {"Content-Type": "text/plain"}) as srv:
            rec = self._exec(srv, service="http")
            data = rec["output"]["data"]
            MEASURED_REQUESTS.append(
                ("negative_404_no_product", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(data["assessment"]["outcome"], "not_matched")
            self.assertEqual(rec["output"].get("findings") or [], [])

    def test_06_ambiguous_generic_200_responses(self) -> None:
        cases = [
            ("ambiguous_generic_200", "ambiguous_generic_200.html", "text/html"),
            ("ambiguous_single_phrase_200", "ambiguous_single_phrase_200.html", "text/html"),
            ("ambiguous_nginx_stub_status", "ambiguous_nginx_stub_status.txt", "text/plain"),
        ]
        for label, fname, ctype in cases:
            body = (FIXTURES_DIR / fname).read_bytes()
            with LoopbackFixtureServer(
                200,
                body,
                {"Content-Type": ctype, "Server": "Apache/2.4.58 (Ubuntu)"},
            ) as srv:
                rec = self._exec(srv, service="http", product="Apache httpd")
                data = rec["output"]["data"]
                MEASURED_REQUESTS.append(
                    (label, len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
                )
                self.assertEqual(srv.requests, [("GET", "/server-status")])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                self.assertEqual(data["assessment"]["observations"]["classification"], "ambiguous_200")
                self.assertEqual(data["reason"]["code"], "ambiguous_200")
                self.assertEqual(rec["output"].get("findings") or [], [])

        json_body = b'{"status":"ok","note":"Apache Server Status"}'
        with LoopbackFixtureServer(200, json_body, {"Content-Type": "application/json"}) as srv:
            rec = self._exec(srv, service="http", product="Apache httpd")
            data = rec["output"]["data"]
            MEASURED_REQUESTS.append(
                ("ambiguous_json_200", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(data["assessment"]["outcome"], "inconclusive")
            self.assertEqual(data["reason"]["code"], "ambiguous_200")
            self.assertEqual(rec["output"].get("findings") or [], [])

    def test_07_login_walls(self) -> None:
        # 401 Basic Auth challenge.
        with LoopbackFixtureServer(
            401,
            b"Unauthorized",
            {"WWW-Authenticate": 'Basic realm="SentinelInternalRealm"'},
        ) as srv:
            rec = self._exec(srv, service="http", product="Apache httpd")
            data = rec["output"]["data"]
            MEASURED_REQUESTS.append(
                ("login_wall_401", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(data["assessment"]["outcome"], "inconclusive")
            self.assertEqual(data["assessment"]["observations"]["classification"], "auth_required")
            self.assertEqual(data["assessment"]["observations"]["www_authenticate_scheme"], "basic")
            self.assertEqual(data["reason"]["code"], "auth_required")
            self.assertNotIn("SentinelInternalRealm", json.dumps(rec))
            self.assertEqual(rec["output"].get("findings") or [], [])

        # 302 redirect to SSO login (must NOT follow redirect or retain Location/user).
        with LoopbackFixtureServer(
            302,
            b"Found",
            {"Location": "https://sso.sentinel.internal/auth/login?next=%2Fserver-status&user=bob.secret"},
        ) as srv:
            rec = self._exec(srv, service="http", product="Apache httpd")
            data = rec["output"]["data"]
            MEASURED_REQUESTS.append(
                ("login_wall_302_sso", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(data["assessment"]["outcome"], "inconclusive")
            self.assertEqual(data["assessment"]["observations"]["classification"], "auth_required")
            self.assertEqual(data["assessment"]["observations"]["auth_wall_reason"], "login_redirect")
            serialized = json.dumps(rec)
            self.assertNotIn("sso.sentinel.internal", serialized)
            self.assertNotIn("bob.secret", serialized)
            self.assertEqual(rec["output"].get("findings") or [], [])

        # 200 HTML login form.
        body = (FIXTURES_DIR / "login_wall_200.html").read_bytes()
        with LoopbackFixtureServer(200, body, {"Content-Type": "text/html"}) as srv:
            rec = self._exec(srv, service="http", product="Apache httpd")
            data = rec["output"]["data"]
            MEASURED_REQUESTS.append(
                ("login_wall_200_form", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(data["assessment"]["outcome"], "inconclusive")
            self.assertEqual(data["assessment"]["observations"]["classification"], "auth_required")
            self.assertEqual(data["assessment"]["observations"]["auth_wall_reason"], "html_login_form")
            self.assertEqual(rec["output"].get("findings") or [], [])

    def test_08_nonstandard_port_missing_identity(self) -> None:
        pos_body = (FIXTURES_DIR / "positive_extended.html").read_bytes()
        # 1) Default permissive mode: nonstandard ephemeral port with empty/unknown identity
        # executes 1 bounded observation and separates supplied (empty) vs observed identity.
        with LoopbackFixtureServer(200, pos_body, {"Content-Type": "text/html"}) as srv:
            self.assertNotIn(srv.port, (80, 443, 8080, 8443))
            rec = self._exec(srv, service="", product="")
            data = rec["output"]["data"]
            MEASURED_REQUESTS.append(
                ("nonstd_missing_id_permissive_pos", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(data["assessment"]["outcome"], "observed")
            self.assertFalse(rec["output"].get("findings"))
            self.assertNotIn("service", data["identity"]["supplied"])
            self.assertNotIn("product", data["identity"]["supplied"])
            self.assertEqual(data["identity"]["observed"]["product"], "Apache httpd")

        with LoopbackFixtureServer(404, b"Not Found", {"Content-Type": "text/plain"}) as srv:
            self.assertNotIn(srv.port, (80, 443, 8080, 8443))
            rec = self._exec(srv, service="unknown", product="")
            data = rec["output"]["data"]
            MEASURED_REQUESTS.append(
                ("nonstd_missing_id_permissive_404", len(srv.requests), rec["status"], rec["verdict"], data["assessment"]["outcome"])
            )
            self.assertEqual(srv.requests, [("GET", "/server-status")])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(data["assessment"]["outcome"], "not_matched")

        # 2) Opt-in identity-filtered mode: nonstandard port with missing identity skips with 0 requests.
        for label, service in [
            ("nonstd_missing_id_filtered_empty", ""),
            ("nonstd_missing_id_filtered_unk", "unknown"),
        ]:
            with LoopbackFixtureServer(200, pos_body, {"Content-Type": "text/html"}) as srv:
                self.assertNotIn(srv.port, (80, 443, 8080, 8443))
                rec = self._exec(
                    srv,
                    service=service,
                    product="",
                    args_obj={"dispatch_mode": "identity-filtered"},
                )
                MEASURED_REQUESTS.append((label, len(srv.requests), rec["status"], rec["verdict"], "skipped"))
                self.assertEqual(srv.requests, [])
                self.assertEqual(rec["status"], "skipped")
                self.assertEqual(rec["verdict"], "unknown")
                self.assertIn("code=identity_missing", rec["output"].get("logs", ""))

    def test_09_disabled_skip_and_no_request_behavior(self) -> None:
        body = (FIXTURES_DIR / "positive_extended.html").read_bytes()
        skip_cases = [
            ("disabled_dispatch_mode", dict(service="http", args_obj={"dispatch_mode": "disabled"})),
            ("disabled_enabled_false", dict(service="http", args_obj={"enabled": False})),
            ("disabled_flag_true", dict(service="http", args_obj={"disabled": True})),
            ("skip_flag_true", dict(service="http", args_obj={"skip": True})),
            ("skip_udp_protocol", dict(service="http", protocol="udp")),
            ("skip_closed_state", dict(service="http", state="closed")),
            ("skip_filtered_state", dict(service="http", state="filtered")),
            ("skip_port_zero", dict(service="http", port=0)),
            ("skip_non_http_service", dict(service="ssh", args_obj={"dispatch_mode":"identity-filtered"})),
            ("skip_incompatible_product_nginx", dict(service="http", product="nginx", args_obj={"dispatch_mode":"identity-filtered"})),
            ("skip_incompatible_product_tomcat", dict(service="http", product="Apache Tomcat", args_obj={"dispatch_mode":"identity-filtered"})),
        ]
        for label, kwargs in skip_cases:
            with LoopbackFixtureServer(200, body, {"Content-Type": "text/html"}) as srv:
                rec = self._exec(srv, **kwargs)
                MEASURED_REQUESTS.append((label, len(srv.requests), rec["status"], rec["verdict"], "skipped"))
                self.assertEqual(srv.requests, [], msg=f"{label} unexpectedly sent requests: {srv.requests}")
                self.assertEqual(rec["status"], "skipped", msg=f"{label}: {rec}")
                self.assertEqual(rec["verdict"], "unknown")

        error_cases = [
            ("error_invalid_off_origin_path", dict(service="http", args_obj={"path": "http://127.0.0.1/server-status"})),
            ("error_unsupported_dispatch_mode", dict(service="http", args_obj={"dispatch_mode": "bogus"})),
        ]
        for label, kwargs in error_cases:
            with LoopbackFixtureServer(200, body, {"Content-Type": "text/html"}) as srv:
                rec = self._exec(srv, allow_nonzero=True, **kwargs)
                MEASURED_REQUESTS.append((label, len(srv.requests), rec["status"], rec["verdict"], "error"))
                self.assertEqual(srv.requests, [], msg=f"{label} unexpectedly sent requests: {srv.requests}")
                self.assertEqual(rec["status"], "error", msg=f"{label}: {rec}")
                self.assertEqual(rec["verdict"], "unknown")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestHttpApacheServerStatus)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print("\nMeasured loopback HTTP requests per scenario:")
    for name, count, status, verdict, outcome in MEASURED_REQUESTS:
        print(f"  {name:36s} requests={count} status={status:9s} verdict={verdict:10s} outcome={outcome}")
    raise SystemExit(0 if result.wasSuccessful() else 1)
