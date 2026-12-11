#!/usr/bin/env python3
"""Synthetic loopback verification for scribe/http-server-release.lua."""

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
MODULE_PATH = SCRIBE_DIR / "http-server-release.lua"
SPEC_PATH = TESTS_DIR / "http-server-release.spec.lua"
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
    """Single-purpose synthetic loopback HTTP fixture with request & header recording."""

    def __init__(self, status: int = 200, headers: list[tuple[str, str]] | None = None, body: bytes = b"ok"):
        self.status = status
        self.headers = headers or []
        self.body = body
        self.requests: list[tuple[str, str]] = []
        self.auth_headers_seen: list[str] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            server_version = ""
            sys_version = ""

            def send_response(self, code: int, message: str | None = None) -> None:
                # Omit BaseHTTPRequestHandler's default Server header so tests control it exactly.
                self.log_request(code)
                self.send_response_only(code, message)
                self.send_header("Date", self.date_time_string())

            def _handle(self, send_body: bool) -> None:
                with outer._lock:
                    outer.requests.append((self.command, self.path))
                    for h in ("Authorization", "Proxy-Authorization", "Cookie"):
                        if self.headers.get(h):
                            outer.auth_headers_seen.append(h)
                self.send_response(outer.status)
                for k, v in outer.headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(outer.body)))
                self.end_headers()
                if send_body:
                    self.wfile.write(outer.body)

            def do_HEAD(self) -> None:  # noqa: N802
                self._handle(send_body=False)

            def do_GET(self) -> None:  # noqa: N802
                self._handle(send_body=True)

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


class TestHttpServerReleaseApache(unittest.TestCase):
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
        facts_override: dict | None = None,
        allow_nonzero: bool = False,
    ) -> dict:
        target_host = host if host is not None else (server.host if server else "127.0.0.1")
        target_port = port if port is not None else (server.port if server else 0)
        cli_args = [
            "--dialect",
            "sirius",
            "--script",
            str(MODULE_PATH),
        ]
        if facts_override is not None:
            import tempfile

            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                json.dump([facts_override], tf)
                facts_path = tf.name
            self.addCleanup(lambda p=facts_path: os.path.exists(p) and os.unlink(p))
            cli_args.extend(["--facts", facts_path])
        else:
            cli_args.extend(
                [
                    "--host",
                    target_host,
                    "--port",
                    str(target_port),
                    "--protocol",
                    protocol,
                ]
            )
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

    def test_01_compile_list_modules_plan_and_composition_sync(self) -> None:
        proc, records = run_scribe(["--check", "--dialect", "sirius", "--script", str(MODULE_PATH)])
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(records[0]["status"], "checked")

        proc_list, list_records = run_scribe(["--list-modules", "--dialect", "sirius", "--script", str(MODULE_PATH)])
        self.assertEqual(proc_list.returncode, 0, msg=proc_list.stderr)
        self.assertEqual(list_records[0]["dialect"], "sirius")
        self.assertEqual(list_records[0]["match"], {"protocols": ["tcp"]})
        self.assertEqual(list_records[0]["warnings"], [])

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

    def test_02_upstream_2449_unix_emits_typed_affected_release_findings(self) -> None:
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix) OpenSSL/1.1.1l")]) as srv:
            rec = self._exec(srv, service="http")
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(srv.auth_headers_seen, [])
            self.assertEqual(rec["status"], "completed")
            # Affected-release observation NEVER claims confirmed exploitation verdict.
            self.assertEqual(rec["verdict"], "unknown")
            out = rec["output"]
            data = out["data"]
            self.assertEqual(data["assessment"]["outcome"], "matched")
            self.assertEqual(data["reason"]["code"], "affected_release_observed")
            self.assertEqual(data["identity"]["observed"]["product"], "Apache HTTP Server")
            self.assertEqual(data["identity"]["observed"]["version"], "2.4.49")
            obs = data["assessment"]["observations"]
            self.assertEqual(obs["platform"], "unix")
            self.assertEqual(obs["backport_risk"], False)
            self.assertGreaterEqual(obs["prerequisite_gated_in_range"], 1)

            ids = [f["id"] for f in out["findings"]]
            self.assertEqual(
                ids,
                [
                    "CVE-2021-41773",
                    "CVE-2021-42013",
                    "CVE-2022-22720",
                    "CVE-2023-38709",
                    "CVE-2024-38476",
                    "CVE-2024-42516",
                ],
            )
            for finding in out["findings"]:
                meta = finding["metadata"]
                self.assertEqual(meta["schema_version"], 1)
                self.assertEqual(meta["evidence_class"], "affected_release")
                self.assertEqual(meta["decision_scope"], "affected_release_observation")
                self.assertEqual(meta["product"], "Apache HTTP Server")
                self.assertEqual(meta["release"], "2.4.49")
                self.assertEqual(meta["release_in_range"], True)
                self.assertEqual(meta["prerequisites_verified"], True)
                self.assertEqual(meta["exploitation_verified"], False)
                self.assertEqual(meta["impact_verified"], False)

    def test_03_windows_platform_gating_and_2468_prerequisites(self) -> None:
        # 2.4.68 on Win64: CVE-2026-59685 matches; module-gated 2026 CVEs stay unknown.
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.68 (Win64)")]) as srv:
            rec = self._exec(srv)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            ids = [f["id"] for f in rec["output"]["findings"]]
            self.assertEqual(ids, ["CVE-2026-59685"])
            self.assertEqual(rec["output"]["data"]["assessment"]["observations"]["platform"], "windows")

        # 2.4.68 on Unix: CVE-2026-59685 does NOT match; remaining in-range rules are prereq-gated -> unknown, 0 findings.
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.68 (Unix)")]) as srv:
            rec = self._exec(srv)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
            self.assertEqual(rec["output"]["data"]["reason"]["code"], "prerequisites_unverified")
            self.assertEqual(rec["output"].get("findings") or [], [])

        # 2.4.68 with NO OS token (ServerTokens Minimal): Windows platform unknown -> 0 findings.
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.68")]) as srv:
            rec = self._exec(srv)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(rec["output"].get("findings") or [], [])

    def test_04_upstream_eol_branches_never_fire_24_cves(self) -> None:
        for header, expected_date, expected_branch in [
            ("Apache/2.2.34 (Unix)", "2017-07-11", "2.2"),
            ("Apache/2.0.65 (Unix)", "2013-07-10", "2.0"),
            ("Apache/1.3.42", "2010-02-03", "1.3"),
        ]:
            with LoopbackFixtureServer(200, [("Server", header)]) as srv:
                rec = self._exec(srv)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                findings = rec["output"]["findings"]
                self.assertEqual([f["id"] for f in findings], ["apache-http-server-eol"])
                meta = findings[0]["metadata"]
                self.assertEqual(meta["catalog_condition_id"], "SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL")
                self.assertEqual(meta["evidence_class"], "lifecycle")
                self.assertEqual(meta["end_of_support_date"], expected_date)
                self.assertEqual(meta["branch"], expected_branch)
                self.assertEqual(meta["exploitation_verified"], False)

    def test_05_patched_release_and_exact_2461_slice(self) -> None:
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.72 (Unix)")]) as srv:
            rec = self._exec(srv)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
            self.assertEqual(rec["output"].get("findings") or [], [])

        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.61 (Unix)")]) as srv:
            rec = self._exec(srv)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual([f["id"] for f in rec["output"]["findings"]], ["CVE-2024-40725", "CVE-2024-42516"])

    def test_06_hidden_redacted_ambiguous_and_vendor_backports_emit_zero_cves(self) -> None:
        unknown_cases = [
            ("missing_server", [], "missing_server_header"),
            ("redacted_prod", [("Server", "Apache")], "release_redacted"),
            ("redacted_prod_os", [("Server", "Apache (Unix)")], "release_redacted"),
            ("incomplete_major", [("Server", "Apache/2")], "release_incomplete"),
            ("incomplete_minor", [("Server", "Apache/2.4")], "release_incomplete"),
            ("prerelease_rc", [("Server", "Apache/2.4.49-rc1 (Unix)")], "prerelease_or_custom_build"),
            ("dev_branch", [("Server", "Apache/2.3.16 (Unix)")], "development_branch"),
            ("conflicting_dual_headers", [("Server", "Apache/2.4.49"), ("Server", "nginx/1.24.0")], "ambiguous_server_header"),
            ("conflicting_inline_proxy", [("Server", "Apache/2.4.49 (Unix) nginx/1.24.0")], "ambiguous_server_header"),
            ("backport_ubuntu", [("Server", "Apache/2.4.49 (Ubuntu)")], "vendor_backport_unverified"),
            ("backport_debian", [("Server", "Apache/2.4.49 (Debian)")], "vendor_backport_unverified"),
            ("backport_rhel", [("Server", "Apache/2.4.37 (Red Hat Enterprise Linux)")], "vendor_backport_unverified"),
            ("backport_unknown_distro", [("Server", "Apache/2.4.49 (CustomCorpOS)")], "vendor_backport_unverified"),
            ("backport_openssl_deb_token", [("Server", "Apache/2.4.49 (Unix) OpenSSL/1.1.1k-deb11u1")], "vendor_backport_unverified"),
            ("backport_eol_debian", [("Server", "Apache/2.2.34 (Debian)")], "vendor_backport_unverified"),
        ]
        for label, headers, expected_code in unknown_cases:
            with self.subTest(label=label), LoopbackFixtureServer(200, headers) as srv:
                rec = self._exec(srv)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(rec["output"]["data"]["reason"]["code"], expected_code)
                self.assertEqual(rec["output"].get("findings") or [], [], msg=f"{label} unexpectedly emitted findings")

        for non_apache in ["nginx/1.24.0", "Apache-Coyote/1.1", "Apache Tomcat/9.0.80", "IBM_HTTP_Server/2.4.49"]:
            with self.subTest(non_apache=non_apache), LoopbackFixtureServer(200, [("Server", non_apache)]) as srv:
                rec = self._exec(srv)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
                self.assertEqual(rec["output"].get("findings") or [], [])

    def test_07_deliberately_conflicting_target_facts_never_override_live_wire(self) -> None:
        # 1) Target facts claim vulnerable Apache 2.4.49, live service hides Server header -> unknown, 0 findings.
        with LoopbackFixtureServer(200, []) as srv:
            rec = self._exec(
                srv,
                facts_override={
                    "host": srv.host,
                    "ip": srv.host,
                    "port": srv.port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "http",
                    "product": "Apache httpd",
                    "version": "2.4.49",
                },
            )
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["output"]["data"]["identity"]["supplied"]["version"], "2.4.49")
            self.assertEqual(rec["output"]["data"]["reason"]["code"], "missing_server_header")
            self.assertEqual(rec["output"].get("findings") or [], [])

        # 2) Target facts claim vulnerable Apache 2.4.49, live service is patched 2.4.72 -> not_matched, 0 findings.
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.72 (Unix)")]) as srv:
            rec = self._exec(
                srv,
                facts_override={
                    "host": srv.host,
                    "ip": srv.host,
                    "port": srv.port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "http",
                    "product": "Apache httpd",
                    "version": "2.4.49",
                },
            )
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["output"]["data"]["identity"]["observed"]["version"], "2.4.72")
            self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
            self.assertEqual(rec["output"].get("findings") or [], [])

        # 3) Target facts claim nginx 1.24.0, live service serves upstream Apache/2.4.49 (Unix) -> live Apache findings emitted!
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix)")]) as srv:
            rec = self._exec(
                srv,
                facts_override={
                    "host": srv.host,
                    "ip": srv.host,
                    "port": srv.port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "http",
                    "product": "nginx",
                    "version": "1.24.0",
                },
            )
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["output"]["data"]["identity"]["supplied"]["product"], "nginx")
            self.assertEqual(rec["output"]["data"]["identity"]["observed"]["product"], "Apache HTTP Server")
            self.assertIn("CVE-2021-41773", [f["id"] for f in rec["output"]["findings"]])

    def test_08_routing_policy_args_and_forbidden_fact_injection_rejected(self) -> None:
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix)")]) as srv:
            rec = self._exec(srv, args_obj={"method": "GET", "path": "/health"})
            self.assertEqual(srv.requests, [("GET", "/health")])
            self.assertIn("CVE-2021-41773", [f["id"] for f in rec["output"]["findings"]])

        # Reject caller-supplied versions/banners/inventory args with 0 network requests.
        for bad_args in [
            {"version": "2.4.49"},
            {"release": "2.4.49"},
            {"server_header": "Apache/2.4.49"},
            {"inventory": {"apache": "2.4.49"}},
            {"method": "POST"},
            {"path": "http://127.0.0.1/"},
        ]:
            with self.subTest(bad_args=bad_args), LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix)")]) as srv:
                rec = self._exec(srv, args_obj=bad_args, allow_nonzero=True)
                self.assertEqual(srv.requests, [])
                self.assertEqual(rec["status"], "error")
                self.assertEqual(rec["verdict"], "unknown")

        # Disabled / skip / UDP / closed send 0 requests.
        for skip_kwargs in [
            dict(args_obj={"dispatch_mode": "disabled"}),
            dict(args_obj={"enabled": False}),
            dict(protocol="udp"),
            dict(state="closed"),
        ]:
            with LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix)")]) as srv:
                rec = self._exec(srv, **skip_kwargs)
                self.assertEqual(srv.requests, [])
                self.assertEqual(rec["status"], "skipped")
                self.assertEqual(rec["verdict"], "unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
