#!/usr/bin/env python3
"""Synthetic loopback verification for scribe/http-server-release.lua."""

import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest

TESTS_DIR = pathlib.Path(__file__).resolve().parent
SCRIBE_DIR = TESTS_DIR.parents[1]
REPO_ROOT = SCRIBE_DIR.parent
MODULE_PATH = SCRIBE_DIR / "http-server-release.lua"
SPEC_PATH = TESTS_DIR / "http-server-release.spec.lua"
AUTHORING_DIR = SCRIBE_DIR / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))
SCRIBE_OLD_CLI = os.environ.get("SCRIBE_OLD_CLI", "")
SCRIBE_GO_DIR = REPO_ROOT.parent / "scribe"


def run_scribe_with(cli_path: pathlib.Path | None, extra_args: list[str]) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    if cli_path is not None and cli_path.is_file() and os.access(cli_path, os.X_OK):
        cmd = [str(cli_path), *extra_args]
        cwd = str(REPO_ROOT)
    else:
        cmd = ["go", "run", "./cmd/scribe", *extra_args]
        cwd = str(SCRIBE_GO_DIR)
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


def run_scribe(extra_args: list[str]) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    return run_scribe_with(SCRIBE_CLI, extra_args)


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
        cli_override: pathlib.Path | None = None,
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

        proc, records = run_scribe_with(cli_override or SCRIBE_CLI, cli_args)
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

    def test_02_upstream_2449_unix_emits_distinct_review_signals_not_canonical_cves(self) -> None:
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix) OpenSSL/1.1.1l")]) as srv:
            rec = self._exec(srv, service="http")
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(srv.auth_headers_seen, [])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            out = rec["output"]
            data = out["data"]
            self.assertEqual(data["assessment"]["outcome"], "matched")
            self.assertEqual(data["reason"]["code"], "affected_release_observed")
            self.assertEqual(data["identity"]["observed"]["product"], "Apache HTTP Server")
            self.assertEqual(data["identity"]["observed"]["version"], "2.4.49")
            obs = data["assessment"]["observations"]
            self.assertEqual(obs["matcher_engine"], "scribe.release")
            self.assertEqual(obs["platform"], "unix")
            self.assertEqual(obs["backport_risk"], False)
            self.assertGreaterEqual(obs["prerequisite_gated_in_range"], 1)

            expected_cves = [
                "CVE-2021-41773",
                "CVE-2021-42013",
                "CVE-2022-22720",
                "CVE-2023-38709",
                "CVE-2024-38476",
                "CVE-2024-42516",
            ]
            ids = [f["id"] for f in out["findings"]]
            self.assertEqual(ids, ["review-" + c.lower() for c in expected_cves])
            for finding, cve in zip(out["findings"], expected_cves):
                # Never emit a canonical CVE ID or non-zero severity for a bare version signal.
                self.assertFalse(finding["id"].upper().startswith("CVE-"))
                self.assertEqual(finding["severity"], "info")
                self.assertIn("needs review", finding["title"].lower())
                meta = finding["metadata"]
                self.assertEqual(meta["schema_version"], 1)
                self.assertEqual(meta["evidence_class"], "affected_release")
                self.assertEqual(meta["review"], True)
                self.assertEqual(meta["related_cve"], cve)
                self.assertEqual(meta["advisory_id"], cve)
                self.assertEqual(meta["decision_scope"], "affected_release_review_signal")
                self.assertEqual(meta["product"], "Apache HTTP Server")
                self.assertEqual(meta["release"], "2.4.49")
                self.assertEqual(meta["release_in_range"], True)
                self.assertEqual(meta["prerequisites_verified"], False)
                self.assertEqual(meta["exploitation_verified"], False)
                self.assertEqual(meta["impact_verified"], False)

    def test_03_windows_platform_gating_and_2468_prerequisites(self) -> None:
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.68 (Win64)")]) as srv:
            rec = self._exec(srv)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            ids = [f["id"] for f in rec["output"]["findings"]]
            self.assertEqual(ids, ["review-cve-2026-59685"])
            self.assertEqual(rec["output"]["findings"][0]["metadata"]["related_cve"], "CVE-2026-59685")
            self.assertEqual(rec["output"]["data"]["assessment"]["observations"]["platform"], "windows")

        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.68 (Unix)")]) as srv:
            rec = self._exec(srv)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
            self.assertEqual(rec["output"]["data"]["reason"]["code"], "prerequisites_unverified")
            self.assertEqual(rec["output"].get("findings") or [], [])

        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.68")]) as srv:
            rec = self._exec(srv)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["verdict"], "unknown")
            self.assertEqual(rec["output"].get("findings") or [], [])

    def test_04_upstream_eol_branches_keep_lifecycle_identity_and_never_fire_24_cves(self) -> None:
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
                self.assertEqual(findings[0]["severity"], "info")
                meta = findings[0]["metadata"]
                self.assertEqual(meta["catalog_condition_id"], "SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL")
                self.assertEqual(meta["evidence_class"], "lifecycle")
                self.assertEqual(meta["end_of_support_date"], expected_date)
                self.assertEqual(meta["branch"], expected_branch)
                self.assertEqual(meta["prerequisites_verified"], False)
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
            self.assertEqual(
                [f["id"] for f in rec["output"]["findings"]],
                ["review-cve-2024-40725", "review-cve-2024-42516"],
            )

    def test_06_hidden_redacted_ambiguous_and_vendor_backports_emit_zero_findings(self) -> None:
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

        for non_covered in [
            "Apache-Coyote/1.1",
            "Apache Tomcat/9.0.80",
            "IBM_HTTP_Server/2.4.49",
            "Microsoft-IIS/10.0",
            "Caddy",
            "openresty/1.25.3.1",
            "Tengine/2.3.3",
            "Angie/1.7.0",
            "freenginx/1.26.0",
        ]:
            with self.subTest(non_covered=non_covered), LoopbackFixtureServer(200, [("Server", non_covered)]) as srv:
                rec = self._exec(srv)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "not_matched")
                self.assertEqual(rec["output"]["data"]["reason"]["code"], "unsupported_http_server_product")
                self.assertEqual(rec["output"].get("findings") or [], [])

    def test_07_deliberately_conflicting_target_facts_never_override_live_wire(self) -> None:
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
            self.assertIn("review-cve-2021-41773", [f["id"] for f in rec["output"]["findings"]])

    def test_08_routing_policy_args_and_forbidden_fact_injection_rejected(self) -> None:
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix)")]) as srv:
            rec = self._exec(srv, args_obj={"method": "GET", "path": "/health"})
            self.assertEqual(srv.requests, [("GET", "/health")])
            self.assertIn("review-cve-2021-41773", [f["id"] for f in rec["output"]["findings"]])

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

    def test_09_fails_closed_unknown_when_release_library_unavailable(self) -> None:
        if not SCRIBE_OLD_CLI:
            self.skipTest("SCRIBE_OLD_CLI not set")
        old_cli = pathlib.Path(SCRIBE_OLD_CLI)
        for header in ["Apache/2.4.49 (Unix)", "nginx/1.28.3"]:
            with self.subTest(header=header), LoopbackFixtureServer(200, [("Server", header)]) as srv:
                rec = self._exec(srv, cli_override=old_cli)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                data = rec["output"]["data"]
                self.assertEqual(data["assessment"]["outcome"], "unavailable")
                self.assertEqual(data["reason"]["code"], "release_matcher_unavailable")
                self.assertEqual(data["assessment"]["observations"]["matcher_engine"], "unavailable")
                self.assertEqual(rec["output"].get("findings") or [], [])

    def test_10_nginx_historical_stable_and_mainline_eol_emit_lifecycle_fact_only(self) -> None:
        cases = [
            ("nginx/1.28.3", "1.28", "stable", "historical_stable_eol", "2026-04-14", "2026-03-24"),
            ("nginx/1.29.8", "1.29", "mainline", "historical_mainline_eol", "2026-05-13", "2026-04-07"),
            ("nginx/1.27.5", "1.27", "mainline", "historical_mainline_eol", "2025-06-24", "2025-04-16"),
            ("nginx/1.24.0", "1.24", "stable", "historical_stable_eol", "2024-04-23", "2023-04-11"),
            ("nginx/1.2.9", "1.2", "stable", "historical_stable_eol", "2013-05-13", "2013-05-13"),
            ("nginx/1.0.15", "1.0", "stable", "historical_stable_eol", "2012-04-23", "2012-04-12"),
        ]
        for header, want_branch, want_class, want_tier, want_eol, want_pub in cases:
            with self.subTest(header=header), LoopbackFixtureServer(200, [("Server", header)]) as srv:
                rec = self._exec(srv)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                data = rec["output"]["data"]
                self.assertEqual(data["identity"]["observed"]["product"], "nginx")
                self.assertEqual(data["identity"]["observed"]["version"], header.split("/")[1])
                self.assertEqual(data["assessment"]["outcome"], "matched")
                self.assertEqual(data["reason"]["code"], "upstream_eol_observed")
                obs = data["assessment"]["observations"]
                self.assertEqual(obs["matcher_engine"], "scribe.release")
                self.assertEqual(obs["support_tier"], want_tier)
                self.assertEqual(obs["end_of_support_date"], want_eol)
                self.assertEqual(obs["deployment_source"], "unknown")
                self.assertEqual(obs["patch_state"], "unknown")
                self.assertEqual(obs["vendor_entitlement"], "unknown")

                # Rank 160 ONLY: exactly 1 lifecycle finding, zero CVEs.
                findings = rec["output"]["findings"]
                self.assertEqual([f["id"] for f in findings], ["nginx-eol"])
                self.assertEqual(findings[0]["severity"], "info")
                meta = findings[0]["metadata"]
                self.assertEqual(meta["catalog_condition_id"], "SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL")
                self.assertEqual(meta["evidence_class"], "lifecycle")
                self.assertEqual(meta["product"], "nginx")
                self.assertEqual(meta["release"], header.split("/")[1])
                self.assertEqual(meta["branch"], want_branch)
                self.assertEqual(meta["branch_class"], want_class)
                self.assertEqual(meta["support_tier"], want_tier)
                self.assertEqual(meta["end_of_support_date"], want_eol)
                self.assertEqual(meta["release_published_date"], want_pub)
                self.assertTrue(meta["evaluated_at"].endswith("Z"))
                # Deployment source, edition, build, patch, entitlement stay explicitly unknown.
                self.assertEqual(meta["deployment_source"], "unknown")
                self.assertEqual(meta["edition"], "unknown")
                self.assertEqual(meta["build"], "unknown")
                self.assertEqual(meta["patch_state"], "unknown")
                self.assertEqual(meta["vendor_entitlement"], "unknown")
                self.assertEqual(meta["deployment_support_state"], "unknown")
                self.assertEqual(meta["prerequisites_verified"], False)
                self.assertEqual(meta["exploitation_verified"], False)
                self.assertEqual(meta["impact_verified"], False)

    def test_11_nginx_active_branches_never_infer_eol_from_newer_patch(self) -> None:
        for header, want_tier in [
            ("nginx/1.30.9", "active_stable"),
            ("nginx/1.30.0", "active_stable"),
            ("nginx/1.31.11", "active_mainline"),
            ("nginx/1.31.0", "active_mainline"),
        ]:
            with self.subTest(header=header), LoopbackFixtureServer(200, [("Server", header)]) as srv:
                rec = self._exec(srv)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["verdict"], "unknown")
                data = rec["output"]["data"]
                obs = data["assessment"]["observations"]
                self.assertEqual(obs["support_calendar_checked_through"], "2026-12-11")
                if obs["evaluated_at"][:10] > obs["support_calendar_checked_through"]:
                    self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                    self.assertEqual(data["reason"]["code"], "support_calendar_outdated")
                    self.assertEqual(obs["support_tier"], "unknown")
                else:
                    self.assertEqual(data["assessment"]["outcome"], "not_matched")
                    self.assertEqual(data["reason"]["code"], "active_upstream_branch_supported")
                    self.assertEqual(obs["support_tier"], want_tier)
                self.assertEqual(rec["output"].get("findings") or [], [])

    def test_12_nginx_edge_cases_plus_distro_ambiguous_and_unverified_emit_zero_findings(self) -> None:
        cases = [
            ("redacted_nginx", [("Server", "nginx")], "release_redacted"),
            ("incomplete_major", [("Server", "nginx/1")], "release_incomplete"),
            ("incomplete_minor", [("Server", "nginx/1.28")], "release_incomplete"),
            ("prerelease", [("Server", "nginx/1.28.3-rc1")], "prerelease_or_custom_build"),
            ("malformed_leading_zero", [("Server", "nginx/1.028.3")], "malformed_release"),
            ("nginx_plus_prefix", [("Server", "nginx-plus/1.28.0")], "commercial_edition_not_oss"),
            ("nginx_plus_comment", [("Server", "nginx/1.27.4 (nginx-plus-r34)")], "commercial_edition_not_oss"),
            ("nginx_plus_r_tag", [("Server", "nginx/1.28.3 (Plus R34)")], "commercial_edition_not_oss"),
            ("distro_ubuntu", [("Server", "nginx/1.28.3 (Ubuntu)")], "vendor_backport_unverified"),
            ("distro_debian", [("Server", "nginx/1.24.0 (Debian)")], "vendor_backport_unverified"),
            ("distro_suffix_ubuntu", [("Server", "nginx/1.28.3-1ubuntu1")], "vendor_backport_unverified"),
            ("distro_suffix_deb", [("Server", "nginx/1.24.0+deb12u1")], "vendor_backport_unverified"),
            ("custom_build_comment", [("Server", "nginx/1.28.3 (CustomBuild)")], "vendor_backport_unverified"),
            ("mixed_nginx_apache", [("Server", "nginx/1.28.3 Apache/2.4.49")], "ambiguous_server_header"),
            ("mixed_nginx_cloudflare", [("Server", "nginx/1.28.3 cloudflare")], "ambiguous_server_header"),
            ("dual_conflicting_nginx", [("Server", "nginx/1.28.3"), ("Server", "nginx/1.30.9")], "ambiguous_server_header"),
            ("unpublished_patch_eol_branch", [("Server", "nginx/1.28.99")], "unpublished_release"),
            ("unpublished_patch_active_branch", [("Server", "nginx/1.30.99")], "unpublished_release"),
            ("pre_1_0_unverified", [("Server", "nginx/0.8.55")], "unsupported_branch_policy_unverified"),
            ("future_branch_unverified", [("Server", "nginx/1.32.0")], "unsupported_branch_policy_unverified"),
        ]
        for label, headers, want_code in cases:
            with self.subTest(label=label), LoopbackFixtureServer(200, headers) as srv:
                rec = self._exec(srv)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(rec["output"]["data"]["reason"]["code"], want_code)
                self.assertEqual(rec["output"].get("findings") or [], [], msg=f"{label} unexpectedly emitted findings")

    def test_13_nginx_live_wire_overrides_conflicting_target_facts(self) -> None:
        # Target says Apache 2.4.49, live wire says nginx/1.28.3 -> nginx EOL only, zero Apache CVEs.
        with LoopbackFixtureServer(200, [("Server", "nginx/1.28.3")]) as srv:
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
            self.assertEqual(rec["output"]["data"]["identity"]["observed"]["product"], "nginx")
            self.assertEqual([f["id"] for f in rec["output"]["findings"]], ["nginx-eol"])

        # Target says EOL nginx 1.24.0, live wire omits Server header -> inconclusive, zero findings.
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
                    "product": "nginx",
                    "version": "1.24.0",
                },
            )
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(rec["output"]["data"]["reason"]["code"], "missing_server_header")
            self.assertEqual(rec["output"].get("findings") or [], [])


    # ===== Opt-in NGINX Open Source / lighttpd affected-release review =====
    # Ported from the former standalone nginx-lighttpd-release module (PR #54).
    # Selected with args.affected_release_review = "all"; it reuses the single
    # lifecycle response and keeps the source module's finding IDs exactly.

    REVIEW_ALL = {"affected_release_review": "all"}

    def _review_ids(self, rec: dict) -> list[str]:
        return [f["id"] for f in (rec["output"].get("findings") or []) if f["id"].startswith("review-")]

    def test_14_review_all_reuses_single_response_and_keeps_nginx_eol_identity(self) -> None:
        with LoopbackFixtureServer(200, [("Server", "nginx/1.25.3")]) as srv:
            rec = self._exec(srv, args_obj=self.REVIEW_ALL)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(srv.auth_headers_seen, [])
            self.assertEqual(rec["status"], "completed")
            self.assertEqual(rec["verdict"], "unknown")
            data = rec["output"]["data"]
            self.assertEqual(data["io"]["requests_attempted"], 1)
            findings = rec["output"]["findings"]
            # Catalog-bound lifecycle fact stays first and unchanged.
            self.assertEqual(findings[0]["id"], "nginx-eol")
            self.assertEqual(findings[0]["metadata"]["catalog_condition_id"], "SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL")
            self.assertEqual(findings[0]["metadata"]["evidence_class"], "lifecycle")
            want = [
                "CVE-2026-113425", "CVE-2026-15176", "CVE-2026-42055", "CVE-2026-42533",
                "CVE-2026-42945", "CVE-2026-48142", "CVE-2026-56434", "CVE-2026-60005",
                "CVE-2025-53859", "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634",
                "CVE-2026-1642", "CVE-2026-121810", "CVE-2026-27651", "CVE-2026-27654",
                "CVE-2026-28753", "CVE-2024-24989", "CVE-2024-24990",
            ]
            self.assertEqual(self._review_ids(rec), ["review-" + c.lower() for c in want])
            matched = {"CVE-2026-15176", "CVE-2026-1642"}
            for f in findings[1:]:
                meta = f["metadata"]
                cve = meta["related_cve"]
                self.assertEqual(f["severity"], "info")
                self.assertFalse(f["id"].upper().startswith("CVE-"))
                self.assertEqual(meta["evidence_class"], "affected_release")
                self.assertEqual(meta["review"], True)
                self.assertEqual(meta["advisory_id"], cve)
                self.assertEqual(meta["product"], "nginx")
                self.assertEqual(meta["observed_release"], "1.25.3")
                self.assertEqual(meta["match_outcome"], "matched" if cve in matched else "unknown")
                self.assertEqual(meta["match_reason"], "release_in_range" if cve in matched else "prerequisites_unverified")
                self.assertEqual(meta["exploitation_verified"], False)
                self.assertEqual(meta["prerequisites_verified"], False)
                self.assertEqual(meta["backport_risk"], False)
            summary = data["assessment"]["observations"]["affected_release_review"]
            self.assertEqual(summary["scope"], "all")
            self.assertEqual(summary["evaluated_rules"], 21)
            self.assertEqual(summary["matched_count"], 19)

    def test_15_review_all_positive_boundaries_cover_every_ported_row(self) -> None:
        cases = [
            ("nginx/1.30.6", {"path": "/healthz"}, [
                "CVE-2026-113425", "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634", "CVE-2026-121810",
            ]),
            ("nginx/1.31.1", {}, [
                "CVE-2026-113425", "CVE-2026-15176", "CVE-2026-42055", "CVE-2026-42530",
                "CVE-2026-42533", "CVE-2026-48142", "CVE-2026-56434", "CVE-2026-60005",
                "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634", "CVE-2026-121810",
            ]),
            ("nginx/1.31.2", {}, [
                "CVE-2026-113425", "CVE-2026-15176", "CVE-2026-42533", "CVE-2026-56434",
                "CVE-2026-60005", "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634",
                "CVE-2026-121810",
            ]),
            ("nginx/1.20.0", {}, [
                "CVE-2026-113425", "CVE-2026-15176", "CVE-2026-42055", "CVE-2026-42533",
                "CVE-2026-42945", "CVE-2026-48142", "CVE-2026-56434", "CVE-2026-60005",
                "CVE-2025-53859", "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634",
                "CVE-2026-1642", "CVE-2026-27651", "CVE-2026-27654", "CVE-2026-28753",
                "CVE-2021-23017",
            ]),
            ("lighttpd/1.4.33", {}, ["CVE-2018-19052", "CVE-2015-3200", "CVE-2014-2323", "CVE-2013-4508"]),
            ("lighttpd/1.4.35", {}, ["CVE-2018-19052", "CVE-2015-3200"]),
        ]
        covered: set[str] = set()
        for header, extra, want in cases:
            with self.subTest(header=header), LoopbackFixtureServer(200, [("Server", header)]) as srv:
                rec = self._exec(srv, args_obj={**self.REVIEW_ALL, **extra})
                self.assertEqual(srv.requests, [("HEAD", extra.get("path", "/"))])
                self.assertEqual(rec["verdict"], "unknown")
                self.assertEqual(sorted(self._review_ids(rec)), sorted("review-" + c.lower() for c in want))
                product, release = header.split("/")
                for f in rec["output"]["findings"]:
                    if f["id"].startswith("review-"):
                        self.assertEqual(f["metadata"]["product"], product)
                        self.assertEqual(f["metadata"]["observed_release"], release)
                observed = rec["output"]["data"]["identity"]["observed"]
                self.assertEqual(observed["product"], product)
                self.assertEqual(observed["version"], release)
                covered.update(want)
        # Together with test_14 (nginx/1.25.3, incl. CVE-2024-24989/24990), every
        # one of the 25 ported catalog rows has a positive case.
        self.assertEqual(len(covered | {"CVE-2024-24989", "CVE-2024-24990"}), 25)

    def test_16_review_all_patched_backport_non_oss_and_incomplete_emit_zero_findings(self) -> None:
        cases = [
            ("patched_stable", [("Server", "nginx/1.30.7")]),
            ("patched_mainline", [("Server", "nginx/1.31.9")]),
            ("patched_lighttpd", [("Server", "lighttpd/1.4.50")]),
            ("backport_ubuntu", [("Server", "nginx/1.18.0 (Ubuntu)")]),
            ("backport_debian", [("Server", "nginx/1.24.0 (Debian)")]),
            ("backport_red_hat", [("Server", "nginx/1.20.1 (Red Hat)")]),
            ("backport_deb_suffix", [("Server", "nginx/1.22.1+deb12u1")]),
            ("backport_el8_suffix", [("Server", "nginx/1.22.1-1.el8")]),
            ("backport_lighttpd", [("Server", "lighttpd/1.4.49 (Debian)")]),
            ("custom_build_comment", [("Server", "nginx/1.25.3 (CustomBuild)")]),
            ("prerelease", [("Server", "nginx/1.25.3-rc1")]),
            ("non_oss_openresty", [("Server", "openresty/1.25.3.1")]),
            ("non_oss_nginx_plus", [("Server", "nginx-plus-r31")]),
            ("non_oss_plus_comment", [("Server", "nginx/1.25.3 (nginx-plus-r34)")]),
            ("non_oss_cloudflare", [("Server", "nginx/1.25.3 cloudflare")]),
            ("bare_nginx", [("Server", "nginx")]),
            ("two_component_nginx", [("Server", "nginx/1.24")]),
            ("bare_lighttpd", [("Server", "lighttpd")]),
            ("two_component_lighttpd", [("Server", "lighttpd/1.4")]),
            ("leading_zero", [("Server", "nginx/1.025.3")]),
            ("conflicting_dual_headers", [("Server", "nginx/1.25.3"), ("Server", "nginx/1.24.0")]),
            ("hidden_server_header", []),
        ]
        for label, headers in cases:
            with self.subTest(label=label), LoopbackFixtureServer(200, headers) as srv:
                rec = self._exec(srv, args_obj=self.REVIEW_ALL, product="nginx")
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                self.assertEqual(rec["output"].get("findings") or [], [], msg=f"{label} unexpectedly emitted findings")

    def test_17_default_and_apache_scope_keep_original_behaviour(self) -> None:
        for args_obj in (None, {"affected_release_review": "apache"}):
            with self.subTest(args=args_obj), LoopbackFixtureServer(200, [("Server", "nginx/1.25.3")]) as srv:
                rec = self._exec(srv, args_obj=args_obj)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual([f["id"] for f in rec["output"]["findings"]], ["nginx-eol"])
                self.assertNotIn("affected_release_review", rec["output"]["data"]["assessment"]["observations"])
            with self.subTest(args=args_obj, product="lighttpd"), LoopbackFixtureServer(200, [("Server", "lighttpd/1.4.33")]) as srv:
                rec = self._exec(srv, args_obj=args_obj)
                self.assertEqual(srv.requests, [("HEAD", "/")])
                self.assertEqual(rec["output"]["data"]["reason"]["code"], "unsupported_http_server_product")
                self.assertEqual(rec["output"].get("findings") or [], [])
            with self.subTest(args=args_obj, product="apache"), LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix)")]) as srv:
                rec = self._exec(srv, args_obj=args_obj)
                self.assertEqual(len(rec["output"]["findings"]), 6)

        # Apache review is unchanged when the extended scope is selected.
        with LoopbackFixtureServer(200, [("Server", "Apache/2.4.49 (Unix)")]) as srv:
            rec = self._exec(srv, args_obj=self.REVIEW_ALL)
            self.assertEqual(srv.requests, [("HEAD", "/")])
            self.assertEqual(
                [f["id"] for f in rec["output"]["findings"]],
                ["review-cve-2021-41773", "review-cve-2021-42013", "review-cve-2022-22720",
                 "review-cve-2023-38709", "review-cve-2024-38476", "review-cve-2024-42516"],
            )
            self.assertEqual(
                rec["output"]["data"]["assessment"]["observations"]["affected_release_review"]["reason"],
                "target_product_not_observed",
            )

        for bad in ({"affected_release_review": "nginx"}, {"affected_release_review": True}, {"product": "nginx"},
                    {"endpoint_ip": "127.0.0.1"}, {"observed_release": "1.25.3"}):
            with self.subTest(bad=bad), LoopbackFixtureServer(200, [("Server", "nginx/1.25.3")]) as srv:
                rec = self._exec(srv, args_obj={**self.REVIEW_ALL, **bad}, allow_nonzero=True)
                self.assertEqual(srv.requests, [])
                self.assertEqual(rec["status"], "error")

    def test_18_review_all_get_method_reuses_single_get(self) -> None:
        with LoopbackFixtureServer(200, [("Server", "lighttpd/1.4.33")]) as srv:
            rec = self._exec(srv, args_obj={**self.REVIEW_ALL, "method": "GET", "path": "/health"})
            self.assertEqual(srv.requests, [("GET", "/health")])
            self.assertEqual(len(self._review_ids(rec)), 4)
            self.assertEqual(rec["output"]["data"]["io"]["requests_attempted"], 1)

    def test_19_review_all_fails_closed_before_any_dial_without_release_library(self) -> None:
        if not SCRIBE_OLD_CLI:
            self.skipTest("SCRIBE_OLD_CLI not set")
        old_cli = pathlib.Path(SCRIBE_OLD_CLI)
        for header in ["nginx/1.25.3", "lighttpd/1.4.33", "Apache/2.4.49 (Unix)"]:
            with self.subTest(header=header), LoopbackFixtureServer(200, [("Server", header)]) as srv:
                rec = self._exec(srv, args_obj=self.REVIEW_ALL, cli_override=old_cli)
                self.assertEqual(srv.requests, [])
                self.assertEqual(rec["status"], "completed")
                self.assertEqual(rec["verdict"], "unknown")
                data = rec["output"]["data"]
                self.assertEqual(data["assessment"]["outcome"], "unavailable")
                self.assertEqual(data["reason"]["code"], "release_matcher_unavailable")
                self.assertEqual(data["io"]["requests_attempted"], 0)
                self.assertEqual(rec["output"].get("findings") or [], [])

if __name__ == "__main__":
    unittest.main(verbosity=2)
