#!/usr/bin/env python3
"""Loopback-only synthetic fixture test suite for scribe/http-internal-ip-disclosure.lua.

Runs strictly against 127.0.0.1 ephemeral ports with zero external targets.
Supports SCRIBE_CLI env override (defaults to ../scribe-cli).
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

sys.dont_write_bytecode = True

TEST_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[2]
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-internal-ip-disclosure.lua"
SPEC_PATH = TEST_DIR / "http-internal-ip-disclosure.spec.lua"
FIXTURES_PATH = TEST_DIR / "fixtures.json"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


def reserve_closed_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class SyntheticHTTPServer:
    """Minimal raw-socket loopback HTTP/1.1 fixture server with exact wire counting."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[dict] = []
        self._active_fixture: dict | None = None
        self._raw_payload: bytes | None = None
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

    def set_fixture(self, fixture: dict | None, *, raw_payload: bytes | None = None) -> None:
        with self.lock:
            self._active_fixture = fixture
            self._raw_payload = raw_payload
            self.connections = 0
            self.requests.clear()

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
            raw_target = parts[1] if len(parts) > 1 else ""
            version = parts[2] if len(parts) > 2 else ""
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append(
                    {"method": method, "path": raw_target, "version": version, "headers": headers}
                )
                fixture = self._active_fixture
                raw_payload = self._raw_payload

            if raw_payload is not None:
                conn.sendall(raw_payload)
                return

            if fixture is None:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return

            body_bytes = fixture.get("body", "").encode("utf-8")
            header_lines = [f"HTTP/1.1 {fixture['status']} {fixture['reason']}"]
            for name, value in fixture.get("headers", []):
                header_lines.append(f"{name}: {value}")
            header_lines.append(f"Content-Length: {len(body_bytes)}")
            header_lines.append("Connection: close")
            payload = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1")
            if method != "HEAD":
                payload += body_bytes
            conn.sendall(payload)


class HttpInternalIpDisclosureScribeTest(unittest.TestCase):
    server: SyntheticHTTPServer
    secondary_server: SyntheticHTTPServer
    fixtures: dict[str, dict]

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
            cls.fixtures = json.load(fh)["fixtures"]
        cls.secondary_server = SyntheticHTTPServer()
        cls.secondary_server.start()
        cls.server = SyntheticHTTPServer()
        cls.server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls.secondary_server.stop()

    def setUp(self) -> None:
        self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
        self.secondary_server.reset_counts()

    def run_scribe(self, extra_args: list[str], expect_rc: int = 0) -> tuple[str, str, list[dict]]:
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
        return proc.stdout, proc.stderr, records

    def run_against_target(
        self,
        *,
        host: str = "127.0.0.1",
        ip: str | None = None,
        script_args: dict | None = None,
        service: str | None = "http",
        product: str | None = None,
        state: str = "open",
        protocol: str = "tcp",
        port: int | None = None,
        extra_cli: list[str] | None = None,
        expect_rc: int = 0,
    ) -> tuple[dict, str, str, int, list[dict]]:
        cli = [
            "--host",
            host,
            "--port",
            str(self.server.port if port is None else port),
            "--protocol",
            protocol,
        ]
        if ip is not None:
            cli.extend(["--ip", ip])
        if service is not None:
            cli.extend(["--service", service])
        if product is not None:
            cli.extend(["--product", product])
        if state:
            cli.extend(["--state", state])
        if script_args is not None:
            cli.extend(["--args", json.dumps(script_args)])
        if extra_cli:
            cli.extend(extra_cli)
        stdout, stderr, records = self.run_scribe(cli, expect_rc=expect_rc)
        self.assertEqual(len(records), 1, f"expected 1 record, got {len(records)}: {stdout}")
        conns, reqs = self.server.snapshot()
        return records[0], stdout, stderr, conns, reqs

    def assert_single_normal_request(
        self,
        conns: int,
        reqs: list[dict],
        expected_method: str = "HEAD",
        expected_host_prefix: str | None = None,
    ) -> None:
        self.assertEqual(conns, 1, f"expected 1 TCP connection, got {conns}")
        self.assertEqual(len(reqs), 1, f"expected strictly 1 HTTP request, got {len(reqs)}")
        req = reqs[0]
        self.assertEqual(req["method"], expected_method)
        self.assertEqual(req["path"], "/", f"path must stay fixed at '/', got {req['path']!r}")
        self.assertEqual(req["version"], "HTTP/1.1", "must send ordinary HTTP/1.1, not HTTP/1.0")
        self.assertIn("host", req["headers"], "ordinary Host header must be present")
        self.assertTrue(req["headers"]["host"][0], "Host header must be non-empty")
        if expected_host_prefix is not None:
            self.assertTrue(
                req["headers"]["host"][0].startswith(expected_host_prefix),
                f"expected Host starting with {expected_host_prefix!r}, got {req['headers']['host']!r}",
            )
        for forbidden in (
            "authorization",
            "proxy-authorization",
            "cookie",
            "origin",
            "x-api-key",
            "x-auth-token",
            "x-test",
        ):
            self.assertNotIn(forbidden, req["headers"], f"forbidden outbound header sent: {forbidden}")

    def assert_inventory_and_no_leaks(
        self,
        record: dict,
        combined_output: str,
        forbidden: list[str],
        *,
        output_only_forbidden: list[str] | None = None,
    ) -> None:
        self.assertEqual(record.get("verdict"), "unknown")
        output = record.get("output") or {}
        self.assertEqual(output.get("findings") or [], [])
        if record.get("status") == "completed":
            data = output["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "http-internal-ip-disclosure")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertLessEqual(data["io"]["requests_attempted"], 1)
            obs = data["assessment"]["observations"]
            self.assertEqual(obs["request_path"], "/")
            self.assertFalse(obs["credentials_sent"])
            self.assertFalse(obs["redirect_followed"])
            for key in ("headers", "raw_headers", "response_headers", "cookie", "cookies", "authorization", "body", "location", "url", "ip", "address"):
                self.assertNotIn(key, obs)
        for secret in forbidden:
            self.assertNotIn(secret, combined_output, f"sensitive/raw value leaked: {secret!r}")
        if output_only_forbidden:
            serialized_output = json.dumps(output)
            for secret in output_only_forbidden:
                self.assertNotIn(secret, serialized_output, f"value leaked in module output: {secret!r}")

    def obs(self, record: dict) -> dict:
        return record["output"]["data"]["assessment"]["observations"]

    def test_01_reproducible_compose_check_and_list_modules(self) -> None:
        composed = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(composed, actual, "scribe/http-internal-ip-disclosure.lua drifted from compose.py output")

        stdout_c, _, recs_c = self.run_scribe(["--check"])
        self.assertEqual(len(recs_c), 1, stdout_c)
        self.assertEqual(recs_c[0].get("status"), "checked")

        stdout_l, _, recs_l = self.run_scribe(["--list-modules"])
        self.assertEqual(len(recs_l), 1, stdout_l)
        self.assertEqual(recs_l[0].get("dialect"), "sirius")
        self.assertEqual(recs_l[0].get("match"), {"protocols": ["tcp"]})
        self.assertEqual(recs_l[0].get("warnings"), [])

    def test_02_positives_absolute_and_network_path_rfc1918(self) -> None:
        # 1. Default HEAD / with 302 -> http://10.24.8.15/...
        self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
        rec, out, err, conns, reqs = self.run_against_target(
            host="app.example.invalid", ip="127.0.0.1"
        )
        self.assert_single_normal_request(conns, reqs, "HEAD", expected_host_prefix="app.example.invalid")
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "10.24.8.15",
                "http://10.24.8.15",
                "/internal/login",
                "SECRET_TOKEN_10",
                "POS10_COOKIE_SECRET",
                "POS10_AUTH_SECRET",
                "POS10_SERVER_SECRET",
                "POS10_BODY_SECRET",
            ],
        )
        data = rec["output"]["data"]
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "rfc1918_redirect_observed")
        o = self.obs(rec)
        self.assertEqual(o["method"], "HEAD")
        self.assertEqual(o["http_status"], 302)
        self.assertTrue(o["redirect_status"])
        self.assertTrue(o["location_present"])
        self.assertFalse(o["location_truncated"])
        self.assertEqual(o["classification"], "rfc1918_ipv4_literal")
        self.assertTrue(o["rfc1918_disclosed"])
        self.assertEqual(o["redirect_form"], "absolute")
        self.assertEqual(o["location_scheme"], "http")
        self.assertEqual(o["location_host_kind"], "ipv4_literal")
        self.assertEqual(o["address_scope"], "rfc1918_private")
        self.assertFalse(o["same_endpoint_address"])
        self.assertTrue(o["endpoint_ip_known"])

        # 2. Explicit GET / with 301 -> https://172.16.42.9:8443/...
        self.server.set_fixture(self.fixtures["pos_301_rfc1918_172_https"])
        rec, out, err, conns, reqs = self.run_against_target(script_args={"method": "GET"})
        self.assert_single_normal_request(conns, reqs, "GET")
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            ["172.16.42.9", "8443", "/app/home", "SECRET_SID_172", "POS172_COOKIE_SECRET", "POS172_BODY_SECRET"],
        )
        o = self.obs(rec)
        self.assertEqual(o["method"], "GET")
        self.assertEqual(o["classification"], "rfc1918_ipv4_literal")
        self.assertTrue(o["rfc1918_disclosed"])
        self.assertEqual(o["redirect_form"], "absolute")
        self.assertEqual(o["location_scheme"], "https")
        self.assertEqual(o["address_scope"], "rfc1918_private")

        # 3. 307 network-path //192.168.55.12/...
        self.server.set_fixture(self.fixtures["pos_307_rfc1918_192_netpath"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_normal_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["192.168.55.12", "/backend/console", "SECRET_KEY_192", "POS192_COOKIE_SECRET"]
        )
        o = self.obs(rec)
        self.assertEqual(o["classification"], "rfc1918_ipv4_literal")
        self.assertTrue(o["rfc1918_disclosed"])
        self.assertEqual(o["redirect_form"], "network_path")
        self.assertNotIn("location_scheme", o)
        self.assertEqual(o["address_scope"], "rfc1918_private")

        # 4. 308 uppercase HTTP://192.168.0.25 (bare host, no path), 303, 300
        for name, expected_status, leaked in (
            ("pos_308_uppercase_scheme_bare_ip", 308, ["192.168.0.25", "POS308_COOKIE_SECRET"]),
            ("pos_303_rfc1918_172_upper", 303, ["172.31.254.1", "SECRET_FRAG_303"]),
            ("pos_300_rfc1918", 300, ["10.0.0.99", "/choice"]),
        ):
            with self.subTest(fixture=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, leaked)
                o = self.obs(rec)
                self.assertEqual(o["http_status"], expected_status)
                self.assertEqual(o["classification"], "rfc1918_ipv4_literal")
                self.assertTrue(o["rfc1918_disclosed"])

    def test_03_controls_relative_same_endpoint_dns_query_and_non_rfc1918(self) -> None:
        # 1. Relative redirects (root-relative, path-relative, dot-relative, query-only, fragment-only)
        relative_cases = [
            ("ctrl_relative_root_with_ip_query", ["10.0.0.2", "192.168.1.50", "SECRET_REL_TOK", "SECRET_REL_COOKIE"]),
            ("ctrl_relative_path_with_ip", ["10.0.0.2", "/dashboard/home"]),
            ("ctrl_relative_dot_with_ip", ["192.168.1.1", "/status"]),
            ("ctrl_relative_query_only", ["172.16.0.10", "/secret"]),
            ("ctrl_relative_fragment_only", ["10.0.0.2", "/frag"]),
        ]
        for name, forbidden in relative_cases:
            with self.subTest(relative=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                o = self.obs(rec)
                self.assertEqual(o["classification"], "relative_redirect")
                self.assertEqual(o["redirect_form"], "relative")
                self.assertFalse(o["rfc1918_disclosed"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")

        # 2. Original endpoint's own RFC1918 address (absolute and network-path) vs a different RFC1918
        for name in ("ctrl_same_endpoint_rfc1918", "ctrl_same_endpoint_rfc1918_netpath"):
            with self.subTest(same_endpoint=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target(host="10.20.30.40", ip="127.0.0.1")
                self.assert_single_normal_request(conns, reqs, "HEAD", expected_host_prefix="10.20.30.40")
                self.assert_inventory_and_no_leaks(
                    rec,
                    out + err,
                    ["SECRET_SAME_EP", "SECRET_SAME_COOKIE", "/login", "/app"],
                    output_only_forbidden=["10.20.30.40"],
                )
                o = self.obs(rec)
                self.assertEqual(o["classification"], "same_endpoint_address")
                self.assertTrue(o["same_endpoint_address"])
                self.assertFalse(o["rfc1918_disclosed"])
                self.assertEqual(o["address_scope"], "rfc1918_private")

        self.server.set_fixture(self.fixtures["ctrl_diff_rfc1918_on_rfc1918_endpoint"])
        rec, out, err, conns, reqs = self.run_against_target(host="10.20.30.40", ip="127.0.0.1")
        self.assert_single_normal_request(conns, reqs, "HEAD", expected_host_prefix="10.20.30.40")
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["10.99.88.77", "/backend"], output_only_forbidden=["10.20.30.40"]
        )
        o = self.obs(rec)
        self.assertEqual(o["classification"], "rfc1918_ipv4_literal")
        self.assertTrue(o["rfc1918_disclosed"])
        self.assertFalse(o["same_endpoint_address"])

        # A hostname can resolve locally without an address in the supplied scan facts.
        self.server.set_fixture(self.fixtures["ctrl_diff_rfc1918_on_rfc1918_endpoint"])
        rec, out, err, conns, reqs = self.run_against_target(host="localhost")
        self.assert_single_normal_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["10.99.88.77", "/backend"])
        observation = self.obs(rec)
        self.assertEqual(observation["address_scope"], "rfc1918_private")
        self.assertFalse(observation["endpoint_ip_known"])
        self.assertNotIn("same_endpoint_address", observation)
        self.assertFalse(observation["rfc1918_disclosed"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")

        # 3. Redirect to secondary loopback server: same_endpoint_address AND zero hits on secondary
        self.secondary_server.reset_counts()
        self.server.set_fixture(
            {
                "status": 302,
                "reason": "Found",
                "headers": [
                    ["Location", f"http://127.0.0.1:{self.secondary_server.port}/never-fetch?s=SEC_LOOP"],
                    ["Set-Cookie", "loop=SEC_LOOP_COOKIE"],
                ],
                "body": "",
            }
        )
        rec, out, err, conns, reqs = self.run_against_target(host="127.0.0.1")
        self.assert_single_normal_request(conns, reqs, "HEAD")
        sec_conns, sec_reqs = self.secondary_server.snapshot()
        self.assertEqual(sec_conns, 0, "redirects must never be followed")
        self.assertEqual(sec_reqs, [])
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["/never-fetch", "SEC_LOOP", "SEC_LOOP_COOKIE"], output_only_forbidden=["127.0.0.1"]
        )
        o = self.obs(rec)
        self.assertEqual(o["classification"], "same_endpoint_address")
        self.assertTrue(o["same_endpoint_address"])
        self.assertFalse(o["rfc1918_disclosed"])
        self.assertEqual(o["address_scope"], "loopback")

        # 4. DNS names that merely contain an IP + query/path containing IPs
        dns_cases = [
            ("ctrl_dns_containing_dotted_ip", ["10.0.0.2", "nip.io", "SECRET_NIP_IO", "SECRET_NIP_COOKIE"]),
            ("ctrl_dns_containing_dashed_ip", ["192-168-1-10", "example.test"]),
            ("ctrl_dns_netpath_containing_ip", ["172.16.0.5", "example.test", "/dashboard"]),
            (
                "ctrl_dns_query_and_path_with_ip",
                ["portal.example.test", "10.0.0.2", "192.168.1.20", "172.16.4.4", "SECRET_Q_TOK", "SECRET_Q_COOKIE"],
            ),
        ]
        for name, forbidden in dns_cases:
            with self.subTest(dns_control=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                o = self.obs(rec)
                self.assertEqual(o["classification"], "non_rfc1918_target")
                self.assertEqual(o["location_host_kind"], "dns_name")
                self.assertFalse(o["rfc1918_disclosed"])

        # 5. Non-RFC1918 IPv4 scopes & boundaries + IPv6 literal
        non_rfc1918_cases = [
            ("ctrl_ipv4_documentation", "ipv4_literal", "documentation", ["198.51.100.25"]),
            ("ctrl_ipv4_boundary_172_15", "ipv4_literal", "public", ["172.15.255.255"]),
            ("ctrl_ipv4_boundary_172_32", "ipv4_literal", "public", ["172.32.0.1"]),
            ("ctrl_ipv4_cgnat", "ipv4_literal", "cgnat_shared", ["100.64.0.1"]),
            ("ctrl_ipv4_link_local", "ipv4_literal", "link_local", ["169.254.169.254", "meta-data"]),
            ("ctrl_ipv6_literal", "ipv6_literal", None, ["2001:db8::1"]),
        ]
        for name, host_kind, scope, forbidden in non_rfc1918_cases:
            with self.subTest(non_rfc1918=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                o = self.obs(rec)
                self.assertEqual(o["classification"], "non_rfc1918_target")
                self.assertEqual(o["location_host_kind"], host_kind)
                if scope is not None:
                    self.assertEqual(o["address_scope"], scope)
                self.assertFalse(o["rfc1918_disclosed"])

    def test_04_absent_truncated_ambiguous_and_malformed(self) -> None:
        # 1. Absent evidence (non-redirect 200/304 even with Location, and 302 without Location)
        absent_cases = [
            ("absent_200_with_private_location", "no_redirect_response", False, ["10.1.2.3", "SECRET_200_LOC", "SECRET_200_COOKIE", "SECRET_200_BODY"]),
            ("absent_304_not_modified", "no_redirect_response", False, ["10.1.2.4"]),
            ("absent_302_no_location", "location_header_absent", True, ["SECRET_NOLOC_COOKIE", "SECRET_NOLOC_BODY"]),
        ]
        for name, detail_code, is_redir, forbidden in absent_cases:
            with self.subTest(absent=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                o = self.obs(rec)
                self.assertEqual(o["classification"], "absent")
                self.assertEqual(o["detail_code"], detail_code)
                self.assertEqual(o["redirect_status"], is_redir)
                self.assertFalse(o["rfc1918_disclosed"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")

        # 2. Truncated Location header (> 512 bytes) and (> 16 Location headers)
        long_loc = "http://10.0.0.2/" + ("a" * 510) + "/SECRET_TRUNC_TAIL"
        self.assertGreater(len(long_loc), 512)
        self.server.set_fixture(
            {"status": 302, "reason": "Found", "headers": [["Location", long_loc]], "body": ""}
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_normal_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["10.0.0.2", "SECRET_TRUNC_TAIL"])
        o = self.obs(rec)
        self.assertTrue(o["location_truncated"])
        self.assertEqual(o["classification"], "truncated")
        self.assertFalse(o["rfc1918_disclosed"])
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "location_header_truncated")

        many_locs = [["Location", "http://10.0.0.2/a"] for _ in range(16)] + [
            ["Location", "http://10.0.0.3/SECRET_LOC_17"]
        ]
        self.server.set_fixture({"status": 302, "reason": "Found", "headers": many_locs, "body": ""})
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_normal_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["10.0.0.2", "10.0.0.3", "SECRET_LOC_17"])
        o = self.obs(rec)
        self.assertTrue(o["location_truncated"])
        self.assertEqual(o["classification"], "truncated")
        self.assertFalse(o["rfc1918_disclosed"])

        # 3. Ambiguous cases
        ambig_cases = [
            ("ambig_multiple_locations", "multiple_location_headers", ["10.0.0.2", "SECRET_MULTI_1", "SECRET_MULTI_2", "SECRET_MULTI_COOKIE"]),
            ("ambig_userinfo_credentials", "location_userinfo_ambiguous", ["10.0.0.2", "SUPER_SECRET_USERINFO_PW", "admin:"]),
            ("ambig_userinfo_ip_before_at", "location_userinfo_ambiguous", ["10.0.0.2", "portal.example.test"]),
            ("ambig_leading_zero_octal", "noncanonical_ipv4_host", ["010.0.0.2"]),
            ("ambig_hex_ip", "noncanonical_ipv4_host", ["0x0a000002"]),
            ("ambig_integer_ip", "noncanonical_ipv4_host", ["167772162"]),
            ("ambig_short_ip", "noncanonical_ipv4_host", ["10.2"]),
            ("ambig_trailing_dot_ip", "noncanonical_ipv4_host", ["10.0.0.2."]),
            ("ambig_http_no_slashes", "http_scheme_without_authority_prefix", ["10.0.0.2"]),
            ("ambig_triple_slash", "network_path_empty_authority", ["10.0.0.2"]),
            ("ambig_non_http_scheme", "non_http_redirect_scheme", ["10.0.0.2", "SECRET_FTP_FILE", "ftp"]),
            ("ambig_ipv4_embedded_ipv6", "ipv4_embedded_ipv6_literal", ["10.0.0.2", "ffff"]),
        ]
        for name, detail_code, forbidden in ambig_cases:
            with self.subTest(ambiguous=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                o = self.obs(rec)
                self.assertEqual(o["classification"], "ambiguous")
                self.assertEqual(o["detail_code"], detail_code)
                self.assertFalse(o["rfc1918_disclosed"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")

        # 4. Malformed cases parsed by module
        malformed_cases = [
            ("malformed_empty", "location_empty", []),
            ("malformed_backslash", "location_invalid_chars", ["10.0.0.2", "SECRET_BS_PATH"]),
            ("malformed_ipv4_octet_overflow", "invalid_ipv4_literal", ["10.0.0.256"]),
            ("malformed_ipv4_five_octets", "invalid_ipv4_literal", ["10.0.0.2.1"]),
            ("malformed_bad_port", "invalid_port", ["10.0.0.2", "99999"]),
            ("malformed_zero_port", "invalid_port", ["10.0.0.2"]),
            ("malformed_comma_host", "malformed_host", ["10.0.0.2", "10.0.0.3"]),
            ("malformed_empty_authority", "empty_authority", ["/login"]),
            ("malformed_numeric_tld", "malformed_host", ["10.0.0.2", "hostlabel"]),
        ]
        for name, detail_code, forbidden in malformed_cases:
            with self.subTest(malformed=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                o = self.obs(rec)
                self.assertEqual(o["classification"], "malformed")
                self.assertEqual(o["detail_code"], detail_code)
                self.assertFalse(o["rfc1918_disclosed"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")

    def test_05_transport_and_protocol_errors_no_leaks(self) -> None:
        # 1. Non-HTTP banner (must never echo raw banner)
        self.server.set_fixture(None, raw_payload=b"SSH-2.0-OpenSSH_9.6_BANNER_SECRET\r\n")
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(conns, 1)
        self.assert_inventory_and_no_leaks(rec, out + err, ["BANNER_SECRET", "OpenSSH_9.6"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(rec)["classification"], "unavailable")
        self.assertFalse(self.obs(rec)["rfc1918_disclosed"])

        # 2. Malformed Location headers rejected by Go net/http client before CheckRedirect (must never echo raw Location)
        for name, forbidden in (
            ("ambig_percent_encoded_host", ["10.0.0.%32"]),
            ("malformed_space_in_uri", ["10.0.0.2", "SECRET_SPACE_PATH"]),
            ("malformed_relative_colon", ["10.0.0.2", "8080"]),
            ("malformed_bracketed_ipv4", ["10.0.0.2"]),
        ):
            with self.subTest(client_rejected_location=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
                self.assertEqual(self.obs(rec)["classification"], "unavailable")
                self.assertFalse(self.obs(rec)["rfc1918_disclosed"])

        # 2. Raw non-UTF-8 bytes in Location header
        raw_bad_utf8 = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: http://10.0.0.2/\xff\xfeRAW_NONUTF8_SECRET\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        self.server.set_fixture(None, raw_payload=raw_bad_utf8)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_normal_request(conns, reqs, "HEAD")
        self.assert_inventory_and_no_leaks(rec, out + err, ["10.0.0.2", "RAW_NONUTF8_SECRET"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(rec)["classification"], "unavailable")

        # 3. Closed TCP port
        closed_port = reserve_closed_tcp_port()
        rec, out, err, _, _ = self.run_against_target(port=closed_port)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(rec["output"]["data"]["io"]["requests_attempted"], 1)
        self.assertEqual(self.obs(rec)["classification"], "unavailable")

    def test_06_permissive_unknown_conflicting_nonstandard_port_and_facts_confidence(self) -> None:
        cases = [
            ("missing_service", "", None, []),
            ("unknown_service", "unknown", None, []),
            ("conflicting_ssh", "ssh", "openssh", []),
            ("strict_id_flag", "ssh", "openssh", ["--strict-identification"]),
        ]
        for label, svc, prod, extra in cases:
            with self.subTest(label=label):
                self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, product=prod, extra_cli=extra
                )
                self.assertEqual(rec["status"], "completed")
                self.assert_single_normal_request(conns, reqs, "HEAD")
                self.assert_inventory_and_no_leaks(rec, out + err, ["10.24.8.15", "SECRET_TOKEN_10"])
                self.assertTrue(self.obs(rec)["rfc1918_disclosed"])

        # --facts batch exercising confidence field (baseline and confidence builds) + closed port
        closed_port = reserve_closed_tcp_port()
        self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
        facts = [
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "http",
                "product": "nginx",
                "confidence": 0.95,
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "",
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "ssh",
                "product": "openssh",
                "confidence": 0.99,
                "state": "open",
            },
            {
                "host": "127.0.0.1",
                "port": closed_port,
                "protocol": "tcp",
                "service": "http",
                "state": "open",
            },
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            facts_file = pathlib.Path(tmpdir) / "facts.json"
            facts_file.write_text(json.dumps(facts), encoding="utf-8")
            out, err, records = self.run_scribe(
                [
                    "--facts",
                    str(facts_file),
                    "--args",
                    json.dumps({"skip_conflicting_product_at": 0.9}),
                ]
            )
        self.assertEqual(len(records), 4)
        conns, reqs = self.server.snapshot()
        self.assertEqual(conns, 3)
        self.assertEqual(len(reqs), 3)
        for req in reqs:
            self.assertEqual(req["method"], "HEAD")
            self.assertEqual(req["path"], "/")
            self.assertEqual(req["version"], "HTTP/1.1")
        by_key = {(r["target"]["port"], r["target"].get("service", "")): r for r in records}
        for svc in ("http", "", "ssh"):
            r = by_key[(self.server.port, svc)]
            self.assertEqual(r["status"], "completed")
            self.assert_inventory_and_no_leaks(r, out + err, ["10.24.8.15", "POS10_COOKIE_SECRET"])
            self.assertTrue(self.obs(r)["rfc1918_disclosed"])
        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(self.obs(refused)["classification"], "unavailable")

    def test_07_disabled_identity_filtered_guards_and_invalid_args_zero_connects(self) -> None:
        # 1. dispatch_mode = "disabled" -> zero connects
        self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
        rec, out, err, conns, reqs = self.run_against_target(script_args={"dispatch_mode": "disabled"})
        self.assertEqual(rec["status"], "skipped")
        self.assertEqual(conns, 0)
        self.assertEqual(reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, ["10.24.8.15"])

        # 2. dispatch_mode = "identity-filtered" with missing/unknown/mismatched service -> zero connects
        for label, svc in (("missing", ""), ("unknown", "unknown"), ("mismatch", "ssh")):
            with self.subTest(strict_skip=label):
                self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, script_args={"dispatch_mode": "identity-filtered"}
                )
                self.assertEqual(rec["status"], "skipped")
                self.assertEqual(conns, 0)
                self.assertEqual(reqs, [])

        # 3. dispatch_mode = "identity-filtered" with matching HTTP service -> runs 1 HEAD /
        self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
        rec, out, err, conns, reqs = self.run_against_target(
            service="http", script_args={"dispatch_mode": "identity-filtered"}
        )
        self.assertEqual(rec["status"], "completed")
        self.assert_single_normal_request(conns, reqs, "HEAD")
        self.assertEqual(rec["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")
        self.assertTrue(self.obs(rec)["rfc1918_disclosed"])

        # 4. Non-runnable endpoint states, UDP, port 0 -> zero connects
        for label, kwargs in (
            ("closed_state", {"state": "closed"}),
            ("filtered_state", {"state": "filtered"}),
            ("udp_transport", {"protocol": "udp"}),
            ("port_zero", {"port": 0}),
        ):
            with self.subTest(guard_skip=label):
                self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
                rec, out, err, conns, reqs = self.run_against_target(**kwargs)
                self.assertIn(rec["status"], ("skipped", "excluded"))
                self.assertEqual(conns, 0)
                self.assertEqual(reqs, [])

        # 5. Unsupported / disallowed args (custom path, NSE path, headers, Host override, HTTP/1.0, bad methods) -> error with 0 connects
        bad_args_cases = [
            ("post_method", {"method": "POST"}),
            ("options_method", {"method": "OPTIONS"}),
            ("custom_path", {"path": "/images"}),
            ("nse_path", {"http-internal-ip-disclosure.path": "/images"}),
            ("custom_headers", {"headers": {"X-Test": "SECRET_HDR_ARG"}}),
            ("host_override", {"host": "override.invalid"}),
            ("http10_flag", {"http_version": "1.0"}),
            ("cookie_arg", {"cookie": "SECRET_COOKIE_ARG"}),
            ("follow_redirects", {"follow_redirects": True}),
            ("bad_cutoff", {"skip_conflicting_product_at": 0}),
        ]
        for label, bad_args in bad_args_cases:
            with self.subTest(bad_arg=label):
                self.server.set_fixture(self.fixtures["pos_302_rfc1918_10"])
                rec, out, err, conns, reqs = self.run_against_target(script_args=bad_args, expect_rc=1)
                self.assertEqual(rec["status"], "error")
                self.assertEqual(conns, 0)
                self.assertEqual(reqs, [])
                self.assert_inventory_and_no_leaks(
                    rec, out + err, ["SECRET_HDR_ARG", "SECRET_COOKIE_ARG"]
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
