#!/usr/bin/env python3
"""Synthetic loopback fixture test suite for scribe/http-cross-domain-policy.lua.

Exercises the actual ../scribe-cli --dialect sirius binary strictly against
loopback 127.0.0.1 ephemeral (nonstandard) ports with zero external targets.

Covers:
  1. Static check (--check), metadata lint (--list-modules), and exact compose.py
     parity with scribe/authoring/observation_template.lua.
  2. Positive policy fixtures (both docs with wildcards, scoped domains with
     commented-out wildcard ignored, Silverlight scheme wildcards, restrictive
     site-control="none", trailing wildcard past preview limit, valid + redirect
     companion).
  3. Negative absence fixtures (404/404, 410/204).
  4. Ambiguous / rejected fixtures (HTML soft 404 with embedded XML, HTML
     disguised as text/xml, plaintext & S3 XML soft 404, malformed XML,
     incomplete/unclosed XML, oversized >16 KiB truncated XML, DTD internal
     subset, swapped roots / broken schema, redirect + 401 auth challenge,
     unsupported JSON + empty 200, non-UTF-8 binary payload).
  5. Nonstandard-port & dispatch mode fixtures (default permissive with missing
     identity, default permissive with service=unknown, strict opt-in
     identity-filtered matching HTTP on nonstandard port, credential-arg
     isolation, --facts batch).
  6. Skip-zero fixtures (disabled, identity-filtered missing/unknown/mismatch,
     UDP protocol, closed/filtered/closed|filtered states, port 0, --plan mode,
     unsupported args: domain-lookup, path, follow_redirects, invalid dispatch_mode)
     all asserting strictly 0 TCP connections and 0 HTTP requests.
  7. Connection-refused bounded failure (short-circuit after 1 transport dial).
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
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-cross-domain-policy.lua"
SPEC_PATH = TEST_DIR / "http-cross-domain-policy.spec.lua"
FIXTURES_PATH = TEST_DIR / "fixtures.json"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli"))

ALLOWED_PATHS = {"/crossdomain.xml", "/clientaccesspolicy.xml"}

sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


class SyntheticPolicyServer:
    """Minimal raw-socket loopback HTTP/1.1 fixture server with exact wire counting."""

    def __init__(self) -> None:
        self.routes: dict[str, dict | bytes] = {}
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[dict] = []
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

    def configure(self, routes: dict[str, dict | bytes]) -> None:
        with self.lock:
            self.routes = dict(routes)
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
            path = parts[1] if len(parts) > 1 else ""
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append({"method": method, "path": path, "headers": headers})
                route = self.routes.get(path)

            if route is None:
                body = b"Not Found"
                resp = (
                    b"HTTP/1.1 404 Not Found\r\n"
                    b"Content-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                conn.sendall(resp)
                return

            if isinstance(route, bytes):
                conn.sendall(route)
                return

            body_raw = route.get("body", "")
            body_bytes = body_raw if isinstance(body_raw, bytes) else body_raw.encode("utf-8")
            header_lines = [f"HTTP/1.1 {route['status']} {route['reason']}"]
            for name, value in route.get("headers", []):
                header_lines.append(f"{name}: {value}")
            if route["status"] != 204:
                header_lines.append(f"Content-Length: {len(body_bytes)}")
            header_lines.append("Connection: close")
            payload = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1")
            if route["status"] != 204 and method != "HEAD":
                payload += body_bytes
            conn.sendall(payload)


def find_closed_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


MEASUREMENTS: list[tuple[str, int, int, str, str]] = []


class HttpCrossDomainPolicyScribeTest(unittest.TestCase):
    server: SyntheticPolicyServer
    scenarios: dict[str, dict]

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
            cls.scenarios = json.load(fh)["scenarios"]
        cls.server = SyntheticPolicyServer()
        cls.server.start()
        assert cls.server.port not in {80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888}, (
            f"expected nonstandard ephemeral port, got {cls.server.port}"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()

    def setUp(self) -> None:
        self.server.reset_counts()

    def run_scribe(self, extra_args: list[str], expect_rc: int = 0) -> tuple[str, list[dict]]:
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
        return proc.stdout, records

    def assert_wire_hygiene(self, requests: list[dict], expected_count: int) -> None:
        self.assertEqual(len(requests), expected_count, f"expected {expected_count} requests, got {requests}")
        for req in requests:
            self.assertEqual(req["method"], "GET", f"mutating or non-GET method sent: {req}")
            self.assertIn(req["path"], ALLOWED_PATHS, f"out-of-scope path requested: {req['path']}")
            hdrs = req["headers"]
            for forbidden in ("authorization", "proxy-authorization", "cookie", "x-api-key"):
                self.assertNotIn(forbidden, hdrs, f"credential header sent: {forbidden}")

    def assert_collector_invariants(
        self,
        record: dict,
        raw_stdout: str,
        forbidden_substrings: list[str] | None = None,
    ) -> None:
        self.assertEqual(record.get("verdict"), "unknown")
        self.assertNotIn("CVE-", raw_stdout, "collector must never infer or emit a CVE")
        output = record.get("output") or {}
        self.assertEqual(output.get("findings") or [], [], "inventory collector must not emit findings")
        if record.get("status") == "completed":
            data = output["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "http-cross-domain-policy")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 2)
            obs = data["assessment"]["observations"]
            self.assertTrue(obs["inventory_only"])
            self.assertFalse(obs["proves_vulnerability"])
            self.assertFalse(obs["proves_cve"])
            self.assertFalse(obs["external_dns_performed"])
            self.assertFalse(obs["redirects_followed"])
            self.assertFalse(obs["credentials_sent"])
        for secret in forbidden_substrings or []:
            self.assertNotIn(secret, raw_stdout, f"secret leaked into output: {secret}")

    def run_scenario(
        self,
        label: str,
        routes: dict[str, dict | bytes],
        *,
        extra_cli: list[str] | None = None,
        script_args: dict | None = None,
        forbidden: list[str] | None = None,
        expect_rc: int = 0,
        expected_requests: int = 2,
    ) -> tuple[dict, str, int, list[dict]]:
        self.server.configure(routes)
        cli = [
            "--host",
            "127.0.0.1",
            "--port",
            str(self.server.port),
            "--protocol",
            "tcp",
        ]
        if extra_cli:
            cli.extend(extra_cli)
        if script_args is not None:
            cli.extend(["--args", json.dumps(script_args)])
        stdout, records = self.run_scribe(cli, expect_rc=expect_rc)
        self.assertEqual(len(records), 1)
        rec = records[0]
        conns, reqs = self.server.snapshot()
        self.assert_wire_hygiene(reqs, expected_requests)
        if expect_rc == 0:
            self.assert_collector_invariants(rec, stdout, forbidden)
        outcome = (
            rec.get("output", {}).get("data", {}).get("assessment", {}).get("outcome")
            if rec.get("status") == "completed"
            else rec.get("status")
        )
        MEASUREMENTS.append((label, conns, len(reqs), rec.get("status", ""), str(outcome)))
        return rec, stdout, conns, reqs

    def test_01_static_check_list_modules_and_compose_parity(self) -> None:
        _, check_records = self.run_scribe(["--check"])
        self.assertEqual(check_records[0]["status"], "checked")

        _, mod_records = self.run_scribe(["--list-modules"])
        self.assertEqual(len(mod_records), 1)
        self.assertEqual(mod_records[0]["dialect"], "sirius")
        self.assertEqual(mod_records[0]["warnings"], [])
        self.assertEqual(mod_records[0]["match"], {"protocols": ["tcp"]})

        expected = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(actual, expected, "scribe/http-cross-domain-policy.lua drifted from compose.py")

    def test_02_positive_both_wildcard_and_secret_isolation(self) -> None:
        sc = self.scenarios["pos_both_wildcard"]
        rec, _, _, reqs = self.run_scenario(
            "pos_both_wildcard",
            sc["routes"],
            forbidden=sc["forbidden_in_output"],
        )
        self.assertEqual([r["path"] for r in reqs], ["/crossdomain.xml", "/clientaccesspolicy.xml"])
        data = rec["output"]["data"]
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "inventory_only")
        self.assertEqual(data["io"]["requests_attempted"], 2)
        self.assertEqual(data["io"]["requests_succeeded"], 2)

        obs = data["assessment"]["observations"]
        self.assertEqual(obs["classification"], "policy_observed_with_wildcards")
        self.assertTrue(obs["policies_found"])
        self.assertEqual(obs["valid_document_count"], 2)
        self.assertEqual(obs["total_entry_count"], 4)
        self.assertTrue(obs["wildcard_detected"])
        self.assertTrue(obs["subdomain_wildcard_detected"])
        self.assertTrue(obs["wildcard_header_detected"])
        self.assertTrue(obs["wildcard_port_detected"])
        self.assertTrue(obs["site_control_all_detected"])
        self.assertTrue(obs["insecure_transport_allowed"])
        self.assertIn("*", obs["wildcard_entries"])
        self.assertIn("*.example.com", obs["subdomain_wildcards"])
        self.assertIn("https://*.partner.example.org", obs["subdomain_wildcards"])
        self.assertEqual(obs["documents"]["crossdomain"]["site_control"], "all")
        self.assertTrue(obs["documents"]["clientaccesspolicy"]["grants_root_subpaths"])

    def test_03_positive_scoped_domains_and_commented_wildcard_ignored(self) -> None:
        sc = self.scenarios["pos_scoped_and_commented_wildcard"]
        rec, _, _, _ = self.run_scenario("pos_scoped_and_commented_wildcard", sc["routes"])
        data = rec["output"]["data"]
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        obs = data["assessment"]["observations"]
        self.assertEqual(obs["classification"], "policy_observed")
        self.assertTrue(obs["policies_found"])
        self.assertEqual(obs["valid_document_count"], 1)
        self.assertEqual(obs["not_found_document_count"], 1)
        self.assertFalse(obs["wildcard_detected"])
        self.assertTrue(obs["subdomain_wildcard_detected"])
        self.assertEqual(obs["trusted_domains"], ["*.example.com", "api.example.com"])
        self.assertNotIn("wildcard_entries", obs)
        self.assertEqual(obs["documents"]["crossdomain"]["site_control"], "master-only")

    def test_04_positive_clientaccess_scheme_wildcards(self) -> None:
        sc = self.scenarios["pos_clientaccess_scheme_wildcards"]
        rec, _, _, _ = self.run_scenario("pos_clientaccess_scheme_wildcards", sc["routes"])
        obs = rec["output"]["data"]["assessment"]["observations"]
        self.assertTrue(obs["policies_found"])
        self.assertTrue(obs["wildcard_detected"])
        self.assertEqual(obs["wildcard_entries"], ["http://", "https://*"])
        self.assertIn("https://app.example.net:8443", obs["trusted_domains"])
        ca = obs["documents"]["clientaccesspolicy"]
        self.assertEqual(ca["classification"], "valid_policy")
        self.assertEqual(ca["socket_resource_count"], 1)
        self.assertEqual(ca["resource_count"], 1)

    def test_05_positive_restrictive_none_policy(self) -> None:
        sc = self.scenarios["pos_restrictive_none"]
        rec, _, _, _ = self.run_scenario("pos_restrictive_none", sc["routes"])
        data = rec["output"]["data"]
        self.assertEqual(data["assessment"]["outcome"], "observed")
        obs = data["assessment"]["observations"]
        self.assertTrue(obs["policies_found"])
        self.assertEqual(obs["valid_document_count"], 1)
        self.assertEqual(obs["total_entry_count"], 0)
        self.assertFalse(obs["wildcard_detected"])
        self.assertEqual(obs["documents"]["crossdomain"]["site_control"], "none")

    def test_06_positive_trailing_wildcards_past_preview_cap(self) -> None:
        lines = ["<?xml version=\"1.0\"?>", "<cross-domain-policy>"]
        for i in range(1, 19):
            lines.append(f'  <allow-access-from domain="svc{i}.example.com"/>')
        lines.append('  <allow-access-from domain="*.com"/>')
        lines.append('  <allow-access-from domain="*"/>')
        lines.append("</cross-domain-policy>")
        routes = {
            "/crossdomain.xml": {
                "status": 200,
                "reason": "OK",
                "headers": [["Content-Type", "application/xml"]],
                "body": "\n".join(lines),
            },
            "/clientaccesspolicy.xml": {
                "status": 404,
                "reason": "Not Found",
                "headers": [["Content-Type", "text/plain"]],
                "body": "Not Found",
            },
        }
        rec, _, _, _ = self.run_scenario("pos_trailing_wildcards_past_cap", routes)
        obs = rec["output"]["data"]["assessment"]["observations"]
        self.assertTrue(obs["policies_found"])
        self.assertTrue(obs["wildcard_detected"])
        self.assertEqual(obs["wildcard_entries"], ["*"])
        self.assertIn("*.com", obs["subdomain_wildcards"])
        cd = obs["documents"]["crossdomain"]
        self.assertEqual(cd["entry_count"], 20)
        self.assertEqual(len(cd["entries"]), 16)
        self.assertEqual(cd["entries_omitted"], 4)

    def test_07_positive_valid_plus_redirect_companion_never_follows(self) -> None:
        sc = self.scenarios["pos_valid_plus_redirect_companion"]
        rec, _, _, reqs = self.run_scenario("pos_valid_plus_redirect_companion", sc["routes"])
        self.assertEqual([r["path"] for r in reqs], ["/crossdomain.xml", "/clientaccesspolicy.xml"])
        data = rec["output"]["data"]
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "medium")
        obs = data["assessment"]["observations"]
        self.assertEqual(obs["valid_document_count"], 1)
        self.assertEqual(obs["ambiguous_document_count"], 1)
        self.assertEqual(obs["documents"]["clientaccesspolicy"]["classification"], "redirect_not_followed")
        self.assertTrue(obs["documents"]["clientaccesspolicy"]["location_present"])

    def test_08_negative_absences(self) -> None:
        for name in ("neg_both_404", "neg_410_and_204"):
            with self.subTest(scenario=name):
                sc = self.scenarios[name]
                rec, _, _, _ = self.run_scenario(name, sc["routes"])
                data = rec["output"]["data"]
                self.assertEqual(data["assessment"]["outcome"], "not_matched")
                self.assertEqual(data["assessment"]["confidence"], "high")
                self.assertEqual(data["reason"]["code"], "no_policy_documents")
                obs = data["assessment"]["observations"]
                self.assertFalse(obs["policies_found"])
                self.assertEqual(obs["not_found_document_count"], 2)
                self.assertFalse(obs["wildcard_detected"])

    def test_09_ambiguous_soft_404_and_html_rejected(self) -> None:
        sc = self.scenarios["ambig_soft_404_html_with_embedded_policy"]
        rec, _, _, _ = self.run_scenario("ambig_soft_404_html_embedded", sc["routes"])
        data = rec["output"]["data"]
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["reason"]["code"], "html_response")
        obs = data["assessment"]["observations"]
        self.assertFalse(obs["policies_found"])
        self.assertFalse(obs["wildcard_detected"])
        self.assertTrue(obs["documents"]["crossdomain"]["html_detected"])
        self.assertTrue(obs["documents"]["crossdomain"]["soft_404_suspected"])

        sc2 = self.scenarios["ambig_html_disguised_as_xml"]
        rec2, _, _, _ = self.run_scenario("ambig_html_as_text_xml", sc2["routes"])
        self.assertEqual(rec2["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(
            rec2["output"]["data"]["assessment"]["observations"]["documents"]["crossdomain"]["classification"],
            "html_response",
        )

        sc3 = self.scenarios["ambig_soft_404_plaintext_and_xml_error"]
        rec3, _, _, _ = self.run_scenario("ambig_soft_404_plain_and_xml_err", sc3["routes"])
        obs3 = rec3["output"]["data"]["assessment"]["observations"]
        self.assertEqual(rec3["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertFalse(obs3["policies_found"])
        self.assertEqual(obs3["documents"]["crossdomain"]["classification"], "soft_404")
        self.assertEqual(obs3["documents"]["clientaccesspolicy"]["classification"], "unexpected_xml_root")
        self.assertTrue(obs3["documents"]["clientaccesspolicy"]["soft_404_suspected"])

    def test_10_ambiguous_malformed_incomplete_and_truncated_xml_rejected(self) -> None:
        sc_mal = self.scenarios["ambig_malformed_xml"]
        rec_mal, _, _, _ = self.run_scenario("ambig_malformed_xml", sc_mal["routes"])
        obs_mal = rec_mal["output"]["data"]["assessment"]["observations"]
        self.assertEqual(rec_mal["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertFalse(obs_mal["policies_found"])
        self.assertFalse(obs_mal["wildcard_detected"])
        self.assertEqual(obs_mal["documents"]["crossdomain"]["classification"], "malformed_xml")
        self.assertEqual(obs_mal["documents"]["clientaccesspolicy"]["classification"], "malformed_xml")

        sc_inc = self.scenarios["ambig_incomplete_xml"]
        rec_inc, _, _, _ = self.run_scenario("ambig_incomplete_xml", sc_inc["routes"])
        obs_inc = rec_inc["output"]["data"]["assessment"]["observations"]
        self.assertEqual(rec_inc["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertFalse(obs_inc["policies_found"])
        self.assertFalse(obs_inc["wildcard_detected"])
        self.assertEqual(obs_inc["documents"]["crossdomain"]["classification"], "incomplete_xml")
        self.assertEqual(obs_inc["documents"]["clientaccesspolicy"]["classification"], "incomplete_xml")

        # Oversized >16 KiB XML truncated by ObservationCore max_read_bytes
        big_body = (
            "<?xml version=\"1.0\"?>\n<cross-domain-policy>\n"
            + '  <allow-access-from domain="*"/>\n'
            + ("  <!-- " + ("A" * 200) + " -->\n") * 95
            + "</cross-domain-policy>\n"
        )
        self.assertGreater(len(big_body.encode("utf-8")), 16384)
        routes_trunc = {
            "/crossdomain.xml": {
                "status": 200,
                "reason": "OK",
                "headers": [["Content-Type", "application/xml"]],
                "body": big_body,
            },
            "/clientaccesspolicy.xml": {
                "status": 404,
                "reason": "Not Found",
                "headers": [["Content-Type", "text/plain"]],
                "body": "Not Found",
            },
        }
        rec_t, _, _, _ = self.run_scenario("ambig_oversized_truncated_xml", routes_trunc)
        obs_t = rec_t["output"]["data"]["assessment"]["observations"]
        self.assertEqual(rec_t["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertFalse(obs_t["policies_found"])
        self.assertFalse(obs_t["wildcard_detected"])
        self.assertTrue(obs_t["documents"]["crossdomain"]["body_truncated"])
        self.assertEqual(obs_t["documents"]["crossdomain"]["classification"], "incomplete_xml")

    def test_11_ambiguous_dtd_schema_redirect_auth_json_binary(self) -> None:
        sc_dtd = self.scenarios["ambig_dtd_internal_subset"]
        rec_dtd, _, _, _ = self.run_scenario("ambig_dtd_internal_subset", sc_dtd["routes"])
        obs_dtd = rec_dtd["output"]["data"]["assessment"]["observations"]
        self.assertFalse(obs_dtd["policies_found"])
        self.assertEqual(obs_dtd["documents"]["crossdomain"]["classification"], "malformed_xml")

        sc_sw = self.scenarios["ambig_swapped_roots_and_wrong_schema"]
        rec_sw, _, _, _ = self.run_scenario("ambig_swapped_roots_and_schema", sc_sw["routes"])
        obs_sw = rec_sw["output"]["data"]["assessment"]["observations"]
        self.assertFalse(obs_sw["policies_found"])
        self.assertFalse(obs_sw["wildcard_detected"])
        self.assertEqual(obs_sw["documents"]["crossdomain"]["classification"], "unexpected_xml_root")
        self.assertEqual(obs_sw["documents"]["clientaccesspolicy"]["classification"], "unexpected_policy_element")

        sc_ra = self.scenarios["ambig_redirect_and_auth"]
        rec_ra, _, _, reqs_ra = self.run_scenario(
            "ambig_redirect_and_auth",
            sc_ra["routes"],
            forbidden=sc_ra["forbidden_in_output"],
        )
        self.assertEqual([r["path"] for r in reqs_ra], ["/crossdomain.xml", "/clientaccesspolicy.xml"])
        obs_ra = rec_ra["output"]["data"]["assessment"]["observations"]
        self.assertEqual(obs_ra["documents"]["crossdomain"]["classification"], "redirect_not_followed")
        self.assertEqual(obs_ra["documents"]["clientaccesspolicy"]["classification"], "auth_challenge")

        sc_je = self.scenarios["ambig_json_and_empty_200"]
        rec_je, _, _, _ = self.run_scenario("ambig_json_and_empty_200", sc_je["routes"])
        obs_je = rec_je["output"]["data"]["assessment"]["observations"]
        self.assertEqual(obs_je["documents"]["crossdomain"]["classification"], "unsupported_content_type")
        self.assertEqual(obs_je["documents"]["clientaccesspolicy"]["classification"], "empty_policy_body")

        # Non-UTF-8 binary payload on /crossdomain.xml; /clientaccesspolicy.xml still inspected
        raw_bin_resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/xml\r\n"
            b"Content-Length: 24\r\n"
            b"Connection: close\r\n\r\n"
            b"\xff\xfe<cross-domain-policy/>"
        )
        routes_bin = {
            "/crossdomain.xml": raw_bin_resp,
            "/clientaccesspolicy.xml": {
                "status": 404,
                "reason": "Not Found",
                "headers": [["Content-Type", "text/plain"]],
                "body": "Not Found",
            },
        }
        rec_bin, _, _, _ = self.run_scenario("ambig_non_utf8_binary_body", routes_bin)
        obs_bin = rec_bin["output"]["data"]["assessment"]["observations"]
        self.assertEqual(rec_bin["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertFalse(obs_bin["policies_found"])
        self.assertEqual(obs_bin["documents"]["crossdomain"]["classification"], "binary_body")
        self.assertEqual(obs_bin["documents"]["clientaccesspolicy"]["classification"], "not_found")

    def test_12_nonstandard_port_dispatch_modes_and_cred_isolation(self) -> None:
        sc = self.scenarios["pos_scoped_and_commented_wildcard"]

        # Default permissive, missing service, nonstandard ephemeral port
        rec1, _, _, _ = self.run_scenario("nonstd_port_permissive_no_service", sc["routes"])
        self.assertEqual(rec1["output"]["data"]["module"]["dispatch_mode"], "permissive")
        self.assertEqual(rec1["output"]["data"]["assessment"]["outcome"], "observed")

        # Default permissive, explicit service=unknown, nonstandard port
        rec2, _, _, _ = self.run_scenario(
            "nonstd_port_permissive_unknown_svc",
            sc["routes"],
            extra_cli=["--service", "unknown"],
        )
        self.assertEqual(rec2["output"]["data"]["assessment"]["outcome"], "observed")

        # Opt-in strict identity-filtered matching HTTP on nonstandard port
        rec3, _, _, _ = self.run_scenario(
            "nonstd_port_strict_http_match",
            sc["routes"],
            extra_cli=["--service", "HTTP"],
            script_args={"dispatch_mode": "identity-filtered"},
        )
        self.assertEqual(rec3["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")
        self.assertEqual(rec3["output"]["data"]["assessment"]["outcome"], "observed")

        # Credential args ignored and domain-lookup=false accepted cleanly
        cred_args = {
            "http-cross-domain-policy.domain-lookup": False,
            "username": "SECRET_USER_NEVER_SEND",
            "password": "SECRET_PASS_NEVER_SEND",
            "authorization": "Basic U0VDUkVUX0FVVEg=",
            "cookie": "sid=SECRET_COOKIE_NEVER_SEND",
            "token": "SECRET_TOKEN_NEVER_SEND",
        }
        rec4, _, _, _ = self.run_scenario(
            "nonstd_port_cred_args_isolated",
            sc["routes"],
            script_args=cred_args,
            forbidden=[
                "SECRET_USER_NEVER_SEND",
                "SECRET_PASS_NEVER_SEND",
                "U0VDUkVUX0FVVEg=",
                "SECRET_COOKIE_NEVER_SEND",
                "SECRET_TOKEN_NEVER_SEND",
            ],
        )
        self.assertEqual(rec4["output"]["data"]["assessment"]["outcome"], "observed")

    def test_13_skip_zero_guards_and_rejected_args(self) -> None:
        sc = self.scenarios["pos_both_wildcard"]

        skip_cases = [
            ("skip_disabled", [], {"dispatch_mode": "disabled"}, "code=dispatch_disabled"),
            ("skip_strict_missing_id", [], {"dispatch_mode": "identity-filtered"}, "code=identity_missing"),
            ("skip_strict_unknown_svc", ["--service", "unknown"], {"dispatch_mode": "identity-filtered"}, "code=identity_missing"),
            ("skip_strict_ssh_mismatch", ["--service", "ssh"], {"dispatch_mode": "identity-filtered"}, "code=identity_mismatch"),
            ("skip_state_closed", ["--state", "closed"], None, "code=endpoint_closed"),
            ("skip_state_filtered", ["--state", "filtered"], None, "code=endpoint_filtered"),
            ("skip_state_closed_filtered", ["--state", "closed|filtered"], None, "code=endpoint_closed_or_filtered"),
        ]
        for label, extra_cli, sargs, expected_log in skip_cases:
            with self.subTest(case=label):
                rec, _, conns, reqs = self.run_scenario(
                    label,
                    sc["routes"],
                    extra_cli=extra_cli,
                    script_args=sargs,
                    expected_requests=0,
                )
                self.assertEqual(conns, 0, f"{label} must open 0 connections")
                self.assertEqual(len(reqs), 0, f"{label} must send 0 HTTP requests")
                self.assertEqual(rec["status"], "skipped")
                self.assertIn(expected_log, (rec.get("output") or {}).get("logs", ""))

        # Hard UDP protocol guard (0 requests)
        self.server.configure(sc["routes"])
        _, recs_udp = self.run_scribe(
            ["--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "udp"]
        )
        conns_udp, reqs_udp = self.server.snapshot()
        self.assertEqual(conns_udp, 0)
        self.assertEqual(len(reqs_udp), 0)
        self.assertEqual(recs_udp[0]["status"], "skipped")
        MEASUREMENTS.append(("skip_protocol_udp", conns_udp, len(reqs_udp), recs_udp[0]["status"], "skipped"))

        # Hard port=0 guard (0 requests)
        self.server.configure(sc["routes"])
        _, recs_p0 = self.run_scribe(
            ["--host", "127.0.0.1", "--port", "0", "--protocol", "tcp"]
        )
        conns_p0, reqs_p0 = self.server.snapshot()
        self.assertEqual(conns_p0, 0)
        self.assertEqual(len(reqs_p0), 0)
        self.assertEqual(recs_p0[0]["status"], "skipped")
        self.assertIn("code=invalid_port", (recs_p0[0].get("output") or {}).get("logs", ""))
        MEASUREMENTS.append(("skip_port_zero", conns_p0, len(reqs_p0), recs_p0[0]["status"], "skipped"))

        # --plan mode (0 requests)
        self.server.configure(sc["routes"])
        _, recs_plan = self.run_scribe(
            ["--plan", "--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "tcp"]
        )
        conns_plan, reqs_plan = self.server.snapshot()
        self.assertEqual(conns_plan, 0)
        self.assertEqual(len(reqs_plan), 0)
        self.assertEqual(len(recs_plan), 1)
        MEASUREMENTS.append(("skip_plan_mode", conns_plan, len(reqs_plan), "planned", "plan_only"))

        # Rejected / unsupported arguments fail before any I/O (0 requests)
        bad_arg_cases = [
            ("err_nse_domain_lookup", {"http-cross-domain-policy.domain-lookup": True}, "domain-lookup is unsupported"),
            ("err_domain_lookup", {"domain-lookup": "true"}, "domain-lookup is unsupported"),
            ("err_custom_path", {"path": "/custom.xml"}, "custom path/url arguments are unsupported"),
            ("err_follow_redirects", {"follow_redirects": True}, "follow_redirects is unsupported"),
            ("err_bad_dispatch_mode", {"dispatch_mode": "aggressive"}, "unsupported dispatch_mode"),
        ]
        for label, bad_args, expected_err in bad_arg_cases:
            with self.subTest(case=label):
                rec, _, conns, reqs = self.run_scenario(
                    label,
                    sc["routes"],
                    script_args=bad_args,
                    expect_rc=1,
                    expected_requests=0,
                )
                self.assertEqual(conns, 0)
                self.assertEqual(len(reqs), 0)
                self.assertEqual(rec["status"], "error")
                self.assertIn(expected_err, rec.get("error", ""))

    def test_14_facts_batch_and_connection_refused_unavailable(self) -> None:
        sc = self.scenarios["pos_scoped_and_commented_wildcard"]
        self.server.configure(sc["routes"])
        facts = [
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "state": "open"},
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "tcp", "state": "closed"},
            {"host": "127.0.0.1", "port": self.server.port, "protocol": "udp", "state": "open"},
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(facts, fh)
            facts_path = pathlib.Path(fh.name)
        try:
            stdout, records = self.run_scribe(["--facts", str(facts_path)])
        finally:
            facts_path.unlink(missing_ok=True)
        conns, reqs = self.server.snapshot()
        self.assertEqual(len(records), 3)
        self.assert_wire_hygiene(reqs, 2)
        statuses = [r["status"] for r in records]
        self.assertEqual(statuses.count("completed"), 1)
        self.assertEqual(statuses.count("skipped"), 2)
        self.assertNotIn("CVE-", stdout)
        MEASUREMENTS.append(("facts_batch_3_targets", conns, len(reqs), "1_completed_2_skipped", "mixed"))

        # Refused port short-circuits after 1 dial attempt
        closed_port = find_closed_loopback_port()
        stdout_ref, recs_ref = self.run_scribe(
            ["--host", "127.0.0.1", "--port", str(closed_port), "--protocol", "tcp"]
        )
        self.assertEqual(len(recs_ref), 1)
        rec_ref = recs_ref[0]
        self.assert_collector_invariants(rec_ref, stdout_ref)
        data_ref = rec_ref["output"]["data"]
        self.assertEqual(data_ref["assessment"]["outcome"], "unavailable")
        self.assertEqual(data_ref["reason"]["code"], "request_failed")
        self.assertEqual(data_ref["io"]["requests_attempted"], 1)
        self.assertEqual(data_ref["io"]["requests_failed"], 1)
        self.assertEqual(
            data_ref["assessment"]["observations"]["documents"]["clientaccesspolicy"]["classification"],
            "skipped_after_transport_error",
        )
        MEASUREMENTS.append(("unavailable_refused_port", 0, 1, "completed", "unavailable"))


    def test_15_edge_cases_bom_entity_wildcard_stress_and_error_statuses(self) -> None:
        # 1. UTF-8 BOM + numeric character reference wildcard (&#42; == '*')
        bom_routes = {
            "/crossdomain.xml": {
                "status": 200,
                "reason": "OK",
                "headers": [["Content-Type", "application/xml"]],
                "body": b"\xef\xbb\xbf<?xml version=\"1.0\"?><cross-domain-policy><allow-access-from domain=\"&#42;\"/></cross-domain-policy>",
            },
            "/clientaccesspolicy.xml": {
                "status": 404,
                "reason": "Not Found",
                "headers": [["Content-Type", "text/plain"]],
                "body": "Not Found",
            },
        }
        rec_bom, _, _, _ = self.run_scenario("pos_bom_and_entity_wildcard", bom_routes)
        obs_bom = rec_bom["output"]["data"]["assessment"]["observations"]
        self.assertTrue(obs_bom["policies_found"])
        self.assertTrue(obs_bom["wildcard_detected"])
        self.assertEqual(obs_bom["wildcard_entries"], ["*"])

        # 2. Bounded output stress test: 25 entries in BOTH documents (stays under ObservationCore 512 nodes / 16 KiB)
        cd_lines = ["<?xml version=\"1.0\"?>", "<cross-domain-policy>"]
        ca_lines = [
            "<?xml version=\"1.0\"?>",
            "<access-policy><cross-domain-access><policy><allow-from http-request-headers=\"SOAPAction\" http-methods=\"GET,POST\">",
        ]
        for i in range(1, 26):
            cd_lines.append(
                f'  <allow-access-from domain="long-service-name-{i:02d}.subdomain.example.com" to-ports="443,8443" secure="true"/>'
            )
            ca_lines.append(
                f'  <domain uri="https://silverlight-service-{i:02d}.partner.example.org:8443"/>'
            )
        cd_lines.append("</cross-domain-policy>")
        ca_lines.append("</allow-from><grant-to><resource path=\"/\" include-subpaths=\"true\"/></grant-to></policy></cross-domain-access></access-policy>")
        stress_routes = {
            "/crossdomain.xml": {
                "status": 200,
                "reason": "OK",
                "headers": [["Content-Type", "application/xml"]],
                "body": "\n".join(cd_lines),
            },
            "/clientaccesspolicy.xml": {
                "status": 200,
                "reason": "OK",
                "headers": [["Content-Type", "application/xml"]],
                "body": "\n".join(ca_lines),
            },
        }
        rec_st, _, _, _ = self.run_scenario("pos_dual_doc_bounded_stress", stress_routes)
        obs_st = rec_st["output"]["data"]["assessment"]["observations"]
        self.assertTrue(obs_st["policies_found"])
        self.assertEqual(obs_st["total_entry_count"], 50)
        self.assertEqual(len(obs_st["trusted_domains"]), 24)
        self.assertEqual(obs_st["trusted_domains_omitted"], 26)
        self.assertEqual(obs_st["documents"]["crossdomain"]["entries_omitted"], 9)
        self.assertEqual(obs_st["documents"]["clientaccesspolicy"]["entries_omitted"], 9)

        # 3. Trailing garbage, duplicate attribute, and credential-bearing domain URI rejected without leaks
        bad_xml_routes = {
            "/crossdomain.xml": {
                "status": 200,
                "reason": "OK",
                "headers": [["Content-Type", "application/xml"]],
                "body": "<cross-domain-policy><allow-access-from domain=\"a.example.com\" domain=\"*\"/></cross-domain-policy>",
            },
            "/clientaccesspolicy.xml": {
                "status": 200,
                "reason": "OK",
                "headers": [["Content-Type", "application/xml"]],
                "body": "<access-policy><cross-domain-access><policy><allow-from><domain uri=\"https://user:SECRET_URI_PASS@evil.example/p?t=1\"/></allow-from></policy></cross-domain-access></access-policy>",
            },
        }
        rec_bad, _, _, _ = self.run_scenario(
            "ambig_dup_attr_and_cred_uri",
            bad_xml_routes,
            forbidden=["SECRET_URI_PASS"],
        )
        obs_bad = rec_bad["output"]["data"]["assessment"]["observations"]
        self.assertFalse(obs_bad["policies_found"])
        self.assertEqual(obs_bad["documents"]["crossdomain"]["classification"], "malformed_xml")
        self.assertEqual(obs_bad["documents"]["clientaccesspolicy"]["classification"], "malformed_policy_entry")

        # 4. Trailing content after root and 403/500 ambiguous HTTP statuses
        err_status_routes = {
            "/crossdomain.xml": {
                "status": 500,
                "reason": "Internal Server Error",
                "headers": [["Content-Type", "text/plain"]],
                "body": "Internal Server Error",
            },
            "/clientaccesspolicy.xml": {
                "status": 403,
                "reason": "Forbidden",
                "headers": [["Content-Type", "text/plain"]],
                "body": "Forbidden",
            },
        }
        rec_es, _, _, _ = self.run_scenario("ambig_500_and_403", err_status_routes)
        obs_es = rec_es["output"]["data"]["assessment"]["observations"]
        self.assertEqual(rec_es["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(obs_es["documents"]["crossdomain"]["classification"], "ambiguous_status")
        self.assertEqual(obs_es["documents"]["clientaccesspolicy"]["classification"], "access_denied")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HttpCrossDomainPolicyScribeTest)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print("\nMeasured wire traffic summary:")
    print(f"{'Scenario':36s} {'Conns':>5s} {'Reqs':>5s} {'Status':22s} {'Outcome'}")
    print("-" * 86)
    for label, conns, reqs, status, outcome in MEASUREMENTS:
        print(f"{label:36s} {conns:5d} {reqs:5d} {status:22s} {outcome}")
    sys.exit(0 if result.wasSuccessful() else 1)
