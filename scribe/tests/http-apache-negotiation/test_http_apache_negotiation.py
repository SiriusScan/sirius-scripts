#!/usr/bin/env python3
"""Loopback-only synthetic fixture test suite for scribe/http-apache-negotiation.lua.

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
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-apache-negotiation.lua"
SPEC_PATH = TEST_DIR / "http-apache-negotiation.spec.lua"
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
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append({"method": method, "path": raw_target, "headers": headers})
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


class HttpApacheNegotiationScribeTest(unittest.TestCase):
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
        self.server.set_fixture(self.fixtures["positive_corroborated_all"])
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
            "127.0.0.1",
            "--port",
            str(self.server.port if port is None else port),
            "--protocol",
            protocol,
        ]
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

    def assert_single_head_root(self, conns: int, reqs: list[dict]) -> None:
        self.assertEqual(conns, 1, f"expected 1 TCP connection, got {conns}")
        self.assertEqual(len(reqs), 1, f"expected strictly 1 HTTP request, got {len(reqs)}")
        req = reqs[0]
        self.assertEqual(req["method"], "HEAD")
        self.assertEqual(req["path"], "/", f"request path must stay fixed at '/', got {req['path']!r}")
        for forbidden in (
            "authorization",
            "proxy-authorization",
            "cookie",
            "negotiate",
            "accept",
            "accept-language",
            "accept-charset",
            "accept-encoding",
            "origin",
            "x-api-key",
            "x-auth-token",
            "x-test",
        ):
            self.assertNotIn(forbidden, req["headers"], f"forbidden outbound header sent: {forbidden}")

    def assert_inventory_and_no_leaks(
        self, record: dict, combined_output: str, forbidden: list[str]
    ) -> None:
        self.assertEqual(record.get("verdict"), "unknown")
        output = record.get("output") or {}
        self.assertEqual(output.get("findings") or [], [])
        if record.get("status") == "completed":
            data = output["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "http-apache-negotiation")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertLessEqual(data["io"]["requests_attempted"], 1)
            # Never identify a vendor/module without evidence.
            observed_id = data["identity"]["observed"]
            self.assertNotIn("product", observed_id)
            self.assertNotIn("version", observed_id)
            obs = data["assessment"]["observations"]
            self.assertEqual(obs["method"], "HEAD")
            self.assertEqual(obs["request_path"], "/")
            self.assertFalse(obs["credentials_sent"])
            self.assertFalse(obs["negotiation_headers_sent"])
            self.assertFalse(obs["redirect_followed"])
            for key in (
                "headers",
                "raw_headers",
                "response_headers",
                "content_location",
                "alternates",
                "cookie",
                "cookies",
                "authorization",
                "body",
            ):
                self.assertNotIn(key, obs)
            # Never claim Apache or mod_negotiation in summary/reason/basis.
            narrative = " ".join(
                [
                    data["assessment"].get("summary", ""),
                    data["reason"].get("detail", ""),
                    observed_id.get("basis", ""),
                ]
            ).lower()
            self.assertNotIn("apache", narrative)
            self.assertNotIn("mod_negotiation", narrative)
        for secret in forbidden:
            self.assertNotIn(secret, combined_output, f"sensitive/raw value leaked: {secret!r}")

    def obs(self, record: dict) -> dict:
        return record["output"]["data"]["assessment"]["observations"]

    def test_01_reproducible_compose_check_and_list_modules(self) -> None:
        composed = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(composed, actual, "scribe/http-apache-negotiation.lua drifted from compose.py output")

        stdout_c, _, recs_c = self.run_scribe(["--check"])
        self.assertEqual(len(recs_c), 1, stdout_c)
        self.assertEqual(recs_c[0].get("status"), "checked")

        stdout_l, _, recs_l = self.run_scribe(["--list-modules"])
        self.assertEqual(len(recs_l), 1, stdout_l)
        self.assertEqual(recs_l[0].get("dialect"), "sirius")
        self.assertEqual(recs_l[0].get("match"), {"protocols": ["tcp"]})
        self.assertEqual(recs_l[0].get("warnings"), [])

    def test_02_positive_corroborated_case_insensitive_tcn_and_repeated_lines(self) -> None:
        # 1. Corroborated Vary: Negotiate + TCN: Choice, Keep + Content-Location (no leaks/vendor claim)
        self.server.set_fixture(self.fixtures["positive_corroborated_all"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "/secret/index.html.en",
                "index.html.en",
                "/secret/next",
                "User-Agent",
                "POS_APACHE_BANNER_SECRET",
                "POS_COOKIE_SECRET",
                "POS_AUTH_SECRET",
                "POS_DEBUG_SECRET_01",
                "POS_BODY_SECRET_SHOULD_NEVER_APPEAR",
            ],
        )
        data = rec["output"]["data"]
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "transparent_negotiation_declared")
        o = self.obs(rec)
        self.assertEqual(o["negotiation_state"], "declared")
        self.assertTrue(o["transparent_negotiation_declared"])
        self.assertTrue(o["vary_present"])
        self.assertTrue(o["vary_negotiate_present"])
        self.assertEqual(o["vary_tokens"], ["accept-encoding", "accept-language", "negotiate"])
        self.assertEqual(o["vary_proactive_tokens"], ["accept-encoding", "accept-language"])
        self.assertEqual(o["counts"]["vary_other_tokens"], 1)
        self.assertTrue(o["tcn_present"])
        self.assertEqual(o["tcn_response_type"], "choice")
        self.assertEqual(o["tcn_directives"], ["keep"])
        self.assertTrue(o["content_location_present"])
        self.assertFalse(o["content_location_truncated"])

        # Vary names a cache key. The response type is unknown without TCN.
        self.server.set_fixture(self.fixtures["positive_vary_negotiate_only"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["VARY_ONLY_SERVER_SECRET"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "vary_negotiate_only")
        o = self.obs(rec)
        self.assertFalse(o["transparent_negotiation_declared"])
        self.assertEqual(o["vary_tokens"], ["negotiate"])
        self.assertFalse(o["tcn_present"])
        self.assertFalse(o["content_location_present"])

        # 3. 300 Multiple Choices with TCN: LIST + Vary: negotiate, accept
        self.server.set_fixture(self.fixtures["positive_tcn_list_300"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["/hidden/doc.fr", "SECRET_300_COOKIE", "SECRET_300_BODY_LIST"]
        )
        o = self.obs(rec)
        self.assertEqual(o["http_status"], 300)
        self.assertTrue(o["transparent_negotiation_declared"])
        self.assertEqual(o["tcn_response_type"], "list")
        self.assertEqual(o["vary_tokens"], ["accept", "negotiate"])
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")

        # 4. 406 Not Acceptable with TCN: list + Vary: negotiate, accept-language
        self.server.set_fixture(self.fixtures["positive_406_tcn_list"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertEqual(o["http_status"], 406)
        self.assertTrue(o["transparent_negotiation_declared"])
        self.assertEqual(o["tcn_response_type"], "list")
        self.assertEqual(o["vary_tokens"], ["accept-language", "negotiate"])

        # 5. TCN: AdHoc, Re-Choose + Content-Location (no Vary)
        self.server.set_fixture(self.fixtures["positive_tcn_adhoc_rechoose"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["ADHOC_SECRET_DOC"])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        self.assertEqual(o["tcn_response_type"], "adhoc")
        self.assertEqual(o["tcn_directives"], ["re-choose"])
        self.assertTrue(o["content_location_present"])
        self.assertFalse(o["vary_present"])

        # 5. TCN with valid RFC 2295 extensions (suppressed, lowers confidence to medium)
        self.server.set_fixture(self.fixtures["positive_tcn_with_extension"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["SECRET_TCN_QUOTED_VAL", "with_comma", "custom-flag", "x-ext"]
        )
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        self.assertEqual(o["tcn_response_type"], "choice")
        self.assertEqual(o["counts"]["tcn_extension_tokens"], 2)
        self.assertIn("tcn_extension_tokens_suppressed", o["diagnostics"])

        # 6. Repeated Vary and TCN lines with duplicate tokens and empty list element
        self.server.set_fixture(self.fixtures["positive_repeated_lines_and_dupes"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["DUP_COOKIE_SECRET"])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        self.assertEqual(o["vary_tokens"], ["accept", "accept-language", "negotiate"])
        self.assertEqual(o["tcn_response_type"], "choice")
        self.assertEqual(o["tcn_directives"], ["keep"])
        self.assertEqual(o["counts"]["vary_lines"], 2)
        self.assertEqual(o["counts"]["vary_duplicate_tokens"], 1)
        self.assertEqual(o["counts"]["vary_empty_items"], 1)
        self.assertEqual(o["counts"]["tcn_lines"], 2)
        self.assertEqual(o["counts"]["tcn_duplicate_tokens"], 1)
        self.assertIn("vary_repeated_lines", o["diagnostics"])
        self.assertIn("tcn_repeated_lines", o["diagnostics"])

    def test_03_negative_lookalikes_never_claim_negotiation(self) -> None:
        # 1. Substring "negotiate" lookalikes in Vary (NSE false-positive class)
        self.server.set_fixture(self.fixtures["lookalike_vary_substrings"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "X-Negotiate",
                "negotiate-mode",
                "pre-negotiate",
                "negotiated",
                "X-Tenant-SECRET_999",
                "LOOKALIKE_APACHE_SECRET",
            ],
        )
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "no_negotiation_tokens_observed")
        self.assertFalse(o["transparent_negotiation_declared"])
        self.assertFalse(o["vary_negotiate_present"])
        self.assertEqual(o["counts"]["vary_other_tokens"], 8)
        self.assertNotIn("vary_tokens", o)

        # 2. Ordinary Vary: Accept-Encoding (compression only)
        self.server.set_fixture(self.fixtures["lookalike_vary_accept_encoding"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["GZIP_SERVER_SECRET"])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "proactive_vary_only_inconclusive")
        self.assertEqual(o["negotiation_state"], "proactive_vary_only")
        self.assertFalse(o["transparent_negotiation_declared"])
        self.assertEqual(o["vary_proactive_tokens"], ["accept-encoding"])

        # 3. Proactive Vary + Content-Location (no negotiate/TCN)
        self.server.set_fixture(self.fixtures["lookalike_proactive_vary_and_content_location"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["PRIVATE_DOC_NAME"])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(o["negotiation_state"], "proactive_vary_only")
        self.assertFalse(o["transparent_negotiation_declared"])
        self.assertTrue(o["content_location_present"])
        self.assertEqual(o["vary_proactive_tokens"], ["accept", "accept-charset", "accept-language"])

        # 4. Content-Location alone (NSE false-positive class)
        self.server.set_fixture(self.fixtures["lookalike_content_location_only"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["/index.html.SECRET_VARIANT", "SECRET_VARIANT", "CL_ONLY_SECRET"]
        )
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "content_location_only_inconclusive")
        self.assertFalse(o["transparent_negotiation_declared"])
        self.assertTrue(o["content_location_present"])

        # 5. Vary: * wildcard only
        self.server.set_fixture(self.fixtures["lookalike_vary_wildcard"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["WILDCARD_COOKIE_SECRET"])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertTrue(o["vary_wildcard"])
        self.assertFalse(o["transparent_negotiation_declared"])

        # 6. Nonstandard TCN lookalike tokens only
        self.server.set_fixture(self.fixtures["lookalike_tcn_nonstandard_only"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["choice-v2", "list_all", "adhoc2", "TCN_LOOKALIKE_SECRET"]
        )
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "tcn_no_standard_response_type")
        self.assertFalse(o["transparent_negotiation_declared"])
        self.assertEqual(o["counts"]["tcn_extension_tokens"], 5)
        self.assertNotIn("tcn_response_type", o)

        # 7. Non-inspected lookalike headers (X-TCN, X-Vary, Alternates, Apache Server)
        self.server.set_fixture(self.fixtures["lookalike_non_inspected_headers"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["/secret/alt.html", "NON_INSPECTED_SECRET", "X-TCN", "X-Vary"]
        )
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "negotiation_headers_absent")
        self.assertFalse(o["transparent_negotiation_declared"])

        # 8. 300 Multiple Choices without negotiation headers (status alone is insufficient)
        self.server.set_fixture(self.fixtures["lookalike_300_no_negotiation_headers"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["STATUS_300_SECRET", "STATUS_300_BODY_SECRET"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "negotiation_headers_absent")
        self.assertFalse(self.obs(rec)["transparent_negotiation_declared"])

    def test_04_missing_partial_malformed_and_truncated_headers(self) -> None:
        # 1. Missing all negotiation headers
        self.server.set_fixture(self.fixtures["missing_all_headers"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["MISSING_SERVER_SECRET", "MISSING_COOKIE_SECRET", "MISSING_BODY_SECRET"]
        )
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "negotiation_headers_absent")
        self.assertEqual(self.obs(rec)["negotiation_state"], "unknown")

        # 2. Partial TCN: directive only (missing response type)
        for name in ("partial_tcn_directive_only", "partial_vary_negotiate_with_tcn_directive_only"):
            with self.subTest(partial=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_head_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, ["PARTIAL_TCN_SECRET"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(rec["output"]["data"]["reason"]["code"], "tcn_missing_response_type")
                self.assertFalse(self.obs(rec)["transparent_negotiation_declared"])

        # 3. Partial empty headers & nonstandard TCN alongside Vary: negotiate
        self.server.set_fixture(self.fixtures["partial_empty_headers"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "negotiation_headers_incomplete")
        self.assertEqual(self.obs(rec)["negotiation_state"], "incomplete")

        self.server.set_fixture(self.fixtures["partial_vary_negotiate_with_nonstandard_tcn"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["custom-only-token", "SECRET_NS_VAL"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "tcn_no_standard_response_type")
        self.assertFalse(self.obs(rec)["transparent_negotiation_declared"])

        # 4. Malformed Vary / TCN / Content-Location fixtures
        malformed_cases = [
            ("malformed_vary_tokens", ["SECRET_VARY_JWT", "negotiate;q=1"]),
            ("malformed_tcn_conflicting_types", []),
            ("malformed_tcn_conflicting_directives", []),
            ("malformed_tcn_syntax", ["SECRET_TCN_JWT", "UNCLOSED_SECRET_QUOTE"]),
            ("malformed_content_location_spaces", ["SECRET_CL_SPACE", "bad path"]),
            ("malformed_content_location_repeated", ["SECRET_CL_1", "SECRET_CL_2"]),
            ("malformed_content_location_fragment", ["SECRET_FRAGMENT"]),
        ]
        for name, forbidden in malformed_cases:
            with self.subTest(malformed=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_head_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(rec["output"]["data"]["reason"]["code"], "negotiation_headers_malformed")
                self.assertEqual(self.obs(rec)["negotiation_state"], "malformed")
                self.assertFalse(self.obs(rec)["transparent_negotiation_declared"])

        # 5. Raw non-UTF-8 bytes in Vary -> capability error / unavailable, no leak
        raw_bad_utf8 = (
            b"HTTP/1.1 200 OK\r\n"
            b"Vary: negotiate, \xff\xfeRAW_NONUTF8_SECRET\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        self.server.set_fixture(None, raw_payload=raw_bad_utf8)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["RAW_NONUTF8_SECRET"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(rec)["negotiation_state"], "unavailable")

        # 6. Valid UTF-8 non-ASCII token in Vary -> malformed, no leak
        raw_utf8_nonascii = (
            "HTTP/1.1 200 OK\r\n"
            "Vary: negotiate, caf\u00e9_UTF8_SECRET\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("utf-8")
        self.server.set_fixture(None, raw_payload=raw_utf8_nonascii)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["UTF8_SECRET", "caf"])
        self.assertEqual(self.obs(rec)["negotiation_state"], "malformed")
        self.assertFalse(self.obs(rec)["transparent_negotiation_declared"])

        # 7. Non-HTTP banner -> unavailable, no banner echo
        self.server.set_fixture(None, raw_payload=b"SSH-2.0-OpenSSH_9.6_BANNER_SECRET\r\n")
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(conns, 1)
        self.assert_inventory_and_no_leaks(rec, out + err, ["BANNER_SECRET", "OpenSSH_9.6"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")

        # 8. Truncated Vary (>512 bytes & >16 lines), TCN (>512 bytes & >16 lines), Content-Location (>512 bytes)
        long_vary = "negotiate, " + ("Accept-Language, " * 35) + "SECRET_VARY_TAIL_OVER_512"
        self.assertGreater(len(long_vary), 512)
        many_vary = [["Vary", "negotiate"]] + [["Vary", "Accept"] for _ in range(16)] + [["Vary", "SECRET_VARY_L18"]]
        long_tcn = "choice, " + ("keep, " * 90) + "SECRET_TCN_TAIL_OVER_512"
        self.assertGreater(len(long_tcn), 512)
        many_tcn = [["TCN", "choice"]] + [["TCN", "keep"] for _ in range(16)] + [["TCN", "SECRET_TCN_L18"]]
        long_cl = "/" + ("seg/" * 135) + "SECRET_CL_TAIL_OVER_512"
        self.assertGreater(len(long_cl), 512)

        trunc_cases = [
            ("vary_over_512", [["Vary", long_vary]], "vary_truncated", ["SECRET_VARY_TAIL_OVER_512"]),
            ("vary_over_16_lines", many_vary, "vary_truncated", ["SECRET_VARY_L18"]),
            ("tcn_over_512", [["TCN", long_tcn]], "tcn_truncated", ["SECRET_TCN_TAIL_OVER_512"]),
            ("tcn_over_16_lines", many_tcn, "tcn_truncated", ["SECRET_TCN_L18"]),
            (
                "cl_over_512",
                [["Vary", "negotiate"], ["TCN", "choice"], ["Content-Location", long_cl]],
                "content_location_truncated",
                ["SECRET_CL_TAIL_OVER_512"],
            ),
        ]
        for label, hdrs, flag_key, forbidden in trunc_cases:
            with self.subTest(truncated=label):
                self.server.set_fixture({"status": 200, "reason": "OK", "headers": hdrs, "body": ""})
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_head_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                o = self.obs(rec)
                self.assertTrue(o[flag_key])
                self.assertEqual(o["negotiation_state"], "truncated")
                self.assertFalse(o["transparent_negotiation_declared"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(rec["output"]["data"]["reason"]["code"], "negotiation_headers_truncated")

    def test_05_redirect_auth_403_and_405_no_follow_or_retry(self) -> None:
        # 1. 401, 403, 405 without negotiation headers (strictly 1 HEAD /, no retry)
        denied_cases = [
            ("denied_401_no_negotiation", "auth_challenge", "auth_challenge_negotiation_absent", ["SECRET_401_REALM", "SECRET_401_COOKIE", "DENIED_401_BODY_SECRET"]),
            ("denied_403_no_negotiation", "access_denied", "access_denied_negotiation_absent", ["SECRET_403_COOKIE", "DENIED_403_BODY_SECRET"]),
            ("denied_405_no_negotiation", "method_not_allowed", "method_not_allowed_negotiation_absent", ["SECRET_405_COOKIE", "DENIED_405_BODY_SECRET"]),
        ]
        for name, flag, reason_code, forbidden in denied_cases:
            with self.subTest(denied=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_head_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, forbidden)
                o = self.obs(rec)
                self.assertTrue(o[flag])
                self.assertFalse(o["transparent_negotiation_declared"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
                self.assertEqual(rec["output"]["data"]["reason"]["code"], reason_code)

        # 2. 407 Proxy Authentication Required WITH volunteered negotiation headers
        self.server.set_fixture(self.fixtures["denied_407_with_negotiation"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["SECRET_407_PROXY", "SECRET_407_COOKIE", "DENIED_407_BODY_SECRET"]
        )
        o = self.obs(rec)
        self.assertTrue(o["auth_challenge"])
        self.assertTrue(o["transparent_negotiation_declared"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")

        # 3. 302 Redirect without negotiation headers -> 0 hits on secondary server
        self.secondary_server.reset_counts()
        self.server.set_fixture(
            {
                "status": 302,
                "reason": "Found",
                "headers": [
                    ["Location", f"http://127.0.0.1:{self.secondary_server.port}/login?next=SECRET_REDIR_302"],
                    ["Set-Cookie", "redir=SECRET_REDIR_COOKIE"],
                ],
                "body": "",
            }
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        sec_conns, sec_reqs = self.secondary_server.snapshot()
        self.assertEqual(sec_conns, 0, "redirects must never be followed")
        self.assertEqual(sec_reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_REDIR_302", "SECRET_REDIR_COOKIE"])
        o = self.obs(rec)
        self.assertTrue(o["redirect_not_followed"])
        self.assertFalse(o["transparent_negotiation_declared"])
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "redirect_not_followed_negotiation_absent")

        # 4. 301 Redirect WITH Vary: negotiate + TCN: choice -> 0 hits on secondary server
        self.secondary_server.reset_counts()
        self.server.set_fixture(
            {
                "status": 301,
                "reason": "Moved Permanently",
                "headers": [
                    ["Location", f"http://127.0.0.1:{self.secondary_server.port}/v2?k=SECRET_REDIR_301"],
                    ["Vary", "negotiate"],
                    ["TCN", "choice"],
                ],
                "body": "",
            }
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        sec_conns, _ = self.secondary_server.snapshot()
        self.assertEqual(sec_conns, 0, "redirects must never be followed")
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_REDIR_301"])
        o = self.obs(rec)
        self.assertTrue(o["redirect_not_followed"])
        self.assertTrue(o["transparent_negotiation_declared"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")

    def test_06_permissive_missing_conflicting_off_port_and_confidence_facts(self) -> None:
        # Missing, unknown, conflicting identity on nonstandard ephemeral port + --strict-identification
        cases = [
            ("missing_service", "", None, []),
            ("unknown_service", "unknown", None, []),
            ("conflicting_ssh", "ssh", "openssh", []),
            ("strict_id_flag", "ssh", "openssh", ["--strict-identification"]),
        ]
        for label, svc, prod, extra in cases:
            with self.subTest(label=label):
                self.server.set_fixture(self.fixtures["positive_corroborated_all"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, product=prod, extra_cli=extra
                )
                self.assertEqual(rec["status"], "completed")
                self.assert_single_head_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, ["POS_APACHE_BANNER_SECRET"])
                self.assertTrue(self.obs(rec)["transparent_negotiation_declared"])
                # Supplied identity stays separate from observed identity.
                supplied = rec["output"]["data"]["identity"]["supplied"]
                observed = rec["output"]["data"]["identity"]["observed"]
                self.assertEqual(observed["service"], "http")
                self.assertNotIn("product", observed)
                if prod:
                    self.assertEqual(supplied.get("product"), prod)

        # --facts batch exercising confidence field + closed TCP port
        closed_port = reserve_closed_tcp_port()
        self.server.set_fixture(self.fixtures["positive_corroborated_all"])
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
        by_key = {(r["target"]["port"], r["target"].get("service", "")): r for r in records}
        for svc in ("http", "", "ssh"):
            r = by_key[(self.server.port, svc)]
            self.assertEqual(r["status"], "completed")
            self.assert_inventory_and_no_leaks(r, out + err, ["POS_COOKIE_SECRET"])
            self.assertTrue(self.obs(r)["transparent_negotiation_declared"])
        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(refused["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(refused)["negotiation_state"], "unavailable")
        self.assertEqual(refused["output"]["data"]["io"]["requests_attempted"], 1)

    def test_07_disabled_identity_filtered_guards_and_invalid_args_zero_wire(self) -> None:
        # 1. dispatch_mode = "disabled" -> zero wire
        self.server.set_fixture(self.fixtures["positive_corroborated_all"])
        rec, out, err, conns, reqs = self.run_against_target(script_args={"dispatch_mode": "disabled"})
        self.assertEqual(rec["status"], "skipped")
        self.assertEqual(conns, 0)
        self.assertEqual(reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, [])

        # 2. dispatch_mode = "identity-filtered" with missing/unknown/conflicting service -> zero wire
        for label, svc in (("missing", ""), ("unknown", "unknown"), ("mismatch", "ssh")):
            with self.subTest(strict_skip=label):
                self.server.set_fixture(self.fixtures["positive_corroborated_all"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, script_args={"dispatch_mode": "identity-filtered"}
                )
                self.assertEqual(rec["status"], "skipped")
                self.assertEqual(conns, 0, f"strict skip ({label}) must send 0 connections")
                self.assertEqual(reqs, [])

        # 3. dispatch_mode = "identity-filtered" with matching service -> runs 1 HEAD /
        self.server.set_fixture(self.fixtures["positive_corroborated_all"])
        rec, out, err, conns, reqs = self.run_against_target(
            service="http", script_args={"dispatch_mode": "identity-filtered"}
        )
        self.assertEqual(rec["status"], "completed")
        self.assert_single_head_root(conns, reqs)
        self.assertEqual(rec["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")

        # 4. Non-runnable endpoint guards -> zero wire
        for label, kwargs in (
            ("closed_state", {"state": "closed"}),
            ("filtered_state", {"state": "filtered"}),
            ("udp_transport", {"protocol": "udp"}),
            ("port_zero", {"port": 0}),
        ):
            with self.subTest(guard_skip=label):
                self.server.set_fixture(self.fixtures["positive_corroborated_all"])
                rec, out, err, conns, reqs = self.run_against_target(**kwargs)
                self.assertIn(rec["status"], ("skipped", "excluded"))
                self.assertEqual(conns, 0, f"{label} must send 0 connections")
                self.assertEqual(reqs, [])

        # 5. Disallowed NSE args, paths, methods, headers, credentials, bad cutoffs -> error with 0 wire
        bad_args_cases = [
            ("nse_root", {"http-apache-negotiation.root": "/root/"}),
            ("root", {"root": "/admin/"}),
            ("path", {"path": "/index"}),
            ("files", {"files": ["robots", "index"]}),
            ("method_get", {"method": "GET"}),
            ("headers", {"headers": {"Negotiate": "SECRET_NEGOTIATE_ARG"}}),
            ("cookie", {"cookie": "SECRET_COOKIE_ARG"}),
            ("follow_redirects", {"follow_redirects": True}),
            ("bad_cutoff_zero", {"skip_conflicting_product_at": 0}),
            ("bad_cutoff_high", {"skip_conflicting_product_at": 1.5}),
        ]
        for label, bad_args in bad_args_cases:
            with self.subTest(bad_arg=label):
                self.server.set_fixture(self.fixtures["positive_corroborated_all"])
                rec, out, err, conns, reqs = self.run_against_target(script_args=bad_args, expect_rc=1)
                self.assertEqual(rec["status"], "error", f"{label} should error in validate_args")
                self.assertEqual(conns, 0, f"{label} must fail with 0 TCP connections")
                self.assertEqual(reqs, [])
                self.assert_inventory_and_no_leaks(
                    rec, out + err, ["SECRET_NEGOTIATE_ARG", "SECRET_COOKIE_ARG"]
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
