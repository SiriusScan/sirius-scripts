#!/usr/bin/env python3
"""Loopback-only synthetic fixture test suite for scribe/http-webdav-scan.lua.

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
SCRIPT_PATH = REPO_ROOT / "scribe" / "http-webdav-scan.lua"
SPEC_PATH = TEST_DIR / "http-webdav-scan.spec.lua"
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


class HttpWebdavScanScribeTest(unittest.TestCase):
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
        self.server.set_fixture(self.fixtures["pos_core_1_2"])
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
        self.assertEqual(req["method"], "HEAD", f"must send only HEAD, got {req['method']!r}")
        self.assertEqual(req["path"], "/", f"path must stay fixed at '/', got {req['path']!r}")
        for forbidden in (
            "authorization",
            "proxy-authorization",
            "cookie",
            "depth",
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
            self.assertEqual(data["module"]["id"], "http-webdav-scan")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertLessEqual(data["io"]["requests_attempted"], 1)
            obs = data["assessment"]["observations"]
            self.assertEqual(obs["method"], "HEAD")
            self.assertEqual(obs["request_path"], "/")
            self.assertFalse(obs["credentials_sent"])
            self.assertFalse(obs["redirect_followed"])
            for key in (
                "headers",
                "raw_headers",
                "response_headers",
                "cookie",
                "cookies",
                "authorization",
                "body",
                "server",
                "allow",
                "public",
                "location",
                "urls",
                "coded_urls",
                "custom_tokens",
            ):
                self.assertNotIn(key, obs)
        for secret in forbidden:
            self.assertNotIn(secret, combined_output, f"sensitive/raw value leaked: {secret!r}")

    def obs(self, record: dict) -> dict:
        return record["output"]["data"]["assessment"]["observations"]

    def test_01_reproducible_compose_check_and_list_modules(self) -> None:
        composed = compose.compose_source(SPEC_PATH.read_text(encoding="utf-8"))
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(composed, actual, "scribe/http-webdav-scan.lua drifted from compose.py output")

        stdout_c, _, recs_c = self.run_scribe(["--check"])
        self.assertEqual(len(recs_c), 1, stdout_c)
        self.assertEqual(recs_c[0].get("status"), "checked")

        stdout_l, _, recs_l = self.run_scribe(["--list-modules"])
        self.assertEqual(len(recs_l), 1, stdout_l)
        self.assertEqual(recs_l[0].get("dialect"), "sirius")
        self.assertEqual(recs_l[0].get("match"), {"protocols": ["tcp"]})
        self.assertEqual(recs_l[0].get("warnings"), [])

    def test_02_positives_standard_classes_and_other_categories(self) -> None:
        # 1. Core DAV: 1, 2 with decoy Server/Allow/Public/X-MSDAVEXT/Cookie/body
        self.server.set_fixture(self.fixtures["pos_core_1_2"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "SECRET_POS1_SERVER",
                "SECRET_POS1_COOKIE",
                "SECRET_POS1_BODY",
                "10.9.8.7",
                "PROPFIND",
                "MKCOL",
                "X-MSDAVEXT",
            ],
        )
        data = rec["output"]["data"]
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertEqual(data["identity"]["observed"]["service"], "http")
        self.assertEqual(data["identity"]["observed"]["confidence"], "medium")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "dav_metadata_observed")
        o = self.obs(rec)
        self.assertTrue(o["dav_present"])
        self.assertFalse(o["dav_truncated"])
        self.assertEqual(o["dav_state"], "observed")
        self.assertTrue(o["core_webdav_declared"])
        self.assertEqual(o["standard_classes"], ["1", "2"])
        self.assertNotIn("other_categories", o)
        self.assertEqual(o["counts"]["core_classes"], 2)
        self.assertEqual(o["counts"]["other_entries"], 0)

        # 2. Core + standard RFC extension classes
        self.server.set_fixture(self.fixtures["pos_core_and_extensions"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_EXT_SERVER", "Radicale"])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        self.assertTrue(o["core_webdav_declared"])
        self.assertEqual(
            o["standard_classes"],
            ["1", "3", "access-control", "addressbook", "calendar-access", "extended-mkcol", "sync-collection"],
        )
        self.assertEqual(o["counts"]["core_classes"], 2)
        self.assertEqual(o["counts"]["standard_extension_classes"], 5)

        # 3. Core + Coded-URLs (including comma inside URL) + private token + case variant
        self.server.set_fixture(self.fixtures["pos_apache_coded_url_and_custom"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            [
                "apache.org",
                "propset",
                "internal.corp.invalid",
                "tenant-42",
                "SECRET_URL_TOK",
                "x-corp-sync",
                "SECRET_TOKEN",
                "Calendar-Access",
                "SECRET_MIXED_COOKIE",
            ],
        )
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        self.assertTrue(o["core_webdav_declared"])
        self.assertEqual(o["standard_classes"], ["1", "2"])
        self.assertEqual(o["other_categories"], ["coded_url", "custom_token", "case_variant"])
        self.assertEqual(o["other_category_counts"], {"coded_url": 2, "custom_token": 1, "case_variant": 1})
        self.assertEqual(o["counts"]["other_entries"], 4)

        # 4. Standard extension classes without core 1/2/3
        self.server.set_fixture(self.fixtures["pos_extension_only"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "medium")
        self.assertFalse(o["core_webdav_declared"])
        self.assertEqual(o["standard_classes"], ["addressbook", "calendar-access"])

        # 5. Repeated DAV header lines (mixed header case), duplicates, empty item
        self.server.set_fixture(self.fixtures["pos_repeated_lines_and_dups"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_DUP_COOKIE"])
        o = self.obs(rec)
        self.assertEqual(o["dav_state"], "observed")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "high")
        self.assertEqual(o["standard_classes"], ["1", "2", "3"])
        self.assertEqual(o["counts"]["dav_lines"], 3)
        self.assertEqual(o["counts"]["duplicate_standard_classes"], 2)
        self.assertEqual(o["counts"]["empty_items"], 1)
        self.assertIn("dav_repeated_lines", o["diagnostics"])
        self.assertIn("dav_duplicate_classes", o["diagnostics"])

    def test_03_negative_absent_decoys_and_nonstandard_only(self) -> None:
        # 1. Plain 200 without DAV -> inconclusive
        self.server.set_fixture(self.fixtures["neg_plain_200_no_dav"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["SECRET_PLAIN_SERVER", "SECRET_PLAIN_COOKIE", "SECRET_PLAIN_BODY"]
        )
        o = self.obs(rec)
        self.assertFalse(o["dav_present"])
        self.assertEqual(o["dav_state"], "absent")
        self.assertFalse(o["core_webdav_declared"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "none")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "dav_header_absent")

        # 2. Decoy WebDAV headers (X-MSDAVEXT, MS-Author-Via, Allow: PROPFIND, body) without DAV -> absent/inconclusive
        self.server.set_fixture(self.fixtures["neg_decoy_headers_no_dav"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec,
            out + err,
            ["SECRET_DECOY_SRV", "SECRET_DECOY_COOKIE", "SECRET_DECOY_BODY", "10.1.2.3", "MS-Author-Via", "X-MSDAVEXT", "PROPFIND"],
        )
        o = self.obs(rec)
        self.assertFalse(o["dav_present"])
        self.assertEqual(o["dav_state"], "absent")
        self.assertFalse(o["core_webdav_declared"])
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "dav_header_absent")

        # 3. 404 / 405 without DAV -> absent/inconclusive
        for name in ("neg_404_no_dav", "neg_405_no_dav"):
            with self.subTest(fixture=name):
                self.server.set_fixture(self.fixtures[name])
                rec, out, err, conns, reqs = self.run_against_target()
                self.assert_single_head_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, ["PROPFIND"])
                self.assertEqual(self.obs(rec)["dav_state"], "absent")
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")

        # 4. Non-allowlisted tokens/URLs containing '1' (must NOT match class '1')
        self.server.set_fixture(self.fixtures["neg_other_only_substring_trap"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["corp.invalid", "x-dav-1-SECRET"])
        o = self.obs(rec)
        self.assertTrue(o["dav_present"])
        self.assertEqual(o["dav_state"], "other_only")
        self.assertFalse(o["core_webdav_declared"])
        self.assertNotIn("standard_classes", o)
        self.assertEqual(o["other_categories"], ["coded_url", "custom_token"])
        self.assertEqual(o["other_category_counts"], {"coded_url": 1, "custom_token": 2})
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "low")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "dav_no_standard_classes")

    def test_04_malformed_empty_and_protocol_errors(self) -> None:
        # 1. Empty DAV header
        self.server.set_fixture(self.fixtures["malformed_empty"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, [])
        o = self.obs(rec)
        self.assertTrue(o["dav_present"])
        self.assertEqual(o["dav_state"], "empty")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "dav_header_empty")

        # 2. Unclosed <Coded-URL> containing comma and '2'
        self.server.set_fixture(self.fixtures["malformed_unclosed_coded_url"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["internal.invalid", "SECRET_UNCLOSED"])
        o = self.obs(rec)
        self.assertEqual(o["dav_state"], "malformed")
        self.assertFalse(o["core_webdav_declared"])
        self.assertEqual(o["standard_classes"], ["1"])
        self.assertEqual(o["other_category_counts"], {"malformed": 1})
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "dav_header_malformed")

        # 3. Mixed malformed coded-URLs and invalid tokens
        self.server.set_fixture(self.fixtures["malformed_bad_syntax_mix"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["not-a-uri-SECRET", "SECRET_FRAG", "unbracketed.invalid", "bad token SECRET"]
        )
        o = self.obs(rec)
        self.assertEqual(o["dav_state"], "malformed")
        self.assertEqual(o["other_categories"], ["malformed"])
        self.assertEqual(o["other_category_counts"], {"malformed": 7})
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")

        # A long extension token remains valid within the captured line.
        overlong = "x-" + ("a" * 70) + "-SECRET_OVERLONG"
        self.server.set_fixture({"status": 200, "reason": "OK", "headers": [["DAV", f"1, {overlong}"]], "body": ""})
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_OVERLONG"])
        o = self.obs(rec)
        self.assertEqual(o["dav_state"], "observed")
        self.assertEqual(o["counts"]["custom_token_entries"], 1)
        self.assertEqual(o["standard_classes"], ["1"])

        # 5. Raw non-UTF-8 bytes in DAV header -> unavailable or malformed, zero leak
        raw_bad_utf8 = (
            b"HTTP/1.1 200 OK\r\n"
            b"DAV: 1, \xff\xfeRAW_NONUTF8_SECRET\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        self.server.set_fixture(None, raw_payload=raw_bad_utf8)
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["RAW_NONUTF8_SECRET"])
        self.assertIn(rec["output"]["data"]["assessment"]["outcome"], ("unavailable", "inconclusive"))
        self.assertIn(self.obs(rec)["dav_state"], ("unavailable", "malformed"))

        # 6. Non-HTTP TCP banner -> unavailable, zero leak
        self.server.set_fixture(None, raw_payload=b"SSH-2.0-OpenSSH_9.6_BANNER_SECRET\r\n")
        rec, out, err, conns, reqs = self.run_against_target()
        self.assertEqual(conns, 1)
        self.assert_inventory_and_no_leaks(rec, out + err, ["BANNER_SECRET", "OpenSSH_9.6"])
        self.assertEqual(rec["output"]["data"]["identity"]["observed"]["confidence"], "none")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(rec)["dav_state"], "unavailable")

        # 7. Closed TCP port -> unavailable
        closed_port = reserve_closed_tcp_port()
        rec, out, err, _, _ = self.run_against_target(port=closed_port)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(rec)["dav_state"], "unavailable")
        self.assertEqual(rec["output"]["data"]["io"]["requests_attempted"], 1)

    def test_05_truncation(self) -> None:
        # 1. Single DAV line > 512 bytes ending mid-token
        long_dav = "1, 2, " + ("x-pad-token, " * 45) + "SECRET_OVER_512_TAIL"
        self.assertGreater(len(long_dav), 512)
        self.server.set_fixture({"status": 200, "reason": "OK", "headers": [["DAV", long_dav]], "body": ""})
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_OVER_512_TAIL", "x-pad-token"])
        o = self.obs(rec)
        self.assertTrue(o["dav_truncated"])
        self.assertEqual(o["dav_state"], "truncated")
        self.assertFalse(o["core_webdav_declared"])
        self.assertEqual(o["standard_classes"], ["1", "2"])
        self.assertEqual(o["counts"]["truncated_fragments"], 1)
        self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "inconclusive")
        self.assertEqual(rec["output"]["data"]["assessment"]["confidence"], "low")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "dav_header_truncated")
        self.assertIn("dav_header_truncated", o["diagnostics"])

        # 2. Single DAV line > 512 bytes ending mid-<Coded-URL> containing commas
        long_url_dav = "1, 2, <https://internal.corp.invalid/a,b/" + ("z" * 500) + "SECRET_URL_TAIL>"
        self.assertGreater(len(long_url_dav), 512)
        self.server.set_fixture({"status": 200, "reason": "OK", "headers": [["DAV", long_url_dav]], "body": ""})
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["internal.corp.invalid", "SECRET_URL_TAIL"])
        o = self.obs(rec)
        self.assertTrue(o["dav_truncated"])
        self.assertEqual(o["dav_state"], "truncated")
        self.assertEqual(o["standard_classes"], ["1", "2"])
        self.assertEqual(o["counts"]["truncated_fragments"], 1)
        self.assertEqual(o["counts"]["malformed_entries"], 0)

        # 3. Repeated DAV lines > 16 lines
        many_lines = [["DAV", "1"] for _ in range(16)] + [
            ["DAV", "SECRET_LINE_17"],
            ["DAV", "SECRET_LINE_18"],
        ]
        self.server.set_fixture({"status": 200, "reason": "OK", "headers": many_lines, "body": ""})
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_LINE_17", "SECRET_LINE_18"])
        o = self.obs(rec)
        self.assertTrue(o["dav_truncated"])
        self.assertEqual(o["dav_state"], "truncated")
        self.assertEqual(o["counts"]["dav_lines"], 16)
        self.assertIn("dav_header_truncated", o["diagnostics"])
        self.assertIn("dav_repeated_lines", o["diagnostics"])

    def test_06_auth_and_redirect_not_followed(self) -> None:
        # 1. 401 without DAV
        self.server.set_fixture(self.fixtures["denied_401_no_dav"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["SECRET_401_REALM", "SECRET_401_COOKIE", "DENIED_401_BODY_SECRET"]
        )
        o = self.obs(rec)
        self.assertTrue(o["auth_challenge"])
        self.assertFalse(o["dav_present"])
        self.assertEqual(o["dav_state"], "absent")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "auth_challenge_dav_absent")

        # 2. 403 without DAV
        self.server.set_fixture(self.fixtures["denied_403_no_dav"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_403_COOKIE", "DENIED_403_BODY_SECRET"])
        o = self.obs(rec)
        self.assertTrue(o["access_denied"])
        self.assertEqual(o["dav_state"], "absent")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "access_denied_dav_absent")

        # 3. 407 WITH DAV
        self.server.set_fixture(self.fixtures["denied_407_with_dav"])
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        self.assert_inventory_and_no_leaks(
            rec, out + err, ["SECRET_407_PROXY", "SECRET_407_COOKIE", "DENIED_407_BODY_SECRET"]
        )
        o = self.obs(rec)
        self.assertTrue(o["auth_challenge"])
        self.assertTrue(o["dav_present"])
        self.assertEqual(o["dav_state"], "observed")
        self.assertEqual(o["standard_classes"], ["1", "2"])

        # 4. 302 redirect without DAV -> zero hits on secondary server
        self.secondary_server.reset_counts()
        self.server.set_fixture(
            {
                "status": 302,
                "reason": "Found",
                "headers": [
                    ["Location", f"http://127.0.0.1:{self.secondary_server.port}/dav/?tok=SECRET_REDIR_302"],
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
        self.assertFalse(o["dav_present"])
        self.assertEqual(o["dav_state"], "absent")
        self.assertEqual(rec["output"]["data"]["reason"]["code"], "redirect_not_followed_dav_absent")

        # 5. 301 redirect WITH DAV -> zero hits on secondary server
        self.secondary_server.reset_counts()
        self.server.set_fixture(
            {
                "status": 301,
                "reason": "Moved Permanently",
                "headers": [
                    ["Location", f"http://127.0.0.1:{self.secondary_server.port}/webdav/?k=SECRET_REDIR_301"],
                    ["DAV", "1, 3"],
                ],
                "body": "",
            }
        )
        rec, out, err, conns, reqs = self.run_against_target()
        self.assert_single_head_root(conns, reqs)
        sec_conns, sec_reqs = self.secondary_server.snapshot()
        self.assertEqual(sec_conns, 0, "redirects must never be followed")
        self.assertEqual(sec_reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_REDIR_301"])
        o = self.obs(rec)
        self.assertTrue(o["redirect_not_followed"])
        self.assertTrue(o["dav_present"])
        self.assertEqual(o["dav_state"], "observed")
        self.assertEqual(o["standard_classes"], ["1", "3"])

    def test_07_absent_conflicting_identity_off_port_and_supplied_confidence(self) -> None:
        # Permissive default runs on nonstandard ephemeral port with absent/unknown/conflicting identity.
        for label, svc, prod, extra in (
            ("missing_service", "", None, []),
            ("unknown_service", "unknown", None, []),
            ("conflicting_ssh", "ssh", "openssh", []),
            ("strict_id_flag", "ssh", "openssh", ["--strict-identification"]),
        ):
            with self.subTest(label=label):
                self.server.set_fixture(self.fixtures["pos_core_1_2"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, product=prod, extra_cli=extra
                )
                self.assertEqual(rec["status"], "completed")
                self.assert_single_head_root(conns, reqs)
                self.assert_inventory_and_no_leaks(rec, out + err, ["SECRET_POS1_SERVER", "SECRET_POS1_COOKIE"])
                self.assertEqual(self.obs(rec)["dav_state"], "observed")
                self.assertEqual(self.obs(rec)["standard_classes"], ["1", "2"])

        # --facts batch with supplied confidence scores + absent/conflicting identity + closed port
        closed_port = reserve_closed_tcp_port()
        self.server.set_fixture(self.fixtures["pos_core_1_2"])
        facts = [
            {
                "host": "127.0.0.1",
                "port": self.server.port,
                "protocol": "tcp",
                "service": "http",
                "product": "apache",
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
        for svc, expected_conf in (("http", 0.95), ("", None), ("ssh", 0.99)):
            r = by_key[(self.server.port, svc)]
            self.assertEqual(r["status"], "completed")
            self.assert_inventory_and_no_leaks(r, out + err, ["SECRET_POS1_SERVER", "SECRET_POS1_COOKIE"])
            data = r["output"]["data"]
            self.assertEqual(self.obs(r)["dav_state"], "observed")
            # Separate supplied identity, observed identity, assessment confidence, and verdict:
            self.assertEqual(data["identity"]["observed"]["confidence"], "medium")
            self.assertEqual(data["assessment"]["confidence"], "high")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            supplied_conf = data["identity"]["supplied"].get("confidence")
            if expected_conf is None:
                self.assertIsNone(supplied_conf)
            elif "confidence" in SCRIBE_CLI.name:
                self.assertAlmostEqual(supplied_conf, expected_conf, places=4)
            elif supplied_conf is not None:
                self.assertAlmostEqual(supplied_conf, expected_conf, places=4)

        refused = by_key[(closed_port, "http")]
        self.assertEqual(refused["status"], "completed")
        self.assertEqual(refused["output"]["data"]["assessment"]["outcome"], "unavailable")
        self.assertEqual(self.obs(refused)["dav_state"], "unavailable")

    def test_08_disabled_filtered_guards_and_invalid_args_zero_wire(self) -> None:
        # 1. dispatch_mode = "disabled" -> zero wire
        self.server.set_fixture(self.fixtures["pos_core_1_2"])
        rec, out, err, conns, reqs = self.run_against_target(script_args={"dispatch_mode": "disabled"})
        self.assertEqual(rec["status"], "skipped")
        self.assertEqual(conns, 0)
        self.assertEqual(reqs, [])
        self.assert_inventory_and_no_leaks(rec, out + err, [])

        # 2. dispatch_mode = "identity-filtered" with missing/unknown/mismatching service -> zero wire
        for label, svc in (("missing", ""), ("unknown", "unknown"), ("mismatch", "ssh")):
            with self.subTest(strict_skip=label):
                self.server.set_fixture(self.fixtures["pos_core_1_2"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, script_args={"dispatch_mode": "identity-filtered"}
                )
                self.assertEqual(rec["status"], "skipped")
                self.assertEqual(conns, 0, f"filtered skip ({label}) must send 0 connections")
                self.assertEqual(reqs, [])

        # 3. dispatch_mode = "identity-filtered" with matching service ("http", "webdav") -> 1 HEAD /
        for svc in ("http", "webdav"):
            with self.subTest(strict_allow=svc):
                self.server.set_fixture(self.fixtures["pos_core_1_2"])
                rec, out, err, conns, reqs = self.run_against_target(
                    service=svc, script_args={"dispatch_mode": "identity-filtered"}
                )
                self.assertEqual(rec["status"], "completed")
                self.assert_single_head_root(conns, reqs)
                self.assertEqual(rec["output"]["data"]["module"]["dispatch_mode"], "identity-filtered")

        # 4. Non-runnable states / UDP / port 0 -> zero wire
        for label, kwargs in (
            ("closed_state", {"state": "closed"}),
            ("filtered_state", {"state": "filtered"}),
            ("udp_transport", {"protocol": "udp"}),
            ("port_zero", {"port": 0}),
        ):
            with self.subTest(guard_skip=label):
                self.server.set_fixture(self.fixtures["pos_core_1_2"])
                rec, out, err, conns, reqs = self.run_against_target(**kwargs)
                self.assertIn(rec["status"], ("skipped", "excluded"))
                self.assertEqual(conns, 0, f"{label} must send 0 connections")
                self.assertEqual(reqs, [])

        # 5. Disallowed methods, paths, NSE args, headers, credentials, bad cutoff -> error with zero wire
        bad_args_cases = [
            ("get_method", {"method": "GET"}),
            ("options_method", {"method": "OPTIONS"}),
            ("propfind_method", {"method": "PROPFIND"}),
            ("put_method", {"method": "PUT"}),
            ("alt_path", {"path": "/webdav/"}),
            ("nse_path", {"http-webdav-scan.path": "/web/"}),
            ("depth_arg", {"depth": 1}),
            ("custom_headers", {"headers": {"X-Custom": "SECRET_HEADER_ARG"}}),
            ("cookie_arg", {"cookie": "SECRET_COOKIE_ARG"}),
            ("cutoff_zero", {"skip_conflicting_product_at": 0}),
            ("cutoff_over_one", {"skip_conflicting_product_at": 1.5}),
        ]
        for label, bad_args in bad_args_cases:
            with self.subTest(bad_arg=label):
                self.server.set_fixture(self.fixtures["pos_core_1_2"])
                rec, out, err, conns, reqs = self.run_against_target(script_args=bad_args, expect_rc=1)
                self.assertEqual(rec["status"], "error", f"{label} should fail in validate_args")
                self.assertEqual(conns, 0, f"{label} must fail with 0 TCP connections")
                self.assertEqual(reqs, [])
                self.assert_inventory_and_no_leaks(
                    rec, out + err, ["SECRET_HEADER_ARG", "SECRET_COOKIE_ARG"]
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
