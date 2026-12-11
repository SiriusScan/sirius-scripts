#!/usr/bin/env python3
"""Synthetic loopback regression suite for scribe/hadoop-secondary-namenode-info.lua.

Runs exclusively against ephemeral 127.0.0.1 loopback servers using SCRIBE_CLI
(defaulting to ../scribe-cli). Verifies:
  1. Byte-for-byte reproducible composition via scribe/authoring/compose.py,
     --check, --list-modules (protocol-only tcp match, zero warnings), and
     --plan (zero wire sends).
  2. Positive corroborated Secondary NameNode observations (classic 0.20 with
     Checkpoint Size, Hadoop 2.x with Checkpoint Transactions + Dirs + age,
     optional-version Never-checkpointed page, and truncated large response)
     with exact single GET /status.jsp, zero credentials sent, verdict="unknown",
     zero findings, and zero leakage of names, file paths, backend NameNode
     addresses, user details, cookies, or raw bodies.
  3. Wrong-daemon controls (NameNode, DataNode, JobTracker, TaskTracker) and
     negative controls (404, generic 200, tricky soft-404, non-HTML JSON,
     single-marker-only) with supplied Secondary NameNode identity proving
     supplied hints never force observed identity.
  4. Denied / auth-gated / redirect responses (401, 403, 302 never followed,
     200 login wall) with exact 1 request and zero realm/user/location leakage.
  5. Malformed / partial / truncated / non-HTTP responses (empty 200, binary
     control bytes, unclosed partial HTML, truncated before markers, SSH banner).
  6. Permissive default with missing identity, unknown/unfamiliar service,
     nonstandard/off-port, and --strict-identification.
  7. Zero-wire skips on disabled, strict identity-filtered mismatch/missing,
     non-runnable endpoint states, UDP/port-0, and unsupported/credential args.
  8. Optional skip_conflicting_product_at confidence-gated filtering via --facts.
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
SCRIPT_PATH = REPO_ROOT / "scribe" / "hadoop-secondary-namenode-info.lua"
SPEC_PATH = TEST_DIR / "hadoop-secondary-namenode-info.spec.lua"
FIXTURES_PATH = TEST_DIR / "fixtures.json"
AUTHORING_DIR = REPO_ROOT / "scribe" / "authoring"
SCRIBE_CLI = pathlib.Path(os.environ.get("SCRIBE_CLI", REPO_ROOT.parent / "scribe-cli")).resolve()

sys.dont_write_bytecode = True
sys.path.insert(0, str(AUTHORING_DIR))
import compose  # noqa: E402


class SyntheticHTTPServer:
    """Ephemeral 127.0.0.1 raw-socket HTTP/1.1 fixture server with exact wire counting."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[dict] = []
        self.status = 200
        self.reason = "OK"
        self.headers: list[tuple[str, str]] = [("Content-Type", "text/html; charset=utf-8")]
        self.body: bytes = b""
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

    def configure(
        self,
        *,
        status: int = 200,
        reason: str = "OK",
        headers: list[tuple[str, str]] | None = None,
        body: str | bytes = b"",
    ) -> None:
        with self.lock:
            self.connections = 0
            self.requests.clear()
            self.status = status
            self.reason = reason
            self.headers = list(headers) if headers is not None else [("Content-Type", "text/html; charset=utf-8")]
            self.body = body.encode("utf-8") if isinstance(body, str) else body

    def configure_fixture(self, fixture: dict) -> None:
        self.configure(
            status=fixture["status"],
            reason=fixture["reason"],
            headers=[(k, v) for k, v in fixture.get("headers", [])],
            body=fixture.get("body", ""),
        )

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
            req_headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    req_headers.setdefault(k.strip().lower(), []).append(v.strip())
            with self.lock:
                self.requests.append({"method": method, "path": path, "headers": req_headers})
                status = self.status
                reason = self.reason
                resp_headers = list(self.headers)
                body_bytes = self.body

            out_lines = [f"HTTP/1.1 {status} {reason}"]
            for k, v in resp_headers:
                out_lines.append(f"{k}: {v}")
            out_lines.append(f"Content-Length: {len(body_bytes)}")
            out_lines.append("Connection: close")
            payload = ("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1") + body_bytes
            try:
                conn.sendall(payload)
            except OSError:
                pass


class NonHttpBannerServer:
    """Ephemeral 127.0.0.1 TCP server returning a non-HTTP protocol banner."""

    def __init__(self, banner: bytes = b"SSH-2.0-OpenSSH_9.6\r\n") -> None:
        self.banner = banner
        self.lock = threading.Lock()
        self.connections = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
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

    def reset_counts(self) -> None:
        with self.lock:
            self.connections = 0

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
            with conn:
                try:
                    conn.sendall(self.banner)
                except OSError:
                    pass


MEASURED_RUNS: list[tuple[str, int, str, str, str]] = []


class HadoopSecondaryNameNodeInfoTest(unittest.TestCase):
    server: SyntheticHTTPServer
    non_http_server: NonHttpBannerServer
    fixtures: dict[str, dict]

    @classmethod
    def setUpClass(cls) -> None:
        if not SCRIBE_CLI.is_file():
            raise RuntimeError(f"scribe-cli not found at {SCRIBE_CLI}")
        with FIXTURES_PATH.open("r", encoding="utf-8") as fh:
            cls.fixtures = json.load(fh)["fixtures"]
        cls.server = SyntheticHTTPServer()
        cls.server.start()
        cls.non_http_server = NonHttpBannerServer()
        cls.non_http_server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls.non_http_server.stop()

    def setUp(self) -> None:
        self.server.reset_counts()
        self.non_http_server.reset_counts()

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
            timeout=20,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            expect_rc,
            f"unexpected rc={proc.returncode} for {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}",
        )
        records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        return proc.stdout, proc.stderr, records

    def exec_target(
        self,
        *,
        port: int | None = None,
        protocol: str = "tcp",
        service: str | None = None,
        product: str | None = None,
        state: str = "open",
        args_obj: dict | None = None,
        extra_cli: list[str] | None = None,
        expect_rc: int = 0,
    ) -> tuple[dict, str, str, int, list[dict]]:
        target_port = self.server.port if port is None else port
        cli = [
            "--host",
            "127.0.0.1",
            "--port",
            str(target_port),
            "--protocol",
            protocol,
        ]
        if service is not None:
            cli.extend(["--service", service])
        if product is not None:
            cli.extend(["--product", product])
        if state:
            cli.extend(["--state", state])
        if args_obj is not None:
            cli.extend(["--args", json.dumps(args_obj)])
        if extra_cli:
            cli.extend(extra_cli)
        stdout, stderr, records = self.run_scribe(cli, expect_rc=expect_rc)
        self.assertEqual(len(records), 1, f"expected 1 JSONL record, got {records}")
        conns, reqs = self.server.snapshot()
        return records[0], stdout, stderr, conns, reqs

    def assert_single_fixed_get(self, conns: int, reqs: list[dict]) -> None:
        self.assertEqual(conns, 1, f"expected 1 TCP connection, got {conns}")
        self.assertEqual(len(reqs), 1, f"expected 1 HTTP request, got {reqs}")
        self.assertEqual(reqs[0]["method"], "GET")
        self.assertEqual(reqs[0]["path"], "/status.jsp")
        hdrs = reqs[0]["headers"]
        for forbidden in ("authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"):
            self.assertNotIn(forbidden, hdrs, f"credential header sent: {forbidden}")

    def assert_inventory_invariants(
        self,
        rec: dict,
        raw_output: str,
        forbidden_substrings: list[str],
    ) -> None:
        self.assertEqual(rec.get("verdict"), "unknown")
        output = rec.get("output") or {}
        self.assertEqual(output.get("findings") or [], [])
        if rec.get("status") == "completed":
            data = output["data"]
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["module"]["id"], "hadoop-secondary-namenode-info")
            self.assertEqual(data["module"]["transport"], "tcp")
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["reason"]["status"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertEqual(data["io"]["requests_attempted"], 1)
        for sentinel in forbidden_substrings:
            self.assertNotIn(sentinel, raw_output, f"sensitive identifier leaked into output: {sentinel!r}")

    def test_01_static_check_list_modules_plan_and_byte_recompose(self) -> None:
        _, _, check_recs = self.run_scribe(["--check"])
        self.assertEqual(len(check_recs), 1)
        self.assertEqual(check_recs[0]["status"], "checked")

        _, _, list_recs = self.run_scribe(["--list-modules"])
        self.assertEqual(len(list_recs), 1)
        self.assertEqual(list_recs[0]["dialect"], "sirius")
        self.assertEqual(list_recs[0]["match"], {"protocols": ["tcp"]})
        self.assertEqual(list_recs[0]["warnings"], [])

        _, _, plan_recs = self.run_scribe(
            ["--plan", "--host", "127.0.0.1", "--port", str(self.server.port), "--protocol", "tcp"]
        )
        conns, reqs = self.server.snapshot()
        MEASURED_RUNS.append(("plan_zero_wire", len(reqs), plan_recs[0]["status"], plan_recs[0]["verdict"], "planned"))
        self.assertEqual(conns, 0)
        self.assertEqual(reqs, [])
        self.assertEqual(plan_recs[0]["status"], "skipped")

        spec_source = SPEC_PATH.read_text(encoding="utf-8")
        composed_a = compose.compose_source(spec_source)
        composed_b = compose.compose_source(spec_source)
        actual = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertEqual(composed_a, composed_b)
        self.assertEqual(actual, composed_a, "scribe/hadoop-secondary-namenode-info.lua drifted from compose.py output")

    def test_02_positive_classic_2x_optional_version_and_truncated_after_summary(self) -> None:
        # 1) Classic 0.20.2 Secondary NameNode with Checkpoint Size + privacy sentinels.
        fix = self.fixtures["positive_classic_0_20"]
        self.server.configure_fixture(fix)
        rec, stdout, stderr, conns, reqs = self.exec_target(service="hadoop-secondary-namenode")
        data = rec["output"]["data"]
        obs = data["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_classic_0_20", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))

        self.assert_single_fixed_get(conns, reqs)
        self.assert_inventory_invariants(rec, stdout + stderr, fix["forbidden_in_output"])
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "observation_only")

        obs_id = data["identity"]["observed"]
        self.assertEqual(obs_id["service"], "hadoop-secondary-namenode")
        self.assertEqual(obs_id["product"], "Apache Hadoop")
        self.assertEqual(obs_id["version"], "0.20.2")
        self.assertEqual(obs_id["confidence"], "high")

        self.assertEqual(obs["request_path"], "/status.jsp")
        self.assertEqual(obs["classification"], "secondary_namenode_status")
        self.assertEqual(obs["role"], "secondary_namenode")
        self.assertTrue(obs["complete_status_page"])
        self.assertFalse(obs["body_truncated"])
        self.assertEqual(obs["version"], "0.20.2")
        self.assertEqual(obs["revision"], "f415ef415ef415ef415ef415ef415ef415ef415e")
        self.assertEqual(obs["compiled_date"], "Wed May 11 22:33:44 PDT 2011")
        self.assertTrue(obs["compiled_builder_omitted"])
        self.assertEqual(obs["started"], "Wed May 11 22:33:44 PDT 2011")
        self.assertTrue(obs["logs_link_present"])
        self.assertEqual(
            obs["checkpoint"],
            {
                "namenode_address_reported": True,
                "last_checkpoint_status": "recorded",
                "last_checkpoint": "Wed May 11 22:33:44 PDT 2011",
                "period_seconds": 3600,
                "size": "64 MB",
                "size_bytes": 67108864,
            },
        )

        # 2) Hadoop 2.7.3 with Checkpoint Transactions, Checkpoint Dirs/Edits Dirs counts, and relative age.
        fix2 = self.fixtures["positive_hadoop_2x_txns_and_dirs"]
        self.server.configure_fixture(fix2)
        rec2, stdout2, stderr2, conns2, reqs2 = self.exec_target()
        data2 = rec2["output"]["data"]
        obs2 = data2["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_hadoop_2x_txns_and_dirs", len(reqs2), rec2["status"], rec2["verdict"], data2["assessment"]["outcome"]))

        self.assert_single_fixed_get(conns2, reqs2)
        self.assert_inventory_invariants(rec2, stdout2 + stderr2, fix2["forbidden_in_output"])
        self.assertEqual(data2["assessment"]["outcome"], "observed")
        self.assertEqual(data2["identity"]["observed"]["version"], "2.7.3")
        self.assertEqual(obs2["role"], "secondary_namenode")
        self.assertEqual(obs2["compiled_date"], "2016-08-18T01:50Z")
        self.assertTrue(obs2["compiled_builder_omitted"])
        self.assertEqual(
            obs2["checkpoint"],
            {
                "namenode_address_reported": True,
                "last_checkpoint_status": "recorded",
                "last_checkpoint": "Thu Oct 12 09:15:00 UTC 2017",
                "last_checkpoint_age_seconds": 120,
                "period_seconds": 3600,
                "transactions": 1000000,
                "dir_count": 2,
                "edits_dir_count": 1,
            },
        )

        # 3) Never-checkpointed Secondary NameNode with no version table (optional version).
        fix3 = self.fixtures["positive_never_checkpointed_no_version"]
        self.server.configure_fixture(fix3)
        rec3, stdout3, stderr3, conns3, reqs3 = self.exec_target()
        data3 = rec3["output"]["data"]
        obs3 = data3["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_never_checkpointed", len(reqs3), rec3["status"], rec3["verdict"], data3["assessment"]["outcome"]))

        self.assert_single_fixed_get(conns3, reqs3)
        self.assert_inventory_invariants(rec3, stdout3 + stderr3, fix3["forbidden_in_output"])
        self.assertEqual(data3["assessment"]["outcome"], "observed")
        self.assertEqual(data3["identity"]["observed"]["service"], "hadoop-secondary-namenode")
        self.assertNotIn("version", data3["identity"]["observed"])
        self.assertEqual(obs3["checkpoint"]["last_checkpoint_status"], "never")
        self.assertNotIn("last_checkpoint", obs3["checkpoint"])
        self.assertEqual(obs3["checkpoint"]["period_seconds"], 1800)
        self.assertEqual(obs3["checkpoint"]["transactions"], 0)

        # 4) Truncated after checkpoint summary (> 16 KiB trailing paths/padding).
        trailing_rows = "".join(
            f"<!-- /srv/vault/snn_secret_dir_{i:04d} host-{i:04d}.corp.internal -->\n"
            for i in range(320)
        )
        large_body = (
            "<html><head><title>Hadoop SecondaryNameNode snn-big.corp.internal:50090</title></head><body>"
            "<h1>SecondaryNameNode 'snn-big.corp.internal:50090'</h1>"
            "<table><tr><td>Version:</td><td>1.2.1, r1503152</td></tr>"
            "<tr><td>Compiled:</td><td>Mon Jul 22 15:23:09 UTC 2013 by bigbuilder from secret-branch</td></tr></table>"
            "<pre>\n"
            "NameNode Address    : nn-big.corp.internal/10.55.0.10:8020\n"
            "Start Time          : Mon Jul 22 16:00:00 UTC 2013\n"
            "Last Checkpoint Time: Mon Jul 22 17:00:00 UTC 2013\n"
            "Checkpoint Period   : 3600 seconds\n"
            "Checkpoint Size     : 128 MB (= 134217728 bytes)\n"
            "</pre>"
            + trailing_rows
            + "</body></html>"
        )
        self.server.configure(status=200, body=large_body)
        rec4, stdout4, stderr4, conns4, reqs4 = self.exec_target()
        data4 = rec4["output"]["data"]
        obs4 = data4["assessment"]["observations"]
        MEASURED_RUNS.append(("positive_truncated_after_summary", len(reqs4), rec4["status"], rec4["verdict"], data4["assessment"]["outcome"]))

        self.assert_single_fixed_get(conns4, reqs4)
        self.assert_inventory_invariants(
            rec4,
            stdout4 + stderr4,
            [
                "snn-big.corp.internal",
                "nn-big.corp.internal",
                "10.55.0.10",
                "bigbuilder",
                "secret-branch",
                "/srv/vault/snn_secret_dir_0000",
            ],
        )
        self.assertEqual(data4["assessment"]["outcome"], "observed")
        self.assertEqual(data4["assessment"]["confidence"], "medium")
        self.assertTrue(obs4["body_truncated"])
        self.assertFalse(obs4["complete_status_page"])
        self.assertEqual(obs4["version"], "1.2.1")
        self.assertEqual(obs4["checkpoint"]["period_seconds"], 3600)
        self.assertEqual(obs4["checkpoint"]["size"], "128 MB")

    def test_untrusted_build_and_header_fields_are_omitted(self) -> None:
        body = self.fixtures["positive_classic_0_20"]["body"]
        body = body.replace("f415ef415ef415ef415ef415ef415ef415ef415e", "privateBuilder")
        body = body.replace("Wed May 11 22:33:44 PDT 2011", "internalUser 22:33")
        for version in ("0.20.2", "0.20.2-privateBranch", "10.12.34.56"):
            with self.subTest(version=version):
                self.server.configure(body=body.replace("0.20.2", version))
                rec, stdout, stderr, conns, reqs = self.exec_target()
                self.assert_single_fixed_get(conns, reqs)
                self.assert_inventory_invariants(rec, stdout + stderr, ["privateBuilder", "internalUser", "privateBranch", "10.12.34.56"])
                self.assertEqual(rec["output"]["data"]["assessment"]["outcome"], "observed")
                obs = rec["output"]["data"]["assessment"]["observations"]
                self.assertEqual(obs.get("version"), "0.20.2" if version == "0.20.2" else None)
                for key in ("revision", "compiled_date", "started"):
                    self.assertNotIn(key, obs)
                self.assertNotIn("last_checkpoint", obs["checkpoint"])
        self.server.configure(status=401, headers=[
            ("Content-Type", "application/privatebuilder"),
            ("WWW-Authenticate", "privatebuilder"),
        ])
        rec, stdout, stderr, conns, reqs = self.exec_target()
        self.assert_single_fixed_get(conns, reqs)
        self.assert_inventory_invariants(rec, stdout + stderr, ["privatebuilder"])

    def test_03_wrong_daemon_and_negative_controls_with_supplied_identity(self) -> None:
        cases = [
            ("wrong_daemon_namenode", "not_matched", "schema_not_matched"),
            ("wrong_daemon_datanode", "not_matched", "schema_not_matched"),
            ("wrong_daemon_jobtracker", "not_matched", "schema_not_matched"),
            ("wrong_daemon_tasktracker", "not_matched", "schema_not_matched"),
            ("control_404", "not_matched", "endpoint_not_found"),
            ("control_generic_200", "not_matched", "schema_not_matched"),
            ("control_soft_404_tricky", "not_matched", "soft_404"),
            ("control_non_html_json", "not_matched", "non_html_response"),
            ("control_single_marker_only", "inconclusive", "insufficient_corroboration"),
        ]
        for name, expected_outcome, expected_reason in cases:
            with self.subTest(fixture=name):
                fix = self.fixtures[name]
                self.server.configure_fixture(fix)
                # Supply hadoop-secondary-namenode + Apache Hadoop to prove supplied identity never forces observed identity.
                rec, stdout, stderr, conns, reqs = self.exec_target(
                    service="hadoop-secondary-namenode",
                    product="Apache Hadoop",
                )
                data = rec["output"]["data"]
                MEASURED_RUNS.append((name, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))

                self.assert_single_fixed_get(conns, reqs)
                self.assert_inventory_invariants(rec, stdout + stderr, fix["forbidden_in_output"])
                self.assertEqual(data["assessment"]["outcome"], expected_outcome)
                self.assertEqual(data["reason"]["code"], expected_reason)
                self.assertEqual(data["identity"]["supplied"]["service"], "hadoop-secondary-namenode")
                self.assertEqual(data["identity"]["supplied"]["product"], "Apache Hadoop")
                self.assertEqual(data["identity"]["observed"]["confidence"], "none")
                self.assertNotIn("service", data["identity"]["observed"])
                self.assertNotIn("product", data["identity"]["observed"])

    def test_04_denied_auth_and_redirect_not_followed(self) -> None:
        cases = [
            ("denied_401", "authentication_required"),
            ("denied_403", "access_denied"),
            ("denied_302_redirect", "redirect_not_followed"),
            ("denied_200_login_wall", "login_page_detected"),
        ]
        for name, expected_reason in cases:
            with self.subTest(fixture=name):
                fix = self.fixtures[name]
                self.server.configure_fixture(fix)
                rec, stdout, stderr, conns, reqs = self.exec_target()
                data = rec["output"]["data"]
                MEASURED_RUNS.append((name, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))

                self.assert_single_fixed_get(conns, reqs)
                self.assert_inventory_invariants(rec, stdout + stderr, fix["forbidden_in_output"])
                self.assertEqual(data["assessment"]["outcome"], "inconclusive")
                self.assertEqual(data["reason"]["code"], expected_reason)
                self.assertEqual(data["identity"]["observed"]["confidence"], "none")
                self.assertNotIn("product", data["identity"]["observed"])
                if name == "denied_401":
                    self.assertEqual(data["assessment"]["observations"]["auth_scheme"], "basic")
                if name == "denied_302_redirect":
                    self.assertTrue(data["assessment"]["observations"]["redirect_location_present"])

    def test_05_malformed_partial_truncated_and_non_http(self) -> None:
        # 1) Empty 200
        self.server.configure_fixture(self.fixtures["malformed_empty_200"])
        rec, stdout, stderr, conns, reqs = self.exec_target()
        data = rec["output"]["data"]
        MEASURED_RUNS.append(("malformed_empty_200", len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns, reqs)
        self.assert_inventory_invariants(rec, stdout + stderr, [])
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["reason"]["code"], "empty_response_body")

        # 2) Binary / control-byte 200
        self.server.configure(
            status=200,
            headers=[("Content-Type", "text/html")],
            body=b"\x00\x01\x02\x03\x04\x05\x06\x07\x00Hadoop SecondaryNameNode secret_bin_host",
        )
        rec_b, stdout_b, stderr_b, conns_b, reqs_b = self.exec_target()
        data_b = rec_b["output"]["data"]
        MEASURED_RUNS.append(("malformed_binary_200", len(reqs_b), rec_b["status"], rec_b["verdict"], data_b["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns_b, reqs_b)
        self.assert_inventory_invariants(rec_b, stdout_b + stderr_b, ["secret_bin_host"])
        self.assertEqual(data_b["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data_b["reason"]["code"], "malformed_response")

        # 3) Short unclosed partial HTML
        fix_p = self.fixtures["malformed_unclosed_partial"]
        self.server.configure_fixture(fix_p)
        rec_p, stdout_p, stderr_p, conns_p, reqs_p = self.exec_target()
        data_p = rec_p["output"]["data"]
        MEASURED_RUNS.append(("malformed_unclosed_partial", len(reqs_p), rec_p["status"], rec_p["verdict"], data_p["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns_p, reqs_p)
        self.assert_inventory_invariants(rec_p, stdout_p + stderr_p, fix_p["forbidden_in_output"])
        self.assertEqual(data_p["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data_p["reason"]["code"], "partial_response")

        # 4) Truncated before corroborating markers (> 16 KiB leading padding)
        padded_body = (
            "<html><head><title>Hadoop SecondaryNameNode snn-pad.internal:50090</title></head><body>"
            + ("<!-- " + ("P" * 18000) + " -->")
            + "<table><tr><td>Version:</td><td>0.20.2, abcdef1234</td></tr></table>"
            + "<pre>\nCheckpoint Period: 3600 seconds\nCheckpoint Size: 64 MB\n</pre></body></html>"
        )
        self.server.configure(status=200, body=padded_body)
        rec_t, stdout_t, stderr_t, conns_t, reqs_t = self.exec_target()
        data_t = rec_t["output"]["data"]
        MEASURED_RUNS.append(("malformed_truncated_before_markers", len(reqs_t), rec_t["status"], rec_t["verdict"], data_t["assessment"]["outcome"]))
        self.assert_single_fixed_get(conns_t, reqs_t)
        self.assert_inventory_invariants(rec_t, stdout_t + stderr_t, ["snn-pad.internal", "abcdef1234"])
        self.assertEqual(data_t["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data_t["reason"]["code"], "response_truncated")
        self.assertTrue(data_t["assessment"]["observations"]["body_truncated"])
        self.assertEqual(data_t["identity"]["observed"]["confidence"], "none")

        # 5) Non-HTTP banner (SSH) -> 1 TCP connection, unavailable
        rec_s, stdout_s, stderr_s, _, _ = self.exec_target(port=self.non_http_server.port, service="unknown")
        data_s = rec_s["output"]["data"]
        MEASURED_RUNS.append(("malformed_non_http_banner", self.non_http_server.connections, rec_s["status"], rec_s["verdict"], data_s["assessment"]["outcome"]))
        self.assertEqual(self.non_http_server.connections, 1)
        self.assert_inventory_invariants(rec_s, stdout_s + stderr_s, [])
        self.assertEqual(data_s["assessment"]["outcome"], "unavailable")
        self.assertEqual(data_s["io"]["requests_failed"], 1)

    def test_06_permissive_missing_identity_unknown_and_off_port(self) -> None:
        self.assertNotIn(self.server.port, (50090, 50091, 9868, 9869))
        fix = self.fixtures["positive_classic_0_20"]
        for label, service_arg, product_arg, extra_cli in [
            ("permissive_missing_identity_offport", None, None, []),
            ("permissive_unknown_service_offport", "unknown", None, []),
            ("permissive_unfamiliar_service_product", "custom-portal", "MysteryBox", []),
            ("permissive_strict_id_cli_flag", "custom-portal", None, ["--strict-identification"]),
        ]:
            with self.subTest(case=label):
                self.server.configure_fixture(fix)
                rec, stdout, stderr, conns, reqs = self.exec_target(
                    service=service_arg,
                    product=product_arg,
                    extra_cli=extra_cli,
                )
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_inventory_invariants(rec, stdout + stderr, fix["forbidden_in_output"])
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
                self.assertEqual(data["assessment"]["outcome"], "observed")
                self.assertEqual(data["identity"]["observed"]["service"], "hadoop-secondary-namenode")
                self.assertEqual(data["identity"]["observed"]["product"], "Apache Hadoop")

    def test_07_zero_wire_disabled_strict_mismatch_and_invalid_args(self) -> None:
        fix = self.fixtures["positive_classic_0_20"]
        zero_wire_skips = [
            ("zero_wire_disabled", dict(service="hadoop-secondary-namenode", args_obj={"dispatch_mode": "disabled"}), "code=dispatch_disabled"),
            ("zero_wire_strict_missing_id", dict(service=None, args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_missing"),
            ("zero_wire_strict_unknown_svc", dict(service="unknown", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_missing"),
            ("zero_wire_strict_mismatch_svc", dict(service="ssh", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("zero_wire_strict_mismatch_prod", dict(service="http", product="nginx", args_obj={"dispatch_mode": "identity-filtered"}), "code=identity_mismatch"),
            ("zero_wire_udp", dict(service="http", protocol="udp"), ""),
            ("zero_wire_closed", dict(service="http", state="closed"), "code=endpoint_closed"),
            ("zero_wire_filtered", dict(service="http", state="filtered"), "code=endpoint_filtered"),
            ("zero_wire_port_zero", dict(service="http", port=0), "code=invalid_port"),
        ]
        for label, kwargs, expected_log in zero_wire_skips:
            with self.subTest(case=label):
                self.server.configure_fixture(fix)
                rec, stdout, stderr, conns, reqs = self.exec_target(**kwargs)
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], "skipped"))
                self.assertEqual(conns, 0, f"{label} opened a TCP connection")
                self.assertEqual(reqs, [], f"{label} sent requests: {reqs}")
                self.assertEqual(rec["status"], "skipped")
                self.assert_inventory_invariants(rec, stdout + stderr, [])
                if expected_log:
                    self.assertIn(expected_log, rec["output"].get("logs", ""))

        # Strict identity-filtered runs on matching service or product (1 request).
        for label, kwargs in [
            ("strict_matching_service", dict(service="hadoop-secondary-namenode", args_obj={"dispatch_mode": "identity-filtered"})),
            ("strict_matching_product", dict(product="Apache Hadoop", args_obj={"dispatch_mode": "identity-filtered"})),
        ]:
            with self.subTest(case=label):
                self.server.configure_fixture(fix)
                rec, stdout, stderr, conns, reqs = self.exec_target(**kwargs)
                data = rec["output"]["data"]
                MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], data["assessment"]["outcome"]))
                self.assert_single_fixed_get(conns, reqs)
                self.assert_inventory_invariants(rec, stdout + stderr, fix["forbidden_in_output"])
                self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")
                self.assertEqual(data["assessment"]["outcome"], "observed")

        # Unsupported path override and credential-like args fail cleanly with 0 wire sends and zero secret leakage.
        for label, bad_args, secret_sentinels in [
            ("zero_wire_reject_path_override", {"path": "/logs/"}, ["/logs/"]),
            (
                "zero_wire_reject_credential_args",
                {"username": "SECRET_ARG_USER", "password": "SECRET_ARG_PASS", "token": "SECRET_ARG_TOKEN"},
                ["SECRET_ARG_USER", "SECRET_ARG_PASS", "SECRET_ARG_TOKEN"],
            ),
            ("zero_wire_invalid_dispatch_mode", {"dispatch_mode": "aggressive"}, []),
        ]:
            with self.subTest(case=label):
                self.server.configure_fixture(fix)
                rec_e, stdout_e, stderr_e, conns_e, reqs_e = self.exec_target(args_obj=bad_args, expect_rc=1)
                MEASURED_RUNS.append((label, len(reqs_e), rec_e["status"], rec_e["verdict"], "error"))
                self.assertEqual(conns_e, 0)
                self.assertEqual(reqs_e, [])
                self.assertEqual(rec_e["status"], "error")
                self.assert_inventory_invariants(rec_e, stdout_e + stderr_e, secret_sentinels)

    def test_08_confidence_gated_skip_conflicting_product_at(self) -> None:
        fix = self.fixtures["positive_classic_0_20"]
        reports_confidence = False
        with tempfile.TemporaryDirectory(prefix="snn-facts-") as tmp:
            facts_path = pathlib.Path(tmp) / "facts.json"
            for label, product, score in [
                ("confidence_weak_conflict", "nginx", 0.4),
                ("confidence_strong_conflict", "nginx", 0.95),
                ("confidence_strong_matching", "Apache Hadoop", 0.95),
            ]:
                with self.subTest(case=label):
                    self.server.configure_fixture(fix)
                    facts_path.write_text(
                        json.dumps([
                            {
                                "host": "127.0.0.1",
                                "port": self.server.port,
                                "protocol": "tcp",
                                "service": "http",
                                "product": product,
                                "confidence": score,
                            }
                        ]),
                        encoding="utf-8",
                    )
                    stdout, stderr, recs = self.run_scribe(
                        [
                            "--facts",
                            str(facts_path),
                            "--args",
                            json.dumps({"skip_conflicting_product_at": 0.9}),
                        ]
                    )
                    conns, reqs = self.server.snapshot()
                    rec = recs[0]
                    if label == "confidence_weak_conflict" and rec["status"] == "completed":
                        reports_confidence = (
                            rec["output"]["data"]["identity"]["supplied"].get("confidence") == score
                        )
                    expect_skip = (label == "confidence_strong_conflict") and reports_confidence
                    outcome = "skipped" if expect_skip else rec["output"]["data"]["assessment"]["outcome"]
                    MEASURED_RUNS.append((label, len(reqs), rec["status"], rec["verdict"], outcome))
                    self.assertEqual(rec["status"], "skipped" if expect_skip else "completed")
                    self.assertEqual(conns, 0 if expect_skip else 1)
                    self.assertEqual(len(reqs), 0 if expect_skip else 1)
                    if not expect_skip:
                        self.assert_single_fixed_get(conns, reqs)
                    self.assert_inventory_invariants(rec, stdout + stderr, fix["forbidden_in_output"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HadoopSecondaryNameNodeInfoTest)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print(f"\nCLI: {SCRIBE_CLI}")
    print("Measured loopback requests per scenario:")
    for name, count, status, verdict, outcome in MEASURED_RUNS:
        print(f"  {name:38s} requests={count} status={status:9s} verdict={verdict:8s} outcome={outcome}")
    raise SystemExit(0 if result.wasSuccessful() else 1)
