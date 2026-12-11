#!/usr/bin/env python3
"""Exercise the rsync listing observation against local TCP fixtures."""

import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "rsync-list-modules.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe")
DAEMON = os.environ.get("RSYNC_DAEMON")
EXPECT_CONFIDENCE = os.environ.get("SCRIBE_EXPECT_CONFIDENCE")
REQUEST = b"@RSYNCD: 29\n\n"
GREETING = b"@RSYNCD: 32.0 fixturehash md4\n"
EXIT = b"@RSYNCD: EXIT\n"
ROW = b"demo           \tfixture-private-comment\n"


class RsyncHandler(StreamRequestHandler):
    timeout = 4

    def handle(self):
        request = self.rfile.readline(4096) + self.rfile.readline(4096)
        try:
            for index, fragment in enumerate(self.server.fragments):
                if index:
                    time.sleep(0.02)
                self.request.sendall(fragment)
            if self.server.send_eof:
                self.request.shutdown(socket.SHUT_WR)
            while chunk := self.rfile.read(4096):
                request += chunk
        except (BrokenPipeError, ConnectionResetError):
            # A transport overflow lets the host close before the last write.
            pass
        finally:
            self.server.requests.append(request)


class RsyncListingTest(unittest.TestCase):
    def run_cli(self, endpoint, args=None):
        with tempfile.TemporaryDirectory() as directory:
            facts_path = Path(directory) / "facts.json"
            facts_path.write_text(json.dumps([endpoint]), encoding="utf-8")
            return subprocess.run(
                [CLI, "--dialect", "sirius", "--script", str(SCRIPT),
                 "--facts", str(facts_path), "--args", json.dumps(args or {}),
                 "--timeout", "2s"],
                capture_output=True, text=True, timeout=10, check=False,
            )

    def run_fixture(self, response, *, expected="completed", args=None, send_eof=True, **facts):
        with TCPServer(("127.0.0.1", 0), RsyncHandler) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as secondary, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            host, port = server.server_address
            self.assertGreater(port, 1024)
            secondary.bind((host, 0))
            secondary.listen()
            secondary_port = secondary.getsockname()[1]
            udp.bind((host, port))
            fragments = response(secondary_port) if callable(response) else response
            server.fragments = (fragments,) if isinstance(fragments, bytes) else fragments
            server.requests = []
            server.send_eof = send_eof

            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = self.run_cli(endpoint, args)
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket, secondary, udp], [], [], 0)[0],
                             "unexpected extra TCP connection or UDP packet")
            self.assertEqual(server.requests, [REQUEST] if expected == "completed" else [])

        if not send_eof and proc.returncode:
            return self.assert_record(proc, "error")
        return self.assert_record(proc, expected)

    def assert_record(self, proc, expected):
        output_text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), output_text)
        for sentinel in ("fixture-private-", "fixturehash"):
            self.assertNotIn(sentinel, output_text)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        output = record.get("output") or {}
        self.assertFalse(record.get("findings"))
        self.assertFalse(output.get("findings"))
        if expected == "skipped":
            return output
        if expected == "error":
            return record["error"]
        data = output["data"]
        self.assertEqual(data["module"]["id"], "rsync-list-modules")
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["requests_succeeded"] + data["io"]["requests_failed"], 1)
        return data

    def assert_count(self, data, count):
        self.assertEqual(data["reason"]["code"], "observed", data)
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["assessment"]["observations"], {"listing_row_count": count})

    def assert_inconclusive(self, data, reason):
        self.assertEqual(data["reason"]["code"], reason, data)
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["assessment"]["confidence"], "none")
        self.assertNotIn("observations", data["assessment"])

    def test_empty_and_multirow_listings(self):
        self.assert_count(self.run_fixture(b"@RSYNCD: 29\n" + EXIT), 0)
        self.assert_count(self.run_fixture(GREETING + b"fixture-private-welcome\n\n" + EXIT), 0)
        self.assert_count(self.run_fixture(b"@RSYNCD: 31.0\n" + ROW + EXIT), 1)

        def response(secondary_port):
            url = f"rsync://127.0.0.1:{secondary_port}/fixture-private-link".encode()
            return (GREETING + ROW + b"fixture-private-name with + symbols\t" + url + b"\n"
                    + b"short\t\n" + b"export with gap\tfixture-private-tab\tcomment\n"
                    + b"\xc3\xa9cho          \t\n" + EXIT)

        data = self.run_fixture(response, host="listing.invalid", ip="127.0.0.1", service="http")
        self.assert_count(data, 5)
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")

    def test_motd_boundary_and_indistinguishable_rows(self):
        self.assert_count(self.run_fixture(GREETING + ROW + b"\n" + EXIT), 0)
        self.assert_count(self.run_fixture(GREETING + ROW + b"\n" + ROW + EXIT), 1)
        self.assert_count(self.run_fixture(GREETING + b"fixture-private-welcome\n" + ROW + EXIT), 1)
        self.assert_count(self.run_fixture(GREETING + ROW + EXIT), 1)
        self.assert_inconclusive(
            self.run_fixture(GREETING + b"fixture-private-welcome\n" + EXIT), "ambiguous_menu"
        )

    def test_reject_decoys_and_malformed_listings(self):
        for greeting in (
            b"", b"220 fixture-private-smtp\n", b"HTTP/1.1 200 OK\r\n\r\n",
            b"\n" + GREETING, b"@RSYNCD: 24\n", b"@RSYNCD: +29\n",
            b"@RSYNCD: 29oops\n", b"@RSYNCD: 32\n", b"@RSYNCD: 32.0\n",
            b"@RSYNCD: 31..0\n", b"@RSYNCD: EXIT\n",
        ):
            with self.subTest(greeting=greeting):
                self.assert_inconclusive(self.run_fixture(greeting + ROW + EXIT), "invalid_greeting")
        for row in (
            b"https://fixture-private-url.invalid/\tcomment\n", b"bad/name\tcomment\n",
            b"bad]name\tcomment\n", b"  leading\tcomment\n", b"double  space\tcomment\n",
            b"short  \tcomment\n", b"\tcomment without name\n",
            b"g l o b a l\tfixture-private-comment\n",
        ):
            with self.subTest(row=row):
                self.assert_inconclusive(self.run_fixture(GREETING + row + ROW + EXIT), "ambiguous_menu")
        self.assert_inconclusive(self.run_fixture(GREETING + ROW + b"fixture-private-text\n" + EXIT),
                                 "ambiguous_menu")
        self.assert_inconclusive(self.run_fixture(GREETING + b"nul\x00\tcomment\n" + EXIT),
                                 "invalid_menu")

    def test_error_and_handshake_controls(self):
        for control in (
            b"@ERROR: fixture-private-error\n", b"@RSYNCD: AUTHREQD fixture-private-challenge\n",
            b"@RSYNCD: OK\n", GREETING,
        ):
            with self.subTest(control=control):
                self.assert_inconclusive(
                    self.run_fixture(GREETING + ROW + control + b"\n" + EXIT), "unexpected_control"
                )

    def test_partial_trailing_and_fragmented_responses(self):
        for body in (b"", ROW, ROW[:-1], ROW + EXIT[:-1], ROW + b"@RSYNCD: EX"):
            with self.subTest(body=body):
                self.assert_inconclusive(self.run_fixture(GREETING + body), "incomplete_menu")
        for extra in (b"\n", b"x", ROW, EXIT):
            with self.subTest(extra=extra):
                self.assert_inconclusive(self.run_fixture((GREETING + ROW + EXIT, extra)), "invalid_menu")
        reply = (GREETING + ROW + EXIT).replace(b"\n", b"\r\n")
        cuts = (reply[:6], reply[6:31], reply[31:-9], reply[-9:-1], reply[-1:])
        self.assert_count(self.run_fixture(cuts), 1)

    def test_inspection_limit(self):
        def response(size):
            base = GREETING + ROW + EXIT
            return base.replace(b"comment", b"comment" + b"x" * (size - len(base)), 1)

        for size, expected in ((16384, None), (16385, "response_incomplete"),
                               (65536, "response_incomplete"), (65537, "transport_error")):
            with self.subTest(size=size):
                data = self.run_fixture(response(size))
                if expected:
                    self.assert_inconclusive(data, expected)
                else:
                    self.assert_count(data, 1)
                self.assertEqual(data["io"]["bytes_received"], 0 if size == 65537 else size)
        self.assert_count(self.run_fixture(GREETING + b"a\t\n" * 5400 + EXIT), 5400)

    def test_terminator_without_eof(self):
        result = self.run_fixture(GREETING + ROW + EXIT, send_eof=False)
        if isinstance(result, str):
            self.assertRegex(result, r"time limit|deadline exceeded")
        else:
            self.assert_inconclusive(result, "transport_error")

    def test_zero_wire_skips_and_identity_filtered_admission(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for facts, code in (
            ({"args": strict}, "identity_missing"),
            ({"args": strict, "service": "rsync-proxy"}, "identity_mismatch"),
            ({"args": strict, "service": "rsync", "product": "unrelated"}, "identity_mismatch"),
            ({"args": strict, "service": "http", "product": "rsync"}, "identity_mismatch"),
            ({"args": {"dispatch_mode": "disabled"}, "service": "rsync"}, "dispatch_disabled"),
            ({"protocol": "udp"}, None),
            ({"state": "closed"}, "endpoint_closed"),
            ({"state": "filtered"}, "endpoint_filtered"),
            ({"port": 0}, "invalid_port"),
            ({"tls": True}, "tls_forbidden"),
        ):
            with self.subTest(facts=facts):
                output = self.run_fixture(GREETING + ROW + EXIT, expected="skipped", **facts)
                if code:
                    self.assertIn(f"code={code}", output["logs"])
                else:
                    self.assertIn("script hints exclude", output["skip_reason"])
        for facts in ({"service": " RSYNC "}, {"product": "rsyncd"}):
            with self.subTest(facts=facts):
                data = self.run_fixture(GREETING + ROW + EXIT, args=strict, **facts)
                self.assert_count(data, 1)
                self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")

    def test_optional_product_confidence_filter(self):
        response = GREETING + EXIT
        args = {"skip_conflicting_product_at": 0.9}
        weak = self.run_fixture(response, args=args, product="unrelated", confidence=0.89)
        self.assert_count(weak, 0)
        self.assert_count(self.run_fixture(response, args=args, product="rsync", confidence=1), 0)
        has_confidence = "confidence" in weak["identity"]["supplied"]
        if EXPECT_CONFIDENCE is not None:
            self.assertEqual(EXPECT_CONFIDENCE, "1" if has_confidence else "0")
        if has_confidence:
            self.assertEqual(weak["identity"]["supplied"]["confidence"], 0.89)
            output = self.run_fixture(response, expected="skipped", args=args,
                                      service="rsync", product="unrelated", confidence=0.9)
            self.assertIn("code=conflicting_product", output["logs"])
        else:
            self.assert_count(self.run_fixture(response, args=args, service="rsync",
                                              product="unrelated", confidence=0.9), 0)

    def test_custom_arguments_rejected_before_connecting(self):
        for args in (
            {"module": "fixture-private-module"}, {"path": "/fixture-private-path"},
            {"password": "fixture-private-password"}, {"username": "fixture-private-user"},
            {"payload": "fixture-private-payload"}, {"hash": "fixture-private-hash"},
            {"transfer_args": {"recursive": True}}, {"host": "127.0.0.2"}, {"port": 873},
            {"read_bytes": 16}, {"dispatch_mode": "disabled", "module": "fixture-private-module"},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0},
        ):
            with self.subTest(args=args):
                error = self.run_fixture(GREETING + EXIT, expected="error", args=args)
                self.assertTrue(any(message in error for message in (
                    "Unsupported argument", "unsupported dispatch_mode", "skip_conflicting_product_at",
                )), error)

    @unittest.skipUnless(DAEMON, "set RSYNC_DAEMON to an upstream rsync binary")
    def test_upstream_daemon(self):
        class DaemonHandler(StreamRequestHandler):
            def handle(self):
                self.server.connections += 1
                subprocess.run(
                    [DAEMON, "--daemon", f"--config={self.server.config}"],
                    stdin=self.request, stdout=self.request, stderr=subprocess.PIPE,
                    timeout=4, check=False,
                )

        for motd, listed, expected in (
            (b"", False, 0),
            (b"fixture-private-welcome without newline", True, 2),
            (ROW, True, 2),
            (ROW, False, 0),
            (ROW[:-1], False, 1),
        ):
            with self.subTest(motd=motd, listed=listed), tempfile.TemporaryDirectory() as directory, \
                    TCPServer(("127.0.0.1", 0), DaemonHandler) as server:
                root = Path(directory)
                server.config = root / "rsyncd.conf"
                server.connections = 0
                prefix = f"log file = {root / 'daemon.log'}\nreverse lookup = no\n"
                if motd:
                    (root / "motd").write_bytes(motd)
                    prefix += f"motd file = {root / 'motd'}\n"
                (root / "export").mkdir()
                modules = ("[fixture-private-longname]\n", "[demo  module]\n")
                parameters = (f"path = {root / 'export'}\nread only = yes\n"
                              f"list = {'yes' if listed else 'no'}\n")
                server.config.write_text(prefix + "".join(module + parameters for module in modules))
                host, port = server.server_address
                thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
                thread.start()
                try:
                    proc = self.run_cli({"host": host, "port": port, "protocol": "tcp", "state": "open"})
                finally:
                    server.shutdown()
                    thread.join()
                self.assertFalse(select([server.socket], [], [], 0)[0])
                self.assertEqual(server.connections, 1)
                self.assert_count(self.assert_record(proc, "completed"), expected)
                self.assertEqual((root / "daemon.log").read_text().count("module-list request"), 1)

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring" / "compose.py"),
                 "--spec", str(HERE / "rsync-list-modules.spec.lua"), "--output", str(output),
                 "--check-with", CLI],
                check=True, capture_output=True, timeout=10,
            )
            self.assertEqual(output.read_bytes(), SCRIPT.read_bytes())
        listing = subprocess.run(
            [CLI, "--list-modules", "--dialect", "sirius", "--script", str(SCRIPT)],
            check=True, capture_output=True, timeout=10,
        )
        record, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        self.assertEqual(record["warnings"], [])


if __name__ == "__main__":
    unittest.main()
