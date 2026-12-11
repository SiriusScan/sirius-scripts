#!/usr/bin/env python3
"""Verify the INFO Server observation against private loopback endpoints."""

import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import BaseRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "redis-info.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe")
DAEMON = os.environ.get("REDIS_SERVER")
COMMAND = b"*2\r\n$4\r\nINFO\r\n$6\r\nSERVER\r\n"
SECTION = (b"# Server\r\nredis_version:7.2.4\r\nvalkey_version:9.1.1\r\n"
           b"os:fixture-private-os\r\nprocess_id:847512\r\ntcp_port:42789\r\n"
           b"config_file:/fixture-private-file\r\naddr:192.0.2.18\r\n")


def bulk(payload):
    return b"$" + str(len(payload)).encode() + b"\r\n" + payload + b"\r\n"


class InfoHandler(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        wire = bytearray()
        try:
            while len(wire) < len(COMMAND):
                chunk = self.request.recv(len(COMMAND) - len(wire))
                if not chunk:
                    return
                wire.extend(chunk)
            for index, fragment in enumerate(self.server.fragments):
                if index:
                    time.sleep(0.025)
                self.request.sendall(fragment)
            if not self.server.keep_open:
                self.request.shutdown(socket.SHUT_WR)
            while chunk := self.request.recv(4096):
                wire.extend(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            self.server.requests.append(bytes(wire))


class RedisInfoTest(unittest.TestCase):
    def run_cli(self, endpoint, args=None, status="completed", timeout="2s"):
        command = [CLI, "--dialect", "sirius", "--script", str(SCRIPT), "--timeout", timeout]
        with tempfile.TemporaryDirectory() as directory:
            facts = Path(directory) / "facts.json"
            facts.write_text(json.dumps([endpoint]), encoding="utf-8")
            proc = subprocess.run(
                command + ["--facts", str(facts), "--args", json.dumps(args or {})],
                capture_output=True, text=True, timeout=10,
            )
        combined = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), combined)
        for marker in ("fixture-private-", "192.0.2.18", "847512", "42789", "9.1.1",
                       "NOAUTH", "unknown command", '"os"', '"config_file"', '"valkey_version"'):
            self.assertNotIn(marker, combined)

        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], status, record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        if status == "error":
            self.assertEqual(record["output"], {})
            return record["error"]
        output = record["output"]
        self.assertFalse(output.get("findings"))
        if status == "skipped":
            return output
        data = output["data"]
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        io = data["io"]
        self.assertEqual(io["max_requests"], 1)
        self.assertEqual(io["requests_attempted"], 1)
        self.assertEqual(io["requests_succeeded"] + io["requests_failed"], 1)
        return data

    def fixture(self, reply=bulk(SECTION), *, keep_open=False, args=None, status="completed",
                timeout="2s", expect_wire=None, **facts):
        with TCPServer(("127.0.0.1", 0), InfoHandler) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            host, port = server.server_address
            udp.bind((host, port))
            server.fragments = (reply,) if isinstance(reply, bytes) else reply
            server.keep_open = keep_open
            server.requests = []
            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                result = self.run_cli(endpoint, args, status, timeout)
            finally:
                server.shutdown()
                thread.join()
            if expect_wire is None:
                expect_wire = status == "completed"
            self.assertEqual(server.requests, [COMMAND] if expect_wire else [])
            self.assertFalse(select([server.socket, udp], [], [], 0)[0],
                             "extra TCP connection or UDP packet")
        return result

    def assert_observed(self, data, version="7.2.4"):
        self.assertEqual(data["identity"]["observed"], {"service": "redis", "confidence": "high"}, data)
        self.assertEqual(data["assessment"]["observations"], {"redis_version": version})
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["reason"]["code"], "observed")
        self.assertEqual(data["io"]["requests_succeeded"], 1)

    def assert_inconclusive(self, data, reason):
        self.assertEqual(data["reason"]["code"], reason, data)
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["assessment"]["confidence"], "none")
        self.assertNotIn("observations", data["assessment"])
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})

    def test_fragmented_open_connection(self):
        reply = bulk(SECTION)
        data = self.fixture((reply[:3], reply[3:24], reply[24:-3], reply[-3:-1], reply[-1:]),
                            keep_open=True, service="unknown")
        self.assert_observed(data)
        self.assertEqual(data["io"]["bytes_received"], len(reply))

    def test_invalid_bulk_and_single_section_constraints(self):
        valid = bulk(SECTION)
        for reply in (
            SECTION + b"\r\n",
            b"+OK\r\n\r\n",
            b"$-1\r\n\r\n",
            b"$000" + valid[1:],
            b"$" + b"9" * 4096 + b"\r\n" + SECTION + b"\r\n",
            b"$" + str(len(SECTION) - 1).encode() + b"\r\n" + SECTION + b"\r\n",
            b"$" + str(len(SECTION) + 1).encode() + b"\r\n" + SECTION + b"\r\n",
            bulk(SECTION.replace(b"# Server", b"# Clients")),
            bulk(SECTION + b"# Stats\r\n"),
            bulk(SECTION + b"\r\n# Stats\r\nfixture_count:1\r\n"),
            bulk(SECTION + b"unframed-line\r\n"),
            bulk(SECTION + b"other:line\npartial\r\n"),
            bulk(SECTION + b"other:binary\x00value\r\n"),
            bulk(SECTION + b"redis_version:7.2.4\r\n"),
            bulk(SECTION + b"redis_version:9.2.0\r\n"),
            bulk(SECTION.replace(b"redis_version:", b"not_redis_version:")),
        ):
            with self.subTest(reply=reply[:32]):
                self.assert_inconclusive(self.fixture(reply), "invalid_server_info")

    def test_numeric_version_syntax(self):
        for version in (b"", b"7", b"7.2", b"7..4", b"7.2.4.", b"127.0.0.1", b"7.2.4-rc1",
                        b"7.2.4 ", b" 7.2.4", b"+7.2.4", "７.2.4".encode(), b"7" * 61 + b".2.4"):
            with self.subTest(version=version):
                self.assert_inconclusive(
                    self.fixture(bulk(b"# Server\r\nredis_version:" + version + b"\r\n")),
                    "invalid_server_info",
                )

    def test_incomplete_and_oversized_replies(self):
        for reply in (b"", bulk(SECTION)[:-1], b"-ERR unknown command 'fixture-private-command'\r\n",
                      b"-NOAUTH Authentication required.\r\n"):
            with self.subTest(reply=reply[:32]):
                data = self.fixture(reply)
                self.assert_inconclusive(data, "transport_error")
                self.assertEqual(data["io"]["requests_failed"], 1)
                self.assertEqual(data["io"]["bytes_received"], 0)

        for frame_size, reason in ((16384, "observed"), (16385, "response_incomplete"),
                                   (65536, "response_incomplete"), (65537, "transport_error")):
            header_size = len(str(frame_size)) + 3
            prefix = b"# Server\r\nredis_version:7.2.4\r\nextra:"
            payload = prefix + b"x" * (frame_size - header_size - len(prefix) - 4) + b"\r\n"
            reply = bulk(payload)
            with self.subTest(frame_size=frame_size):
                self.assertEqual(len(reply), frame_size)
                data = self.fixture(reply)
                if reason == "observed":
                    self.assert_observed(data)
                else:
                    self.assert_inconclusive(data, reason)
                self.assertEqual(data["io"]["bytes_received"], frame_size if frame_size <= 65536 else 0)

    def test_open_error_replies_hit_host_timeout(self):
        for reply in (b"-NOAUTH Authentication required.\r\n",
                      b"-ERR unknown command 'fixture-private-command'\r\n"):
            with self.subTest(reply=reply):
                start = time.monotonic()
                error = self.fixture(reply, keep_open=True, timeout="250ms",
                                     status="error", expect_wire=True)
                self.assertGreaterEqual(time.monotonic() - start, 0.24)
                self.assertRegex(error, r"time limit|context deadline exceeded")

    def test_dispatch_guards_and_invalid_arguments_send_zero_traffic(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for options, reason in (
            ({"args": strict}, "identity_missing"),
            ({"args": strict, "product": "Redis"}, "identity_missing"),
            ({"args": strict, "service": "http"}, "identity_mismatch"),
            ({"args": {"dispatch_mode": "disabled"}}, "dispatch_disabled"),
            ({"protocol": "udp"}, None),
            ({"tls": True}, "tls_forbidden"),
            ({"port": 0}, "invalid_port"),
            ({"state": "closed"}, "endpoint_closed"),
            ({"state": "filtered"}, "endpoint_filtered"),
        ):
            with self.subTest(options=options):
                output = self.fixture(status="skipped", **options)
                if reason:
                    self.assertIn(f"code={reason}", output["logs"])
                else:
                    self.assertIn("script hints exclude", output["skip_reason"])

        for key in ("command", "path", "payload", "server_option", "auth", "username",
                    "password", "port", "host", "framing", "delimiter", "max_read_bytes"):
            with self.subTest(key=key):
                error = self.fixture(status="error", args={key: "fixture-private-arg"})
                self.assertIn("Unsupported argument", error)
        error = self.fixture(status="error", args={"skip_conflicting_product_at": 0})
        self.assertIn("skip_conflicting_product_at", error)
        error = self.fixture(status="error", args={"dispatch_mode": "invalid"})
        self.assertIn("unsupported dispatch_mode", error)

    def test_protocol_confidence_is_independent_of_supplied_product(self):
        strict = {"dispatch_mode": "identity-filtered", "skip_conflicting_product_at": 0.9}
        for score in (0.1, 0.95):
            with self.subTest(score=score):
                data = self.fixture(args=strict, service=" Redis ", product="Valkey", confidence=score)
                self.assert_observed(data)
                self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")
                want = score if os.environ.get("SCRIBE_EXPECT_CONFIDENCE") == "1" else None
                if "SCRIBE_EXPECT_CONFIDENCE" in os.environ:
                    self.assertEqual(data["identity"]["supplied"].get("confidence"), want)

    def test_recomposition_check_and_listing(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring" / "compose.py"), "--spec",
                 str(HERE / "redis-info.spec.lua"), "--output", str(output), "--check-with", CLI],
                check=True, capture_output=True, timeout=10,
            )
            self.assertEqual(output.read_bytes(), SCRIPT.read_bytes())
        for flag in ("--check", "--list-modules"):
            proc = subprocess.run(
                [CLI, flag, "--dialect", "sirius", "--script", str(SCRIPT)],
                check=True, capture_output=True, timeout=10,
            )
            record, = map(json.loads, proc.stdout.splitlines())
            if flag == "--check":
                self.assertEqual(record["status"], "checked")
            else:
                self.assertEqual(record["match"], {"protocols": ["tcp"]})
                self.assertEqual(record["warnings"], [])

    @unittest.skipUnless(DAEMON, "set REDIS_SERVER to verify a private real daemon")
    def test_private_daemon(self):
        with tempfile.TemporaryDirectory() as directory:
            with socket.socket() as chosen:
                chosen.bind(("127.0.0.1", 0))
                port = chosen.getsockname()[1]
            log = Path(directory) / "daemon.log"
            with log.open("wb") as stream, subprocess.Popen(
                [DAEMON, "--bind", "127.0.0.1", "--port", str(port), "--save", "",
                 "--appendonly", "no", "--dir", directory, "--daemonize", "no"],
                cwd=directory, stdout=stream, stderr=subprocess.STDOUT,
            ) as daemon:
                try:
                    for _ in range(100):
                        self.assertIsNone(daemon.poll(), log.read_text())
                        if b"Ready to accept connections" in log.read_bytes():
                            break
                        time.sleep(0.025)
                    else:
                        self.fail("private daemon did not report readiness")
                    with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
                        client.sendall(COMMAND)
                        with client.makefile("rb") as wire:
                            header = wire.readline()
                            self.assertRegex(header, rb"^\$[1-9][0-9]*\r\n$")
                            length = int(header[1:-2])
                            payload = wire.read(length)
                            trailer = wire.read(2)
                    self.assertEqual(len(payload), length)
                    self.assertTrue(payload.startswith(b"# Server\r\n"))
                    self.assertEqual(payload[-2:] + trailer, b"\r\n\r\n")
                    version, = [line[14:].decode() for line in payload.split(b"\r\n")
                                if line.startswith(b"redis_version:")]
                    data = self.run_cli({"host": "127.0.0.1", "port": port, "protocol": "tcp"})
                    self.assert_observed(data, version)
                finally:
                    if daemon.poll() is None:
                        daemon.terminate()
                        try:
                            daemon.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            daemon.kill()
                            daemon.wait()


if __name__ == "__main__":
    unittest.main()
