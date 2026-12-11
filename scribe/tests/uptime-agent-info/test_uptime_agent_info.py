#!/usr/bin/env python3
"""Run the composed Uptime Agent observation against loopback fixtures."""

import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import StreamRequestHandler, TCPServer
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "uptime-agent-info.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe")
SERVICE = "uptime-agent"
PRODUCT = "Idera Uptime Infrastructure Monitor"
SOURCE_LINE = b"up.time agent 6.0.0  linux\n"


class VersionHandler(StreamRequestHandler):
    timeout = 4

    def handle(self):
        request = self.rfile.readline(4096)
        if self.server.reset:
            # Abort after receiving the command, before a response can arrive.
            self.server.requests.append(request)
            self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.request.close()
            return
        try:
            for index, fragment in enumerate(self.server.fragments):
                if index:
                    time.sleep(0.03)
                self.request.sendall(fragment)
            if not self.server.keep_write_open:
                self.request.shutdown(socket.SHUT_WR)
            while chunk := self.rfile.read(4096):
                request += chunk
        except (BrokenPipeError, ConnectionResetError):
            # A large reply can outlive the client's bounded read.
            pass
        finally:
            self.server.requests.append(request)


class UptimeAgentTest(unittest.TestCase):
    def run_cli(self, endpoint, args, expected):
        with tempfile.TemporaryDirectory() as directory:
            facts = Path(directory) / "facts.json"
            facts.write_text(json.dumps([endpoint]), encoding="utf-8")
            proc = subprocess.run(
                [CLI, "--dialect", "sirius", "--script", str(SCRIPT),
                 "--facts", str(facts), "--args", json.dumps(args or {}), "--timeout", "2s"],
                capture_output=True, text=True, timeout=10, check=False,
            )

        combined = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), combined)
        for sentinel in ("up.time agent", "linux", "fixture-private-", "raw_response",
                         "raw_reply", "raw_banner", '"platform"', '"os"'):
            self.assertNotIn(sentinel, combined)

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
        self.assertEqual(data["module"]["id"], "uptime-agent-info")
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertNotIn("observations", data["assessment"])
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["requests_succeeded"] + data["io"]["requests_failed"], 1)
        return data

    def run_fixture(self, response=SOURCE_LINE, *, expected="completed", args=None,
                    keep_write_open=False, reset=False, **facts):
        with TCPServer(("127.0.0.1", 0), VersionHandler) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
            host, port = server.server_address
            self.assertNotEqual(port, 9998)
            udp.bind((host, port))
            peer.bind((host, 0))
            peer.listen()
            if callable(response):
                response = response(peer.getsockname()[1])
            server.fragments = (response,) if isinstance(response, bytes) else response
            server.keep_write_open = keep_write_open
            server.reset = reset
            server.requests = []
            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}

            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                result = self.run_cli(endpoint, args, expected)
            finally:
                server.shutdown()
                thread.join()

            self.assertEqual(server.requests, [b"ver\n"] if expected == "completed" else [])
            self.assertFalse(select([server.socket, udp, peer], [], [], 0)[0],
                             "unexpected extra connection or UDP packet")
        return result

    def assert_observed(self, data, version):
        self.assertEqual(data["reason"]["code"], "observed", data)
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["identity"]["observed"], {
            "service": SERVICE, "product": PRODUCT, "version": version, "confidence": "high",
        })
        self.assertEqual(data["io"]["requests_succeeded"], 1)

    def assert_inconclusive(self, data, reason):
        self.assertEqual(data["reason"]["code"], reason, data)
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})

    def test_common_and_source_exact_versions_on_unknown_off_port_service(self):
        for line, version in (
            (b"up.time agent 7.8.1\n", "7.8.1"),
            (b"up.time agent 7.8.2 linux\r\n", "7.8.2"),
            (b"up.time agent 7.8\n", "7.8"),
            (SOURCE_LINE, "6.0.0"),
        ):
            with self.subTest(line=line):
                data = self.run_fixture(line, service="unknown")
                self.assert_observed(data, version)
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
                self.assertEqual(data["io"]["bytes_received"], len(line))

    def test_split_line_and_later_data(self):
        def response(peer_port):
            return (b"up.t", b"ime agent 6.0", b".1  linux\r",
                    b"\n" + f"SYSNAME=fixture-private-host 127.0.0.1:{peer_port}\n".encode())

        data = self.run_fixture(response, keep_write_open=True)
        self.assert_observed(data, "6.0.1")
        self.assertEqual(data["io"]["bytes_received"], len(b"up.time agent 6.0.1  linux\r\n"))
        self.assert_inconclusive(
            self.run_fixture(b"fixture-private-preamble\n" + SOURCE_LINE), "signature_absent",
        )

    def test_non_uptime_and_version_decoys(self):
        for line in (
            b"HTTP/1.1 200 OK\r\n",
            b"SSH-2.0-fixture-private-ssh\r\n",
            b"220 fixture-private-smtp ESMTP\r\n",
            b"SYSNAME=fixture-private-host\n",
            b"6.0.0\n",
            b"agent up.time 6.0.0\n",
            b"upXtime agent 6.0.0\n",
            b" up.time agent 6.0.0\n",
            b"up.time agent  6.0.0\n",
            b"up.time agent 6\n",
            b"up.time agent .6.0\n",
            b"up.time agent 6.0.\n",
            b"up.time agent 6..0\n",
            b"up.time agent 6.0.0beta\n",
            b"up.time agent 6.0.0 (build 12) linux\n",
            b"up.time agent 6.0.0 fixture-private-platform\n",
            b"up.time agent 6.0.0linux\n",
            b"up.time agent 6.0.0\tlinux\n",
            b"up.time agent 6.0.0   linux\n",
            b"up.time agent 6.0.0 linux \n",
            b"up.time agent 6.0.0\x00\n",
            b"up.time agent 6.0.0\r\r\n",
            b"up.time agent " + b"1" * 63 + b".0\n",
        ):
            with self.subTest(line=line):
                self.assert_inconclusive(self.run_fixture(line), "signature_absent")

    def test_incomplete_and_over_limit_lines(self):
        for line in (b"", SOURCE_LINE[:-1], b"up.time agent 6.0.0\r"):
            with self.subTest(line=line):
                data = self.run_fixture(line)
                # Both CLIs treat EOF before the delimiter as a transport error.
                self.assert_inconclusive(data, "transport_error")
                self.assertEqual(data["io"]["requests_failed"], 1)
                self.assertEqual(data["io"]["bytes_received"], 0)

        prefix = b"up.time agent 6.0.0 "
        for size, reason in ((256, "signature_absent"), (257, "response_incomplete")):
            with self.subTest(size=size):
                line = prefix + b"x" * (size - len(prefix) - 1) + b"\n"
                data = self.run_fixture(line)
                self.assert_inconclusive(data, reason)
                self.assertEqual(data["io"]["bytes_received"], size)

    def test_transport_error(self):
        data = self.run_fixture(reset=True)
        self.assert_inconclusive(data, "transport_error")
        self.assertEqual(data["io"]["requests_failed"], 1)
        self.assertEqual(data["io"]["bytes_received"], 0)

    def test_zero_wire_skips_and_identity_filtered_admission(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for facts, reason in (
            ({"args": strict}, "identity_missing"),
            ({"args": strict, "service": "http"}, "identity_mismatch"),
            ({"args": strict, "service": SERVICE, "product": "unrelated"}, "identity_mismatch"),
            ({"args": {"dispatch_mode": "disabled"}, "service": SERVICE}, "dispatch_disabled"),
            ({"protocol": "udp"}, None),
            ({"tls": True}, "tls_forbidden"),
            ({"port": 0}, "invalid_port"),
            ({"state": "closed"}, "endpoint_closed"),
        ):
            with self.subTest(facts=facts):
                output = self.run_fixture(expected="skipped", **facts)
                if reason:
                    self.assertIn(f"code={reason}", output["logs"])
                else:
                    self.assertIn("script hints exclude", output["skip_reason"])
        for facts in ({"service": " UpTiMe-AgEnT "}, {"product": PRODUCT}):
            with self.subTest(facts=facts):
                data = self.run_fixture(args=strict, **facts)
                self.assert_observed(data, "6.0.0")
                self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")

    def test_optional_product_cutoff(self):
        args = {"skip_conflicting_product_at": 0.9}
        weaker = self.run_fixture(args=args, product="unrelated", confidence=0.89)
        self.assert_observed(weaker, "6.0.0")
        self.assert_observed(self.run_fixture(args=args, product=PRODUCT, confidence=1), "6.0.0")

        if "confidence" in weaker["identity"]["supplied"]:
            self.assertEqual(weaker["identity"]["supplied"]["confidence"], 0.89)
            output = self.run_fixture(expected="skipped", args=args, service=SERVICE,
                                      product="unrelated", confidence=0.9)
            self.assertIn("code=conflicting_product", output["logs"])
        else:
            self.assert_observed(self.run_fixture(args=args, service=SERVICE,
                                                  product="unrelated", confidence=0.9), "6.0.0")

    def test_custom_arguments_rejected_before_connecting(self):
        for args, message in (
            ({"command": "fixture-private-command"}, "Unsupported argument"),
            ({"payload": "fixture-private-payload"}, "Unsupported argument"),
            ({"host": "fixture-private-target", "port": 9998}, "Unsupported argument"),
            ({"port": 9998}, "Unsupported argument"),
            ({"max_read_bytes": 512}, "Unsupported argument"),
            ({"dispatch_mode": "disabled", "command": "fixture-private-command"}, "Unsupported argument"),
            ({"dispatch_mode": "invalid"}, "unsupported dispatch_mode"),
            ({"skip_conflicting_product_at": 0}, "skip_conflicting_product_at"),
        ):
            with self.subTest(args=args):
                self.assertIn(message, self.run_fixture(expected="error", args=args))

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring" / "compose.py"),
                 "--spec", str(HERE / "uptime-agent-info.spec.lua"), "--output", str(output),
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
