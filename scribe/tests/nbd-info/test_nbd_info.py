#!/usr/bin/env python3
"""Exercise the NBD greeting observation on instrumented loopback listeners."""

import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import BaseRequestHandler, TCPServer
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "nbd-info.lua"
SPEC = HERE / "nbd-info.spec.lua"
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
EXPECT_CONFIDENCE = os.environ.get("SCRIBE_EXPECT_CONFIDENCE")
MAGIC = b"NBDMAGICIHAVEOPT"
PRIVATE = b"fixture-private-trailer"
NEGOTIATION_FLAGS = (
    (0x0000, "newstyle", False),
    (0x0001, "fixed newstyle", False),
    (0x0002, "newstyle", True),
    (0x0003, "fixed newstyle", True),
)


def greeting(flags):
    return MAGIC + struct.pack("!H", flags)


class GreetingHandler(BaseRequestHandler):
    def handle(self):
        client = bytearray()
        self.server.connections.append(client)
        self.request.settimeout(4)
        try:
            for index, fragment in enumerate(self.server.fragments):
                if index:
                    time.sleep(0.02)
                self.request.sendall(fragment)
            if self.server.send_eof:
                self.request.shutdown(socket.SHUT_WR)
            # Full frames stay open until the client closes its connection.
            while chunk := self.request.recv(4096):
                client.extend(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except OSError as exc:
            self.server.errors.append(exc)


class NBDGreetingTest(unittest.TestCase):
    def run_fixture(self, response, *, expected="completed", args=None, send_eof=False,
                    script=SCRIPT, **facts):
        with TCPServer(("127.0.0.1", 0), GreetingHandler) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
                tempfile.TemporaryDirectory() as directory:
            host, port = server.server_address
            udp.bind((host, port))
            server.fragments = (response,) if isinstance(response, bytes) else response
            server.send_eof = send_eof
            server.connections = []
            server.errors = []
            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}
            facts_path = Path(directory) / "facts.json"
            facts_path.write_text(json.dumps([endpoint]), encoding="utf-8")
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(script), "--facts", str(facts_path),
                     "--args", json.dumps(args or {}), "--timeout", "2s"],
                    capture_output=True, text=True, timeout=10,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket, udp], [], [], 0)[0],
                             "unexpected extra TCP connection or UDP packet")
            self.assertEqual(server.errors, [])
            self.assertEqual(server.connections, [b""] if expected == "completed" else [])

        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), transcript)
        for sentinel in ("fixture-private-", "NBDMAGIC", "IHAVEOPT"):
            self.assertNotIn(sentinel, transcript)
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
        self.assertEqual(data["module"]["id"], "nbd-info")
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["requests_succeeded"] + data["io"]["requests_failed"], 1)
        return data

    def assert_observed(self, data, negotiation="fixed newstyle", no_zeroes=True):
        self.assertEqual(data["reason"]["code"], "observed", data)
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["assessment"]["observations"], {
            "negotiation": negotiation, "no_zeroes": no_zeroes,
        })
        self.assertIs(data["assessment"]["observations"]["no_zeroes"], no_zeroes)
        self.assertEqual(data["identity"]["observed"], {"confidence": "high", "service": "nbd"})
        self.assertEqual(data["io"]["bytes_received"], 18)
        self.assertEqual(data["io"]["requests_succeeded"], 1)

    def assert_inconclusive(self, data, reason="signature_absent", received=18):
        self.assertEqual(data["reason"]["code"], reason, data)
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["assessment"]["confidence"], "none")
        self.assertNotIn("observations", data["assessment"])
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["io"]["bytes_received"], received)

    def test_actual_network_order_flags_including_nul(self):
        for flags, negotiation, no_zeroes in NEGOTIATION_FLAGS:
            with self.subTest(flags=flags):
                result = self.run_fixture(greeting(flags))
                self.assert_observed(result, negotiation, no_zeroes)
                self.assertEqual(result["module"]["dispatch_mode"], "permissive")

    def test_fragmented_banner_and_private_bytes_past_frame(self):
        banner = greeting(3)
        trailer = b"\xff\x00" + PRIVATE
        self.assert_observed(self.run_fixture(banner + trailer))
        parts = (banner[:3], banner[3:8], banner[8:16], banner[16:17], banner[17:] + trailer)
        self.assert_observed(self.run_fixture(parts))

    def test_unknown_flags_and_unsupported_magic(self):
        for flags in (0x0004, 0x0007, 0x0100, 0x0200, 0x0300):
            with self.subTest(flags=flags):
                self.assert_inconclusive(self.run_fixture(greeting(flags)))
        for response in (
            b"NBDMAgIC" + greeting(3)[8:],
            b"NBDMAGICIHAVEOPt\x00\x03",
            PRIVATE + greeting(3),
            b"\x00" + greeting(3),
        ):
            with self.subTest(response=response[:18]):
                self.assert_inconclusive(self.run_fixture(response))
        oldstyle = b"NBDMAGIC" + struct.pack("!QQI", 0x0000420281861253, 1 << 20, 1) + bytes(124)
        self.assert_inconclusive(self.run_fixture(oldstyle), "transport_error", 0)

    def test_invalid_utf8_fails_closed(self):
        for response in (greeting(0x8000), greeting(0x00ff), b"\xff" + greeting(3)[1:]):
            with self.subTest(response=response):
                self.assert_inconclusive(self.run_fixture(response), "transport_error", 0)

    def test_short_read_on_eof(self):
        for length in (0, 8, 16, 17):
            with self.subTest(length=length):
                data = self.run_fixture(greeting(3)[:length], send_eof=True)
                self.assert_inconclusive(data, "transport_error", 0)
                self.assertEqual(data["io"]["requests_failed"], 1)

    def test_dispatch_and_invalid_args_have_zero_wire_on_denial(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for facts, code in (
            ({"args": strict}, "identity_missing"),
            ({"args": strict, "service": "http"}, "identity_mismatch"),
            ({"args": strict, "service": "nbd", "product": "unrelated"}, "identity_mismatch"),
            ({"args": {"dispatch_mode": "disabled"}, "service": "nbd"}, "dispatch_disabled"),
            ({"protocol": "udp"}, None),
            ({"tls": True}, "tls_forbidden"),
            ({"state": "closed"}, "endpoint_closed"),
            ({"state": "filtered"}, "endpoint_filtered"),
            ({"port": 0}, "invalid_port"),
        ):
            with self.subTest(facts=facts):
                output = self.run_fixture(greeting(3), expected="skipped", **facts)
                if code:
                    self.assertIn(f"code={code}", output["logs"])
                else:
                    self.assertIn("script hints exclude", output["skip_reason"])
        for facts in ({"service": " NBD "}, {"product": "nbd"}):
            result = self.run_fixture(greeting(3), args=strict, **facts)
            self.assert_observed(result)
            self.assertEqual(result["module"]["dispatch_mode"], "identity-filtered")
        for args in (
            {"payload": "fixture-private-payload"}, {"export_names": ["fixture-private-export"]},
            {"port": 10809}, {"max_read_bytes": 64}, {"max_requests": 2},
            {"dispatch_mode": "disabled", "payload": "fixture-private-payload"},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0},
        ):
            with self.subTest(args=args):
                error = self.run_fixture(greeting(3), expected="error", args=args)
                self.assertRegex(error, "Unsupported argument|unsupported dispatch_mode|skip_conflicting_product_at")

    def test_product_confidence_cutoff(self):
        args = {"skip_conflicting_product_at": 0.9}
        facts = {"service": "nbd", "product": "unrelated"}
        weak = self.run_fixture(greeting(3), args=args, confidence=0.89, **facts)
        self.assert_observed(weak)
        has_confidence = "confidence" in weak["identity"]["supplied"]
        if EXPECT_CONFIDENCE is not None:
            self.assertEqual(has_confidence, EXPECT_CONFIDENCE == "1")
        if has_confidence:
            output = self.run_fixture(greeting(3), expected="skipped", args=args, confidence=0.9, **facts)
            self.assertIn("code=conflicting_product", output["logs"])
        else:
            self.assert_observed(self.run_fixture(greeting(3), args=args, confidence=0.9, **facts))
        self.assert_observed(self.run_fixture(greeting(3), args=args, product="nbd", confidence=1))

    def compose(self, spec, output):
        result = subprocess.run(
            [sys.executable, str(SCRIBE / "authoring" / "compose.py"), "--spec", str(spec),
             "--output", str(output), "--check-with", CLI],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_request_budget_blocks_second_accessor_call(self):
        with tempfile.TemporaryDirectory() as directory:
            spec = Path(directory) / SPEC.name
            script = Path(directory) / SCRIPT.name
            marker = "  local response = ctx.nbd_greeting()\n"
            source = SPEC.read_text(encoding="utf-8")
            self.assertEqual(source.count(marker), 1)
            spec.write_text(source.replace(marker, marker + "  response = ctx.nbd_greeting()\n"),
                            encoding="utf-8")
            self.compose(spec, script)
            self.assert_inconclusive(self.run_fixture(greeting(3), script=script), "request_budget_exceeded")

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            self.compose(SPEC, output)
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
