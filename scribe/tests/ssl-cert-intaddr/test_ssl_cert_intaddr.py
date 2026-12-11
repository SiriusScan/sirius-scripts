#!/usr/bin/env python3
"""Check reproducible composition and stock Scribe CLI behavior on loopback."""

import json
import os
from pathlib import Path
from select import select
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


FIXTURES = Path(__file__).resolve().parent
SCRIBE = FIXTURES.parents[1]
MODULE = SCRIBE / "ssl-cert-intaddr.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe")
COUNTS = []


class Handler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        lines = []
        self.server.requests.append(lines)
        while (line := self.rfile.readline(4096)) not in (b"", b"\r\n"):
            lines.append(line)
        self.wfile.write(self.server.response)


class CertIntaddrCLITest(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run(
            [CLI, "--dialect", "sirius", "--script", str(MODULE), *args],
            capture_output=True, text=True, timeout=10,
        )

    def test_composition_check_and_list(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / MODULE.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring/compose.py"),
                 "--spec", str(FIXTURES / "ssl-cert-intaddr.spec.lua"), "--output", str(output)],
                check=True, capture_output=True, text=True, timeout=10,
            )
            self.assertTrue(MODULE.read_bytes() == output.read_bytes(), "composed module is stale")

        check = self.cli("--check")
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        listed = self.cli("--list-modules")
        self.assertEqual(listed.returncode, 0, listed.stdout + listed.stderr)
        descriptor, = map(json.loads, listed.stdout.splitlines())
        self.assertEqual(descriptor["match"], {"protocols": ["tcp"]})
        self.assertEqual(descriptor["warnings"], [])

    def fixture(self, *, expected="completed", reason="leaf_names_incomplete", args=None,
                service="", protocol="tcp", state="open", status=302):
        headers = (
            "Location: https://10.210.38.1/fixture-redirect\r\n"
            "X-Certificate-Subject: CN=10.210.38.1\r\n"
            "X-Certificate-Issuer: CN=192.168.38.3\r\n"
            'WWW-Authenticate: Basic realm="fixture-realm"\r\n'
            "Set-Cookie: fixture-cookie=secret\r\n"
            "Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        with TCPServer(("127.0.0.1", 0), Handler) as server:
            server.requests = []
            server.response = (
                (f"HTTP/1.1 {status} Response\r\n" + headers).encode() if status else b"invalid\r\n\r\n"
            )
            host, port = server.server_address
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = self.cli(
                    "--host", host, "--port", str(port), "--protocol", protocol,
                    "--state", state, "--service", service, "--args", json.dumps(args or {}),
                    "--timeout", "2s",
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket], [], [], 0)[0], "unhandled wire connection")

        COUNTS.append(len(server.requests))
        self.assertEqual(proc.returncode, int(expected == "error"))
        for forbidden in ("10.210.38.1", "192.168.38.3", "fixture-", "CN=", "https://"):
            self.assertFalse(forbidden in proc.stdout + proc.stderr, "certificate or decoy data leaked")

        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected)
        self.assertEqual(record["verdict"], "unknown")
        output = record.get("output", {})
        self.assertFalse(output.get("findings"))
        if expected != "completed":
            self.assertFalse(server.requests)
            if expected == "skipped" and reason:
                self.assertIn(f"code={reason} ", output["logs"])
            return

        request, = server.requests
        self.assertEqual(request[0], b"HEAD / HTTP/1.1\r\n")
        names = {line.partition(b":")[0].lower() for line in request[1:]}
        self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"})
        data = output["data"]
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_succeeded"], int(status > 0))
        self.assertEqual(data["reason"]["code"], reason)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["observations"], {
            "subject_status": "unavailable", "issuer_status": "unavailable",
        })

    def test_plaintext_never_supplies_certificate_names(self):
        self.fixture()
        self.fixture(service="ssh", status=404)
        self.fixture(service="https", status=401, args={"dispatch_mode": "identity-filtered"})
        self.fixture(status=0, reason="transport_error")

    def test_dispatch_skips(self):
        strict = {"dispatch_mode": "identity-filtered"}
        self.fixture(args={"dispatch_mode": "disabled"}, expected="skipped", reason="dispatch_disabled")
        self.fixture(args=strict, expected="skipped", reason="identity_missing")
        self.fixture(args=strict, service="ssh", expected="skipped", reason="identity_mismatch")
        self.fixture(state="closed", expected="skipped", reason=None)
        self.fixture(protocol="udp", expected="skipped", reason=None)

    def test_request_and_evidence_overrides_rejected_before_io(self):
        for args in (
            {"method": "GET"},
            {"path": "/fixture-path"},
            {"headers": {"Authorization": "fixture-credential"}},
            {"subject": "CN=10.210.38.1"},
        ):
            with self.subTest(argument=next(iter(args))):
                self.fixture(args=args, expected="error")


if __name__ == "__main__":
    try:
        unittest.main()
    finally:
        print(f"Wire connections: {sum(COUNTS)} across {len(COUNTS)} cases "
              f"({COUNTS.count(0)} with zero connections).")
