#!/usr/bin/env python3
"""Check composition and stock Scribe CLI behavior on loopback."""

import json
import os
from pathlib import Path
from select import select
from socketserver import BaseRequestHandler, TCPServer
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


FIXTURES = Path(__file__).resolve().parent
SCRIBE = FIXTURES.parents[1]
MODULE = SCRIBE / "ssl-enum-ciphers.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe")
COUNTS = []
DECOY_SUITE = "TLS_RSA_WITH_AES_128_CBC_SHA"
RESPONSE = (
    "HTTP/1.1 302 Found\r\n"
    "Location: /fixture-redirect\r\n"
    "X-TLS-Version: TLS 1.0\r\n"
    f"X-TLS-Cipher-Suite: {DECOY_SUITE}\r\n"
    "X-TLS-Subject: fixture-decoy\r\n"
    "Content-Length: 0\r\nConnection: close\r\n\r\n"
).encode()


class Handler(BaseRequestHandler):
    def handle(self):
        self.server.connections += 1
        self.request.settimeout(2)
        conn = self.request
        if self.server.tls_context is not None:
            conn = self.server.tls_context.wrap_socket(conn, server_side=True)

        with conn, conn.makefile("rb") as stream:
            lines = []
            while (line := stream.readline(4096)) not in (b"", b"\r\n"):
                lines.append(line)
            self.server.requests.append(lines)
            conn.sendall(self.server.response)


class CipherInventoryCLITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.key = Path(temp.name) / "key.pem"
        cls.cert = Path(temp.name) / "cert.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "1", "-subj", "/CN=fixture-leaf.invalid",
             "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(cls.key), "-out", str(cls.cert)],
            check=True, capture_output=True, timeout=10,
        )

    def cli(self, *args):
        # The Go 1.27 CLI builds preserve macOS platform verification by default.
        # Trust this loopback fixture only in the subprocess, via its PEM file.
        debug = os.environ.get("GODEBUG", "").split(",")
        debug.append("x509sslcertoverrideplatform=1")
        return subprocess.run(
            [CLI, "--dialect", "sirius", "--script", str(MODULE), *args],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, "SSL_CERT_FILE": str(self.cert), "GODEBUG": ",".join(filter(None, debug))},
        )

    def test_composition_check_and_list(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / MODULE.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring/compose.py"),
                 "--spec", str(FIXTURES / "ssl-enum-ciphers.spec.lua"), "--output", str(output)],
                check=True, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(MODULE.read_bytes(), output.read_bytes(), "composed module is stale")

        check = self.cli("--check")
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        listed = self.cli("--list-modules")
        self.assertEqual(listed.returncode, 0, listed.stdout + listed.stderr)
        descriptor, = map(json.loads, listed.stdout.splitlines())
        self.assertEqual(descriptor["match"], {"protocols": ["tcp"]})
        self.assertEqual(descriptor["warnings"], [])

    def fixture(self, *, expected="completed", reason="tls_parameters_unavailable",
                args=None, service="", protocol="tcp", state="open", tls_version=None,
                response=RESPONSE):
        with TCPServer(("127.0.0.1", 0), Handler) as server:
            server.connections = 0
            server.requests = []
            server.response = response
            server.tls_context = None
            tls_args = []
            if tls_version is not None:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version = context.maximum_version = tls_version
                context.load_cert_chain(self.cert, self.key)
                server.tls_context = context
                tls_args = ["--tls"]

            host, port = server.server_address
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = self.cli(
                    "--host", host, "--port", str(port), "--protocol", protocol,
                    "--state", state, "--service", service, "--args", json.dumps(args or {}),
                    "--timeout", "2s", *tls_args,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket], [], [], 0)[0], "unhandled wire connection")

        COUNTS.append(server.connections)
        self.assertEqual(proc.returncode, int(expected == "error"), proc.stdout + proc.stderr)
        for marker in (DECOY_SUITE, "TLS 1.0", "fixture-decoy", "fixture-leaf", "fixture-redirect"):
            self.assertNotIn(marker, proc.stdout + proc.stderr)

        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected)
        self.assertEqual(record["verdict"], "unknown")
        output = record.get("output", {})
        self.assertFalse(output.get("findings"))
        self.assertEqual(server.connections, int(expected == "completed"))
        if expected != "completed":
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
        self.assertEqual(data["io"]["requests_succeeded"], int(reason != "transport_error"))
        self.assertEqual(data["reason"]["code"], reason)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertNotIn("observations", assessment)

    def test_stock_http_metadata_absent(self):
        self.fixture()
        self.fixture(service="ssh")
        self.fixture(args={"skip_conflicting_product_at": 0.5})
        self.fixture(service="https", args={"dispatch_mode": "identity-filtered"})
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version=version):
                self.fixture(service="https", tls_version=version)
        self.fixture(reason="transport_error", response=b"invalid\r\n\r\n")

    def test_dispatch_guards_skip_before_connecting(self):
        strict = {"dispatch_mode": "identity-filtered"}
        self.fixture(args={"dispatch_mode": "disabled"}, expected="skipped", reason="dispatch_disabled")
        self.fixture(args=strict, expected="skipped", reason="identity_missing")
        self.fixture(args=strict, service="ssh", expected="skipped", reason="identity_mismatch")
        self.fixture(state="closed", expected="skipped", reason=None)
        self.fixture(protocol="udp", expected="skipped", reason=None)

    def test_unsupported_args_rejected_before_connecting(self):
        for args in (
            {"method": "GET"},
            {"path": "/other"},
            {"headers": {"X-TLS-Version": "TLS 1.0"}},
            {"tls_version": 772},
            {"cipher_suite": DECOY_SUITE},
            {"skip_conflicting_product_at": 0},
            {"dispatch_mode": "invalid"},
        ):
            with self.subTest(argument=next(iter(args))):
                self.fixture(args=args, expected="error")


if __name__ == "__main__":
    try:
        unittest.main()
    finally:
        print(f"Wire connections: {sum(COUNTS)} across {len(COUNTS)} cases "
              f"({COUNTS.count(0)} with zero connections).")
