#!/usr/bin/env python3
"""Exercise HTTP root status inventory through SCRIBE_CLI over loopback only."""

import json
import os
from pathlib import Path
from select import select
from socketserver import StreamRequestHandler, TCPServer
import subprocess
from threading import Thread
import unittest


SCRIBE = Path(__file__).resolve().parents[2]
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
BODY = b"<html>404 Not Found / 503 Service Unavailable; fixture-secret-body</html>"


def http_response(status):
    body = b"" if status == 101 else BODY
    return (
        f"HTTP/1.1 {status} fixture-secret-reason\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Content-Type: text/html\r\n"
        "Connection: close\r\n"
        "Location: /fixture-secret-redirect\r\n"
        "Server: fixture-secret-product\r\n"
        "Set-Cookie: session=fixture-secret-cookie\r\n"
        'WWW-Authenticate: Basic realm="fixture-secret-realm"\r\n\r\n'
    ).encode() + body


class FixtureHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = [self.rfile.readline(4096)]
        for line in self.rfile:
            if line == b"\r\n":
                break
            request.append(line)
        self.server.requests.append(request)
        self.wfile.write(self.server.response)


class HTTPRootStatusTest(unittest.TestCase):
    def run_fixture(self, response, *, args=None, service="", protocol="tcp", expected="completed"):
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as server:
            server.requests = []
            server.response = response
            host, port = server.server_address
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(SCRIBE / "http-errors.lua"),
                     "--host", host, "--port", str(port), "--protocol", protocol,
                     "--service", service, "--state", "open", "--args", json.dumps(args or {}),
                     "--timeout", "2s"],
                    capture_output=True, text=True, timeout=10,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(select([server.socket], [], [], 0)[0], [], "unhandled fixture connection")

        self.assertEqual(proc.returncode, int(expected == "error"), proc.stdout + proc.stderr)
        self.assertNotIn("fixture-secret-", proc.stdout + proc.stderr)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record.get("output", {})
        self.assertFalse(output.get("findings"))
        if expected == "completed":
            request, = server.requests
            self.assertEqual(request[0], b"GET / HTTP/1.1\r\n")
            names = {line.partition(b":")[0].lower() for line in request[1:]}
            self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, names)
            data = output["data"]
            self.assertEqual(data["assessment"]["verdict"], "unknown")
            self.assertEqual(data["io"]["max_requests"], 1)
            self.assertEqual(data["io"]["requests_attempted"], 1)
            return data

        self.assertEqual(server.requests, [])
        return output

    def test_root_status_only(self):
        for status, outcome in (
            (101, "inconclusive"), (200, "not_matched"), (302, "not_matched"),
            (399, "not_matched"), (400, "observed"), (401, "observed"),
            (404, "observed"), (503, "observed"), (599, "observed"), (600, "inconclusive"),
        ):
            with self.subTest(status=status):
                data = self.run_fixture(http_response(status))
                assessment = data["assessment"]
                self.assertEqual(assessment["outcome"], outcome)
                observations = {"http_status": status}
                if status <= 599:
                    observations["http_status_class"] = status // 100
                    self.assertEqual(data["identity"]["observed"]["service"], "http")
                else:
                    self.assertNotIn("service", data["identity"]["observed"])
                self.assertEqual(assessment["observations"], observations)
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
                self.assertNotIn("service", data["identity"]["supplied"])

    def test_interim_status_before_final_status(self):
        data = self.run_fixture(b"HTTP/1.1 103 Early Hints\r\n\r\n" + http_response(404))
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["observations"]["http_status"], 404)

    def test_unavailable_status(self):
        for payload in (b"fixture-secret-non-http\r\n", b"HTTP/1.1 bad fixture-secret-status\r\n\r\n",
                        b"HTTP/1.1 103 Early Hints\r\n\r\n", b""):
            with self.subTest(payload=payload):
                data = self.run_fixture(payload)
                self.assertEqual(data["assessment"]["outcome"], "unavailable")
                self.assertNotIn("observations", data["assessment"])
                self.assertNotIn("service", data["identity"]["observed"])
                self.assertEqual(data["reason"]["code"], "transport_error")
                self.assertEqual(data["io"]["requests_failed"], 1)

    def test_dispatch(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for args, service, code in (
            (strict, "", "identity_missing"),
            (strict, "ssh", "identity_mismatch"),
            ({"dispatch_mode": "disabled"}, "http", "dispatch_disabled"),
        ):
            with self.subTest(args=args, service=service):
                output = self.run_fixture(http_response(404), args=args, service=service, expected="skipped")
                self.assertIn(f"code={code} ", output["logs"])
        data = self.run_fixture(http_response(404), args=strict, service="http-alt")
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.run_fixture(http_response(404), protocol="udp", expected="skipped")

    def test_invalid_args(self):
        for args in (
            {"http-errors.errcodes": [404]}, {"errcodes": [503]},
            {"path": "/fixture-secret-path"}, {"headers": {"X-Test": "fixture-secret-header"}},
            {"credentials": "fixture-secret-credential"}, {"dispatch_mode": "invalid"},
            {"skip_conflicting_product_at": 0}, {"skip_conflicting_product_at": "0.9"},
            {"dispatch_mode": "disabled", "skip_conflicting_product_at": 2},
        ):
            with self.subTest(args=args):
                self.run_fixture(http_response(404), args=args, expected="error")


if __name__ == "__main__":
    unittest.main()
