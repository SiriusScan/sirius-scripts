#!/usr/bin/env python3
"""Run synthetic HTTP fixtures through the real Scribe CLI."""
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


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
MODULE = SCRIBE / "couchdb-databases.lua"
LIMIT = 16 * 1024
LIST = b'["fixture-secret-catalog"]'


class Handler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = []
        self.server.requests.append(request)
        while (line := self.rfile.readline(4096)) not in (b"", b"\r\n"):
            request.append(line)
        self.wfile.write(self.server.response)


class CouchDBDatabasesTest(unittest.TestCase):
    fixture_runs = 0
    connections = 0

    @classmethod
    def tearDownClass(cls):
        print(f"{cls.fixture_runs} loopback cases, {cls.connections} accepted TCP connections")

    def fixture(self, body=LIST, *, count=None, reason=None, media="application/json",
                status=200, lower_bound=False, args=None, service="", product="",
                expected="completed", short_body=False):
        media_types = (media,) if isinstance(media, str) else media or ()
        headers = [f"Content-Type: {value}" for value in media_types]
        headers.extend([
            f"Content-Length: {len(body) + (1 if short_body else 0)}",
            "Connection: close",
            "Server: fixture-secret-product/9.8.7",
            "Set-Cookie: fixture-secret-cookie=1",
        ])
        if status in (401, 403):
            headers.append('WWW-Authenticate: Basic realm="fixture-secret-realm"')
        if 300 <= status < 400:
            headers.append("Location: /fixture-secret-redirect")
        with TCPServer(("127.0.0.1", 0), Handler) as server:
            server.requests = []
            server.response = ("\r\n".join([
                f"HTTP/1.1 {status} fixture-secret-status", *headers, "", "",
            ])).encode() + body
            host, port = server.server_address
            command = [
                CLI, "--dialect", "sirius", "--script", str(MODULE), "--host", host,
                "--port", str(port), "--service", service, "--product", product,
                "--state", "open", "--args", json.dumps(args or {}), "--timeout", "2s",
            ]
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(command, capture_output=True, text=True, timeout=10)
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(select([server.socket], [], [], 0)[0], [], "unhandled TCP connection")

        type(self).fixture_runs += 1
        type(self).connections += len(server.requests)
        self.assertEqual(proc.returncode, int(expected == "error"), proc.stdout + proc.stderr)
        self.assertNotIn("fixture-secret-", proc.stdout + proc.stderr)
        self.assertNotIn("/_all_dbs", proc.stdout + proc.stderr)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown", record)
        self.assertFalse(record.get("findings"))
        output = record.get("output", {})
        self.assertFalse(output.get("findings"))
        if expected != "completed":
            self.assertEqual(server.requests, [])
            if reason:
                self.assertIn(f"code={reason} ", output["logs"])
            return

        request, = server.requests
        self.assertEqual(request[0], b"GET /_all_dbs HTTP/1.1\r\n")
        names = {line.partition(b":")[0].lower() for line in request[1:]}
        self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, names)
        data = output["data"]
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        if count is None:
            self.assertEqual(data["reason"]["code"], reason)
            self.assertEqual(assessment["outcome"], "inconclusive")
            self.assertEqual(assessment["confidence"], "none")
            self.assertNotIn("observations", assessment)
        else:
            self.assertEqual(data["reason"]["code"], "array_count_lower_bound" if lower_bound else "array_count")
            self.assertEqual(assessment["outcome"], "observed")
            self.assertEqual(assessment["confidence"], "medium" if lower_bound else "high")
            self.assertEqual(assessment["observations"], {
                "entry_count": count, "completeness": "lower_bound" if lower_bound else "complete",
            })

    def test_complete_arrays(self):
        self.fixture(LIST, count=1)
        self.fixture(b" \t[\r\n ]\n", media='Text/Plain; Charset = "UTF-8"', count=0)
        escaped = br'["fixture-secret-\"str\/", "\\", "\b\f\n\r\t", "\u0000\uD83D\udc08", "\u00e9"]'
        self.fixture(escaped, count=5)
        utf8 = '["fixture-secret-è猫🐈"]'.encode()
        self.fixture(utf8, count=1)
        dense = b'[' + b'"x",' * (LIMIT // 4 - 1) + b'"x"]'
        self.assertEqual(len(dense), LIMIT + 1)
        self.fixture(dense, count=LIMIT // 4 - 1, lower_bound=True)
        self.fixture(LIST.ljust(LIMIT), count=1)

    def test_shape_and_encoding_decoys(self):
        bodies = (
            b'{"databases":' + LIST + b'}', b'{}', b'[["x"]]', b'["x", null]',
            b'["x", true]', b'["x", 1]', b'["x", {}]', b'[""]', b'["x", ""]',
            br'"fixture-secret-standalone"', b'<html><form>Sign in</form></html>',
            b'<html><script>' + LIST + b'</script></html>',
            b'["x",]', b'["x" "y"]', b'["x",,"y"]', b'["x"]{}', b'["x" , "y"',
            b'["x", "\x01"]', br'["x", "\q"]', br'["x", "\u00"]',
            br'["x", "\uD800\u0041"]', br'["x", "\uD800"]', br'["x", "\uDC00"]',
            b'\x0b["x"]',
        )
        for body in bodies:
            with self.subTest(body=body):
                self.fixture(body, reason="invalid_array")

    def test_prefix_proves_only_delimited_entries(self):
        self.fixture(b'["x",' + b' ' * (LIMIT - 5) + b'"y"]', count=1, lower_bound=True)
        self.fixture(b'["x","y"' + b' ' * LIMIT + b', "z"]', count=1, lower_bound=True)
        self.fixture(b'["x","y","' + b'z' * LIMIT + b'"]', count=2, lower_bound=True)
        self.fixture(b'["x","y"]' + b' ' * LIMIT, count=2, lower_bound=True)
        for tail, continuation in (
            (br'"\uD83D\uD', b'C08"]'),
            (b'"\xf0\x9f', b'\x90\x88"]'),
            (b'"\\', b'n"]'),
        ):
            self.fixture(b'["x",'.ljust(LIMIT - len(tail)) + tail + continuation,
                         count=1, lower_bound=True)
        for body in (
            LIST.ljust(LIMIT + 1), b'[]'.ljust(LIMIT + 1),
            b'["x"' + b' ' * LIMIT + b',"y"]', b'["' + b'x' * LIMIT + b'"]',
        ):
            self.fixture(body, reason="insufficient_prefix")

    def test_errors_visible_late_in_prefix_invalidate_it(self):
        for tail in (
            b'null', b']', b'""', b'"y"x', b'"y"]x', br'"\q', br'"\uDC', br'"\uD800\uE',
        ):
            with self.subTest(tail=tail):
                self.fixture(b'["x", '.ljust(LIMIT - len(tail)) + tail + b' ' * 5,
                             reason="invalid_array")

    def test_invalid_utf8_rejected_by_cli_boundary(self):
        for invalid in (b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82"):
            self.fixture(b'["x", "' + invalid + b'"]', reason="transport_error")
        tail = b'"\xf4\x90'
        self.fixture(b'["x", '.ljust(LIMIT - len(tail)) + tail + b' ' * 5, reason="transport_error")

    def test_http_controls(self):
        for status, reason in (
            (401, "access_denied"), (403, "access_denied"), (302, "redirect"),
            (307, "redirect"), (404, "non_200_status"), (206, "non_200_status"),
        ):
            with self.subTest(status=status):
                self.fixture(status=status, reason=reason)
        for media in (
            None, "text/html", "application/json; charset=utf-16",
            "application/json; charset=utf-8; charset=utf-8",
            ("application/json", "text/html"), "application/json, text/html",
            "application/json;" + " " * 512 + "charset=utf-8",
        ):
            with self.subTest(media=media):
                self.fixture(media=media, reason="unexpected_media_type")
        self.fixture(short_body=True, reason="transport_error")

    def test_dispatch_and_invalid_args(self):
        strict = {"dispatch_mode": "identity-filtered"}
        self.fixture(args=strict, expected="skipped", reason="identity_missing")
        self.fixture(args=strict, service="http", expected="skipped", reason="identity_mismatch")
        self.fixture(args={"dispatch_mode": "disabled"}, product="Apache CouchDB",
                     expected="skipped", reason="dispatch_disabled")
        self.fixture(args=strict, service="couchdb", count=1)
        self.fixture(args=strict, product="Apache CouchDB", count=1)
        self.fixture(product="Apache CouchDB", body=b"{}", reason="invalid_array")
        self.fixture(product="Other product", count=1)
        for args in (
            {"path": "/fixture-secret-path"}, {"headers": {"Authorization": "fixture-secret-token"}},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0},
            {"dispatch_mode": "disabled", "limit": 1},
        ):
            with self.subTest(args=args):
                self.fixture(args=args, expected="error")

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / MODULE.name
            subprocess.run([
                sys.executable, str(SCRIBE / "authoring" / "compose.py"),
                "--spec", str(HERE / "couchdb-databases.spec.lua"),
                "--output", str(output), "--check-with", CLI,
            ], check=True, capture_output=True, timeout=10)
            self.assertEqual(output.read_bytes(), MODULE.read_bytes())

        listing = subprocess.run([
            CLI, "--list-modules", "--dialect", "sirius", "--script", str(MODULE),
        ], check=True, capture_output=True, timeout=10)
        record, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        self.assertEqual(record["warnings"], [])


if __name__ == "__main__":
    unittest.main()
