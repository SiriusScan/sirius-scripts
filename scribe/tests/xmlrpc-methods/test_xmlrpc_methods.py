#!/usr/bin/env python3
"""Check the composed module and exercise it against loopback HTTP fixtures."""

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
from xmlrpc.server import DocXMLRPCServer


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "xmlrpc-methods.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe-cli")
FAKE_ROW = '<dl><dt><a name="-fixture-secret-fake"><strong>fixture-secret-fake</strong></a>()</dt></dl>'
END = b"</td></tr></table></body></html>"


def rendered_doc(*, register=False, introduction=None):
    def sample(fixture_secret_argument: int = 2) -> int:
        return fixture_secret_argument

    sample.__doc__ = (
        "fixture-secret-help " + FAKE_ROW
        + "\nSee fixture_secret_other() or https://example.invalid/fixture-secret-link "
        + "and self.fixture."
    )
    with DocXMLRPCServer(("127.0.0.1", 0), bind_and_activate=False) as server:
        if introduction is not None:
            server.set_server_documentation(introduction)
        if register:
            server.register_function(sample, "fixture-secret.first")
            server.register_function(lambda: None, "fixture_secret_other")
            server.register_function(lambda: None, "fixture-secret-é<&>")
        return server.generate_html_documentation().encode("utf-8")


def response(body, *, status=200, media=b"text/html; charset=UTF-8", extra=b"", length=None):
    size = len(body) if length is None else length
    content_type = b"Content-Type: " + media + b"\r\n" if media is not None else b""
    return (
        f"HTTP/1.1 {status} fixture-secret-status\r\nContent-Length: {size}\r\n".encode()
        + content_type
        + b"Server: fixture-secret-runtime Python/3.14.7\r\n"
        + b"Set-Cookie: fixture-secret-session=abc\r\nConnection: close\r\n"
        + extra + b"\r\n" + body
    )


class FixtureHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = [self.rfile.readline(4096)]
        while line := self.rfile.readline(4096):
            if line == b"\r\n":
                break
            request.append(line)
        self.server.requests.append(request)
        self.wfile.write(self.server.response)


class XMLRPCMethodsTest(unittest.TestCase):
    def run_fixture(self, http_response, *, expected="completed", args=None, **facts):
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as server:
            host, port = server.server_address
            self.assertGreater(port, 1024)
            server.requests = []
            server.response = http_response
            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                with tempfile.TemporaryDirectory() as directory:
                    facts_file = Path(directory) / "facts.json"
                    facts_file.write_text(json.dumps([endpoint]), encoding="utf-8")
                    proc = subprocess.run(
                        [CLI, "--dialect", "sirius", "--script", str(SCRIPT),
                         "--facts", str(facts_file), "--args", json.dumps(args or {}),
                         "--timeout", "2s"],
                        capture_output=True, text=True, timeout=10,
                    )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket], [], [], 0)[0], "unhandled fixture connection")

        output_text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), output_text)
        for sentinel in ("fixture-secret-", "fixture_secret_argument", "fixture_secret_other", "Python/3.14.7",
                         "XML-RPC Server Documentation", "pydoc.css", "example.invalid/"):
            self.assertNotIn(sentinel, output_text)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        output = record.get("output") or {}
        self.assertFalse(record.get("findings"))
        self.assertFalse(output.get("findings"))
        data = output.get("data") or {}
        if expected != "completed":
            self.assertEqual(server.requests, [])
            if data:
                self.assertEqual(data["io"]["requests_attempted"], 0)
            return data

        request, = server.requests
        self.assertEqual(request[0], b"GET / HTTP/1.1\r\n")
        fields = {key.lower(): value.strip() for key, _, value in
                  (line.partition(b":") for line in request[1:])}
        self.assertEqual(fields[b"host"], f"{endpoint['host']}:{port}".encode())
        self.assertLessEqual(fields.keys(), {b"host", b"user-agent", b"accept-encoding", b"connection"})
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        return data

    def assert_count(self, data, count=None, reason="observed"):
        self.assertEqual(data["reason"]["code"], reason, data)
        assessment = data["assessment"]
        if count is None:
            self.assertEqual(assessment["outcome"], "inconclusive", data)
            self.assertNotIn("observations", assessment)
        else:
            self.assertEqual(assessment["outcome"], "observed", data)
            self.assertEqual(assessment["observations"], {"documented_method_count": count})

    def test_real_renderer_and_off_port_endpoint(self):
        empty = rendered_doc()
        self.assertTrue(empty.endswith(b'<td class="singlecolumn">' + END))
        multi = rendered_doc(register=True)
        self.assertIn(b"&lt;dl&gt;", multi)
        self.assertIn(b"https://example.invalid/fixture-secret-link", multi)
        self.assertIn(b'href="#-fixture_secret_other"', multi)
        for body, count in ((empty, 0), (multi, 3), (rendered_doc(introduction=FAKE_ROW), 0),
                            (rendered_doc(introduction=""), 0)):
            with self.subTest(count=count, size=len(body)):
                data = self.run_fixture(response(body), host="inventory.invalid", ip="127.0.0.1")
                self.assert_count(data, count)
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")

    def test_decoys_and_malformed_layout(self):
        empty = rendered_doc()
        multi = rendered_doc(register=True)
        start = b'<td class="singlecolumn">'
        row = FAKE_ROW.encode() + b"\n"
        for body in (
            b"<html><body><p>XML-RPC Server Documentation</p>" + row + b"</body></html>",
            empty.replace(b"<p>\n<table", b"<p>\n<!--<table", 1).replace(END, END + b"-->"),
            b"<!--" + empty + b"-->",
            b"<script>" + empty + b"</script>",
            empty.replace(start, start + b"<!--" + row + b"-->"),
            empty.replace(start, start + b"<script>" + row + b"</script>"),
            empty.replace(start, start + b"<template>" + row + b"</template>"),
            empty.replace(start, b"<td class='singlecolumn' data-decoy='" + row + b"'>"),
            empty.replace(start, start + b" "),
            empty.replace(b">Methods</strong>", b">Other</strong>"),
            empty.replace(b"</p>\n<p>\n<table", b"</p>\n<!--<p>\n<table", 1),
            multi.replace(b"<strong>fixture-secret.first", b"<strong>fixture-secret-other", 1),
            multi.replace(b"</dt>", b"", 1),
            multi.replace(b"</dd>", b"", 1),
            multi.replace(b"</dl>", b"", 1),
            multi.replace(b"</dl>\n", b"</dl>\n" + row + row, 1),
            multi.replace(b" -> int", b"<span>int</span>", 1),
            multi + row,
            multi[:-1],
            empty.replace(b"exports", b"\x00"),
        ):
            with self.subTest(body=body[-120:]):
                self.assert_count(self.run_fixture(response(body)), reason="unrecognized_document")

    def test_status_and_media(self):
        body = rendered_doc(register=True)
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as redirect_sink:
            redirect = f"Location: http://127.0.0.1:{redirect_sink.server_address[1]}/fixture-secret-redirect\r\n"
            for status, extra in (
                (302, redirect.encode()),
                (401, b'WWW-Authenticate: Basic realm="fixture-secret-realm"\r\n'),
                (403, b""),
                (404, b""),
            ):
                with self.subTest(status=status):
                    self.assert_count(self.run_fixture(response(body, status=status, extra=extra)),
                                      reason="non_200_status")
            self.assertFalse(select([redirect_sink.socket], [], [], 0)[0], "redirect was followed")
        for media in (None, b"text/plain", b"text/html; charset=UTF-16",
                      b"text/html, text/html", b"text/html; charset=UTF-8; charset=UTF-8"):
            with self.subTest(media=media):
                self.assert_count(self.run_fixture(response(body, media=media)),
                                  reason="unexpected_media_type")
        for extra in (b"Content-Encoding: br\r\n", b"Content-Encoding: identity, identity\r\n",
                      b"Content-Encoding: identity\r\nContent-Encoding: identity\r\n",
                      b"Content-Range: bytes 0-99/200\r\n"):
            with self.subTest(extra=extra):
                self.assert_count(self.run_fixture(response(body, extra=extra)), reason="unsupported_representation")
        self.assert_count(self.run_fixture(response(body, extra=b"Content-Encoding: IDENTITY\r\n")), 3)
        duplicate = response(body, extra=b"Content-Type: text/html\r\n")
        self.assert_count(self.run_fixture(duplicate), reason="unexpected_media_type")
        self.assert_count(self.run_fixture(response(body, media=b'Text/HTML; charset="UTF-8"')), 3)
        self.assert_count(self.run_fixture(response(body, media=b"text/html")), 3)

    def test_body_completeness_and_limit(self):
        invalid_utf8 = rendered_doc().replace(b"exports", b"\xff")
        self.assert_count(self.run_fixture(response(invalid_utf8)), reason="transport_error")
        seed_size = len(rendered_doc(register=True, introduction="x"))
        padding = 16384 - seed_size + 1
        body = rendered_doc(register=True, introduction="x" * padding)
        self.assertEqual(len(body), 16384)
        self.assert_count(self.run_fixture(response(body)), 3)
        self.assert_count(self.run_fixture(response(body + b" ")), reason="response_truncated")
        too_large = rendered_doc(register=True, introduction="x" * (padding + 1))
        self.assert_count(self.run_fixture(response(too_large)), reason="response_truncated")
        # Even a complete-looking renderer body is rejected if framing reports more bytes.
        for incomplete in (
            response(body, length=len(body) + 1),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n" + f"{len(body):x}\r\n".encode() + body + b"\r\n",
        ):
            self.assert_count(self.run_fixture(incomplete), reason="transport_error")

    def test_dispatch_and_invalid_args(self):
        http_response = response(rendered_doc())
        strict = {"dispatch_mode": "identity-filtered"}
        for kwargs in (
            {"args": strict}, {"args": strict, "service": "http"},
            {"args": {"dispatch_mode": "disabled"}, "service": "xmlrpc"},
            {"protocol": "udp"}, {"state": "closed"}, {"port": 0},
        ):
            with self.subTest(kwargs=kwargs):
                self.run_fixture(http_response, expected="skipped", **kwargs)
        for facts in ({"service": "xmlrpc"}, {"product": "DocXMLRPCServer"}):
            self.assert_count(self.run_fixture(http_response, args=strict, **facts), 0)
        for args in (
            {"path": "/fixture-secret-path"}, {"url": "/fixture-secret-url"},
            {"method": "fixture-secret-method"}, {"headers": {"Host": "fixture-secret-host"}},
            {"credentials": "fixture-secret-credentials"}, {"tls": True}, {"dispatch_mode": "invalid"},
            {"skip_conflicting_product_at": 0}, {"skip_conflicting_product_at": "high"},
            {"dispatch_mode": "disabled", "path": "/fixture-secret-path"},
        ):
            with self.subTest(args=args):
                self.run_fixture(http_response, args=args, expected="error")

    def test_conflicting_product_cutoff(self):
        http_response = response(rendered_doc())
        args = {"skip_conflicting_product_at": 0.9}
        weak = self.run_fixture(http_response, args=args, product="Unrelated", confidence=0.89)
        self.assert_count(weak, 0)
        self.assert_count(self.run_fixture(http_response, args=args, product="XML-RPC Server", confidence=1), 0)
        if "confidence" in weak["identity"]["supplied"]:
            self.assertEqual(weak["identity"]["supplied"]["confidence"], 0.89)
            self.run_fixture(http_response, args=args, product="Unrelated", confidence=0.9,
                             expected="skipped")
        else:
            self.assert_count(self.run_fixture(http_response, args=args, product="Unrelated", confidence=0.9), 0)

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            subprocess.run(
                [sys.executable, str(SCRIBE / "authoring" / "compose.py"),
                 "--spec", str(HERE / "xmlrpc-methods.spec.lua"), "--output", str(output),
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
