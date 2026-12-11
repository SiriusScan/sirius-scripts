#!/usr/bin/env python3
"""Run the composed observation through SCRIBE_CLI using only loopback fixtures."""

import json
import os
from pathlib import Path
from select import select
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import tempfile
from threading import Thread
import unittest
from xmlrpc.server import DocXMLRPCServer


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "ovs-agent-version.lua"
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
TITLE = b"<title>Python: OVSAgentServer Document</title>"
# Synthetic prefix using CPython 2.5.6 HTMLDoc.page/heading and ServerHTMLDoc.docserver.
LEGACY = b'''
<!doctype html PUBLIC "-//W3C//DTD HTML 4.0 Transitional//EN">
<html><head><title>Python: OVSAgentServer Document</title>
</head><body bgcolor="#f0f0f8">
<table width="100%" cellspacing=0 cellpadding=2 border=0 summary="heading">
<tr bgcolor="#7799ee">
<td valign=bottom>&nbsp;<br>
<font color="#ffffff" face="helvetica, arial">&nbsp;<br><big><big><strong>OVSAgentServer</strong></big></big></font></td
><td align=right valign=bottom
><font color="#ffffff" face="helvetica, arial">&nbsp;</font></td></tr></table>
<p>fixture-secret-doc</p></body></html>'''


def rendered_doc():
    with DocXMLRPCServer(("127.0.0.1", 0), bind_and_activate=False) as server:
        server.set_server_title("OVSAgentServer Document")
        server.set_server_name("OVSAgentServer")
        server.set_server_documentation("fixture-secret-doc fixture-secret-user fixture-secret-raw/path")
        server.register_function(lambda: None, "fixture-secret-method")
        return server.generate_html_documentation().encode()


def http_response(body, status=200, content_type=b"text/html; charset=UTF-8", extra=b""):
    return (
        f"HTTP/1.1 {status} fixture-secret-status\r\nContent-Length: {len(body)}\r\n".encode()
        + b"Content-Type: " + content_type + b"\r\n"
        + b"Server: BaseHTTP/0.3 Python/2.5.2 SimpleXMLRPCServer fixture-secret-server\r\n"
        + b"Set-Cookie: session=fixture-secret-cookie\r\nConnection: close\r\n"
        + extra + b"\r\n" + body
    )


class FixtureHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        if self.server.tls:
            # Reject TLS locally after reading the first record; catch any HTTP fallback.
            header = self.rfile.read(5)
            self.server.requests.append(header)
            if header[:1] == b"\x16":
                self.rfile.read(int.from_bytes(header[3:5], "big"))
                self.wfile.write(b"\x15\x03\x03\x00\x02\x02\x28")
            return

        first = self.rfile.readline(4096)
        headers = []
        while line := self.rfile.readline(4096):
            if line == b"\r\n":
                break
            headers.append(line)
        self.server.requests.append((first, headers))
        self.wfile.write(self.server.response)


class OVSAgentVersionTest(unittest.TestCase):
    def run_fixture(self, response, *, expected="completed", args=None, service="",
                    product="", protocol="tcp", state="open", tls=False):
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as server:
            server.requests = []
            server.response = response
            server.tls = tls
            host, port = server.server_address
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(SCRIPT), "--host", host,
                     "--port", str(port), "--protocol", protocol, "--service", service,
                     "--product", product, "--state", state, "--args", json.dumps(args or {}),
                     "--timeout", "2s"] + (["--tls"] if tls else []),
                    capture_output=True, text=True, timeout=10,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(select([server.socket], [], [], 0)[0], [], "unhandled fixture connection")

        output_text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), output_text)
        for sentinel in ("fixture-secret-", "BaseHTTP", "SimpleXMLRPCServer", "2.5.2",
                         "Python: OVSAgentServer Document", "OVSAgentServer",
                         "system.listMethods", "pydoc.css"):
            self.assertNotIn(sentinel, output_text)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        output = record.get("output", {})
        self.assertFalse(record.get("findings"))
        self.assertFalse(output.get("findings"))
        if expected != "completed":
            self.assertEqual(server.requests, [])
            return output

        if tls:
            hello, = server.requests
            self.assertEqual(hello[:2], b"\x16\x03")
        else:
            (first, headers), = server.requests
            self.assertEqual(first, b"GET / HTTP/1.1\r\n")
            fields = {key.lower(): value.strip() for key, _, value in
                      (header.partition(b":") for header in headers)}
            self.assertEqual(fields[b"host"], f"{host}:{port}".encode())
            self.assertLessEqual(fields.keys(), {b"host", b"user-agent", b"accept-encoding", b"connection"})
        data = output["data"]
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertNotIn("version", data["identity"]["observed"])
        return data

    def assert_signature(self, data, outcome, code):
        self.assertEqual(data["assessment"]["outcome"], outcome, data)
        self.assertEqual(data["reason"]["code"], code)
        observations = data["assessment"].get("observations", {})
        if outcome == "observed":
            self.assertEqual(observations["historical_version_association"], "2.2")
            self.assertEqual(data["identity"]["observed"]["product"], "Oracle Virtual Server Agent")
        else:
            self.assertNotIn("historical_version_association", observations)
            self.assertNotIn("product", data["identity"]["observed"])

    def test_real_renderer_and_legacy_layout(self):
        spaced = LEGACY.replace(TITLE, b"<TITLE> \nPython:\tOVSAgentServer\r\n Document </TITLE >")
        spaced = spaced.replace(b">OVSAgentServer</strong>", b">\tOVSAgentServer\r\n</STRONG>")
        for body in (rendered_doc(), LEGACY, spaced):
            with self.subTest(layout=body[:25]):
                data = self.run_fixture(http_response(body))
                self.assert_signature(data, "observed", "observed")
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
                self.assertNotIn("service", data["identity"]["supplied"])

    def test_generic_status_auth_and_redirect(self):
        generic = b"<html><head><title>Error response</title></head><body>Unsupported method</body></html>"
        for status, body, extra in (
            (200, generic, b""), (501, generic, b""), (501, LEGACY, b""),
            (401, LEGACY, b'WWW-Authenticate: Basic realm="fixture-secret-realm"\r\n'),
            (403, LEGACY, b""), (302, LEGACY, b"Location: /fixture-secret-redirect\r\n"),
        ):
            with self.subTest(status=status):
                data = self.run_fixture(http_response(body, status, extra=extra))
                if status == 200:
                    self.assert_signature(data, "not_matched", "signature_absent")
                else:
                    self.assert_signature(data, "inconclusive", "non_200_status")
                    self.assertEqual(data["assessment"]["observations"]["http_status"], status)
        for media in (b"text/plain", b"text/html; charset=utf-16", b"text/html; charset=UTF-8, text/plain",
                      b"text/html; charset=UTF-8; charset=utf-16"):
            with self.subTest(media=media):
                data = self.run_fixture(http_response(LEGACY, content_type=media))
                self.assert_signature(data, "inconclusive", "unexpected_media_type")
        data = self.run_fixture(http_response(LEGACY, content_type=b'Text/HTML; charset="UTF-8"'))
        self.assert_signature(data, "observed", "observed")
        data = self.run_fixture(b"fixture-secret-not-http\r\n")
        self.assert_signature(data, "inconclusive", "transport_error")

    def test_invisible_and_uncorroborated_decoys(self):
        head, heading = LEGACY.split(b"<table", 1)
        heading = b"<table" + heading.split(b"</table>", 1)[0] + b"</table>"
        for body in (
            b"<!--" + LEGACY + b"-->",
            LEGACY.replace(TITLE, b"<!--" + TITLE + b"-->"),
            LEGACY.replace(TITLE, b"<meta data-test='" + TITLE + b"'>"),
            LEGACY.replace(TITLE, b"").replace(b"fixture-secret-doc", TITLE),
            LEGACY.replace(TITLE, b"<script>" + TITLE + b"</script>"),
            LEGACY.replace(TITLE, b"<template>" + TITLE + b"</template>"),
            LEGACY.replace(TITLE, b"<title data-decoy='" + TITLE + b"'>Login</title>"),
            head + b"<p>OVSAgentServer fixture-secret-login</p><form></form></body></html>",
            head + b"<!--" + heading + b"--></body></html>",
            head + b"<template>" + heading + b"</template></body></html>",
            head + heading.replace(b"<table", b"<table hidden"),
            head + heading.replace(b"<strong>", b"<strong style='display:none'>"),
            LEGACY.replace(b">OVSAgentServer</strong>", b">Generic server</strong>"),
        ):
            with self.subTest(body=body[:120]):
                data = self.run_fixture(http_response(body))
                self.assert_signature(data, "not_matched", "signature_absent")

    def test_inspection_boundary(self):
        first_cell_end = b"</td\n>"
        evidence = LEGACY.index(first_cell_end) + len(first_cell_end)
        for shift, outcome, code in (
            (1, "inconclusive", "response_truncated"), (0, "observed", "observed"),
        ):
            body = b" " * (16384 - evidence + shift) + LEGACY
            with self.subTest(shift=shift):
                data = self.run_fixture(http_response(body))
                self.assert_signature(data, outcome, code)
                self.assertTrue(data["assessment"]["observations"]["body_truncated"])
        data = self.run_fixture(http_response(b" " * 16384 + LEGACY))
        self.assert_signature(data, "inconclusive", "response_truncated")

    def test_dispatch_and_invalid_args(self):
        response = http_response(LEGACY)
        strict = {"dispatch_mode": "identity-filtered"}
        for kwargs in (
            {"args": strict}, {"args": strict, "service": "http"},
            {"args": {"dispatch_mode": "disabled"}, "service": "ovs-agent"},
            {"protocol": "udp"}, {"state": "closed"},
        ):
            with self.subTest(kwargs=kwargs):
                self.run_fixture(response, expected="skipped", **kwargs)
        for facts in ({"service": "ssl/ovs-agent"}, {"product": "Oracle Virtual Server Agent"}):
            self.assert_signature(self.run_fixture(response, args=strict, **facts), "observed", "observed")
        for args in (
            {"path": "/fixture-secret-path"}, {"headers": {"Host": "fixture-secret-host"}},
            {"credentials": "fixture-secret-credentials"}, {"tls": True}, {"dispatch_mode": "invalid"},
            {"skip_conflicting_product_at": 0}, {"dispatch_mode": "disabled", "path": "/fixture-secret-path"},
        ):
            with self.subTest(args=args):
                self.run_fixture(response, args=args, expected="error")

    def test_operator_selected_tls(self):
        data = self.run_fixture(b"", tls=True)
        self.assert_signature(data, "inconclusive", "transport_error")

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            subprocess.run(
                ["python3", str(SCRIBE / "authoring" / "compose.py"), "--spec",
                 str(HERE / "ovs-agent-version.spec.lua"), "--output", str(output), "--check-with", CLI],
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
