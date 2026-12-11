#!/usr/bin/env python3
"""Exercise the composed module with a real Scribe CLI on loopback."""

import json
import os
from pathlib import Path
import socketserver
import subprocess
import threading
import unittest


ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT / "scribe" / "http-comments-displayer.lua"
CLI = Path(os.environ.get("SCRIBE_CLI", ROOT.parent / "scribe-cli")).resolve()
CAP = 16384
PRIVATE = b"PRIVATE_FIXTURE_MARKER"


def response(body, status=200, content_type=b"text/html", headers=b""):
    return (
        f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(body)}\r\n".encode()
        + (b"Content-Type: " + content_type + b"\r\n" if content_type is not None else b"")
        + headers + b"Connection: close\r\n\r\n" + body
    )


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        head = self.rfile.readline()
        while True:
            line = self.rfile.readline()
            head += line
            if line in (b"\r\n", b""):
                break
        self.server.requests.append(head)
        self.wfile.write(self.server.payload)


class FixtureServer(socketserver.TCPServer):
    def __init__(self, payload):
        super().__init__(("127.0.0.1", 0), Handler)
        self.payload = payload
        self.connections = 0
        self.requests = []

    def get_request(self):
        request = super().get_request()
        self.connections += 1
        return request


class CommentInventoryTest(unittest.TestCase):
    def invoke(self, port, args=None, service=None, protocol="tcp"):
        command = [str(CLI), "--dialect", "sirius", "--script", str(MODULE), "--host",
                   "127.0.0.1", "--port", str(port), "--protocol", protocol, "--state", "open"]
        if args is not None:
            command += ["--args", json.dumps(args)]
        if service is not None:
            command += ["--service", service]
        proc = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=10)
        self.assertNotIn(PRIVATE, proc.stdout + proc.stderr)
        # Prewire argument errors can make the CLI exit nonzero.
        record = json.loads(proc.stdout)
        self.assertIn(proc.returncode, (0, 1), proc.stderr)
        return record

    def exchange(self, payload, *, wire=True, **kwargs):
        with FixtureServer(payload) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                record = self.invoke(server.server_address[1], **kwargs)
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(server.connections, int(wire))
            self.assertEqual(len(server.requests), int(wire))
            if wire:
                request = server.requests[0].lower().splitlines()
                self.assertEqual(request[0], b"get / http/1.1")
                for name in (b"authorization:", b"proxy-authorization:", b"cookie:"):
                    self.assertFalse(any(line.startswith(name) for line in request))
        return record

    def inventory(self, record, outcome, count, complete, reason, status=200):
        self.assertEqual(record["status"], "completed", record)
        out = record["output"]
        data = out["data"]
        self.assertEqual(record["verdict"], "unknown")
        self.assertEqual(out.get("findings", []), [])
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["assessment"]["outcome"], outcome)
        fields = {"comment_count": count, "count_complete": complete}
        if status is not None:
            fields["http_status"] = status
        self.assertEqual(data["assessment"]["observations"], fields)
        self.assertEqual(data["reason"]["code"], reason)
        self.assertEqual(data["io"]["requests_attempted"], 1)

    def test_complete_comments_and_alternative_closes(self):
        body = (
            b"<!doctype html><p><!--" + PRIVATE + b"\nsecond line--></p>"
            b"<!----><!--><!---><!--alternative--!><!--same--><!--same-->"
        )
        record = self.exchange(response(body, content_type=b"Text/HTML ; charset=UTF-8"))
        self.inventory(record, "observed", 7, True, "comments_observed")

    def test_data_and_decoys(self):
        body = (
            b"<div title='> <!--" + PRIVATE + b"-->' data-x=\"<!--decoy-->\">"
            b"&lt;!-- escaped --&gt;\n/* CSS */ // JavaScript\n"
            b"<ScRiPt>const x = '<!-- fake -->'; </scriptish><!--fake--></SCRIPT>"
            b"<script><!--<script> </script> <!-- fake --> </script>"
            b"<style><!-- fake --></style><textarea><!-- fake --></textarea>"
            b"<title><!-- fake --></title><xmp><!-- fake --></xmp>"
            b"<svg><![CDATA[<!-- fake -->]]></svg>"
            b"<plaintext><!-- fake -->"
        )
        self.inventory(self.exchange(response(body)), "not_matched", 0, True, "no_comments_observed")
        body = "İK<title> <!-- fake --> </TITLE x='>'><!-- real -->".encode()
        self.inventory(self.exchange(response(body)), "observed", 1, True, "comments_observed")

    def test_incomplete_constructs_and_read_cap(self):
        for body in (b"<", b"</", b"<!-", b"<!--", b"<!-- open--!", b"<div x='unfinished",
                     b"<textarea><!-- fake -->", b"<style><!-- fake --></style"):
            with self.subTest(body=body):
                self.inventory(self.exchange(response(body)), "inconclusive", 0, False, "incomplete_markup")
        for prefix, count in ((b"", 0), (b"<!-- counted -->", 1)):
            body = prefix + b" " * (CAP - len(prefix) - 4) + b"<!-- " + PRIVATE + b"-->"
            with self.subTest(count=count):
                self.inventory(self.exchange(response(body)), "observed" if count else "inconclusive",
                               count, False, "response_truncated")
        body = b" " * CAP + b"<!-- out of range -->"
        self.inventory(self.exchange(response(body)), "inconclusive", 0, False, "response_truncated")
        body = b" " * (CAP - 7) + b"<!---->"
        self.inventory(self.exchange(response(body)), "observed", 1, True, "comments_observed")
        body = b"<!-- counted --><!-- unfinished"
        self.inventory(self.exchange(response(body)), "observed", 1, False, "incomplete_markup")

    def test_dense_and_search_window_boundaries(self):
        bodies = [
            (b"<!---->" * (CAP // 7), CAP // 7),
            (b"<TITLE>" + b"A" * 127 + b"</TITLE>" + b"<!-- visible -->", 1),
            (b"A" * (CAP - 7) + b"<!---->", 1),
            (b" " * 127 + b"<!--" + b">" + b" " * 125 + b"<!--last--!>", 2),
        ]
        for body, count in bodies:
            with self.subTest(count=count):
                self.inventory(self.exchange(response(body)), "observed", count, True, "comments_observed")

    def test_response_gates(self):
        comment = b"<!--" + PRIVATE + b"-->"
        for payload, status, reason in (
            (response(comment, 302, headers=b"Location: /" + PRIVATE + b"\r\n"), 302, "redirect_not_followed"),
            (response(comment, 401), 401, "access_denied"),
            (response(comment, 403), 403, "access_denied"),
            (response(comment, 404), 404, "non_200_status"),
            (response(comment, content_type=b"application/xhtml+xml"), 200, "non_html_content_type"),
            (response(comment, content_type=None), 200, "missing_content_type"),
            (response(comment, content_type=b"text/html, text/plain"), 200, "malformed_content_type"),
            (response(comment, headers=b"Content-Type: text/html\r\n"), 200, "malformed_content_type"),
            (response(b""), 200, "empty_body"),
            (response(b"\0" + comment), 200, "malformed_html_body"),
            (b"HTTP/1.1 XXX " + PRIVATE + b"\r\n\r\n", None, "malformed_http_response"),
        ):
            with self.subTest(reason=reason):
                self.inventory(self.exchange(payload), "inconclusive", 0, False, reason, status)
        oversized = response(b"<!-- outside the host body limit -->" + b" " * (1 << 20))
        self.inventory(self.exchange(oversized), "inconclusive", 0, False, "response_truncated", None)
        record = self.exchange(b"")
        self.inventory(record, "inconclusive", 0, False, "transport_error", None)

    def test_dispatch_and_legacy_args(self):
        payload = response(b"<!-- fixture -->")
        for args, service, protocol, expected in (
            ({"dispatch_mode": "disabled"}, "http", "tcp", "skipped"),
            ({"dispatch_mode": "identity-filtered"}, None, "tcp", "skipped"),
            ({"dispatch_mode": "identity-filtered"}, "ssh", "tcp", "skipped"),
            ({"http-comments-displayer.context": 3}, "http", "tcp", "error"),
            ({"http-comments-displayer.singlepages": ["/" + PRIVATE.decode()]}, "http", "tcp", "error"),
            ({"context": 3}, "http", "tcp", "error"),
            ({"singlepages": ["/"]}, "http", "tcp", "error"),
            ({}, "http", "udp", "skipped"),
        ):
            with self.subTest(args=args, service=service, protocol=protocol):
                result = self.exchange(payload, wire=False, args=args, service=service, protocol=protocol)
                self.assertEqual(result["status"], expected, result)
        record = self.exchange(payload, service="http", args={"dispatch_mode": "identity-filtered"})
        self.inventory(record, "observed", 1, True, "comments_observed")


if __name__ == "__main__":
    unittest.main()
