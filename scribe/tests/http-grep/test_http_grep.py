#!/usr/bin/env python3
"""Verify the composed IPv4 observation on two ephemeral loopback listeners."""

import json
import os
from pathlib import Path
from select import select
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
MODULE = SCRIBE / "http-grep.lua"
COMPOSE = SCRIBE / "authoring/compose.py"
CLI = Path(os.environ.get("SCRIBE_CLI", SCRIBE.parent.parent / "scribe-cli")).resolve()

sys.path.insert(0, str(HERE.with_name("http-comments-displayer")))
from test_http_comments_displayer import FixtureServer

LIMIT = 16384
FIRST = b"192.0.2.137"
SECOND = b"198.51.100.23"
THIRD = b"203.0.113.199"


def response(body=b"", *, media=b"text/plain", status=200, extra=b"", length="auto"):
    if length == "auto":
        length = len(body)
    return (
        f"HTTP/1.1 {status} fixture-secret-status\r\n".encode()
        + (b"Content-Type: " + media + b"\r\n" if media is not None else b"")
        + (f"Content-Length: {length}\r\n".encode() if length is not None else b"")
        + b"Server: fixture-secret-server\r\nSet-Cookie: fixture-secret-cookie=x\r\n"
        + b"Connection: close\r\n" + extra + b"\r\n" + body
    )


class IPv4CountTest(unittest.TestCase):
    invocations = origin_connections = origin_requests = secondary_connections = secondary_requests = 0

    @classmethod
    def tearDownClass(cls):
        print(f"{CLI}: {cls.invocations} target invocations, "
              f"{cls.origin_connections} origin connections, {cls.origin_requests} origin requests, "
              f"{cls.secondary_connections} secondary connections, {cls.secondary_requests} secondary requests")

    def cli(self, *flags, module=MODULE, error=False):
        proc = subprocess.run(
            [str(CLI), "--dialect", "sirius", "--script", str(module), *flags],
            cwd=SCRIBE.parent, capture_output=True, timeout=10,
        )
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(error), output)
        for sentinel in (FIRST, SECOND, THIRD, b"0.0.0.0", b"255.255.255.255",
                         b"fixture-secret-", b"198.18."):
            self.assertNotIn(sentinel, output)
        record, = map(json.loads, proc.stdout.splitlines())
        return record

    def exchange(self, payload, *, expected="completed", args=None, service=None, protocol="tcp"):
        cls = type(self)
        cls.invocations += 1
        with FixtureServer(response()) as secondary, FixtureServer(b"") as origin:
            secondary_url = f"http://127.0.0.1:{secondary.server_address[1]}/fixture-secret-link".encode()
            origin.payload = payload(secondary_url) if callable(payload) else payload
            host, port = origin.server_address
            self.assertGreater(port, 1024)
            flags = ["--host", host, "--port", str(port), "--protocol", protocol, "--state", "open",
                     "--timeout", "2s"]
            if service is not None:
                flags += ["--service", service]
            if args is not None:
                flags += ["--args", json.dumps(args)]
            listeners = (origin, secondary)
            threads = [Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
                       for server in listeners]
            for thread in threads:
                thread.start()
            try:
                record = self.cli(*flags, error=expected == "error")
            finally:
                for server, thread in zip(listeners, threads):
                    server.shutdown()
                    thread.join()
            cls.origin_connections += origin.connections
            cls.origin_requests += len(origin.requests)
            cls.secondary_connections += secondary.connections
            cls.secondary_requests += len(secondary.requests)
            self.assertFalse(select([origin.socket], [], [], 0)[0], "unhandled origin connection")
            self.assertFalse(select([secondary.socket], [], [], 0)[0], "secondary connection")
            self.assertEqual(secondary.connections, 0)
            self.assertEqual(secondary.requests, [])

        if protocol == "udp":
            self.assertIn(record["status"], ("skipped", "excluded"))
        else:
            self.assertEqual(record["status"], expected, record)
        out = record.get("output") or {}
        self.assertFalse(record.get("findings"))
        self.assertFalse(out.get("findings"))
        if expected != "completed":
            self.assertEqual(origin.connections, 0)
            self.assertEqual(origin.requests, [])
            if out.get("data"):
                self.assertEqual(out["data"]["io"]["requests_attempted"], 0)
            return

        self.assertEqual(origin.connections, 1)
        request, = origin.requests
        request_headers, request_body = request.split(b"\r\n\r\n", 1)
        self.assertEqual(request_body, b"")
        request_line, *header_lines = request_headers.splitlines()
        self.assertEqual(request_line, b"GET / HTTP/1.1")
        names = [line.partition(b":")[0].lower() for line in header_lines]
        self.assertLessEqual(set(names), {b"host", b"user-agent", b"connection"})
        self.assertIn(f"Host: {host}:{port}".encode(), header_lines)
        self.assertEqual(record["verdict"], "unknown")
        data = out["data"]
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        return data

    def assert_count(self, data, count):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed" if count else "not_matched")
        self.assertEqual(assessment["observations"], {"ipv4_count": count})
        self.assertIs(type(assessment["observations"]["ipv4_count"]), int)

    def assert_inconclusive(self, data, *reasons):
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertNotIn("observations", data["assessment"])
        self.assertIn(data["reason"]["code"], reasons)

    def test_compose_check_and_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            generated = Path(tmp) / MODULE.name
            subprocess.run(
                [sys.executable, str(COMPOSE), "--spec", str(HERE / "http-grep.spec.lua"),
                 "--output", str(generated)],
                cwd=tmp, check=True, capture_output=True,
            )
            self.assertEqual(generated.read_bytes(), MODULE.read_bytes())
            self.assertEqual(self.cli("--check", module=generated)["status"], "checked")
            meta = self.cli("--list-modules", module=generated)
            self.assertEqual(meta["match"], {"protocols": ["tcp"]})
            self.assertEqual(meta["dialect"], "sirius")
            self.assertEqual(meta.get("warnings", []), [])

    def test_distinct_counts_and_punctuation(self):
        self.assert_count(self.exchange(response(FIRST)), 1)
        for left, right in ((b"(", b")"), (b"[", b"]"), (b"{", b"}"), (b"'", b"'"),
                            (b'"', b'"'), (b"<", b">"), (b"\t", b"\r\n")):
            with self.subTest(punctuation=(left, right)):
                body = FIRST + b",0.0.0.0;" + left + SECOND + right + b"!" + FIRST + b"|255.255.255.255"
                self.assert_count(self.exchange(response(body)), 4)
        body = (FIRST + b" ") * 1000
        self.assert_count(self.exchange(response(body)), 1)

    def test_host_identifier_numeric_and_ipv6_boundaries(self):
        body = b" ".join((
            b"9" + FIRST, FIRST + b"9", b"9." + FIRST, FIRST + b".9",
            SECOND + b".example", b"host." + SECOND, THIRD + b".", b"." + THIRD,
            FIRST + b"_id", b"tag-" + SECOND, THIRD + b"A", b"A" + FIRST,
            b"user@" + FIRST, b"[" + FIRST + b":443]", b"::ffff:" + FIRST, b"[::" + SECOND + b"]",
            b"0:0:0:0:0:ffff:" + THIRD, b"+1.2.3.4", b"-1.2.3.4",
            b"01.2.3.4", b"1.02.3.4", b"1.2.03.4", b"1.2.3.04",
            b"256.2.3.4", b"1.256.3.4", b"1.2.256.4", b"1.2.3.256",
            b"1..2.3.4", b"1.2.3", b"1.2.3.4e0", b"1.2.3.4-5",
            "é".encode() + FIRST, SECOND + "中".encode(), "１.2.3.4".encode(),
        ))
        self.assert_count(self.exchange(response(body)), 0)

    def test_markup_query_syntax_and_no_secondary_contacts(self):
        def page(url):
            body = (
                b'<a href="' + url + b"?ip=" + FIRST + b"&amp;no=" + SECOND + b'.invalid">'
                b'<img src="' + url + b'" data-literal="' + SECOND + b'"></a>'
                b"<!-- fixture-secret-comment " + THIRD + b" -->"
                b'<script src="' + url + b'"></script>'
                b"<span>192&#46;0&#46;2&#46;138</span>"
                b"?no=%31%39%32.0.2.139&no=192.0.2.140%20&no=a+192.0.2.141"
            )
            return response(body, media=b'TeXt/HtMl \t; Charset = "UtF-8"')

        self.assert_count(self.exchange(page), 3)
        self.assert_count(self.exchange(response(b"?ip=" + FIRST + b"&dup=" + FIRST + b"#" + SECOND)), 2)

    def test_exact_limit_dense_input_and_truncation(self):
        exact = FIRST + b" " * (LIMIT - len(FIRST) - len(SECOND)) + SECOND
        self.assertEqual(len(exact), LIMIT)
        self.assert_count(self.exchange(response(exact)), 2)
        self.assert_inconclusive(self.exchange(response(exact + b" ")), "response_truncated")
        self.assert_inconclusive(self.exchange(response(exact, length=LIMIT + 1)), "transport_error")
        dense = [f"198.18.{i // 256}.{i % 256}".encode() for i in range(1250)]
        body = b" ".join(dense)
        self.assertLessEqual(len(body), LIMIT)
        self.assert_count(self.exchange(response(body.ljust(LIMIT))), len(dense))
        joined = b"8" * (LIMIT - len(FIRST)) + FIRST
        self.assert_count(self.exchange(response(joined)), 0)

    def test_verified_empty_and_ambiguous_framing(self):
        self.assert_count(self.exchange(response(extra=b"X-Fixture-Address: " + FIRST + b"\r\n")), 0)
        self.assert_count(self.exchange(response(FIRST, length=None)), 1)
        chunks = [FIRST + b" ", SECOND, b" " + FIRST]
        wire_body = b"".join(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n" for chunk in chunks)
        self.assert_count(self.exchange(response(wire_body + b"0\r\n\r\n", length=None,
                                                 extra=b"Transfer-Encoding: chunked\r\n")), 2)
        self.assert_inconclusive(self.exchange(response(wire_body, length=None,
                                                        extra=b"Transfer-Encoding: chunked\r\n")), "transport_error")
        for wire in (
            response(length=None),
            response(b"0\r\n\r\n", length=None, extra=b"Transfer-Encoding: chunked\r\n"),
            response(b"0\r\n\r\n", length=0, extra=b"Transfer-Encoding: chunked\r\n"),
            response(FIRST, extra=b"Content-Range: bytes 0-10/20\r\n"),
        ):
            with self.subTest(wire=wire):
                self.assert_inconclusive(self.exchange(wire), "incomplete_body")
        for wire in (
            b"",
            b"fixture-secret-malformed\r\n",
            response(length=1),
            response(FIRST, extra=b"Content-Length: 17\r\n"),
            response(b"1\r\nx\r\n", length=None, extra=b"Transfer-Encoding: chunked\r\n"),
        ):
            with self.subTest(wire=wire):
                self.assert_inconclusive(self.exchange(wire), "transport_error")

    def test_media_encoding_and_text_validation(self):
        for media in (None, b"", b"application/json", b"text/html, text/plain", b"text/plain;",
                      b"text/plain; charset=utf-16", b"text/html; charset=utf-8; charset=utf-8"):
            with self.subTest(media=media):
                self.assert_inconclusive(self.exchange(response(FIRST, media=media)), "unsupported_media_type")
        duplicate = response(FIRST, extra=b"Content-Type: text/plain\r\n")
        self.assert_inconclusive(self.exchange(duplicate), "unsupported_media_type")
        oversized = response(FIRST, media=b"text/plain" + b" " * 600 + b"; charset=utf-8")
        self.assert_inconclusive(self.exchange(oversized), "unsupported_media_type")
        self.assert_count(self.exchange(response(FIRST, media=b"text/plain; charset=US-ASCII",
                                                extra=b"Content-Encoding: IdEnTiTy\r\n")), 1)
        for value in (b"gzip\r\n", b"identity, identity\r\n", b"identity\r\nContent-Encoding: identity\r\n", b"\r\n"):
            with self.subTest(encoding=value):
                wire = response(FIRST, extra=b"Content-Encoding: " + value)
                self.assert_inconclusive(self.exchange(wire), "unsupported_content_encoding")
        for binary in (b"\x00", b"\x08", b"\x7f", b"\xc2\x85", b"\xff", b"\xe2\x82"):
            with self.subTest(binary=binary):
                self.assert_inconclusive(self.exchange(response(FIRST + b" " + binary)), "invalid_text", "transport_error")
        self.assert_inconclusive(self.exchange(response("é ".encode() + FIRST, media=b"text/html; charset=us-ascii")),
                                 "invalid_text")

    def test_denial_challenge_redirect_and_other_status(self):
        for status, extra in (
            (200, b'WWW-Authenticate: Basic realm="fixture-secret-realm"\r\n'),
            (401, b'WWW-Authenticate: Basic realm="fixture-secret-realm"\r\n'),
            (403, b""),
            (407, b'Proxy-Authenticate: Basic realm="fixture-secret-realm"\r\n'),
        ):
            with self.subTest(status=status):
                self.assert_inconclusive(self.exchange(response(FIRST, status=status, extra=extra)), "access_denied")
        self.assert_inconclusive(self.exchange(
            lambda url: response(FIRST, status=302, extra=b"Location: " + url + b"\r\n")),
            "redirect_not_followed")
        for status in (206, 404, 503):
            with self.subTest(status=status):
                self.assert_inconclusive(self.exchange(response(FIRST, status=status)), "non_200_status")

    def test_dispatch_and_rejected_arguments_are_zero_wire(self):
        wire = response(FIRST)
        for service in (None, "unknown", "ssh"):
            with self.subTest(service=service):
                data = self.exchange(wire, service=service)
                self.assert_count(data, 1)
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        strict = {"dispatch_mode": "identity-filtered"}
        self.assert_count(self.exchange(wire, args=strict, service="http-alt"), 1)
        for service in (None, "unknown", "ssh"):
            with self.subTest(filtered=service):
                self.exchange(wire, args=strict, service=service, expected="skipped")
        self.exchange(wire, args={"dispatch_mode": "disabled"}, service="http", expected="skipped")
        self.exchange(wire, protocol="udp", expected="skipped")
        for args in (
            {"match": "fixture-secret-pattern"}, {"builtins": "ip"}, {"breakonmatch": True},
            {"http-grep.match": "fixture-secret-pattern"}, {"path": "/fixture-secret-path"},
            {"method": "HEAD"}, {"headers": {"Authorization": "fixture-secret-token"}},
            {"cookie": "fixture-secret-cookie"}, {"follow_redirects": True},
            {"dispatch_mode": "fixture-secret-mode"}, {"skip_conflicting_product_at": 0},
        ):
            with self.subTest(args=args):
                self.exchange(wire, args=args, expected="error")


if __name__ == "__main__":
    unittest.main(verbosity=2)
