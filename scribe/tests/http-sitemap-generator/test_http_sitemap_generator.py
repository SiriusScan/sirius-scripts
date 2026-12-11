#!/usr/bin/env python3
"""Run the native sitemap observation with the real CLI on loopback."""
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
MODULE = SCRIBE / "http-sitemap-generator.lua"
NS = "http://www.sitemaps.org/schemas/sitemap/0.9"
LOC = "https://fixture-private.example/fixture-private-path?x=1&amp;y=2"
ENTRY = f"<url><loc>{LOC}</loc></url>"
OPEN = f'<urlset xmlns="{NS}">'
VALID = OPEN + ENTRY + "</urlset>"
CEILING = 16384
wire = []


class FixtureHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = [self.rfile.readline(4096)]
        for line in iter(lambda: self.rfile.readline(4096), b""):
            if line == b"\r\n":
                break
            request.append(line)
        self.server.requests.append(request)
        self.wfile.write(self.server.response)


class SitemapTest(unittest.TestCase):
    def fixture(self, body=VALID, *, status=200, media="application/xml; charset=UTF-8",
                args=None, service="", protocol="tcp", expected="completed",
                kind=None, count=None, complete=False, reason="sitemap_observed",
                outcome=None):
        media_header = f"Content-Type: {media}\r\n" if media is not None else ""
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as server:
            host, port = server.server_address
            payload = body.replace("{fixture_origin}", f"http://{host}:{port}").encode()
            server.requests = []
            server.response = (
                f"HTTP/1.1 {status} fixture-private-status\r\n"
                f"Content-Length: {len(payload)}\r\n{media_header}"
                "Location: /fixture-private-redirect\r\n"
                "Set-Cookie: session=fixture-private-cookie\r\n"
                "X-Debug: fixture-private-header\r\n"
                "Connection: close\r\n\r\n"
            ).encode() + payload
            self.assertGreater(port, 1024)
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                run = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(MODULE), "--host", host,
                     "--port", str(port), "--protocol", protocol, "--service", service,
                     "--state", "open", "--args", json.dumps(args or {}), "--timeout", "2s"],
                    capture_output=True, text=True, timeout=10,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(select([server.socket], [], [], 0)[0], [], "unhandled TCP connection")

        wire.append(len(server.requests))
        self.assertEqual(run.returncode, int(expected == "error"), run.stdout + run.stderr)
        self.assertNotIn("fixture-private", run.stdout + run.stderr)
        self.assertNotIn("/sitemap.xml", run.stdout + run.stderr)
        record, = map(json.loads, run.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record.get("output", {})
        self.assertFalse(output.get("findings"))
        if expected != "completed":
            self.assertEqual(server.requests, [])
            if expected == "skipped" and reason:
                self.assertIn(f"code={reason} ", output["logs"])
            return

        request, = server.requests
        self.assertEqual(request[0], b"GET /sitemap.xml HTTP/1.1\r\n")
        names = {line.partition(b":")[0].lower() for line in request[1:]}
        self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, names)
        data = output["data"]
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["reason"]["code"], reason, data)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], outcome or ("observed" if kind else "inconclusive"), data)
        self.assertEqual(assessment["confidence"],
                         "high" if complete or outcome == "not_matched" else ("medium" if kind else "none"))
        observations = {"count_complete": complete}
        if kind is not None:
            observations.update(document_kind=kind, entry_count=count)
        self.assertEqual(assessment["observations"], observations)

    def test_canonical_documents(self):
        self.fixture(
            '\ufeff<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<?fixture hint="fixture-private-processing"?>'
            + OPEN + ENTRY + f"<url><loc>{LOC}</loc><lastmod>2026-12-11</lastmod></url>"
            + "</urlset><!-- end -->", kind="urlset", count=2, complete=True,
        )
        self.fixture(OPEN + "</urlset>", kind="urlset", count=0, complete=True)
        self.fixture(f'<sitemapindex xmlns="{NS}"/>', kind="sitemapindex", count=0, complete=True)

    def test_prefixes_and_paginated_index(self):
        first = "<p:sitemap><q:loc>{fixture_origin}/fixture-private-page1.xml</q:loc></p:sitemap>"
        second = "<sitemap><loc>{fixture_origin}/fixture-private-page2.xml</loc></sitemap>"
        self.fixture(
            f'<p:sitemapindex xmlns:p="{NS}" xmlns:q="{NS}" xmlns="{NS}">'
            + first + second + "</p:sitemapindex>",
            media="text/xml", kind="sitemapindex", count=2, complete=True,
        )
        self.fixture(
            f'<é:urlset xmlns:é="{NS}"><é:url><é:loc>{LOC}</é:loc></é:url></é:urlset>',
            media="application/sitemap+xml", kind="urlset", count=1, complete=True,
        )

    def test_namespace_decoys(self):
        self.fixture(
            OPEN[:-1] + f' xmlns:s="{NS}" xmlns:x="urn:fixture-private-ns">'
            '<url xmlns=""><loc>fixture-private-reset</loc></url>'
            '<x:url><loc>fixture-private-wrong-entry-ns</loc></x:url>'
            '<url><s:loc xmlns:s="urn:fixture-private-override">fixture-private-wrong-loc-ns</s:loc></url>'
            '<s:url xmlns:s="urn:fixture-private-override"><loc>fixture-private-shadow</loc></s:url>'
            '<url><loc xmlns="">fixture-private-wrong-default</loc></url>'
            f'<s:url xmlns=""><s:loc>{LOC}</s:loc></s:url>'
            f'<s:url><loc>{LOC}</loc><x:loc>fixture-private-extension</x:loc></s:url>'
            '</urlset>', kind="urlset", count=2, complete=True,
        )
        for body in (
            "<urlset>" + ENTRY + "</urlset>",
            '<urlset xmlns="urn:fixture-private-root">' + ENTRY + "</urlset>",
            f'<q:urlset xmlns:q="urn:fixture-private-root" xmlns="{NS}"/>',
            f'<html xmlns="{NS}"><urlset>{ENTRY}</urlset></html>',
            f'<URLSET xmlns="{NS}"/>',
        ):
            with self.subTest(body=body):
                self.fixture(body, reason="unrecognized_sitemap")

    def test_only_complete_direct_children(self):
        self.fixture(
            OPEN + f"<!-- {ENTRY} --><![CDATA[{ENTRY}]]>"
            '<ext a="&lt;url&gt;&lt;loc&gt;fixture-private-attribute&lt;/loc&gt;&lt;/url&gt;">'
            + ENTRY + "</ext>"
            '<url/><url><loc/></url><url><loc>&#x20;&#10;&#0009;\t<!-- ignore --></loc></url>'
            f'<url><loc>{LOC}</loc><loc/></url>'
            '<url><ext><loc>fixture-private-wrapper</loc></ext></url>'
            f'<url><loc><ext>{LOC}</ext>fixture-private-mixed</loc></url>'
            f'<url><loc><![CDATA[{LOC}]]></loc></url>'
            + ENTRY + "</urlset>", kind="urlset", count=2, complete=True,
        )

    def test_malformed_xml_and_dtd(self):
        for body in (
            VALID.removesuffix("</urlset>"), VALID + "<extra/>", VALID + "fixture-private-tail",
            OPEN + ENTRY + '<url><loc>fixture-private-mismatch</url></loc></urlset>',
            OPEN + ENTRY + '<bad a="fixture-private-attr"a="another"/></urlset>',
            OPEN + ENTRY + '<bad a="a" a="b"/></urlset>',
            OPEN + ENTRY + '<bad a="<url>"/></urlset>',
            OPEN + ENTRY + '<!-- illegal--comment --></urlset>',
            OPEN + ENTRY + "<!-- illegal ending ---></urlset>",
            OPEN + ENTRY + '<bad:element/></urlset>',
            OPEN + ENTRY + '<a xmlns:xml="urn:fixture-private-ns"/></urlset>',
            OPEN + ENTRY + '<a xmlns:x="http://www.w3.org/2000/xmlns/"/></urlset>',
            OPEN + ENTRY + '<a xmlns:x="urn:a" xmlns:y="urn:a" x:id="a" y:id="b"/></urlset>',
            OPEN + ENTRY + '<url><loc>fixture-private&unbound;</loc></url></urlset>',
            OPEN + ENTRY + '<url><loc>&#x110000;</loc></url></urlset>',
            OPEN + ENTRY + '<url><loc>&#xFFFFFFFFFFFFFF29;</loc></url></urlset>',
            OPEN + ENTRY + '<url><loc>]]></loc></url></urlset>',
            OPEN + ENTRY + '<a>\x01</a></urlset>',
            OPEN + ENTRY + '<a>\ufffe</a></urlset>',
            '<?xml version="1.0" garbage="fixture-private-declaration"?>' + VALID,
            ' <?xml version="1.0"?>' + VALID,
            '<?xml version="1.0"?><?xml version="1.0"?>' + VALID,
            "<!DOCTYPE urlset>" + VALID,
            '<!DOCTYPE urlset SYSTEM "{fixture_origin}/fixture-private.dtd">' + VALID,
            '<!DOCTYPE urlset [<!ENTITY a SYSTEM "file:///fixture-private">]>' + VALID,
        ):
            with self.subTest(body=body):
                self.fixture(body, reason="invalid_xml")

    def test_long_and_deep_input(self):
        deep = "<x>" * 256 + "</x>" * 256
        self.fixture(OPEN + ENTRY + deep + "</urlset>", reason="xml_limits_exceeded")
        attrs = " ".join(f"x{i}='fixture-private-value'" for i in range(64))
        self.fixture(OPEN + f"<x {attrs}/>" + ENTRY + "</urlset>", reason="xml_limits_exceeded")
        self.fixture(OPEN + "<x" + "x" * 14000 + "/>" + ENTRY + "</urlset>",
                     kind="urlset", count=1, complete=True)
        self.fixture(OPEN + "<x" + "x" * 14000 + "='fixture-private'/>" + ENTRY + "</urlset>",
                     reason="invalid_xml")
        self.fixture(OPEN + "<x/>" * 3900 + ENTRY + "</urlset>",
                     kind="urlset", count=1, complete=True)
        self.fixture(
            OPEN[:-1] + ' xmlns:x="urn:' + "x" * 6500 + '">' + '<x a="&amp;" x:b="&#65;"/>' * 355
            + ENTRY + "</urlset>", kind="urlset", count=1, complete=True,
        )

    def test_http_responses(self):
        self.fixture(status=401, reason="access_denied")
        self.fixture(status=404, reason="sitemap_absent", outcome="not_matched")
        self.fixture(status=302, reason="redirect_not_followed")
        self.fixture(status=500, reason="unexpected_status")
        self.fixture(media="text/html", reason="non_xml_response")
        self.fixture(media=None, reason="non_xml_response")
        self.fixture(media="text/xml, text/html", reason="non_xml_response")
        self.fixture("<html><form>fixture-private-login</form></html>", reason="unrecognized_sitemap")

    def test_truncation(self):
        partial = "<url><loc>https://fixture-private.example/fixture-private-" + "x" * CEILING + "</loc></url>"
        self.fixture(OPEN + ENTRY + partial + "</urlset>",
                     kind="urlset", count=1, reason="entry_count_lower_bound")
        self.fixture(OPEN + partial + "</urlset>", reason="response_truncated")
        self.fixture(VALID + " " * CEILING, kind="urlset", count=1, reason="entry_count_lower_bound")
        self.fixture(OPEN + "</urlset>" + " " * CEILING, reason="response_truncated")
        self.fixture(" " * CEILING + VALID, reason="response_truncated")
        self.fixture(OPEN + ENTRY + "</fake>" + " " * CEILING, reason="invalid_xml")
        self.fixture(OPEN + ENTRY + "<!-- illegal--comment" + " " * CEILING, reason="invalid_xml")
        padded = VALID + " " * (CEILING - len(VALID))
        self.fixture(padded, kind="urlset", count=1, complete=True)
        chunk = OPEN + ENTRY + "<url><loc>"
        body = chunk + "x" * (CEILING - len(chunk) - 1) + "é</loc></url></urlset>"
        self.fixture(body, kind="urlset", count=1, reason="entry_count_lower_bound")
        for token, clipped in (("</urlset>", "</url"), ("<!-- ok -->", "<!-"),
                               ("<url><loc>&#xA0;</loc></url>", "<url><loc>&#xA")):
            with self.subTest(clipped=clipped):
                padding = " " * (CEILING - len(OPEN + ENTRY + clipped))
                self.fixture(OPEN + ENTRY + padding + token + " " * 20,
                             kind="urlset", count=1, reason="entry_count_lower_bound")

    def test_dispatch_and_invalid_arguments(self):
        strict = {"dispatch_mode": "identity-filtered"}
        self.fixture(args=strict, service="http-alt", kind="urlset", count=1, complete=True)
        self.fixture(service="ssh", kind="urlset", count=1, complete=True)
        self.fixture(args={"dispatch_mode": "disabled"}, service="http", expected="skipped",
                     reason="dispatch_disabled")
        self.fixture(args=strict, service="ssh", expected="skipped", reason="identity_mismatch")
        self.fixture(args=strict, expected="skipped", reason="identity_missing")
        self.fixture(protocol="udp", expected="skipped", reason=None)
        for args in (
            {"http-sitemap-generator.url": "https://fixture-private.example"},
            {"url": "/fixture-private-path"}, {"maxdepth": 0}, {"maxpagecount": 0},
            {"withinhost": True}, {"withindomain": False}, {"follow_redirects": False},
            {"credentials": "fixture-private-credentials"}, {"fixture-private-key": "x"},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0},
            {"dispatch_mode": "disabled", "url": "/fixture-private-path"},
        ):
            with self.subTest(args=args):
                self.fixture(args=args, expected="error")


if __name__ == "__main__":
    try:
        unittest.main()
    finally:
        print(f"Wire requests: {sum(wire)} across {len(wire)} CLI invocations "
              f"({wire.count(0)} invocations sent zero).")
