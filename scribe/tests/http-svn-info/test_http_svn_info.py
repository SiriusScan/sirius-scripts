#!/usr/bin/env python3
"""Exercise the root index observation with a real Scribe CLI and loopback HTTP."""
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
MODULE = SCRIBE / "http-svn-info.lua"
PROJECT = "http://subversion.apache.org/"
DTD = """<!DOCTYPE svn [
  <!ELEMENT svn   (index)>
  <!ATTLIST svn   version CDATA #REQUIRED
                  href    CDATA #REQUIRED>
  <!ELEMENT index (updir?, (file | dir)*)>
  <!ATTLIST index name    CDATA #IMPLIED
                  path    CDATA #IMPLIED
                  rev     CDATA #IMPLIED
                  base    CDATA #IMPLIED>
  <!ELEMENT updir EMPTY>
  <!ATTLIST updir href    CDATA #REQUIRED>
  <!ELEMENT file  EMPTY>
  <!ATTLIST file  name    CDATA #REQUIRED
                  href    CDATA #REQUIRED>
  <!ELEMENT dir   EMPTY>
  <!ATTLIST dir   name    CDATA #REQUIRED
                  href    CDATA #REQUIRED>
]>
"""
ENTRIES = (
    '    <dir name="fixture-secret-dir &amp; name" href="fixture-secret-dir%20&amp;%20name/" />\n'
    '    <file name="fixture-secret-file" href="fixture-secret-file" />\n'
)
ATTRIBUTION = f'<hr noshade><em>Powered by <a href="{PROJECT}">Apache Subversion</a> version 1.14.5.</em>'
CONNECTION_COUNTS = []


def xml(rev="42", path="/", entries=ENTRIES):
    revision = f' rev="{rev}"' if rev is not None else ""
    return (
        '<?xml version="1.0"?>\n'
        '<?xml-stylesheet type="text/xsl" href="/fixture-secret-style.xsl"?>\n'
        f'{DTD}<svn version="1.14.5"\n     href="{PROJECT}">\n'
        f'  <index name="fixture-secret-repo &amp; name"{revision} path="{path}" base="fixture-secret-base">\n'
        f'{entries}  </index>\n</svn>\n'
    )


def html(rev="42", path="/", signature=ATTRIBUTION, rows=None):
    title = f"fixture-secret-repo: fixture-secret-base - Revision {rev}: {path}"
    if rows is None:
        rows = (
            '  <li><a href="fixture-secret-dir/">fixture-secret-dir/</a></li>\n'
            '  <li><a href="fixture-secret-file">fixture-secret-file</a></li>\n'
        )
    return (
        f'<html><head><title>{title}</title></head>\n'
        f'<body>\n <h2>{title}</h2>\n <ul>\n{rows} </ul>\n {signature}\n</body></html>'
    )


class FixtureHandler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = []
        self.server.requests.append(request)
        while (line := self.rfile.readline(4096)) not in (b"", b"\r\n"):
            request.append(line)
        self.wfile.write(self.server.response)


class SvnRootIndexTest(unittest.TestCase):
    def fixture(self, body, *, media="text/xml", status=200, revision=None, observed=False,
                reason="missing_index_evidence", framing="length", args=None,
                service="", product=None, protocol="tcp", expected="completed"):
        payload = body.encode()
        media = (media,) if isinstance(media, str) else media or ()
        headers = "".join(f"Content-Type: {value}\r\n" for value in media)
        if framing != "eof":
            length = len(payload) + (16 if framing == "short" else 0)
            headers += f"Content-Length: {length}\r\n"
        if status == 302:
            headers += "Location: /fixture-secret-redirect\r\n"
        if status == 401:
            headers += 'WWW-Authenticate: Basic realm="fixture-secret-realm"\r\n'
        with TCPServer(("127.0.0.1", 0), FixtureHandler) as server:
            server.requests = []
            server.response = (
                f"HTTP/1.1 {status} fixture-secret-status\r\n{headers}"
                "Set-Cookie: fixture-secret-cookie=1\r\nConnection: close\r\n\r\n"
            ).encode() + payload
            host, port = server.server_address
            self.assertGreater(port, 1024)
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            command = [
                CLI, "--dialect", "sirius", "--script", str(MODULE), "--host", host,
                "--port", str(port), "--protocol", protocol, "--service", service,
                "--state", "open", "--args", json.dumps(args or {}), "--timeout", "2s",
            ]
            if product:
                command.extend(["--product", product])
            try:
                proc = subprocess.run(command, capture_output=True, text=True, timeout=10)
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(select([server.socket], [], [], 0)[0], [], "unhandled fixture connection")

        CONNECTION_COUNTS.append(len(server.requests))
        self.assertEqual(proc.returncode, int(expected == "error"), proc.stdout + proc.stderr)
        self.assertNotIn("fixture-secret-", proc.stdout + proc.stderr)
        record, = map(json.loads, proc.stdout.splitlines())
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
        self.assertEqual(request[0], b"GET / HTTP/1.1\r\n")
        names = {line.partition(b":")[0].lower() for line in request[1:]}
        self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, names)
        data = output["data"]
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["reason"]["code"], reason, data)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if observed else
                         ("unavailable" if reason == "transport_error" else "inconclusive"), data)
        self.assertEqual(assessment["confidence"], "high" if observed else "none")
        if reason == "transport_error":
            self.assertFalse(assessment.get("observations"))
        else:
            observations = {"http_status": status}
            if observed:
                observations["node_kind"] = "directory"
            if revision is not None:
                observations["revision"] = revision
            self.assertEqual(assessment["observations"], observations)
            self.assertEqual(data["identity"]["observed"]["service"], "http")
            self.assertNotIn("version", data["identity"]["observed"])
            self.assertNotIn("product", data["identity"]["observed"])

    def positive(self, body, revision=None, **kwargs):
        self.fixture(body, observed=True, revision=revision, reason="root_index_observed", **kwargs)

    def test_canonical_representations(self):
        self.positive(xml("0", entries=""), "0")
        self.positive(xml("0001000200"), "1000200")
        self.positive(xml("9223372036854775807"), "9223372036854775807")
        self.positive(xml(None).replace("\n", "\r\n"), media='application/xml; charset="UTF-8"')
        self.positive(xml(entries='    <updir href="../"/>\n' + ENTRIES), "42")
        for revision in ("9007199254740992", "9007199254740993"):
            self.positive(html(revision), revision, media="text/html; charset=UTF-8")
            self.positive(xml(revision), revision)
        self.positive(html(rows="").replace("fixture-secret-repo: fixture-secret-base - ", ""), "42",
                      media="text/html", service="http-alt", product="subversion",
                      args={"dispatch_mode": "identity-filtered"})

    def test_revision_and_root_conflicts(self):
        for raw in ("-1", "+1", "1e3", "4.2", "4 2", "", "&#52;2", "9223372036854775808", "0" * 20):
            with self.subTest(revision=raw):
                self.fixture(xml(raw))
                self.fixture(html(raw), media="text/html")
        for body in (
            xml('42" rev="43'), xml('42" rev="42'), xml(path='/" path="/fixture-secret-other'),
            xml(path="/fixture-secret-subdir"), xml().replace(' path="/"', ""),
            xml().replace(' path="/"', "").replace(' rev="42"', ""), xml() + xml(),
        ):
            self.fixture(body)
        for body in (
            html().replace("Revision 42", "Revision 43", 1),
            html("9007199254740993").replace("9007199254740993", "9007199254740992", 1),
            html().replace("Revision 42", "Revision 43: Revision 42"),
            html(path="/fixture-secret-other"),
        ):
            self.fixture(body, media="text/html")

    def test_lookalikes(self):
        for body, media in (
            ("<svn><index rev=\"42\" path=\"/\"></index></svn>", "text/xml"),
            ("<!--" + xml() + "-->", "text/xml"),
            (xml().replace('<!ELEMENT svn', '<!ENTITY external SYSTEM "file:///fixture-secret-file">\n  <!ELEMENT svn'),
             "text/xml"),
            (xml(entries='    <![CDATA[<dir name="x" href="x/"/>]]>\n'), "text/xml"),
            (xml().replace("fixture-secret-base", "&bogus;"), "text/xml"),
            ('<html><title>Index of /</title><h2>Index of /</h2><ul></ul></html>', "text/html"),
            (html(signature=""), "text/html"),
            (html(signature="<!-- " + ATTRIBUTION + " -->"), "text/html"),
            (html(signature="<textarea>" + ATTRIBUTION + "</textarea>"), "text/html"),
            (html().replace("<ul>", "<ul><form>Sign in</form>"), "text/html"),
            ("<script>" + html() + "</script>", "text/html"),
            ("<!--" + html() + "-->", "text/html"),
        ):
            self.fixture(body, media=media)

    def test_http_controls(self):
        for status, reason in ((302, "redirect"), (401, "access_denied"), (403, "access_denied"),
                               (404, "non_200_status"), (207, "non_200_status")):
            self.fixture(xml(), status=status, reason=reason)
        for media in (None, "text/plain", "text/html", "text/xml, text/html",
                      "text/xml; charset=utf-8, text/html", ("text/xml", "text/html"),
                      "text/xml; charset=utf-16", "text/xml; charset=utf-8; charset=utf-16",
                      "text/xml; fixture=" + "x" * 512):
            reason = "missing_index_evidence" if media == "text/html" else "unexpected_media_type"
            self.fixture(xml(), media=media, reason=reason)

    def test_eof_and_inspection_limit(self):
        self.positive(xml(), "42", framing="eof")
        self.fixture(xml().split("</index>")[0], framing="eof")
        self.fixture(xml(), framing="short", reason="transport_error")
        self.fixture(html().split("<hr")[0], framing="eof", media="text/html")
        at_limit = xml()
        at_limit += " " * (16384 - len(at_limit))
        self.positive(at_limit, "42")
        self.fixture(at_limit + " ", reason="response_truncated")
        self.fixture(xml(entries=ENTRIES * 125), reason="response_truncated")

    def test_dispatch_and_pre_wire_argument_validation(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for args, service, product, protocol, reason in (
            ({"dispatch_mode": "disabled"}, "http", None, "tcp", "dispatch_disabled"),
            (strict, "", None, "tcp", "identity_missing"),
            (strict, "ssh", None, "tcp", "identity_mismatch"),
            (strict, "http", "nginx", "tcp", "identity_mismatch"),
            ({}, "", None, "udp", None),
        ):
            self.fixture(xml(), args=args, service=service, product=product, protocol=protocol,
                         reason=reason, expected="skipped")
        for args in (
            {"url": "/fixture-secret-path"}, {"path": "/"}, {"http-svn-info.url": "/"},
            {"headers": {"Cookie": "fixture-secret-credential"}}, {"dispatch_mode": "invalid"},
            {"skip_conflicting_product_at": 0},
        ):
            self.fixture(xml(), args=args, expected="error")


if __name__ == "__main__":
    try:
        unittest.main()
    finally:
        print(f"Wire connections: {sum(CONNECTION_COUNTS)} across {len(CONNECTION_COUNTS)} cases "
              f"({CONNECTION_COUNTS.count(0)} with zero connections).")
