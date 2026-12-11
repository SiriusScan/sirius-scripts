#!/usr/bin/env python3
"""Exercise the composed CUPS listing inventory on loopback with SCRIBE_CLI."""

import json
import os
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
import unittest


SCRIBE = Path(__file__).resolve().parents[2]
CLI = Path(os.environ.get("SCRIBE_CLI", SCRIBE.parent.parent / "scribe-cli")).resolve()
PRIVATE = b"private-cups-fixture-"
VERSION = b"93.87.14"

HEAD = b"""<!DOCTYPE HTML>
<html><head>
<link rel="stylesheet" href="/cups.css" type="text/css">
<script type="text/javascript"><!-- const decoy = '<h1>Sign In</h1>'; --></SCRIPT>
<title>Printers - CUPS """ + VERSION + b"""</title>
</head><body onload="check_cookies();">
<div class="cups-header"><ul>
<li><a href="https://openprinting.github.io/cups/">OpenPrinting CUPS</a></li>
<li><a href="/admin">Administration</a></li>
<li><a href="/jobs/">Jobs</a></li>
<li><a class="active" href="/printers/">Printers</a></li>
</ul></div>
<div class="cups-body"><div class="row"><h1>Printers</h1>
<FORM ACTION="/printers/" METHOD="GET">
<P ALIGN="CENTER"><B>Search in
Printers:</B>
<INPUT TYPE="SEARCH" NAME="QUERY" VALUE="" AUTOSAVE="org.cups.printers">
<INPUT TYPE="SUBMIT" VALUE="Search"> <INPUT TYPE="SUBMIT" NAME="CLEAR" VALUE="Clear"></P>
</FORM>
"""
TABLE = b"""<TABLE CLASS="list" SUMMARY="Printer List">
<THEAD><TR><TH>Queue Name</TH><TH>Description</TH><TH>Location</TH><TH>Make and Model</TH><TH>Status</TH></TR></THEAD>
<TBODY>"""
PAGER = b"""<TABLE CLASS="inset" SUMMARY="Paging Bar">
<TR><TD WIDTH="50%">&nbsp;</TD><TD WIDTH="50%" ALIGN="RIGHT">
<FORM ACTION="/printers/" METHOD="GET"><INPUT TYPE="HIDDEN" NAME="QUERY" VALUE="">
<INPUT TYPE="HIDDEN" NAME="ORDER" VALUE=""><INPUT TYPE="HIDDEN" NAME="WHICH_JOBS" VALUE="">
<INPUT TYPE="HIDDEN" NAME="FIRST" VALUE="100"><INPUT TYPE="SUBMIT" VALUE="Show Next &#x25b6;"></FORM>
</TD></TR></TABLE>
"""
EMPTY_PAGER = b'<TABLE CLASS="inset" SUMMARY="Paging Bar"><TR><TD>&nbsp;</TD><TD>&nbsp;</TD></TR></TABLE>'
FOOTER = b"""</div></div>
<div class="cups-footer">Copyright &copy; 2021-2023 OpenPrinting. All rights reserved.</div>
</body></html>"""


def row(status, index=0, compact=False):
    if compact:
        return f'<TR><TD><A HREF="/printers/q{index}">q{index}</A></TD><TD></TD><TD></TD><TD></TD><TD>'.encode() + status + b"</TD></TR>"
    return (
        b'<TR><TD><A HREF="https://host.example:631/printers/' + PRIVATE + b'uri">'
        + PRIVATE + b"queue</A></TD><TD>" + PRIVATE + b"description</TD><TD>" + PRIVATE
        + b"location</TD><TD>" + PRIVATE + b"model</TD><TD>" + status + b"</TD></TR>"
    )


def page(rows=(), *, count=None, total=None, paginated=False):
    count = len(rows) if count is None else count
    total = count if total is None else total
    label = f"Showing {count} of {total} printer{'s' if total != 1 else ''}." if total else "No printers."
    pager = PAGER if paginated else b""
    listing = TABLE + b"".join(rows) + b"</TBODY></TABLE></DIV>\n" if rows else b""
    return HEAD + f'<P ALIGN="CENTER">{label}</P>\n'.encode() + pager + listing + pager + FOOTER


def response(body, status=200, content_type=b"text/html;charset=utf-8", headers=b""):
    return (
        f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(body)}\r\n".encode()
        + b"Content-Type: " + content_type + b"\r\n"
        + headers + b"Connection: close\r\n\r\n" + body
    )


class FixtureHandler(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        lines = []
        for line in self.rfile:
            if line == b"\r\n":
                break
            lines.append(line)
        self.server.requests.append(lines)
        self.wfile.write(self.server.payload)


class FixtureServer(socketserver.TCPServer):
    def __init__(self, payload):
        super().__init__(("127.0.0.1", 0), FixtureHandler)
        self.payload = payload
        self.connections = 0
        self.requests = []

    def get_request(self):
        request = super().get_request()
        self.connections += 1
        return request


class CUPSInventoryTest(unittest.TestCase):
    def exchange(self, payload, *, args=None, service="", product="", protocol="tcp",
                 confidence=None, expected="completed"):
        with FixtureServer(payload) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                host, port = server.server_address
                self.assertNotEqual(port, 631)
                command = [str(CLI), "--dialect", "sirius", "--script", str(SCRIBE / "cups-info.lua"),
                           "--args", json.dumps(args or {}), "--timeout", "2s"]
                if confidence is None:
                    command += ["--host", host, "--port", str(port), "--protocol", protocol,
                                "--state", "open", "--service", service, "--product", product]
                    proc = subprocess.run(command, capture_output=True, timeout=10)
                else:
                    with tempfile.TemporaryDirectory() as directory:
                        facts = Path(directory) / "facts.json"
                        facts.write_text(json.dumps([{
                            "host": host, "port": port, "protocol": protocol, "state": "open",
                            "service": service, "product": product, "confidence": confidence,
                        }]), encoding="utf-8")
                        proc = subprocess.run(command + ["--facts", str(facts)], capture_output=True, timeout=10)
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(server.connections, int(expected == "completed"))
            if expected == "completed":
                request, = server.requests
                self.assertEqual(request[0], b"GET /printers/ HTTP/1.1\r\n")
                names = {line.partition(b":")[0].lower() for line in request[1:]}
                self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, names)
            else:
                self.assertEqual(server.requests, [])

        self.assertEqual(proc.returncode, int(expected == "error"), proc.stdout + proc.stderr)
        self.assertNotIn(PRIVATE, proc.stdout + proc.stderr)
        self.assertNotIn(VERSION, proc.stdout + proc.stderr)
        record = json.loads(proc.stdout)
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record.get("output", {})
        self.assertFalse(output.get("findings"))
        if expected != "completed":
            return output
        data = output["data"]
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["max_requests"], 1)
        return data

    def inventory(self, data, *, idle=0, processing=0, stopped=0, unknown=0):
        self.assertEqual(data["assessment"]["outcome"], "observed", data)
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["identity"]["observed"]["product"], "cups")
        self.assertEqual(data["assessment"]["observations"], {
            "scope": "printers_listing_page",
            "page_queue_count": idle + processing + stopped + unknown,
            "state_counts": {"idle": idle, "processing": processing, "stopped": stopped, "unknown": unknown},
        })

    def inconclusive(self, data, reason="listing_unconfirmed", status=200):
        self.assertEqual(data["assessment"]["outcome"], "inconclusive", data)
        self.assertEqual(data["assessment"]["confidence"], "none")
        self.assertEqual(data["assessment"]["observations"], {"http_status": status})
        self.assertEqual(data["reason"]["code"], reason)
        self.assertNotIn("product", data["identity"]["observed"])

    def test_states_and_missing_identity(self):
        data = self.exchange(response(page([
            row(b"Idle"), row(b'Processing - "' + PRIVATE + b'job-description &quot;&lt;/TD&gt;"'),
            row(b"Paused"), row(b"Stopped"), row(b""), row(b"Idle / Processing"), row(b"Unavailable"),
        ])))
        self.inventory(data, idle=1, processing=1, stopped=2, unknown=3)
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertNotIn("service", data["identity"]["supplied"])

    def test_page_counts_and_empty_listing(self):
        body = page([row(b"Idle", index, compact=True) for index in range(100)], total=121, paginated=True)
        self.assertLess(len(body), 16384)
        self.inventory(self.exchange(response(body)), idle=100)
        self.inventory(self.exchange(response(page())), idle=0)

        # Apple ships the same listing markup with older wrapper classes and a trailing pager.
        for rows in ([], [row(b"Paused")]):
            apple = page(rows).replace(b"cups-header", b"header").replace(b"cups-body", b"body")
            apple = apple.replace(FOOTER, EMPTY_PAGER + FOOTER.replace(b"cups-footer", b"footer").replace(
                b"Copyright &copy;", b'Trademarks of <a href="http://www.apple.com">Apple Inc.</a> Copyright &copy;'))
            self.inventory(self.exchange(response(apple)), stopped=len(rows))

    def test_malformed_or_ambiguous_page(self):
        valid = page([row(b"Idle")])
        for label, body in (
            ("foreign identity", valid.replace(b" - CUPS ", b" - Other ")),
            ("missing CSS", valid.replace(b"/cups.css", b"/other.css")),
            ("no active printers navigation", valid.replace(b'class="active"', b'class="inactive"')),
            ("wrong heading", valid.replace(b"<TH>Status</TH>", b"<TH>Job Status</TH>")),
            ("wrong destination", valid.replace(b"/printers/" + PRIVATE + b"uri", b"/jobs/" + PRIVATE + b"uri")),
            ("mid-row cut", valid[:valid.index(b"</TD></TR>")]),
            ("missing cell close", valid.replace(b"<TD>Idle</TD>", b"<TD>Idle")),
            ("extra cell", valid.replace(b"<TD>Idle</TD>", b"<TD>Idle</TD><TD></TD>")),
            ("missing row", page([row(b"Idle")], count=2)),
            ("extra row", page([row(b"Idle"), row(b"Processing")], count=1)),
            ("missing pager on partial listing", page([row(b"Idle")], total=100)),
            ("empty claim with rows", page([row(b"Idle")], count=0)),
            ("empty claim with active pager", page().replace(FOOTER, PAGER + FOOTER)),
            ("bare empty phrase", b"<html>No printers.</html>"),
            ("soft 404 with boilerplate", valid.replace(TABLE, b"<h2>404 Not Found</h2>" + TABLE)),
            ("login with boilerplate", valid.replace(TABLE, b'<form action="/login"><input type="password"></form>' + TABLE)),
            ("template-wrapped table", valid.replace(TABLE, b"<template>" + TABLE).replace(b"</TABLE>", b"</TABLE></template>")),
            ("commented listing", valid.replace(TABLE, b"<!--" + TABLE).replace(b"</TABLE>", b"</TABLE>-->")),
            ("hidden table", valid.replace(b'<TABLE CLASS="list"', b'<TABLE HIDDEN="hidden" CLASS="list"')),
            ("meta refresh", valid.replace(b"</head>", b'<meta http-equiv="refresh" content="0;URL=/login"></head>')),
        ):
            with self.subTest(label=label):
                self.inconclusive(self.exchange(response(body)))

    def test_http_negatives_and_truncation(self):
        valid = page([row(b"Idle")])
        for status, headers in (
            (302, b"Location: /" + PRIVATE + b"redirect\r\n"),
            (401, b'WWW-Authenticate: Basic realm="' + PRIVATE + b'realm"\r\n'),
            (403, b""),
            (404, b""),
            (200, b"WWW-Authenticate: Basic\r\n"),
            (200, b"Refresh: 0; URL=/" + PRIVATE + b"login\r\n"),
        ):
            with self.subTest(status=status):
                self.inconclusive(self.exchange(response(valid, status, headers=headers)), "listing_unavailable", status)
        self.inconclusive(self.exchange(response(valid, content_type=b"text/plain")), "listing_not_html")
        # The parser rejects both an out-of-budget listing and a retained marker
        # set when the body is known to continue beyond its budget.
        for body in (b" " * 16384 + valid, valid + b" " * 16384, valid + b" " * (16385 - len(valid))):
            self.inconclusive(self.exchange(response(body)), "listing_truncated")
        self.inventory(self.exchange(response(valid + b" " * (16384 - len(valid)))), idle=1)
        # A short read against an advertised length is a transport failure.
        data = self.exchange(response(valid)[:-20])
        self.assertEqual(data["assessment"]["outcome"], "unavailable")
        self.assertNotIn("observations", data["assessment"])

    def test_dispatch_and_invalid_args(self):
        payload = response(page([row(b"Idle")]))
        strict = {"dispatch_mode": "identity-filtered"}
        for args, service, product, code in (
            (strict, "", "", "identity_missing"),
            (strict, "ssh", "", "identity_mismatch"),
            (strict, "http", "nginx", "identity_mismatch"),
            ({"dispatch_mode": "disabled"}, "ipp", "cups", "dispatch_disabled"),
        ):
            with self.subTest(mode=args, service=service, product=product):
                output = self.exchange(payload, args=args, service=service, product=product, expected="skipped")
                self.assertIn(f"code={code} ", output["logs"])
        self.inventory(self.exchange(payload, args=strict, service="ipp"), idle=1)
        self.inventory(self.exchange(payload, args=strict, product="cups"), idle=1)
        self.inventory(self.exchange(payload, service="http", product="nginx"), idle=1)
        self.exchange(payload, protocol="udp", expected="skipped")
        for args in (
            {"path": "/admin"}, {"headers": {"X-Test": "private-cups-fixture-header"}},
            {"credentials": "private-cups-fixture-credential"}, {"dispatch_mode": "invalid"},
            {"skip_conflicting_product_at": "0.9"}, {"skip_conflicting_product_at": 0},
            {"dispatch_mode": "disabled", "skip_conflicting_product_at": 2},
        ):
            with self.subTest(args=args):
                self.exchange(payload, args=args, expected="error")

    def test_optional_identity_confidence(self):
        payload = response(page([row(b"Idle")]))
        cutoff = {"skip_conflicting_product_at": 0.9}
        # The original CLI does not expose the supplied score to Lua. Infer
        # which behavior to test from a permissive run through the same binary.
        probe = self.exchange(payload, product="nginx", confidence=0.95)
        supplied = probe["identity"]["supplied"]
        if supplied.get("confidence") is None:
            self.inventory(self.exchange(payload, args=cutoff, product="nginx", confidence=0.95), idle=1)
        else:
            self.assertEqual(supplied["confidence"], 0.95)
            output = self.exchange(payload, args=cutoff, product="nginx", confidence=0.95, expected="skipped")
            self.assertIn("code=conflicting_product ", output["logs"])
            self.inventory(self.exchange(payload, args=cutoff, product="nginx", confidence=0.89), idle=1)


if __name__ == "__main__":
    unittest.main()
