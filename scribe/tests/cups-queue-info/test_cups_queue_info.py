#!/usr/bin/env python3
"""Exercise the composed jobs observation on loopback with SCRIBE_CLI."""

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from render_jobs_cgi import CGI, DATADIR, JOB_ID, PRIVATE, render

TESTS = Path(__file__).resolve().parents[1]
SCRIBE = TESTS.parent
sys.path.insert(0, str(TESTS / "cups-info"))
from test_cups_info import FixtureServer, response

CLI = Path(os.environ.get("SCRIBE_CLI", SCRIBE.parent.parent / "scribe-cli")).resolve()
VERSION = b"2.4.11"
TOKEN = b"c481db338db64ca4b7c5bd940c572fff"
HEAD = b"""<!DOCTYPE HTML>
<html><head><link rel="stylesheet" href="/cups.css" type="text/css">
<title>Jobs - CUPS """ + VERSION + b"""</title></head><body>
<div class="cups-header"><ul>
<li><a href="https://openprinting.github.io/cups/">OpenPrinting CUPS</a></li>
<li><a href="/admin">Administration</a></li>
<li><a class="active" href="/jobs/">Jobs</a></li>
<li><a href="/printers/">Printers</a></li>
</ul></div>
<div class="cups-body"><div class="row"><h1>Jobs</h1>
<FORM ACTION="/jobs/" METHOD="GET"><P ALIGN="CENTER"><B>Search in
Jobs:</B>
<INPUT TYPE="SEARCH" NAME="QUERY" VALUE="" SIZE="40" PLACEHOLDER="" AUTOSAVE="org.cups.jobs" RESULTS="20">
<INPUT TYPE="SUBMIT" VALUE="Search"> <INPUT TYPE="SUBMIT" NAME="CLEAR" VALUE="Clear"></P></FORM>
<FORM ACTION="/jobs" METHOD="GET"><INPUT TYPE="HIDDEN" NAME="which_jobs" VALUE="completed"><INPUT TYPE="SUBMIT" VALUE="Show Completed Jobs"></FORM>
<FORM ACTION="/jobs" METHOD="GET"><INPUT TYPE="HIDDEN" NAME="which_jobs" VALUE="all"><INPUT TYPE="SUBMIT" VALUE="Show All Jobs"></FORM>
<P ALIGN="CENTER">Active jobs listed in processing order\xe2\x96\xbc; held jobs appear first.</P>
"""
TABLE = b"""<TABLE CLASS="list" SUMMARY="Job List">
<THEAD><TR><TH>ID</TH><TH>Name</TH><TH>User</TH><TH>Size</TH><TH>Pages</TH><TH>State</TH><TH>Control</TH></TR></THEAD>
<TBODY>"""
PAGER = b"""<TABLE CLASS="inset" SUMMARY="Paging Bar"><TR><TD WIDTH="50%">&nbsp;</TD><TD WIDTH="50%" ALIGN="RIGHT">
<FORM ACTION="/jobs/" METHOD="GET"><INPUT TYPE="HIDDEN" NAME="QUERY" VALUE="">
<INPUT TYPE="HIDDEN" NAME="ORDER" VALUE=""><INPUT TYPE="HIDDEN" NAME="WHICH_JOBS" VALUE="">
<INPUT TYPE="HIDDEN" NAME="FIRST" VALUE="100"><INPUT TYPE="SUBMIT" VALUE="Show Next &#x25b6;"></FORM>
<FORM ACTION="/jobs/" METHOD="GET"><INPUT TYPE="HIDDEN" NAME="QUERY" VALUE="">
<INPUT TYPE="HIDDEN" NAME="WHICH_JOBS" VALUE=""><INPUT TYPE="HIDDEN" NAME="FIRST" VALUE="100">
<INPUT TYPE="SUBMIT" VALUE="Show Last &#x25b6;&#x25b6;"></FORM>
</TD></TR></TABLE>
"""
FOOTER = b"""</div></div>
<div class="cups-footer">Copyright &copy; 2021-2023 OpenPrinting. All rights reserved.</div>
</body></html>"""
DESTINATION = b"/printers/" + PRIVATE + b"queue"


def row(index=0, *, state=b"processing since<BR>" + PRIVATE + b"time&nbsp;"):
    identifier = str(JOB_ID + index).encode()
    href = DESTINATION

    def control(operation, label, include_uri=True):
        uri_input = (b'<INPUT TYPE="HIDDEN" NAME="job_printer_uri" VALUE="' + href + b'">') if include_uri else b""
        return (
            b'<FORM ACTION="/jobs/" METHOD="POST"><INPUT TYPE="HIDDEN" NAME="org.cups.sid" VALUE="' + TOKEN
            + b'"><INPUT TYPE="HIDDEN" NAME="OP" VALUE="' + operation
            + b'"><INPUT TYPE="HIDDEN" NAME="job_id" VALUE="' + identifier + b'">' + uri_input
            + b'<INPUT TYPE="SUBMIT" VALUE="' + label + b'"></FORM>'
        )

    controls = {
        b"pending": control(b"hold-job", b"Hold Job"),
        b"held": control(b"release-job", b"Release Job"),
    }.get(state.split(b" ", 1)[0], b"")
    controls += control(b"cancel-job", b"Cancel Job") + control(b"move-job", b"Move Job", include_uri=False)
    return (
        b'<TR VALIGN="TOP"><TD><A HREF="' + href + b'">' + PRIVATE + b"queue</A>-" + identifier + b"&nbsp;</TD>"
        b"<TD>" + PRIVATE + b"title &lt;TR&gt;&nbsp;</TD><TD>" + PRIVATE
        + b"user&nbsp;</TD><TD>21k&nbsp;</TD><TD>Unknown&nbsp;</TD><TD>" + state
        + b"</TD><TD>" + controls + b"&nbsp;</TD></TR>"
    )


def page(*rows):
    listing = TABLE + b"".join(rows) + b"</TBODY></TABLE>" if rows else b""
    return HEAD + listing + FOOTER


class CUPSJobsTest(unittest.TestCase):
    eligible_cases = 0
    skipped_cases = 0

    @classmethod
    def tearDownClass(cls):
        print(f"Loopback verified {cls.eligible_cases} one-GET cases and {cls.skipped_cases} zero-connection cases.")

    def exchange(self, payload, *, args=None, service="", product="", protocol="tcp",
                 confidence=None, expected="completed", private=()):
        with FixtureServer(payload) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                host, port = server.server_address
                self.assertNotEqual(port, 631)
                command = [str(CLI), "--dialect", "sirius", "--script", str(SCRIBE / "cups-queue-info.lua"),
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
            self.assertEqual(server.connections, int(expected == "completed"), proc.stdout + proc.stderr)
            if expected == "completed":
                request, = server.requests
                self.assertEqual(request[0], b"GET /jobs/ HTTP/1.1\r\n")
                self.assertIn(f"Host: {host}:{port}\r\n".encode(), request)
                names = {line.partition(b":")[0].lower() for line in request[1:]}
                self.assertTrue(names <= {b"host", b"user-agent", b"accept-encoding", b"connection"}, names)
                type(self).eligible_cases += 1
            else:
                self.assertEqual(server.requests, [])
                type(self).skipped_cases += 1

        self.assertEqual(proc.returncode, int(expected == "error"), proc.stdout + proc.stderr)
        for sentinel in (PRIVATE, VERSION, TOKEN, str(JOB_ID).encode(), b"<TABLE", b"org.cups.sid", *private):
            self.assertNotIn(sentinel, proc.stdout + proc.stderr)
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

    def inventory(self, data, count):
        self.assertEqual(data["assessment"]["outcome"], "observed", data)
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["identity"]["observed"]["product"], "cups")
        observations = data["assessment"]["observations"]
        self.assertEqual(observations, {"page_complete": True, "page_job_count": count})
        self.assertIs(observations["page_complete"], True)
        self.assertIs(type(observations["page_job_count"]), int)

    def inconclusive(self, data, reason="listing_unconfirmed", outcome="inconclusive"):
        self.assertEqual(data["assessment"]["outcome"], outcome, data)
        self.assertEqual(data["assessment"]["confidence"], "none")
        self.assertNotIn("observations", data["assessment"])
        self.assertEqual(data["reason"]["code"], reason)
        self.assertNotIn("product", data["identity"]["observed"])

    def test_template_page_and_identity(self):
        body = page(row(), row(1, state=b"pending since<BR>Unknown&nbsp;"), row(2, state=b"stopped&nbsp;"))
        headers = b"Set-Cookie: org.cups.sid=" + TOKEN + b"\r\nX-Private: " + PRIVATE + b"header\r\n"
        data = self.exchange(response(body, headers=headers))
        self.inventory(data, 3)
        self.assertEqual(data["module"]["dispatch_mode"], "permissive")
        self.assertNotIn("service", data["identity"]["supplied"])
        data = self.exchange(response(body), service="http", product="nginx")
        self.inventory(data, 3)
        self.assertEqual(data["identity"]["supplied"]["product"], "nginx")
        class_job = row().replace(DESTINATION, b"/classes/" + PRIVATE + b"class")
        class_job = class_job.replace(b"&nbsp;</TD><TD>", b" (" + PRIVATE + b"phone)&nbsp;</TD><TD>", 1)
        self.inventory(self.exchange(response(page(class_job))), 1)
        held = row(state=b"held since<BR>Unknown&nbsp;")
        held = re.sub(rb'<FORM[^>]+>[^<]*<INPUT[^>]+><INPUT[^>]+VALUE="release-job".*?</FORM>',
                      b"Held for authentication.", held, count=1)
        self.inventory(self.exchange(response(page(held))), 1)

    def test_ambiguous_empty_and_malformed_rows(self):
        valid = page(row())
        for label, body in (
            ("bare generic page", b"<html><body><p>Jobs</p>" + TABLE + row() + b"</TBODY></TABLE></body></html>"),
            ("empty stock shell", page()),
            ("empty table", HEAD + TABLE + b"</TBODY></TABLE>" + FOOTER),
            ("wrong product title", valid.replace(b" - CUPS ", b" - Other ")),
            ("wrong stylesheet", valid.replace(b"/cups.css", b"/unknown.css")),
            ("wrong navigation", valid.replace(b'class="active"', b'class="inactive"')),
            ("non-default view", valid.replace(b'Show Completed Jobs', b'Show Active Jobs')),
            ("wrong banner", valid.replace(b"Active jobs listed in processing order", b"Completed jobs")),
            ("filtered search", valid.replace(b'NAME="QUERY" VALUE=""', b'NAME="QUERY" VALUE="subset"')),
            ("wrong table column", valid.replace(b"<TH>Control</TH>", b"<TH>Action</TH>")),
            ("lookalike destination", valid.replace(DESTINATION, b"/jobs/" + PRIVATE + b"queue")),
            ("missing job identifier", valid.replace(b"-" + str(JOB_ID).encode(), b"", 1)),
            ("missing control cell", valid.replace(b'</TD><TD><FORM', b'</TD><FORM', 1)),
            ("missing close of cell", valid.replace(b"<TD>21k&nbsp;</TD>", b"<TD>21k&nbsp;")),
            ("extra cell", valid.replace(b"<TD>21k&nbsp;</TD>", b"<TD>21k&nbsp;</TD><TD></TD>")),
            ("unbalanced state message", valid.replace(b"time&nbsp;</TD><TD><FORM", b"time&nbsp;<BR><EM>oops</TD><TD><FORM")),
            ("wrong job ID in control", valid.replace(b'NAME="job_id" VALUE="' + str(JOB_ID).encode(),
                                                       b'NAME="job_id" VALUE="42"', 1)),
            ("wrong state", valid.replace(b"processing since", b"completed at")),
            ("duplicate job", page(row(), row())),
            ("incomplete second row", page(row(), row(1)[:-10])),
            ("cut after table", valid[:valid.index(FOOTER)]),
            ("soft 404", valid.replace(TABLE, b"<h2>404 Not Found</h2>" + TABLE)),
            ("soft login", valid.replace(TABLE, b'<form action="/login"><input type="password"></form>' + TABLE)),
            ("template-wrapped table", valid.replace(TABLE, b"<template>" + TABLE).replace(b"</TABLE>", b"</TABLE></template>")),
            ("commented table", valid.replace(TABLE, b"<!--" + TABLE).replace(b"</TABLE>", b"</TABLE>-->")),
            ("hidden row", valid.replace(b'<TR VALIGN="TOP"', b'<TR HIDDEN="hidden" VALIGN="TOP"')),
            ("inline CSS", valid.replace(b"</head>", b"<style>tr{display:none}</style></head>")),
            ("foreign script", valid.replace(b"</head>", b"<script>document.write('Jobs');</script></head>")),
            ("meta refresh", valid.replace(b"</head>", b'<meta http-equiv="refresh" content="0;URL=/login"></head>')),
            ("partial page with pager", valid.replace(TABLE, PAGER + TABLE).replace(FOOTER, PAGER + FOOTER)),
            ("malformed control bytes", valid.replace(b"21k", b"21k\0")),
        ):
            with self.subTest(label=label):
                self.assertNotEqual(body, valid)
                self.inconclusive(self.exchange(response(body)))

    def test_http_negatives_and_cap(self):
        valid = page(row())
        headers_and_statuses = (
            (302, b"Location: /" + PRIVATE + b"redirect\r\n"),
            (401, b'WWW-Authenticate: Basic realm="' + PRIVATE + b'realm"\r\n'),
            (403, b""),
            (404, b""),
            (200, b"WWW-Authenticate: Basic\r\n"),
            (200, b"Proxy-Authenticate: Basic\r\n"),
            (200, b"Location: /" + PRIVATE + b"login\r\n"),
            (200, b"Refresh: 0; URL=/" + PRIVATE + b"login\r\n"),
        )
        for status, headers in headers_and_statuses:
            with self.subTest(status=status, headers=headers):
                self.inconclusive(self.exchange(response(valid, status, headers=headers)), "listing_unavailable")
        for content_type, headers in (
            (b"text/plain", b""),
            (b"text/html; charset=utf-16", b""),
            (b"text/html; charset=utf-8, text/plain", b""),
            (b"text/html", b"Content-Type: text/html\r\n"),
            (b"text/html; name=" + b"x" * 512, b""),
        ):
            self.inconclusive(self.exchange(response(valid, content_type=content_type, headers=headers)), "listing_not_html")
        for body in (b" " * 16384 + valid, valid + b" " * (16385 - len(valid))):
            self.inconclusive(self.exchange(response(body)), "listing_truncated")
        self.inventory(self.exchange(response(valid.ljust(16384))), 1)
        for malformed in (response(valid)[:-20], response(valid.replace(b"user&nbsp;", b"\xff&nbsp;"))):
            self.inconclusive(self.exchange(malformed), "transport_error", outcome="unavailable")

    def test_dispatch_and_invalid_arguments(self):
        payload = response(page(row()))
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
        self.inventory(self.exchange(payload, args=strict, service="ipp"), 1)
        self.inventory(self.exchange(payload, args=strict, product="cups"), 1)
        self.exchange(payload, protocol="udp", expected="skipped")
        for args in (
            {"path": "/jobs/?which_jobs=all"}, {"headers": {"X-Test": PRIVATE.decode() + "header"}},
            {"credentials": PRIVATE.decode() + "credential"}, {"host": "example.com"},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": "0.9"},
            {"skip_conflicting_product_at": 0}, {"dispatch_mode": "disabled", "skip_conflicting_product_at": 2},
        ):
            with self.subTest(args=args):
                self.exchange(payload, args=args, expected="error")

    def test_optional_identity_confidence(self):
        payload = response(page(row()))
        cutoff = {"skip_conflicting_product_at": 0.9}
        probe = self.exchange(payload, product="nginx", confidence=0.95)
        supplied = probe["identity"]["supplied"]
        if supplied.get("confidence") is None:
            self.inventory(self.exchange(payload, args=cutoff, product="nginx", confidence=0.95), 1)
        else:
            self.assertEqual(supplied["confidence"], 0.95)
            output = self.exchange(payload, args=cutoff, product="nginx", confidence=0.95, expected="skipped")
            self.assertIn("code=conflicting_product ", output["logs"])
            self.inventory(self.exchange(payload, args=cutoff, product="nginx", confidence=0.89), 1)

    @unittest.skipUnless(CGI.is_file() and (DATADIR / "templates" / "jobs.tmpl").is_file(),
                         "installed CUPS jobs.cgi and English templates required")
    def test_installed_job_cgi_with_private_ipp_backend(self):
        populated = render([3, 4, 5, 6])
        tokens = set(re.findall(rb'NAME="org.cups.sid" VALUE="([^"]+)"', populated))
        self.assertTrue(tokens)
        ids = tuple(str(JOB_ID + index).encode() for index in range(4))
        self.inventory(self.exchange(response(populated), private=tuple(tokens) + ids + (b"2.3.4",)), 4)

        empty = render([])
        denied = render([], ipp_status=0x0403)
        self.assertEqual(empty, denied)
        for body in (empty, denied):
            self.inconclusive(self.exchange(response(body), private=(b"2.3.4",)))
        paged = render([5] * 101)
        self.assertEqual(paged.count(b'<TR VALIGN="TOP">'), 100)
        self.assertEqual(paged.count(b'SUMMARY="Paging Bar"'), 2)
        self.assertGreater(len(paged), 16384)
        self.inconclusive(self.exchange(response(paged), private=(b"2.3.4",)), "listing_truncated")


if __name__ == "__main__":
    unittest.main()
