#!/usr/bin/env python3
"""Verify the Ident observation on ephemeral TCP and UDP loopback listeners."""

import json
import os
from pathlib import Path
from select import select
from socket import SHUT_WR
from socketserver import BaseRequestHandler
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from loopback_listeners import paired_loopback_listeners

SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "auth-spoof.lua"
SPEC = HERE / "auth-spoof.spec.lua"
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
EXPECT_CONFIDENCE = os.environ.get("SCRIBE_EXPECT_CONFIDENCE")
USERID = b"53214, 41728 : USERID : UNIX : fixture-private-user\r\n"
LEGACY = b"0, 0 : USERID : UNIX : fixture-private-legacy\r\n"
ERROR = b"53214, 41728 : ERROR : NO-USER\r\n"


class ReplyHandler(BaseRequestHandler):
    def handle(self):
        received = bytearray()
        self.server.received.append(received)
        self.request.settimeout(8)
        try:
            for index, fragment in enumerate(self.server.fragments):
                if index:
                    time.sleep(0.02)
                self.request.sendall(fragment)
            if self.server.send_eof:
                self.request.shutdown(SHUT_WR)
            while chunk := self.request.recv(4096):
                received.extend(chunk)
        except (BrokenPipeError, ConnectionResetError):
            # Closing after the first line can reset a connection with queued reply bytes.
            pass
        except OSError as error:
            self.server.errors.append(error)


class IdentReplyTest(unittest.TestCase):
    def run_fixture(self, reply, *, observed=False, expected="completed", args=None,
                    send_eof=True, timeout="7s", script=SCRIPT, **facts):
        with paired_loopback_listeners(ReplyHandler) as (server, udp), \
                tempfile.TemporaryDirectory(dir=HERE) as directory:
            host, port = server.server_address
            server.fragments = (reply,) if isinstance(reply, bytes) else reply
            server.received = []
            server.errors = []
            server.send_eof = send_eof
            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}
            path = Path(directory) / "facts.json"
            path.write_text(json.dumps([endpoint]), encoding="utf-8")
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(script), "--facts", str(path),
                     "--args", json.dumps(args or {}), "--timeout", timeout],
                    capture_output=True, text=True, timeout=10,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket, udp], [], [], 0)[0],
                             "unexpected extra TCP connection or UDP packet")
            self.assertEqual(server.errors, [])
            self.assertEqual(server.received, [b""] if expected == "completed" else [])

        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), transcript)
        for private in ("fixture-private-", "53214, 41728", "0, 0", "NO-USER", "HIDDEN-USER",
                        "USERID", "UNIX", "UTF-8"):
            self.assertNotIn(private, transcript)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record.get("output") or {}
        self.assertFalse(output.get("findings"))
        if expected == "skipped":
            return output
        if expected == "error":
            return record["error"]
        data = output["data"]
        self.assertEqual(data["module"]["id"], "auth-spoof")
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if observed else "inconclusive")
        self.assertEqual(assessment["confidence"], "high" if observed else "none")
        if observed:
            self.assertEqual(assessment["observations"], {"pre_query_reply_observed": True})
        else:
            self.assertNotIn("observations", assessment)
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["reason"]["code"], "observed" if observed else "insufficient_evidence")
        io = data["io"]
        self.assertEqual(io["max_requests"], 1)
        self.assertEqual(io["requests_attempted"], 1)
        self.assertEqual(io["requests_succeeded"] + io["requests_failed"], 1)
        return data

    def test_recognizes_userid_errors_and_legacy_zero_pair(self):
        replies = (
            USERID, LEGACY, ERROR, b"0,0:ERROR:HIDDEN-USER\r\n",
            b"1,2:USERID:UNIX: \t\r\n",
            b" \t1 , 65535 : USERID : OTHER , UTF-8 : fixture-private-name: \xc3\xa9\r\n",
            b"65535, 00001 : ERROR: INVALID-PORT \t\r\n",
            b"65536,2:ERROR:INVALID-PORT\r\n", b"0,99999:ERROR:INVALID-PORT\r\n",
            b"1,2:ERROR:UNKNOWN-ERROR\r\n", b"1,2:ERROR:X-fixture-private-code\r\n",
            b"1,2:USERID:" + b"A" * 64 + b":fixture-private-a\r\n",
            b"1,2:USERID:UNIX:" + b"x" * 512 + b"\r\n",
        )
        for reply in replies:
            with self.subTest(reply=reply):
                data = self.run_fixture(reply, observed=True)
                self.assertEqual(data["io"]["bytes_received"], len(reply))

    def test_only_first_line_with_peer_still_open(self):
        unrelated = b"220 fixture-private-other-service\r\n"
        fragments = (USERID[:9], USERID[9:-1], USERID[-1:] + unrelated)
        data = self.run_fixture(fragments, observed=True, send_eof=False)
        self.assertEqual(data["io"]["bytes_received"], len(USERID))
        data = self.run_fixture(unrelated + USERID, send_eof=False)
        self.assertEqual(data["io"]["bytes_received"], len(unrelated))

    def test_missing_incomplete_and_oversized_reply(self):
        for reply in (b"", USERID[:-1], USERID[:20], USERID[:-2] + b"\n",
                      b"x" * 65536):
            with self.subTest(length=len(reply), ending=reply[-2:]):
                self.run_fixture(reply)
        boundary = USERID.rjust(1000, b" ")
        self.run_fixture(boundary, observed=True)
        self.run_fixture(b" " + boundary)

    def test_silent_peer_is_bounded_by_host_deadline(self):
        # Leave invocation time for the hook to handle the five-second socket deadline.
        data = self.run_fixture((), send_eof=False)
        self.assertEqual(data["io"]["requests_failed"], 1)
        self.assertEqual(data["io"]["bytes_received"], 0)

    def test_malformed_replies_are_inconclusive(self):
        replies = (
            b"1,0:ERROR:NO-USER", b"0,2:ERROR:NO-USER", b"00,0:ERROR:NO-USER",
            b"1,65536:ERROR:NO-USER", b"65536,1:ERROR:NO-USER",
            b"123456,2:ERROR:INVALID-PORT", b"000001,2:ERROR:NO-USER", b"-1,2:ERROR:NO-USER", b"+1,2:ERROR:NO-USER",
            b"1.5,2:ERROR:NO-USER", b"1,2,3:ERROR:NO-USER", b"1,:ERROR:NO-USER",
            b"1,2:userid:UNIX:fixture-private-user", b"1,2:OTHER:fixture-private-user",
            b"1,2:USERID:UNIX", b"1,2:USERID::fixture-private-user", b"1,2:USERID:UNIX:",
            b"1,2:USERID:,UTF-8:fixture-private-user",
            b"1,2:USERID:UNIX,:fixture-private-user", b"1,2:USERID:UNIX,UTF-8,ASCII:fixture-private-user",
            b"1,2:USERID:UNI X:fixture-private-user", b"1,2:USERID:\xc3\xa9:fixture-private-user",
            b"1,2:USERID:" + b"A" * 65 + b":fixture-private-user",
            b"1,2:USERID:UNIX:" + b"x" * 513,
            b"1,2:USERID:UNIX:fixture-private-\ruser", b"1,2:USERID:UNIX:fixture-private-\x00user",
            b"1,2:USERID:UNIX:fixture-private-\xff", b"1,2:ERROR:", b"1,2:ERROR:UNKNOWN",
            b"1,2:ERROR:X", b"1,2:ERROR:X-INVALID:extra", b"1,2:ERROR:NO-USER extra",
            b"1,2:ERROR:X" + b"A" * 64,
        )
        for reply in replies:
            with self.subTest(reply=reply):
                self.run_fixture(reply + b"\r\n")

    def test_dispatch_filters_and_invalid_arguments_generate_no_traffic(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for facts, code in (
            ({"args": strict}, "identity_missing"),
            ({"args": strict, "service": "http"}, "identity_mismatch"),
            ({"args": {"dispatch_mode": "disabled"}}, "dispatch_disabled"),
            ({"protocol": "udp"}, None), ({"tls": True}, "tls_forbidden"),
            ({"state": "closed"}, "endpoint_closed"), ({"state": "filtered"}, "endpoint_filtered"),
        ):
            with self.subTest(facts=facts):
                output = self.run_fixture(USERID, expected="skipped", **facts)
                if code:
                    self.assertIn(f"code={code}", output["logs"])
                else:
                    self.assertIn("script hints exclude", output["skip_reason"])
        for facts in ({"service": "auth"}, {"service": " Ident "}, {"product": "pidentd"}):
            with self.subTest(facts=facts):
                self.run_fixture(USERID, observed=True, args=strict, **facts)
        for args in ({"payload": "fixture-private-query"}, {"timeout": "1s"},
                     {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0}):
            with self.subTest(args=args):
                self.run_fixture(USERID, expected="error", args=args)

    def test_optional_product_confidence_cutoff(self):
        args = {"skip_conflicting_product_at": 0.9}
        facts = {"service": "ident", "product": "unrelated"}
        weak = self.run_fixture(USERID, observed=True, args=args, confidence=0.89, **facts)
        supports_confidence = "confidence" in weak["identity"]["supplied"]
        if EXPECT_CONFIDENCE is not None:
            self.assertEqual(supports_confidence, EXPECT_CONFIDENCE == "1")
        if supports_confidence:
            output = self.run_fixture(USERID, expected="skipped", args=args, confidence=0.9, **facts)
            self.assertIn("code=conflicting_product", output["logs"])
        else:
            self.run_fixture(USERID, observed=True, args=args, confidence=0.9, **facts)
        self.run_fixture(USERID, observed=True, args=args, product="identd", confidence=1)

    def compose(self, spec, output):
        subprocess.run(
            [sys.executable, str(SCRIBE / "authoring" / "compose.py"), "--spec", str(spec),
             "--output", str(output), "--check-with", CLI],
            check=True, capture_output=True, timeout=10,
        )

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory(dir=HERE) as directory:
            output = Path(directory) / SCRIPT.name
            self.compose(SPEC, output)
            self.assertEqual(output.read_bytes(), SCRIPT.read_bytes())
        listing = subprocess.run(
            [CLI, "--list-modules", "--dialect", "sirius", "--script", str(SCRIPT)],
            check=True, capture_output=True, timeout=10,
        )
        record, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        self.assertEqual(record["warnings"], [])

    def test_request_budget_prevents_second_connection(self):
        with tempfile.TemporaryDirectory(dir=HERE) as directory:
            spec = Path(directory) / SPEC.name
            script = Path(directory) / SCRIPT.name
            source = SPEC.read_text(encoding="utf-8")
            marker = "  local response = ctx.gpsd_greeting()\n"
            self.assertEqual(source.count(marker), 1)
            spec.write_text(source.replace(marker, marker * 2), encoding="utf-8")
            self.compose(spec, script)
            result = self.run_fixture(USERID, script=script)
        self.assertEqual(result["io"]["bytes_received"], len(USERID))


if __name__ == "__main__":
    unittest.main()
