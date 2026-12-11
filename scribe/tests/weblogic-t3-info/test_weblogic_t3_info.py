#!/usr/bin/env python3
"""Verify the composed WebLogic T3 observation against loopback TCP fixtures."""

import argparse
import json
from pathlib import Path
from select import select
from socket import SHUT_WR
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "weblogic-t3-info.lua"
SPEC = HERE / "weblogic-t3-info.spec.lua"
COMPOSE = SCRIBE / "authoring" / "compose.py"
HANDSHAKE = b"t3 12.1.2\nAS:2048\nHL:19\n\n"
ECHO_CHECK = b"t3 11.1.2\nAS:2048\nHL:19\n\n"
HELO = b"HELO:10.3.6.0.false\n"
VERS = b"VERS:Incompatible versions - this server:"
CANARY = b"fixture-private-weblogic"


class NegotiationHandler(StreamRequestHandler):
    timeout = 4

    def handle(self):
        server = self.server
        index = len(server.requests)
        server.requests.append(bytearray())
        request = server.requests[index]
        if index >= len(server.replies):
            return

        try:
            for _ in range(4):
                request.extend(self.rfile.readline(256))
            reply = server.replies[index]
            fragments = (reply,) if isinstance(reply, bytes) else reply
            for position, fragment in enumerate(fragments):
                if position:
                    time.sleep(0.025)
                self.request.sendall(fragment)
            if not server.keep_write_open:
                self.request.shutdown(SHUT_WR)
            while chunk := self.rfile.read(4096):
                request.extend(chunk)
        except (BrokenPipeError, ConnectionResetError):
            # The client may close once it reads the first LF.
            pass
        except OSError as error:
            server.errors.append(error)


class WebLogicT3Test(unittest.TestCase):
    def run_fixture(self, *replies, wire=(HANDSHAKE,), status="completed",
                    args=None, script=SCRIPT, keep_write_open=False, **facts):
        with TCPServer(("127.0.0.1", 0), NegotiationHandler) as server, \
                tempfile.TemporaryDirectory() as directory:
            host, port = server.server_address
            self.assertNotIn(port, (7001, 7002, 7003))
            path = Path(directory) / "facts.json"
            path.write_text(json.dumps([{
                "host": host, "port": port, "protocol": "tcp", "state": "open", **facts,
            }]), encoding="utf-8")
            server.replies = replies
            server.requests = []
            server.errors = []
            server.keep_write_open = keep_write_open
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(script),
                     "--facts", str(path), "--args", json.dumps(args or {}),
                     "--timeout", "2s"],
                    capture_output=True, text=True, timeout=10,
                )
            finally:
                server.shutdown()
                thread.join()

            self.assertEqual(server.errors, [])
            self.assertEqual(server.requests, list(wire))
            self.assertFalse(select([server.socket], [], [], 0)[0], "unexpected TCP connection")

        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), transcript)
        for private in (CANARY.decode(), "AS:2048", "HL:19", "HELO:", "VERS:",
                        "HTTP/1.1 200 OK", "raw_response", "raw_reply"):
            self.assertNotIn(private, transcript)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], status, record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record.get("output") or {}
        self.assertFalse(output.get("findings"))
        if status == "error":
            return record["error"]
        if status == "skipped":
            return output

        data = output["data"]
        self.assertEqual(data["module"]["id"], "weblogic-t3-info")
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        io = data["io"]
        self.assertEqual(io["max_requests"], 2)
        self.assertEqual(io["requests_attempted"], len(wire))
        self.assertEqual(io["requests_succeeded"] + io["requests_failed"], len(wire))
        return data

    def assert_observed(self, data, code, *, confidence="high", version=None, echoed=False):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], confidence)
        self.assertEqual(data["reason"]["code"], "observed")
        observations = {"t3_protocol_observed": True, "response_code": code}
        identity = {"confidence": "none"}
        if confidence == "high":
            identity = {"service": "t3", "product": "Oracle WebLogic Server", "confidence": "high"}
        if version is not None:
            identity["version"] = version
        if echoed:
            observations["version_echoed"] = True
        self.assertEqual(assessment["observations"], observations)
        self.assertEqual(data["identity"]["observed"], identity)

    def assert_inconclusive(self, data, reason):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"]["code"], reason)
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})

    def test_full_versions_use_one_request(self):
        for line, version in (
            (HELO, "10.3.6.0"),
            (b"HELO:12.2.1.3.0.true\r\n", "12.2.1.3.0"),
            (b"HELO:14.1.1.0.0.\n", "14.1.1.0.0"),
            (b"HELO:12345.00001.0.0.0.\n", "12345.00001.0.0.0"),
        ):
            with self.subTest(line=line):
                data = self.run_fixture(line)
                self.assert_observed(data, "HELO", version=version)
                self.assertEqual(data["io"]["requests_succeeded"], 1)
                self.assertEqual(data["module"]["dispatch_mode"], "permissive")

    def test_echo_candidates_use_two_requests(self):
        for primary in (b"HELO:12.1.2.\n", b"HELO:12.1.2.0.false\n"):
            for second, version, echoed in (
                (b"HELO:11.1.2.\n", None, True),
                (b"HELO:11.1.2.0.false\n", None, True),
                (b"HELO:12.1.2.\n", "12.1.2", False),
                (b"HELO:12.1.2.0.false\n", "12.1.2.0", False),
                (b"HELO:14.1.1.0.0.true\n", "14.1.1.0.0", False),
            ):
                with self.subTest(primary=primary, second=second):
                    data = self.run_fixture(primary, second, wire=(HANDSHAKE, ECHO_CHECK))
                    self.assert_observed(data, "HELO", version=version, echoed=echoed)
                    self.assertEqual(data["io"]["requests_succeeded"], 2)

    def test_unusable_echo_checks_preserve_protocol_observation(self):
        for second, failed in (
            (b"", 1),
            (b"HELO:11.1.2.", 1),
            (b"HELO:11.1.2.evil\n", 0),
            (VERS + b"14.1.1.0.0\n", 0),
            (b"HELO:11.1.2." + b"x" * 256 + b"\n", 0),
        ):
            with self.subTest(second=second):
                data = self.run_fixture(b"HELO:12.1.2.0.false\n", second,
                                        wire=(HANDSHAKE, ECHO_CHECK))
                self.assert_observed(data, "HELO")
                self.assertEqual(data["io"]["requests_failed"], failed)

    def test_fragmented_first_line_and_later_data(self):
        fragments = (b"HE", b"LO:10.3.6.0.false\r", b"\n" + CANARY + b"\n")
        data = self.run_fixture(fragments, keep_write_open=True)
        self.assert_observed(data, "HELO", version="10.3.6.0")
        self.assertEqual(data["io"]["bytes_received"], len(HELO) + 1)
        self.assert_inconclusive(self.run_fixture(CANARY + b"\n" + HELO), "signature_absent")

    def test_vers_with_valid_version(self):
        for version, remainder in (
            (b"10.3.6.0", b""),
            (b"12.2.1.3.0", b" " + CANARY),
            (b"12.2.1.3.0", b"," + CANARY),
            (b"12.2.1.3.0", b";" + CANARY),
        ):
            with self.subTest(version=version, remainder=remainder):
                data = self.run_fixture(VERS + version + remainder + b"\n")
                self.assert_observed(data, "VERS", version=version.decode())

    def test_vers_with_unrecognized_version_is_low_confidence(self):
        for line in (
            b"VERS:" + CANARY,
            *(VERS + invalid for invalid in (
                b"10.3.6.0abc", b"10.3.6.0.", b"10.3.6..0", b"10.3.6.0.1.2",
                b"123456.3.6.0", b"10.3.6", b"10.3.6.0/extra",
            )),
        ):
            with self.subTest(line=line):
                self.assert_observed(self.run_fixture(line + b"\n"), "VERS", confidence="low")

    def test_all_status_prefixes(self):
        for code in ("LGIN", "SERV", "UNAV", "LICN", "RESC", "CATA", "CMND"):
            with self.subTest(code=code):
                data = self.run_fixture(code.encode() + b":" + CANARY + b"\r\n")
                self.assert_observed(data, code, confidence="low")

    def test_rejects_malformed_and_unrelated_lines(self):
        for line in (
            b"HTTP/1.1 200 OK\r\n", b"HELO:10.3.6.0\n", b"HELO:10.3.6.0.evil\n",
            b"HELO:10.3.6.\n", b"HELO:11.1.2.\n", b"HELO:12.1.2\n",
            b"HELO:10..3.6.0.\n", b"HELO:.10.3.6.0.\n", b"HELO:10.3.6.0..\n",
            b"HELO:123456.3.6.0.\n", b"HELO:1.2.3.4.5.6.\n", b"HELO:10.3.6.+0.\n",
            b"LGIN:\n", b"VERS:\r\n", b"\n", b"\r\n",
            b"lgin:no\n", b" LGIN:no\n", b" " + HELO, b"SERV:x\r\r\n",
            b"LICN:x\t\n", b"LICN:x\x00\n", b"LICN:x\x7f\n", b"LICN:x\xc3\xa9\n",
        ):
            with self.subTest(line=line):
                self.assert_inconclusive(self.run_fixture(line), "signature_absent")

    def test_read_limit_and_eof_before_lf(self):
        for size in (256, 257):
            with self.subTest(size=size):
                line = b"LGIN:" + b"x" * (size - 6) + b"\n"
                data = self.run_fixture(line)
                self.assertEqual(data["io"]["bytes_received"], size)
                if size == 256:
                    self.assert_observed(data, "LGIN", confidence="low")
                else:
                    self.assert_inconclusive(data, "response_incomplete")
        for line in (b"", HELO[:-1]):
            with self.subTest(line=line):
                data = self.run_fixture(line)
                self.assert_inconclusive(data, "transport_error")
                self.assertEqual(data["io"]["requests_failed"], 1)

    def test_zero_connection_skips_and_argument_validation(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for facts, reason in (
            ({"tls": True}, "tls_forbidden"),
            ({"args": {"dispatch_mode": "disabled"}}, "dispatch_disabled"),
            ({"args": strict}, "identity_missing"),
            ({"args": strict, "service": "ssh"}, "identity_mismatch"),
            ({"args": strict, "service": "t3", "product": "unrelated"}, "identity_mismatch"),
        ):
            with self.subTest(facts=facts):
                output = self.run_fixture(wire=(), status="skipped", **facts)
                self.assertIn(f"code={reason}", output["logs"])
        for facts in ({"service": "t3"}, {"service": "http"}, {"service": "http-proxy"},
                      {"product": "WebLogic application server"}, {"product": "WebLogic Server"},
                      {"product": "Oracle WebLogic Server"}):
            with self.subTest(facts=facts):
                self.assert_observed(self.run_fixture(HELO, args=strict, **facts),
                                     "HELO", version="10.3.6.0")
        for args in ({"payload": CANARY.decode()}, {"max_read_bytes": 512}):
            with self.subTest(args=args):
                error = self.run_fixture(wire=(), status="error", args=args)
                self.assertIn("Unsupported argument", error)

    def test_conflicting_product_cutoff(self):
        args = {"skip_conflicting_product_at": 0.9}
        facts = {"service": "t3", "product": "unrelated"}
        weak = self.run_fixture(HELO, args=args, confidence=0.89, **facts)
        self.assert_observed(weak, "HELO", version="10.3.6.0")
        if "confidence" in weak["identity"]["supplied"]:
            self.assertEqual(weak["identity"]["supplied"]["confidence"], 0.89)
            output = self.run_fixture(wire=(), status="skipped", args=args,
                                      confidence=0.9, **facts)
            self.assertIn("code=conflicting_product", output["logs"])
        else:
            # Older engines omit the optional target confidence field.
            self.assert_observed(self.run_fixture(HELO, args=args, confidence=0.9, **facts),
                                 "HELO", version="10.3.6.0")

    def compose(self, spec, output):
        subprocess.run(
            [sys.executable, "-B", str(COMPOSE), "--spec", str(spec),
             "--out", str(output), "--check-with", CLI],
            check=True, capture_output=True, timeout=10,
        )

    def run_variant(self, injected, *replies, **expectations):
        marker = "local function observe(ctx)\n"
        source = SPEC.read_text(encoding="utf-8")
        self.assertEqual(source.count(marker), 1)
        with tempfile.TemporaryDirectory() as directory:
            spec = Path(directory) / SPEC.name
            output = Path(directory) / SCRIPT.name
            spec.write_text(source.replace(marker, marker + injected), encoding="utf-8")
            self.compose(spec, output)
            return self.run_fixture(*replies, script=output, **expectations)

    def test_accessors_reject_arguments_before_connecting(self):
        for accessor, arg in (
            ("weblogic_t3_handshake", "nil"), ("weblogic_t3_echo_check", "nil"),
            ("weblogic_t3_handshake", "1"), ("weblogic_t3_echo_check", "1"),
        ):
            with self.subTest(accessor=accessor, arg=arg):
                error = self.run_variant(f"  ctx.{accessor}({arg})\n", wire=(), status="error")
                self.assertIn("takes no arguments", error)

    def test_budget_prevents_third_connection(self):
        data = self.run_variant(
            "  assert(ctx.weblogic_t3_handshake().ok)\n"
            "  assert(ctx.weblogic_t3_echo_check().ok)\n"
            "  assert(ctx.weblogic_t3_echo_check().error_code == 'request_budget_exceeded')\n",
            HELO, HELO, wire=(HANDSHAKE, ECHO_CHECK),
        )
        self.assert_inconclusive(data, "request_budget_exceeded")
        self.assertEqual(data["io"]["requests_succeeded"], 2)
        self.assertEqual(data["io"]["bytes_received"], 2 * len(HELO))

    def test_compose_drift_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / SCRIPT.name
            self.compose(SPEC, output)
            self.assertEqual(output.read_bytes(), SCRIPT.read_bytes())
        proc = subprocess.run(
            [CLI, "--list-modules", "--dialect", "sirius", "--script", str(SCRIPT)],
            check=True, capture_output=True, text=True, timeout=10,
        )
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        self.assertEqual(record["warnings"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", required=True)
    options, unittest_args = parser.parse_known_args()
    CLI = options.scribe_cli
    unittest.main(argv=[sys.argv[0], *unittest_args])
