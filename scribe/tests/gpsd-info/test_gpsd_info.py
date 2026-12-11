#!/usr/bin/env python3
"""Exercise the gpsd greeting observation against instrumented loopback listeners."""

import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import BaseRequestHandler, TCPServer
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest


HERE = Path(__file__).resolve().parent
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "gpsd-info.lua"
SPEC = HERE / "gpsd-info.spec.lua"
CLI = os.environ.get("SCRIBE_CLI", str(SCRIBE.parent.parent / "scribe-cli"))
EXPECT_CONFIDENCE = os.environ.get("SCRIBE_EXPECT_CONFIDENCE")
# The gpsd 3.25 json_version_dump format with synthetic build revision.
GREETING = (b'{"class":"VERSION","release":"3.25","rev":"fixture-private-revision",'
            b'"proto_major":3,"proto_minor":15}\r\n')
REORDERED = (b'{"proto_minor":15, "remote":"tcp://fixture-private-host:2947/path", '
             b'"rev":"fixture-private-revision", "release":"3.25", "proto_major":3, "class":"VERSION"}\n')
PRIVATE_REPORTS = (
    b'{"class":"TPV","device":"/fixture-private-device","lat":55.98765,"lon":-10.45671,'
    b'"speed":123.4567,"time":"2150-01-02T03:04:05.000Z"}\r\n',
    b'{"class":"SKY","satellites":[{"PRN":12345,"az":98.76543}]}\r\n',
    b'{"class":"DEVICE","path":"/fixture-private-path","subtype":"fixture-private-id"}\r\n',
)


class GreetingHandler(BaseRequestHandler):
    def handle(self):
        client = bytearray()
        self.server.connections.append(client)
        self.request.settimeout(4)
        try:
            for index, fragment in enumerate(self.server.fragments):
                if index:
                    time.sleep(0.02)
                self.request.sendall(fragment)
            if self.server.send_eof:
                self.request.shutdown(socket.SHUT_WR)
            # Leave the write side open in stop-at-LF cases until the client closes.
            while chunk := self.request.recv(4096):
                client.extend(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except OSError as exc:
            self.server.errors.append(exc)


class GPSDGreetingTest(unittest.TestCase):
    def run_fixture(self, response, *, expected="completed", args=None, send_eof=True,
                    script=SCRIPT, **facts):
        with TCPServer(("127.0.0.1", 0), GreetingHandler) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
                tempfile.TemporaryDirectory() as directory:
            host, port = server.server_address
            udp.bind((host, port))
            server.fragments = (response,) if isinstance(response, bytes) else response
            server.send_eof = send_eof
            server.connections = []
            server.errors = []
            endpoint = {"host": host, "port": port, "protocol": "tcp", "state": "open", **facts}
            facts_path = Path(directory) / "facts.json"
            facts_path.write_text(json.dumps([endpoint]), encoding="utf-8")
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(script), "--facts", str(facts_path),
                     "--args", json.dumps(args or {}), "--timeout", "2s"],
                    capture_output=True, text=True, timeout=10,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertFalse(select([server.socket, udp], [], [], 0)[0],
                             "unexpected extra TCP connection or UDP packet")
            self.assertEqual(server.errors, [])
            self.assertEqual(server.connections, [b""] if expected == "completed" else [])

        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(expected == "error"), transcript)
        for sentinel in ("fixture-private-", "55.98765", "-10.45671", "123.4567",
                         "2150-01-02", "12345", "98.76543", '"rev"', '"remote"', '"satellites"'):
            self.assertNotIn(sentinel, transcript)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], expected, record)
        self.assertEqual(record["verdict"], "unknown")
        output = record.get("output") or {}
        self.assertFalse(record.get("findings"))
        self.assertFalse(output.get("findings"))
        if expected == "skipped":
            return output
        if expected == "error":
            return record["error"]
        data = output["data"]
        self.assertEqual(data["module"]["id"], "gpsd-info")
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["io"]["max_requests"], 1)
        self.assertEqual(data["io"]["requests_attempted"], 1)
        self.assertEqual(data["io"]["requests_succeeded"] + data["io"]["requests_failed"], 1)
        return data

    def assert_version(self, data, *, release="3.25", major=3, minor=15, received=None):
        self.assertEqual(data["reason"]["code"], "observed", data)
        self.assertEqual(data["assessment"]["outcome"], "observed")
        self.assertEqual(data["assessment"]["confidence"], "high")
        self.assertEqual(data["assessment"]["observations"], {"proto_major": major, "proto_minor": minor})
        self.assertEqual(data["identity"]["observed"], {
            "confidence": "high", "service": "gpsd", "product": "gpsd", "version": release,
        })
        if received is not None:
            self.assertEqual(data["io"]["bytes_received"], received)

    def assert_inconclusive(self, data, reason="signature_absent"):
        self.assertEqual(data["reason"]["code"], reason, data)
        self.assertEqual(data["assessment"]["outcome"], "inconclusive")
        self.assertEqual(data["assessment"]["confidence"], "none")
        self.assertNotIn("observations", data["assessment"])
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})

    def test_renderer_shape_reordered_and_fragmented(self):
        for line in (GREETING, REORDERED):
            with self.subTest(line=line):
                self.assert_version(self.run_fixture(line), received=len(line))
        fragments = (GREETING[:17], GREETING[17:42], GREETING[42:-1], b"\n" + PRIVATE_REPORTS[0])
        self.assert_version(self.run_fixture(fragments, send_eof=False), received=len(GREETING))

    def test_only_first_line(self):
        self.assert_version(
            self.run_fixture(GREETING + b"".join(PRIVATE_REPORTS), send_eof=False), received=len(GREETING),
        )
        for report in (*PRIVATE_REPORTS, b"\n"):
            with self.subTest(report=report):
                data = self.run_fixture(report + GREETING, send_eof=False)
                self.assert_inconclusive(data)
                self.assertEqual(data["io"]["bytes_received"], len(report))

    def test_exact_byte_limit_and_eof_before_lf(self):
        for ending in (b"\r\n", b"\n"):
            line = GREETING.rstrip(b"\r\n")
            line += b" " * (2048 - len(line) - len(ending)) + ending
            self.assert_version(self.run_fixture(line, send_eof=False), received=2048)
            self.assert_inconclusive(self.run_fixture(b" " + line), "response_incomplete")
        for truncated in (b"", GREETING[:-1], GREETING[:20]):
            with self.subTest(truncated=truncated):
                self.assert_inconclusive(self.run_fixture(truncated), "transport_error")

    def test_complete_json_values_and_supported_types(self):
        line = (b' \t{"cl\\u0061ss":"VERS\\u0049ON","release":"\\u0031.2.3","proto_major":0,'
                b'"extra":[{"release":"fixture-private-nested","v":"\\ud83d\\ude00"},'
                b'true,false,null,2.1e-10,-12E+2,{"a":[0]}],"proto_minor":65535}\n')
        self.assert_version(self.run_fixture(line), release="1.2.3", major=0, minor=65535)
        depth = GREETING.replace(b'"rev":', b'"extra":' + b"[" * 7 + b'0' + b"]" * 7 + b',"rev":')
        self.assert_version(self.run_fixture(depth))

    def test_malformed_unsupported_and_ambiguous_inputs(self):
        contents = GREETING.rstrip()
        invalid = [
            b"fixture-private-prefix " + contents, contents + b"{}", contents + b" // fixture-private-raw",
            b"[" + contents + b"]", b'{"nested":' + contents + b"}", b'"fixture-private-string"',
            contents[:-1], contents[:-1] + b",}", contents.replace(b',"rev"', b'"rev"'),
            contents.replace(b'"VERSION"', b'"TPV"'), contents.replace(b'"release"', b'"version"'),
            contents.replace(b'"proto_minor":15', b'"metadata":{"proto_minor":15}'),
            contents.replace(b'"3.25"', b'3.25'), contents.replace(b'"VERSION"', b'["VERSION"]'),
            contents.replace(b'"3.25"', b'"3.25dev"'), contents.replace(b'"3.25"', b'"3..25"'),
            contents.replace(b'"3.25"', b'"3.25."'), contents.replace(b'"3.25"', b'"3"'),
            contents.replace(b'"3.25"', b'"3.' + b"2" * 31 + b'"'),
        ]
        for version in (b'"3"', b"null", b"true", b"{}", b"2.0", b"2e0", b"-1", b"-0",
                        b"+1", b"01", b"65536", b"1000000000000000000000000000000000000"):
            invalid.append(contents.replace(b'"proto_major":3', b'"proto_major":' + version))
        for extra in (b'"\\x00"', b'"\\ud800"', b'"\\udc00"', b'"\\ud800\\u0041"',
                      b'"\\u0w00"', b'"\x01"',
                      b"[1,]", b'{"k":true,}', b"01", b"1.", b"1e+", b".2", b"False", b"NaN",
                      b"[" * 8 + b"0" + b"]" * 8):
            invalid.append(contents[:-1] + b',"extra":' + extra + b"}")
        for duplicate in (b'"class":"VERSION"', b'"release":"3.25"', b'"rele\\u0061se":"3.25"',
                          b'"proto_major":3', b'"proto_minor":15', b'"proto_minor":null'):
            invalid.append(contents[:-1] + b"," + duplicate + b"}")
        for line in invalid:
            with self.subTest(line=line):
                self.assert_inconclusive(self.run_fixture(line + b"\n"))
        for invalid_utf8 in (b"\xff", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"):
            with self.subTest(invalid_utf8=invalid_utf8):
                line = contents[:-1] + b',"extra":"' + invalid_utf8 + b'"}\n'
                self.assert_inconclusive(self.run_fixture(line), "transport_error")

    def test_dispatch_and_invalid_args_have_zero_wire_on_denial(self):
        strict = {"dispatch_mode": "identity-filtered"}
        for facts, code in (
            ({"args": strict}, "identity_missing"), ({"args": strict, "service": "http"}, "identity_mismatch"),
            ({"args": strict, "service": "gpsd", "product": "unrelated"}, "identity_mismatch"),
            ({"args": {"dispatch_mode": "disabled"}, "service": "gpsd"}, "dispatch_disabled"),
            ({"protocol": "udp"}, None), ({"state": "closed"}, "endpoint_closed"),
            ({"state": "filtered"}, "endpoint_filtered"), ({"port": 0}, "invalid_port"),
            ({"tls": True}, "tls_forbidden"),
        ):
            with self.subTest(facts=facts):
                output = self.run_fixture(GREETING, expected="skipped", **facts)
                if code:
                    self.assertIn(f"code={code}", output["logs"])
                else:
                    self.assertIn("script hints exclude", output["skip_reason"])
        for facts in ({"service": "gpsd"}, {"service": " GPSD-NG "}, {"product": "gpsd"}):
            result = self.run_fixture(GREETING, args=strict, **facts)
            self.assert_version(result)
            self.assertEqual(result["module"]["dispatch_mode"], "identity-filtered")
        for args in (
            {"payload": "fixture-private-payload"}, {"watch": True}, {"timeout": "5s"},
            {"max_read_bytes": 4096}, {"max_requests": 2}, {"port": 2947},
            {"dispatch_mode": "disabled", "payload": "fixture-private-payload"},
            {"dispatch_mode": "invalid"}, {"skip_conflicting_product_at": 0},
        ):
            with self.subTest(args=args):
                error = self.run_fixture(GREETING, expected="error", args=args)
                self.assertRegex(error, "Unsupported argument|unsupported dispatch_mode|skip_conflicting_product_at")

    def test_product_confidence_cutoff(self):
        args = {"skip_conflicting_product_at": 0.9}
        facts = {"service": "gpsd", "product": "unrelated"}
        weak = self.run_fixture(GREETING, args=args, confidence=0.89, **facts)
        self.assert_version(weak)
        has_confidence = "confidence" in weak["identity"]["supplied"]
        if EXPECT_CONFIDENCE is not None:
            self.assertEqual(has_confidence, EXPECT_CONFIDENCE == "1")
        if has_confidence:
            output = self.run_fixture(GREETING, expected="skipped", args=args, confidence=0.9, **facts)
            self.assertIn("code=conflicting_product", output["logs"])
        else:
            self.assert_version(self.run_fixture(GREETING, args=args, confidence=0.9, **facts))
        self.assert_version(self.run_fixture(GREETING, args=args, product="gpsd", confidence=1))

    def compose(self, spec, output):
        subprocess.run(
            [sys.executable, str(SCRIBE / "authoring" / "compose.py"), "--spec", str(spec),
             "--output", str(output), "--check-with", CLI],
            check=True, capture_output=True, timeout=10,
        )

    def test_request_budget_blocks_second_accessor_call(self):
        with tempfile.TemporaryDirectory() as directory:
            spec = Path(directory) / SPEC.name
            script = Path(directory) / SCRIPT.name
            marker = "  local response = ctx.gpsd_greeting()\n"
            source = SPEC.read_text(encoding="utf-8")
            self.assertEqual(source.count(marker), 1)
            spec.write_text(source.replace(marker, marker * 2), encoding="utf-8")
            self.compose(spec, script)
            result = self.run_fixture(GREETING, script=script)
            self.assert_inconclusive(result, "request_budget_exceeded")
            self.assertEqual(result["io"]["bytes_received"], len(GREETING))

    def test_recomposition_and_cli_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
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


if __name__ == "__main__":
    unittest.main()
