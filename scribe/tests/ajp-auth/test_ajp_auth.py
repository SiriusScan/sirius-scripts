#!/usr/bin/env python3
"""Verify the native AJP13 authentication challenge observation against loopback fixtures."""

import argparse
import json
from pathlib import Path
from select import select
from socketserver import BaseRequestHandler, TCPServer
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "ajp-auth.lua"
HTTP_AUTH = HERE.parents[1] / "http-auth.lua"
CANARY = "fixture-private-ajp"
END_RESPONSE = b"AB\x00\x02\x05\x01"
CLI = None

# AJP13 coded response header names (nselib ajp.lua AJP.Response.Header).
SET_COOKIE, WWW_AUTHENTICATE, CONTENT_TYPE = 0xA007, 0xA00B, 0xA001


def ajp_string(value):
    if value is None:
        return b"\xff\xff"
    return struct.pack(">H", len(value)) + value + b"\x00"


def forward_request(remote_addr, server_name, port):
    """Independent encoding of AJP.ForwardRequest for GET / with only a Host header."""
    body = (bytes((0x02, 0x02)) + ajp_string(b"HTTP/1.1") + ajp_string(b"/")
            + ajp_string(remote_addr) + b"\xff\xff" + ajp_string(server_name)
            + struct.pack(">HBH", port, 0, 1)
            + struct.pack(">H", 0xA00B) + ajp_string(server_name) + b"\xff")
    return struct.pack(">HH", 0x1234, len(body)) + body


def packet(body):
    return b"AB" + struct.pack(">H", len(body)) + body


def send_headers(status, headers=(), message=b"Unauthorized", *, trailer=b""):
    body = bytes((0x04,)) + struct.pack(">H", status) + ajp_string(message)
    body += struct.pack(">H", len(headers))
    for name, value in headers:
        body += struct.pack(">H", name) if isinstance(name, int) else ajp_string(name)
        body += ajp_string(value)
    return packet(body + trailer)


def body_chunk(data):
    return packet(bytes((0x03,)) + struct.pack(">H", len(data)) + data + b"\x00")


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


class Handler(BaseRequestHandler):
    """Reads one AJP request frame, sends the scripted reply, then drains."""

    def handle(self):
        server = self.server
        record = bytearray()
        server.records.append(record)
        sock = self.request
        sock.settimeout(4)
        try:
            head = read_exact(sock, 4)
            record.extend(head)
            if len(head) == 4:
                record.extend(read_exact(sock, struct.unpack(">H", head[2:])[0]))
            sock.sendall(server.reply)
            if server.close_after_reply:
                return
            while chunk := sock.recv(4096):
                record.extend(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except OSError as error:
            server.errors.append(error)


class AjpAuthTest(unittest.TestCase):
    def run_fixture(self, reply=b"", *, args=None, connections=1, close_after_reply=False,
                    **facts):
        with TCPServer(("127.0.0.1", 0), Handler) as server, \
                tempfile.TemporaryDirectory() as directory:
            host, port = server.server_address
            self.assertNotEqual(port, 8009)
            self.port = port
            fact = {"host": host, "port": port, "protocol": "tcp", "state": "open"}
            fact.update(facts)
            path = Path(directory) / "facts.json"
            path.write_text(json.dumps([fact]), encoding="utf-8")
            server.reply, server.close_after_reply = reply, close_after_reply
            server.records, server.errors = [], []
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(SCRIPT), "--facts", str(path),
                     "--args", json.dumps(args or {}), "--timeout", "4s"],
                    capture_output=True, text=True, timeout=20,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(server.errors, [])
            self.assertEqual(len(server.records), connections)
            self.assertFalse(select([server.socket], [], [], 0)[0], "unexpected TCP connection")
            self.records = [bytes(r) for r in server.records]

        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, transcript)
        for private in (CANARY, "Set-Cookie", "JSESSIONID", "nonce-value", "opaque-value",
                        "YWxhZGRpbjpvcGVuc2VzYW1l"):
            self.assertNotIn(private, transcript)
        for wire in self.records:
            self.assertNotIn(b"javax.servlet", wire)
            self.assertNotIn(struct.pack(">H", 0xA005), wire)  # Authorization
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], "completed", record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record["output"]
        self.assertFalse(output.get("findings"))
        data = output["data"]
        self.assertEqual(set(data), {"schema_version", "assessment", "reason"})
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["reason"]["status"], "unknown")
        return data

    def assert_inconclusive(self, data, code):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"]["code"], code)

    def observations(self, data):
        assessment = data["assessment"]
        self.assertEqual((assessment["outcome"], assessment["confidence"]), ("observed", "high"))
        self.assertEqual(data["reason"]["code"], "observed")
        obs = assessment["observations"]
        self.assertIs(obs["credentials_sent"], False)
        return obs

    def test_exact_forward_request(self):
        reply = send_headers(200, message=b"OK") + END_RESPONSE
        self.run_fixture(reply)
        self.assertEqual(self.records, [forward_request(b"127.0.0.1", b"127.0.0.1", self.port)])
        request = self.records[0]
        self.assertEqual(request[:2], b"\x12\x34")
        self.assertEqual(request[4:6], b"\x02\x02")
        self.assertEqual(request[-1:], b"\xff")
        # Logical host stays the server name and Host header; the IP is the remote address.
        self.run_fixture(reply, host="localhost", ip="127.0.0.1")
        self.assertEqual(self.records, [forward_request(b"127.0.0.1", b"localhost", self.port)])

    def test_basic_challenge_discards_cookies_and_body(self):
        reply = (send_headers(401, [
            (CONTENT_TYPE, b"text/html"),
            (SET_COOKIE, b"JSESSIONID=" + CANARY.encode()),
            (b"set-cookie", b"other=" + CANARY.encode()),
            (b"X-Private", CANARY.encode()),
            (WWW_AUTHENTICATE, b'Basic realm="Tomcat Manager Application", charset="UTF-8"'),
        ]) + body_chunk(CANARY.encode() * 50) + body_chunk(b"") + END_RESPONSE)
        obs = self.observations(self.run_fixture(reply))
        self.assertEqual(obs, {
            "auth_required": True, "status": 401, "challenge_scope": "origin",
            "challenge_state": "observed", "schemes": ["Basic"],
            "challenges": [{"scheme": "Basic", "scheme_lower": "basic", "has_token68": False,
                            "params": {"realm": "Tomcat Manager Application",
                                       "charset": "UTF-8"}}],
            "omitted_secret_count": 0, "credentials_sent": False,
        })

    def test_digest_secrets_and_multiple_headers(self):
        reply = send_headers(401, [
            (WWW_AUTHENTICATE, b'Digest realm="example.org", qop="auth", '
                               b'nonce="nonce-value", opaque="opaque-value"'),
            (b"WWW-Authenticate", b"Negotiate YWxhZGRpbjpvcGVuc2VzYW1l"),
            (b"www-authenticate", b'Bearer realm="api", error="invalid_token"'),
        ], message=None) + END_RESPONSE
        obs = self.observations(self.run_fixture(reply))
        self.assertEqual(obs["schemes"], ["Digest", "Negotiate", "Bearer"])
        self.assertEqual(obs["omitted_secret_count"], 3)
        digest, negotiate, bearer = obs["challenges"]
        self.assertEqual(digest["params"], {"realm": "example.org", "qop": "auth"})
        self.assertEqual(digest["omitted_params"], ["nonce", "opaque"])
        self.assertIs(negotiate["has_token68"], True)
        self.assertEqual(bearer["params"], {"realm": "api", "error": "invalid_token"})
        self.assertEqual(obs["challenge_state"], "observed")

    def test_challenge_states(self):
        cases = (
            (send_headers(200, [(SET_COOKIE, CANARY.encode())], b"OK"),
             {"auth_required": False, "status": 200, "challenge_scope": "none",
              "challenge_state": "not_challenged"}),
            (send_headers(401), {"auth_required": True, "status": 401,
                                 "challenge_scope": "origin", "challenge_state": "missing_header"}),
            (send_headers(401, [(WWW_AUTHENTICATE, b'Basic realm="unterminated')]),
             {"challenge_state": "malformed", "status": 401}),
            (send_headers(401, [(WWW_AUTHENTICATE, None)]), {"challenge_state": "malformed"}),
            (send_headers(302, [(WWW_AUTHENTICATE, b'Basic realm="x"')], b"Found"),
             {"auth_required": False, "challenge_scope": "none", "challenge_state": "ambiguous",
              "schemes": ["Basic"]}),
            (send_headers(401, [(WWW_AUTHENTICATE, b'Basic realm="a", realm="b"')]),
             {"challenge_state": "ambiguous"}),
        )
        for reply, expected in cases:
            with self.subTest(expected=expected):
                obs = self.observations(self.run_fixture(reply + END_RESPONSE))
                for key, value in expected.items():
                    self.assertEqual(obs[key], value)
                self.assertEqual(obs["omitted_secret_count"] >= 0, True)

    def test_status_message_null_and_long(self):
        obs = self.observations(self.run_fixture(send_headers(204, message=None) + END_RESPONSE))
        self.assertEqual(obs["status"], 204)
        obs = self.observations(self.run_fixture(
            send_headers(401, message=CANARY.encode() * 100) + END_RESPONSE))
        self.assertEqual(obs["challenge_state"], "missing_header")

    def test_malformed_packets(self):
        good = send_headers(401, [(WWW_AUTHENTICATE, b'Basic realm="x"')])
        obs = self.observations(self.run_fixture(good + packet(b"\x03\x00\x00") + END_RESPONSE))
        self.assertEqual(obs["status"], 401)
        cases = (
            (b"XY" + good[2:] + END_RESPONSE, "invalid_response"),
            (good + packet(b"\x06\x10\x00") + END_RESPONSE, "invalid_response"),
            (good + packet(b"\x09") + END_RESPONSE, "invalid_response"),
            (good + packet(b"\x03") + END_RESPONSE, "invalid_response"),
            (good + packet(b"\x03\x00\x01x") + END_RESPONSE, "invalid_response"),
            (good + packet(b"\x03\x00\x01xy") + END_RESPONSE, "invalid_response"),
            (body_chunk(b"x") + good + END_RESPONSE, "invalid_response"),
            (good + good + END_RESPONSE, "invalid_response"),
            (packet(b"") + END_RESPONSE, "invalid_response"),
            (send_headers(99) + END_RESPONSE, "invalid_response"),
            (send_headers(600) + END_RESPONSE, "invalid_response"),
            (send_headers(200, [(0xA00C, b"x")]) + END_RESPONSE, "invalid_response"),
            (send_headers(200, [(None, b"x")]) + END_RESPONSE, "invalid_response"),
            (send_headers(401, trailer=b"\x00") + END_RESPONSE, "invalid_response"),
            (packet(bytes((0x04,)) + struct.pack(">H", 401) + b"\x00\x02ab\x01\x00\x00")
             + END_RESPONSE, "invalid_response"),
            (packet(bytes((0x04,)) + struct.pack(">H", 401) + b"\x00\x05ab")
             + END_RESPONSE, "invalid_response"),
            (packet(bytes((0x04,)) + struct.pack(">H", 401) + b"\xff\xff\x00\x01")
             + END_RESPONSE, "invalid_response"),
            (END_RESPONSE, "response_incomplete"),
            (body_chunk(b"x") + END_RESPONSE, "invalid_response"),
            (good + b"AB\x00" + END_RESPONSE, "response_incomplete"),
            # A false END_RESPONSE prefix inside a body chunk breaks packet alignment.
            (good + body_chunk(b"zz" + END_RESPONSE + CANARY.encode()) + END_RESPONSE,
             "response_incomplete"),
            (packet(b"\x04" + b"\x01" * 0x0FFF)[:4] + END_RESPONSE, "response_incomplete"),
        )
        for reply, code in cases:
            with self.subTest(reply=reply[:12], code=code):
                self.assert_inconclusive(self.run_fixture(reply), code)

    def test_transport_errors(self):
        good = send_headers(401, [(WWW_AUTHENTICATE, b'Basic realm="x"')])
        for reply in (b"", good, good + END_RESPONSE[:4]):
            with self.subTest(size=len(reply)):
                self.assert_inconclusive(self.run_fixture(reply, close_after_reply=True),
                                         "transport_error")

    def test_zero_connection_rejections(self):
        for args in ({"path": "/manager/html"}, {"ajp-auth.path": "/"}, {"x": 1}):
            with self.subTest(args=args):
                self.assert_inconclusive(self.run_fixture(args=args, connections=0),
                                         "invalid_args")
        self.assert_inconclusive(self.run_fixture(tls=True, connections=0), "tls_forbidden")

    def test_source_contract(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(source.count("sirius.call"), 1)
        self.assertIn('sirius.call, "tcp.exchange", req_hex, END_RESPONSE_HEX, { encoding = "hex" }',
                      source)
        self.assertIn('local END_RESPONSE_HEX = "4142000205"', source)
        # The challenge parser is a verbatim copy of http-auth.lua.
        begin = source.index("local MAX_HEADER_LINES")
        end = source.index("-- --- END http-auth.lua")
        copied = source[begin:end]
        reference = HTTP_AUTH.read_text(encoding="utf-8")
        self.assertNotIn("local function resolve", copied)
        limits = reference[reference.index("local SAFE_PARAM_LIMITS"):]
        self.assertIn(limits[:limits.index("\n}\n") + 3], copied)
        for function in ("parse_challenge_line", "parse_header_values", "sanitize_safe_param",
                         "sanitize_domain", "parse_quoted_string", "scan_token68"):
            marker = f"local function {function}("
            start = reference.index(marker)
            stop = reference.index("\nend\n", start) + 5
            self.assertIn(reference[start:stop], copied)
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
