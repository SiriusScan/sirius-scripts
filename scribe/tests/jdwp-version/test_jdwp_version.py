#!/usr/bin/env python3
"""Verify the native JDWP Version observation against loopback TCP fixtures."""

import argparse
import json
from pathlib import Path
from select import select
import socket
from socketserver import BaseRequestHandler, TCPServer
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "jdwp-version.lua"
HANDSHAKE = b"JDWP-Handshake"
# length 11, id 1, flags 0, command set 1 (VirtualMachine), command 1 (Version)
VERSION_CMD = bytes.fromhex("0000000b00000001000101")
CANARY = "fixture-private-jdwp"
CLI = None


def jstr(value):
    return struct.pack(">I", len(value)) + value


def reply(body=b"", *, pkt_id=1, flags=0x80, error=0, length=None):
    size = 11 + len(body) if length is None else length
    return struct.pack(">IIBH", size, pkt_id, flags, error) + body


def version_body(description=b"Java Debug Wire Protocol (Reference Implementation) version 17.0",
                 major=17, minor=0, vm_version=b"17.0.2", vm_name=b"OpenJDK 64-Bit Server VM"):
    return (jstr(description) + struct.pack(">ii", major, minor)
            + jstr(vm_version) + jstr(vm_name))


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


class Handler(BaseRequestHandler):
    """Runs one scripted list of ("read", n) / ("send", bytes) / ("echo", n) / ("close",) ops."""

    def handle(self):
        server = self.server
        index = len(server.records)
        record = bytearray()
        server.records.append(record)
        if index >= len(server.scripts):
            return
        sock = self.request
        sock.settimeout(4)
        try:
            for op, *value in server.scripts[index]:
                if op == "read":
                    record.extend(read_exact(sock, value[0]))
                elif op == "echo":
                    data = read_exact(sock, value[0])
                    record.extend(data)
                    sock.sendall(data)
                elif op == "send":
                    sock.sendall(value[0])
                elif op == "close":
                    return
            while chunk := sock.recv(4096):
                record.extend(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except OSError as error:
            server.errors.append(error)


class JdwpVersionTest(unittest.TestCase):
    def run_fixture(self, *scripts, args=None, connections=None, **facts):
        with TCPServer(("127.0.0.1", 0), Handler) as server, \
                tempfile.TemporaryDirectory() as directory:
            host, port = server.server_address
            path = Path(directory) / "facts.json"
            path.write_text(json.dumps([{
                "host": host, "port": port, "protocol": "tcp", "state": "open", **facts,
            }]), encoding="utf-8")
            server.scripts, server.records, server.errors = scripts, [], []
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                proc = subprocess.run(
                    [CLI, "--dialect", "sirius", "--script", str(SCRIPT), "--facts", str(path),
                     "--args", json.dumps(args or {}), "--timeout", "3s"],
                    capture_output=True, text=True, timeout=15,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(server.errors, [])
            expected = len(scripts) if connections is None else connections
            self.assertEqual(len(server.records), expected)
            self.assertFalse(select([server.socket], [], [], 0)[0], "unexpected TCP connection")
            self.records = [bytes(r) for r in server.records]

        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, transcript)
        self.assertNotIn(CANARY, transcript)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], "completed", record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record["output"]
        self.assertFalse(output.get("findings"))
        data = output["data"]
        self.assertEqual(set(data), {"schema_version", "assessment", "reason"})
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["reason"]["status"], "unknown")
        return data

    def session(self, second):
        """Echo the handshake, then read the Version command and send `second`."""
        return [("echo", 14), ("read", 11), ("send", second)]

    def assert_wire(self):
        for record in self.records:
            self.assertEqual(record, HANDSHAKE + VERSION_CMD)

    def assert_inconclusive(self, data, code):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"]["code"], code)

    def assert_observed(self, data, observations):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], "high")
        self.assertEqual(assessment["observations"], observations)

    def test_version_reply(self):
        description = (b"Java Debug Wire Protocol (Reference Implementation) version 17.0\n"
                       b"JVM Debug Interface version 17.0\n" + CANARY.encode())
        data = self.run_fixture(self.session(reply(version_body(description=description))))
        self.assert_wire()
        self.assert_observed(data, {
            "jdwp_detected": True, "handshake_echoed": True, "version_reply": True,
            "jdwp_major": 17, "jdwp_minor": 0,
            "description_line": "Java Debug Wire Protocol (Reference Implementation) version 17.0",
            "vm_version": "17.0.2", "vm_name": "OpenJDK 64-Bit Server VM",
        })
        self.assertEqual(data["reason"]["code"], "observed")

    def test_optional_fields_and_sanitizing(self):
        body = version_body(description=b"\tA\x01" + "é".encode() * 300,
                            vm_version=b"17.0.2 " + CANARY.encode(),
                            vm_name=b"VM\x00name " + b"n" * 200)
        observations = self.run_fixture(self.session(reply(body)))["assessment"]["observations"]
        self.assertNotIn("vm_version", observations)
        self.assertEqual(observations["vm_name"], "VM name " + "n" * 120)
        self.assertEqual(observations["description_line"], "A " + "é" * 254)
        for vm_version in (b"", b"1" * 65, b"17/0"):
            with self.subTest(vm_version=vm_version):
                body = version_body(vm_version=vm_version, vm_name=b"")
                observations = self.run_fixture(self.session(reply(body)))["assessment"]["observations"]
                self.assertNotIn("vm_version", observations)
                self.assertNotIn("vm_name", observations)
        body = version_body(vm_version=b"1" * 64, major=0, minor=1000)
        observations = self.run_fixture(self.session(reply(body)))["assessment"]["observations"]
        self.assertEqual(observations["vm_version"], "1" * 64)
        self.assertEqual((observations["jdwp_major"], observations["jdwp_minor"]), (0, 1000))
        body = version_body(description=b"\nSecond line", vm_name=b"OpenJDK VM")
        observations = self.run_fixture(self.session(reply(body)))["assessment"]["observations"]
        self.assertNotIn("description_line", observations)
        self.assertEqual(observations["vm_name"], "OpenJDK VM")

    def test_error_reply(self):
        data = self.run_fixture(self.session(reply(error=100)))
        self.assert_wire()
        self.assert_observed(data, {
            "jdwp_detected": True, "handshake_echoed": True, "version_reply": False,
            "error_code": 100,
        })
        self.assert_inconclusive(self.run_fixture(self.session(reply(b"\0", error=100))),
                                 "invalid_response")

    def test_echo_and_non_jdwp_services(self):
        # A pure echo service returns the command packet with flags 0x00.
        self.assert_inconclusive(self.run_fixture([("echo", 14), ("echo", 11)]), "not_jdwp")
        self.assert_wire()
        self.assert_inconclusive(
            self.run_fixture([("read", 14), ("send", b"SSH-2.0-OpenSS"), ("read", 11),
                              ("send", b"\r\n")]), "not_jdwp")
        for second in (reply(version_body(), pkt_id=2), reply(version_body(), flags=0x00),
                       reply(version_body(), flags=0x81)):
            with self.subTest(second=second[:11]):
                self.assert_inconclusive(self.run_fixture(self.session(second)), "not_jdwp")

    def test_length_framing(self):
        full = reply(version_body())
        cases = (
            (b"", "response_incomplete"),
            (full[:10], "response_incomplete"),
            (reply(version_body(), length=len(full) + 1), "response_incomplete"),
            (reply(version_body(), length=len(full) - 1), "invalid_response"),
            (full + b"\0", "invalid_response"),
            (reply(length=10), "invalid_response"),
            (reply(b"x" * 16374, length=16385), "invalid_response"),
            (reply(b"x" * 16374, length=20000), "invalid_response"),
        )
        for second, code in cases:
            with self.subTest(size=len(second), code=code):
                # An empty Version reply is an EOF right after the command.
                script = self.session(second) if second else [("echo", 14), ("read", 11), ("close",)]
                self.assert_inconclusive(self.run_fixture(script), code)

    def test_field_bounds(self):
        good = version_body()
        cases = (
            jstr(b"short")[:-1],
            jstr(b"desc") + struct.pack(">i", 17),
            version_body()[:-1],
            version_body(vm_name=b"x")[:-1] + b"",
            jstr(b"desc") + struct.pack(">ii", 17, 0) + jstr(b"1") + struct.pack(">I", 99),
            good + b"\0",
            version_body(major=-1), version_body(minor=1001),
            version_body(description=b"\xff\xfe"), version_body(vm_name=b"\xc3"),
            version_body(vm_version=b"\x80"),
        )
        for body in cases:
            with self.subTest(body=body[:24]):
                self.assert_inconclusive(self.run_fixture(self.session(reply(body))),
                                         "invalid_response")

    def test_transport_errors(self):
        self.assert_inconclusive(self.run_fixture([("read", 14), ("close",)]), "transport_error")
        self.assert_inconclusive(self.run_fixture([("read", 14), ("send", HANDSHAKE[:10]),
                                                   ("close",)]), "transport_error")

    def test_zero_connection_rejections(self):
        for args in ({"command": "ClassesBySignature"}, {"x": 1}):
            with self.subTest(args=args):
                self.assert_inconclusive(self.run_fixture(args=args, connections=0),
                                         "invalid_args")
        self.assert_inconclusive(self.run_fixture(tls=True, connections=0), "tls_forbidden")

    def test_source_sends_only_version(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(source.count("sirius.call"), 1)
        self.assertIn('{ { HANDSHAKE_HEX, 14 }, { VERSION_HEX } }, { encoding = "hex" }', source)
        self.assertIn('local VERSION_HEX = "0000000b00000001000101"', source)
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
