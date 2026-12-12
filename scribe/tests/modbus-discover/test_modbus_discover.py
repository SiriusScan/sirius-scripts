#!/usr/bin/env python3
"""Verify the native Modbus device-identification observation on loopback TCP."""

import argparse
import json
from pathlib import Path
from select import select
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "modbus-discover.lua"
CANARY = "fixture-private-modbus"
CLI = None


def request_bytes(unit_id):
    return bytes.fromhex("000000000005") + bytes([unit_id]) + bytes.fromhex("2b0e0100")


def device_reply(unit_id=1, objects=((0, b"ACME"), (1, b"PM710"), (2, b"v3.1")),
                 *, more=0x00, mei=0x0E, read_code=0x01, num_objects=None,
                 tx=0, proto=0, mbap_len=None, func=0x2B):
    body = b"".join(bytes([oid, len(value)]) + value for oid, value in objects)
    count = len(objects) if num_objects is None else num_objects
    pdu = bytes([unit_id, func, mei, read_code, 0x01, more, 0, count]) + body
    length = len(pdu) if mbap_len is None else mbap_len
    return struct.pack(">HHH", tx, proto, length) + pdu


def exception_reply(unit_id=1, code=11):
    return struct.pack(">HHH", 0, 0, 3) + bytes([unit_id, 0xAB, code])


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


from socketserver import BaseRequestHandler, TCPServer


class Handler(BaseRequestHandler):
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


class ModbusDiscoverTest(unittest.TestCase):
    def run_fixture(self, *scripts, args=None, connections=None, **facts):
        if args is None:
            args = {"unit_id": 1}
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
                     "--args", json.dumps(args), "--timeout", "3s"],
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

    def session(self, reply):
        return [("read", 11), ("send", reply), ("close",)]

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
        self.assertEqual(data["reason"]["code"], "observed")

    def test_device_identification(self):
        objects = ((0, b"ACME Controls"), (1, b"PM710"), (2, b"v3.1"),
                   (3, CANARY.encode()), (7, b"extended"))
        data = self.run_fixture(self.session(device_reply(objects=objects)))
        self.assertEqual(self.records, [request_bytes(1)])
        self.assert_observed(data, {
            "modbus_device_id_objects": 3, "unit_id": 1, "more_follows": False,
            "vendor_name": "ACME Controls", "product_code": "PM710",
            "firmware_revision": "v3.1",
        })

    def test_more_follows_and_nonsequential_objects(self):
        objects = ((2, b"v9"), (0, b"Vendor"))
        data = self.run_fixture(
            self.session(device_reply(unit_id=246, objects=objects, more=0xFF)),
            args={"unit_id": 246})
        self.assertEqual(self.records, [request_bytes(246)])
        self.assert_observed(data, {
            "modbus_device_id_objects": 2, "unit_id": 246, "more_follows": True,
            "vendor_name": "Vendor", "firmware_revision": "v9",
        })

    def test_integral_float_and_exception(self):
        data = self.run_fixture(self.session(exception_reply(code=11)),
                                args={"unit_id": 1.0})
        self.assert_observed(data, {
            "modbus_device_id_objects": 0, "unit_id": 1, "exception_code": 11,
        })

    def test_zero_objects(self):
        data = self.run_fixture(self.session(device_reply(objects=())))
        self.assert_observed(data, {
            "modbus_device_id_objects": 0, "unit_id": 1, "more_follows": False,
        })

    def test_invalid_args_send_nothing(self):
        bad = ({}, {"unit_id": 0}, {"unit_id": 247}, {"unit_id": 1.5},
               {"unit_id": "1"}, {"unit_id": True}, {"unit_id": 1, "aggressive": True},
               {"unit_id": 1, "endpoint_ip": "127.0.0.1"})
        for args in bad:
            with self.subTest(args=args):
                self.assert_inconclusive(
                    self.run_fixture(args=args, connections=0), "invalid_args")
        self.assert_inconclusive(self.run_fixture(args={"unit_id": 1}, tls=True,
                                                  connections=0), "tls_forbidden")

    def test_malformed_replies(self):
        good = device_reply()
        cases = (
            (good[:8], "response_incomplete"),
            (device_reply(tx=1), "invalid_response"),
            (device_reply(proto=1), "invalid_response"),
            (device_reply(mbap_len=len(good) - 5), "response_incomplete"),
            (device_reply(mbap_len=len(good) - 7), "invalid_response"),
            (device_reply(unit_id=2), "invalid_response"),
            (device_reply(mei=0x0D), "invalid_response"),
            (device_reply(read_code=0x02), "invalid_response"),
            (device_reply(more=0x01), "invalid_response"),
            (device_reply(func=0x2C), "invalid_response"),
            (device_reply(num_objects=2), "invalid_response"),
            (device_reply(objects=((0, b"A"), (0, b"B"), (1, b"P"))), "invalid_response"),
            (good + b"\0", "invalid_response"),
            (exception_reply() + b"\0", "invalid_response"),
            (device_reply(objects=((0, b"ab"),))[:15] + b"\x63" + b"ab",
             "invalid_response"),
        )
        for reply, code in cases:
            with self.subTest(reply=reply.hex(), code=code):
                self.assert_inconclusive(self.run_fixture(self.session(reply)), code)
                self.assertEqual(self.records, [request_bytes(1)])

    def test_transport_error_on_close(self):
        self.assert_inconclusive(
            self.run_fixture([("read", 11), ("close",)]), "transport_error")

    def test_source_and_metadata(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(source.count("sirius.call"), 1)
        self.assertIn('"000000000005%02x2b0e0100"', source)
        self.assertNotIn("for sid", source)
        proc = subprocess.run(
            [CLI, "--list-modules", "--dialect", "sirius", "--script", str(SCRIPT)],
            check=True, capture_output=True, text=True, timeout=10)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        self.assertEqual(record["warnings"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", required=True)
    options, unittest_args = parser.parse_known_args()
    CLI = options.scribe_cli
    unittest.main(argv=[sys.argv[0], *unittest_args])
