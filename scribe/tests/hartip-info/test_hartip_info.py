#!/usr/bin/env python3
"""Verify the native HART-IP Command 0 observation on loopback TCP."""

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
from socketserver import BaseRequestHandler, TCPServer


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "hartip-info.lua"
INIT_HEX = "010000000001000d0100004e20"
CMD0_HEX = "010003000002000d0280000082"
CANARY = "fixture-private-hart"
CLI = None


def header(msg_id, seq, payload, *, version=1, msg_type=1, status=0, byte_count=None):
    total = 8 + len(payload)
    count = total if byte_count is None else byte_count
    return struct.pack(">BBBBHH", version, msg_type, msg_id, status, seq, count) + payload


def init_reply(**kwargs):
    return header(0, 1, bytes.fromhex("0100004e20"), **kwargs)


def cmd0_reply(*, expanded=45075, hart_rev=7, device_rev=1, software_rev=2,
               manufacturer=176, delimiter=0x06, addr=0x80, cmd=0,
               hart_count=None, resp_code=0, marker=0xFE, bad_checksum=False,
               **kwargs):
    payload = bytearray(29)
    payload[0] = delimiter
    payload[1] = addr
    payload[2] = cmd
    payload[3] = len(payload) - 5 if hart_count is None else hart_count
    payload[4] = resp_code
    payload[5] = 0
    payload[6] = marker
    struct.pack_into(">H", payload, 7, expanded)
    payload[9] = 5
    payload[10] = hart_rev
    payload[11] = device_rev
    payload[12] = software_rev
    payload[13] = 3
    payload[14] = 0
    payload[15:18] = bytes.fromhex("dd4ee3")
    payload[18] = 5
    payload[19] = 5
    struct.pack_into(">H", payload, 20, 12)
    payload[22] = 0
    struct.pack_into(">H", payload, 23, manufacturer)
    struct.pack_into(">H", payload, 25, manufacturer)
    payload[27] = 1
    lrc = 0
    for byte in payload[:-1]:
        lrc ^= byte
    payload[28] = lrc ^ (1 if bad_checksum else 0)
    header_args = {"msg_id": 3, "seq": 2}
    header_args.update(kwargs)
    return header(payload=bytes(payload), **header_args)


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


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


class HartIpInfoTest(unittest.TestCase):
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
                    capture_output=True, text=True, timeout=15)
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
        self.assertNotIn("dd4ee3", transcript)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], "completed", record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        data = record["output"]["data"]
        self.assertEqual(set(data), {"schema_version", "assessment", "reason"})
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["reason"]["status"], "unknown")
        return data

    def session(self, first, second):
        return [("read", 13), ("send", first), ("read", 13), ("send", second), ("close",)]

    def assert_inconclusive(self, data, code):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"]["code"], code)

    def test_command0_numeric_codes_only(self):
        data = self.run_fixture(self.session(init_reply(), cmd0_reply()))
        self.assertEqual(self.records,
                         [bytes.fromhex(INIT_HEX) + bytes.fromhex(CMD0_HEX)])
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], "high")
        self.assertEqual(assessment["observations"], {
            "hart_protocol_major_revision": 7,
            "expanded_device_type_code": 45075,
            "manufacturer_id_code": 176,
            "device_revision": 1,
            "software_revision": 2,
        })
        self.assertEqual(data["reason"]["code"], "observed")

    def test_header_validation(self):
        good_init, good_cmd0 = init_reply(), cmd0_reply()
        cases = (
            (header(0, 1, b"\1\0\0\x4e\x20", version=2), good_cmd0, "invalid_response"),
            (header(0, 1, b"\1\0\0\x4e\x20", msg_type=0), good_cmd0, "invalid_response"),
            (header(1, 1, b"\1\0\0\x4e\x20"), good_cmd0, "invalid_response"),
            (header(0, 1, b"\1\0\0\x4e\x20", status=1), good_cmd0, "invalid_response"),
            (header(0, 2, b"\1\0\0\x4e\x20"), good_cmd0, "invalid_response"),
            (header(0, 1, b"\1\0\0\x4e\x20", byte_count=99), good_cmd0, "response_incomplete"),
            (header(0, 1, b"\1\0\0\x4e\x20", byte_count=5), good_cmd0, "invalid_response"),
            (good_init, cmd0_reply(msg_id=0), "invalid_response"),
            (good_init, cmd0_reply(seq=1), "invalid_response"),
            (good_init, cmd0_reply(version=2), "invalid_response"),
            (good_init, cmd0_reply(status=8), "invalid_response"),
            (good_init, cmd0_reply(byte_count=999), "response_incomplete"),
            (good_init, cmd0_reply(byte_count=20), "invalid_response"),
            (good_init, cmd0_reply(delimiter=0x02), "invalid_response"),
            (good_init, cmd0_reply(cmd=20), "invalid_response"),
            (good_init, cmd0_reply(resp_code=64), "invalid_response"),
            (good_init, cmd0_reply(hart_count=0x7F), "invalid_response"),
            (good_init, cmd0_reply(marker=0x00), "invalid_response"),
            (good_init, cmd0_reply(bad_checksum=True), "invalid_response"),
            (good_init, good_cmd0[:20], "response_incomplete"),
            (good_init, b"\x01\x01", "response_incomplete"),
        )
        for first, second, code in cases:
            with self.subTest(first=first.hex(), second=second.hex(), code=code):
                self.assert_inconclusive(
                    self.run_fixture(self.session(first, second)), code)

    def test_zero_connection_rejections(self):
        for args in ({"command": 20}, {"x": 1}):
            with self.subTest(args=args):
                self.assert_inconclusive(
                    self.run_fixture(args=args, connections=0), "invalid_args")
        self.assert_inconclusive(self.run_fixture(tls=True, connections=0),
                                 "tls_forbidden")

    def test_transport_error_on_close(self):
        self.assert_inconclusive(
            self.run_fixture([("read", 13), ("close",)]), "transport_error")

    def test_source_and_metadata(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(source.count("sirius.call"), 1)
        self.assertIn('local INIT_HEX = "010000000001000d0100004e20"', source)
        self.assertIn('local CMD0_HEX = "010003000002000d0280000082"', source)
        self.assertNotIn("001182", source)
        self.assertNotIn("5402", source)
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
