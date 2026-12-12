#!/usr/bin/env python3
"""Verify the native MongoDB listDatabases count observation on loopback TCP."""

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
SCRIPT = HERE.parents[1] / "mongodb-databases.lua"
REQUEST_HEX = ("3f00000039300000ffffffffd40700000000000061646d696e2e24636d6400"
               "00000000ffffffff18000000106c697374446174616261736573000100000000")
CANARY = "fixture-private-db"
CLI = None


def doc(elements):
    body = b"".join(elements) + b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def el_double(name, value):
    return b"\x01" + name.encode() + b"\x00" + struct.pack("<d", value)


def el_string(name, value):
    raw = value.encode() + b"\x00"
    return b"\x02" + name.encode() + b"\x00" + struct.pack("<i", len(raw)) + raw


def el_doc(name, elements, kind=0x03):
    return bytes([kind]) + name.encode() + b"\x00" + doc(elements)


def el_int32(name, value):
    return b"\x10" + name.encode() + b"\x00" + struct.pack("<i", value)


def el_int64(name, value):
    return b"\x12" + name.encode() + b"\x00" + struct.pack("<q", value)


def database_array(names, *, keys=None):
    elements = []
    for index, name in enumerate(names):
        key = str(index) if keys is None else keys[index]
        elements.append(el_doc(key, [
            el_string("name", name),
            el_double("sizeOnDisk", 83886080.0),
            b"\x08empty\x00\x00",
        ]))
    return el_doc("databases", elements, kind=0x04)


def reply(document, *, msg_len=None, response_to=12345, opcode=1, flags=0,
          returned=1):
    body = struct.pack("<iqii", flags, 0, 0, returned) + document
    total = 16 + len(body) if msg_len is None else msg_len
    return struct.pack("<iiii", total, 999, response_to, opcode) + body


def good_doc(names=(CANARY + "-a", CANARY + "-b"), ok=None):
    return doc([database_array(list(names)), ok or el_double("ok", 1.0)])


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


class MongoDbDatabasesTest(unittest.TestCase):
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
        self.assertNotIn("sizeOnDisk", transcript)
        self.assertNotIn("83886080", transcript)
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], "completed", record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        data = record["output"]["data"]
        self.assertEqual(set(data), {"schema_version", "assessment", "reason"})
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["reason"]["status"], "unknown")
        return data

    def session(self, payload):
        return [("read", 63), ("send", payload), ("close",)]

    def assert_inconclusive(self, data, code="invalid_response"):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"]["code"], code)

    def assert_count(self, data, count):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], "high")
        self.assertEqual(assessment["observations"], {"mongodb_database_count": count})
        self.assertEqual(data["reason"]["code"], "observed")

    def test_counts_only(self):
        data = self.run_fixture(self.session(reply(good_doc())))
        self.assertEqual(self.records, [bytes.fromhex(REQUEST_HEX)])
        self.assert_count(data, 2)

    def test_ok_variants_and_empty(self):
        for ok_el, names, count in (
                (el_int32("ok", 1), (), 0),
                (el_int64("ok", 1), ("only",), 1)):
            with self.subTest(ok=ok_el.hex()):
                document = doc([database_array(list(names)), ok_el])
                self.assert_count(self.run_fixture(self.session(reply(document))), count)

    def test_all_bson_types_walked(self):
        extras = [
            b"\x05bin\x00" + struct.pack("<i", 3) + b"\x00abc",
            b"\x05old\x00" + struct.pack("<i", 7) + b"\x02" + struct.pack("<i", 3) + b"abc",
            b"\x06und\x00",
            b"\x07oid\x00" + bytes(12),
            b"\x08flag\x00\x01",
            b"\x09when\x00" + struct.pack("<q", 123),
            b"\x0anul\x00",
            b"\x0brgx\x00pattern\x00flags\x00",
            b"\x0cref\x00coll\x00" + bytes(12),
            el_string("str", "v").replace(b"\x02", b"\x0d", 1),
            el_string("sym", "v").replace(b"\x02", b"\x0e", 1),
            b"\x11ts\x00" + struct.pack("<II", 1, 2),
            b"\x13dec\x00" + bytes(16),
            el_int32("n", -5),
        ]
        scope_inner = doc([el_int32("x", 1)])
        code_str = struct.pack("<i", 3) + b"v\x00\x00"
        cws_body = code_str + scope_inner
        extras.append(b"\x0fcws\x00" + struct.pack("<i", 4 + len(cws_body)) + cws_body)
        extras.append(b"\xffmin\x00")
        extras.append(b"\x7fmax\x00")
        extras.append(b"\x05last\x00" + struct.pack("<i", 8) + b"\x02" + struct.pack("<i", 4) + b"abcd")
        document = doc([database_array(["a"]), el_double("ok", 1.0), *extras])
        self.assert_count(self.run_fixture(self.session(reply(document))), 1)

    def test_failure_replies(self):
        documents = (
            doc([database_array(["a"]), el_double("ok", 0.0)]),
            doc([database_array(["a"]), el_double("ok", 1.0), el_string("errmsg", "no auth")]),
            doc([el_double("ok", 1.0)]),
            doc([database_array(["a"], keys=["1"]), el_double("ok", 1.0)]),
            doc([el_doc("databases", [el_string("0", "x")], kind=0x04),
                 el_double("ok", 1.0)]),
            doc([database_array(["a"]), el_string("ok", "1")]),
        )
        for document in documents:
            with self.subTest(document=document.hex()):
                # errmsg text must not leak even on failure paths.
                proc_data = self.run_fixture(self.session(reply(document)))
                self.assert_inconclusive(proc_data)

    def test_header_and_framing(self):
        good = reply(good_doc())
        cases = (
            (reply(good_doc(), response_to=999), "invalid_response"),
            (reply(good_doc(), opcode=2004), "invalid_response"),
            (reply(good_doc(), flags=32), "invalid_response"),
            (reply(good_doc(), returned=2), "invalid_response"),
            (reply(good_doc(), msg_len=len(good) + 10), "response_incomplete"),
            (reply(good_doc(), msg_len=len(good) - 1), "invalid_response"),
            (good + b"\x00", "invalid_response"),
            (good[:40], "response_incomplete"),
            (good[:-1] + b"\x01", "invalid_response"),
        )
        for payload, code in cases:
            with self.subTest(payload=payload[:16].hex(), code=code):
                self.assert_inconclusive(self.run_fixture(self.session(payload)), code)
                self.assertEqual(self.records, [bytes.fromhex(REQUEST_HEX)])

    def test_malformed_bson(self):
        unknown = doc([b"\x64bad\x00\x00", database_array([]), el_double("ok", 1.0)])
        negative = doc([b"\x02s\x00" + struct.pack("<i", -1) + b"\x00",
                        database_array([]), el_double("ok", 1.0)])
        deep = el_string("leaf", "v")
        for _ in range(18):
            deep = el_doc("d", [deep])
        nested = doc([database_array(["a"]), el_double("ok", 1.0), deep])
        for document in (unknown, negative, nested):
            with self.subTest(document=document[:20].hex()):
                self.assert_inconclusive(self.run_fixture(self.session(reply(document))))

    def test_zero_connection_rejections(self):
        for args in ({"username": "a"}, {"password": "x"}, {"x": 1}):
            with self.subTest(args=args):
                self.assert_inconclusive(
                    self.run_fixture(args=args, connections=0), "invalid_args")
        self.assert_inconclusive(self.run_fixture(tls=True, connections=0),
                                 "tls_forbidden")
        self.assert_inconclusive(
            self.run_fixture([("read", 63), ("close",)]), "transport_error")

    def test_source_and_metadata(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(source.count("sirius.call"), 1)
        self.assertIn(REQUEST_HEX, source)
        self.assertNotIn("mongodb_database_names", source)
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
