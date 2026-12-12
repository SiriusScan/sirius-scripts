#!/usr/bin/env python3
"""Verify the DICOM association observation with loopback TCP fixtures."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "dicom-ping.lua"
ARGS = {"calling_aet": "ECHOSCU", "called_aet": "ANY-SCP"}
CANARY = b"PRIVATE-IMPL-UID"
CLI = None


def expected_request(calling=b"ECHOSCU", called=b"ANY-SCP"):
    app = struct.pack(">BBH", 0x10, 0, 21) + b"1.2.840.10008.3.1.1.1"
    pres = struct.pack(">BBHBBBB", 0x20, 0, 0x2e, 1, 0, 0, 0) \
        + struct.pack(">BBH", 0x30, 0, 17) + b"1.2.840.10008.1.1" \
        + struct.pack(">BBH", 0x40, 0, 17) + b"1.2.840.10008.1.2"
    user = struct.pack(">BBH", 0x50, 0, 0x3a) \
        + struct.pack(">BBHI", 0x51, 0, 4, 0x4000) \
        + struct.pack(">BBH", 0x52, 0, 27) + b"1.2.276.0.7230010.3.0.3.6.2" \
        + struct.pack(">BBH", 0x55, 0, 15) + b"OFFIS_DCMTK_362"
    body = struct.pack(">HH", 1, 0) + called.ljust(16, b" ") \
        + calling.ljust(16, b" ") + b"\x00" * 32 + app + pres + user
    return struct.pack(">BBI", 1, 0, len(body)) + body


def pdu(pdu_type, body=b"", *, declared=None, extra=b""):
    length = len(body) if declared is None else declared
    return struct.pack(">BBI", pdu_type, 0, length) + body + extra


def accept_pdu():
    return pdu(0x02, b"\x00" * 68 + CANARY)


def reject_pdu():
    return pdu(0x03, b"\x01\x01\x01\x00")


@contextmanager
def loopback(reply):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        requests = []

        def serve():
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    requests.append(conn.recv(65535))
                except OSError:
                    requests.append(b"")
                if reply is not None:
                    conn.sendall(reply)

        worker = Thread(target=serve, daemon=True)
        worker.start()
        try:
            yield server.getsockname()[1], requests
        finally:
            worker.join(timeout=2)


def invoke(*options, source=None):
    command = [CLI, "--dialect", "sirius", *options]
    if source is None:
        command += ["--script", str(SCRIPT)]
        return subprocess.run(command, capture_output=True, text=True, timeout=15)
    with tempfile.TemporaryFile() as stream:
        stream.write(source)
        stream.seek(0)
        return subprocess.run([*command, "--script", f"/dev/fd/{stream.fileno()}"],
                              pass_fds=(stream.fileno(),),
                              capture_output=True, text=True, timeout=15)


class DicomPingTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), output)
        self.assertNotIn(CANARY.decode(), output)
        self.assertNotIn("ECHOSCU", output)
        self.assertNotIn("ANY-SCP", output)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def fixture(self, reply, *, args=ARGS, options=(), expect_request=True):
        with loopback(reply) as (port, requests):
            proc = invoke("--host", "127.0.0.1", "--port", str(port),
                          "--protocol", "tcp", "--state", "open",
                          "--timeout", "5s",
                          "--args", json.dumps(args), *options)
        row = self.decode(proc)
        if expect_request:
            self.assertEqual(requests, [expected_request()])
            self.assertEqual(len(requests[0]), 211)
        else:
            self.assertEqual(requests, [])
        return row["output"]["data"]

    def assert_inconclusive(self, data, code):
        assessment = data["assessment"]
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"], {
            "status": "unknown", "code": code, "detail": assessment["summary"]})

    def test_accept(self):
        data = self.fixture(accept_pdu())
        self.assertEqual(data["assessment"]["observations"], {
            "dicom_association_accepted": True,
            "association_rejected": False, "pdu_type": 2})
        self.assertEqual(data["reason"]["code"], "observed")

    def test_reject_does_not_claim_aet_check(self):
        data = self.fixture(reject_pdu())
        self.assertEqual(data["assessment"]["observations"], {
            "dicom_association_accepted": False,
            "association_rejected": True, "pdu_type": 3})
        self.assertNotIn("Called AET", json.dumps(data))

    def test_invalid_replies(self):
        cases = {
            "other_pdu": (pdu(0x04, b"\x00" * 10), "unexpected_pdu"),
            "short_accept": (pdu(0x02, b"\x00" * 10), "invalid_response"),
            "bad_reject_len": (pdu(0x03, b"\x00" * 8), "invalid_response"),
            "excess": (accept_pdu() + b"X", "invalid_response"),
            "too_small_len": (pdu(0x02, b"\x00" * 68, declared=3), "invalid_response"),
            "too_large_len": (pdu(0x02, b"\x00" * 68, declared=128001),
                              "invalid_response"),
        }
        for label, (reply, code) in cases.items():
            with self.subTest(label=label):
                self.assert_inconclusive(self.fixture(reply), code)

    def test_short_reply_is_incomplete(self):
        reply = pdu(0x02, b"\x00" * 20, declared=100)
        self.assert_inconclusive(self.fixture(reply), "response_incomplete")
        self.assert_inconclusive(self.fixture(b"\x02\x00"), "response_incomplete")

    def test_invalid_args_make_no_wire_contact(self):
        bad = [
            {}, {"calling_aet": "ECHOSCU"},
            {"calling_aet": "", "called_aet": "ANY-SCP"},
            {"calling_aet": "A" * 17, "called_aet": "ANY-SCP"},
            {"calling_aet": "-LEAD", "called_aet": "ANY-SCP"},
            {"calling_aet": "HAS SPACE", "called_aet": "ANY-SCP"},
            {"calling_aet": "ECHOSCU", "called_aet": "ANY-SCP", "extra": 1},
            {"calling_aet": 1, "called_aet": "ANY-SCP"},
        ]
        for args in bad:
            with self.subTest(args=args):
                data = self.fixture(accept_pdu(), args=args, expect_request=False)
                self.assert_inconclusive(data, "invalid_args")

    def test_aet_boundaries_on_wire(self):
        args = {"calling_aet": "A", "called_aet": "B-1.x_y"}
        with loopback(reject_pdu()) as (port, requests):
            proc = invoke("--host", "127.0.0.1", "--port", str(port),
                          "--protocol", "tcp", "--state", "open",
                          "--timeout", "5s", "--args", json.dumps(args))
        self.decode(proc)
        self.assertEqual(requests, [expected_request(b"A", b"B-1.x_y")])

    def test_guards(self):
        data = self.fixture(accept_pdu(), options=("--tls",), expect_request=False)
        self.assert_inconclusive(data, "tls_forbidden")

    def test_cli_metadata(self):
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        listing = invoke("--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["tcp"]})
        self.assertEqual(row["warnings"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", required=True)
    options, rest = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *rest])
