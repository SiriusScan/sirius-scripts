#!/usr/bin/env python3
"""Verify the SMB1 security mode observation with loopback TCP fixtures."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "smb-security-mode.lua"
CANARY = b"FIXTUREDOMAIN-PRIVATE"
CLI = None

REQUEST = bytes.fromhex(
    "00000031"
    "ff534d42" "72" "00000000" "18" "4560" "0000"
    "0000000000000000" "0000" "0000" "4953" "0000" "0100"
    "00" "0e00"
    "02" "4e54204c4d20302e313200" "02" "00"
)


def smb_reply(sec_mode=0x0f, *, magic=b"\xffSMB", command=0x72, status=0,
              flags=0x98, word_count=17, dialect_index=0, nbss_len=None,
              extra=b"", byte_count=None, declared_data=None):
    hdr = magic + struct.pack("<B", command) + struct.pack("<I", status) \
        + struct.pack("<B", flags) + struct.pack("<H", 0x6045) \
        + struct.pack("<H", 0) + struct.pack("<Q", 0) \
        + struct.pack("<H", 0) + struct.pack("<H", 0) \
        + struct.pack("<H", 0x5349) + struct.pack("<H", 0) + struct.pack("<H", 1)
    params = struct.pack("<H B H H I I I I Q h B", dialect_index, sec_mode,
                         1, 1, 1024, 1024, 0, 0, 0, 0, 0)
    if word_count != 17:
        params = params[: word_count * 2]
    data = b"\x00" * 8 + CANARY + b"\x00" if declared_data is None else declared_data
    body = hdr + bytes([word_count]) + params \
        + struct.pack("<H", len(data) if byte_count is None else byte_count) + data
    length = len(body) if nbss_len is None else nbss_len
    return b"\x00" + length.to_bytes(3, "big") + body + extra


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
    import tempfile
    with tempfile.TemporaryFile() as stream:
        stream.write(source)
        stream.seek(0)
        return subprocess.run([*command, "--script", f"/dev/fd/{stream.fileno()}"],
                              pass_fds=(stream.fileno(),),
                              capture_output=True, text=True, timeout=15)


class SMBSecurityModeTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), output)
        self.assertNotIn(CANARY.decode(), output)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def fixture(self, reply, **kw):
        with loopback(reply) as (port, requests):
            proc = invoke("--host", "127.0.0.1", "--port", str(port),
                          "--protocol", "tcp", "--state", "open",
                          "--timeout", "5s", "--args", json.dumps(kw.get("args") or {}),
                          *(kw.get("options") or ()))
        row = self.decode(proc, kw.get("status", "completed"))
        if kw.get("expect_request", True):
            self.assertEqual(requests, [REQUEST])
            self.assertEqual(len(REQUEST), 53)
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

    def assert_observed(self, data, sec_mode, user, challenge, signing):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], "high")
        self.assertEqual(assessment["observations"], {
            "smb1_security_mode": sec_mode,
            "authentication_level_user": user,
            "challenge_response_supported": challenge,
            "message_signing": signing,
        })
        self.assertEqual(data["reason"]["code"], "observed")

    def test_valid_reply(self):
        self.assert_observed(self.fixture(smb_reply(0x0f)), 0x0f, True, True, 2)
        self.assert_observed(self.fixture(smb_reply(0x00)), 0x00, False, False, 0)
        self.assert_observed(self.fixture(smb_reply(0x05)), 0x05, True, False, 1)
        self.assert_observed(self.fixture(smb_reply(0x03)), 0x03, True, True, 0)

    def test_invalid_replies(self):
        cases = {
            "smb2": (smb_reply(magic=b"\xfeSMB"), "smb2_response"),
            "bad_magic": (smb_reply(magic=b"\x00SMB"), "invalid_response"),
            "echo_flags": (smb_reply(flags=0x18), "invalid_response"),
            "bad_command": (smb_reply(command=0x73), "invalid_response"),
            "bad_status": (smb_reply(status=1), "invalid_response"),
            "bad_word_count": (smb_reply(word_count=16), "invalid_response"),
            "bad_dialect": (smb_reply(dialect_index=1), "invalid_response"),
            "excess_nbss": (smb_reply(extra=b"X"), "invalid_response"),
            "overclaimed_byte_count": (smb_reply(byte_count=9999), "invalid_response"),
            "trailing_beyond_byte_count": (smb_reply(byte_count=0), "invalid_response"),
            "garbage": (b"\xff" * 60, "invalid_response"),
        }
        for label, (reply, code) in cases.items():
            with self.subTest(label=label):
                self.assert_inconclusive(self.fixture(reply), code)

    def test_short_reply_is_incomplete(self):
        good = smb_reply()
        # NBSS length claims more than arrived before close.
        reply = good[:4] + (len(good)).to_bytes(3, "big") + good[4:20]
        self.assert_inconclusive(self.fixture(reply), "response_incomplete")

    def test_guards(self):
        data = self.fixture(smb_reply(), args={"unexpected": 1}, expect_request=False)
        self.assert_inconclusive(data, "invalid_args")
        data = self.fixture(smb_reply(), options=("--tls",), expect_request=False)
        self.assert_inconclusive(data, "tls_forbidden")

    def test_malformed_hex_from_capability(self):
        for payload in ('"zz"', '"abc"', 'nil'):
            with self.subTest(payload=payload):
                fake = ("local sirius = { call = function() return { data_hex = "
                        + payload + " } end }\n").encode()
                proc = invoke("--host", "127.0.0.1", "--protocol", "tcp",
                              "--port", "445", source=fake + SCRIPT.read_bytes())
                data = self.decode(proc)["output"]["data"]
                code = "transport_error" if payload == "nil" else "invalid_response"
                self.assert_inconclusive(data, code)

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
