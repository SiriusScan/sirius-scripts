#!/usr/bin/env python3
"""Verify the WDB version observation with loopback UDP fixtures."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Event, Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "wdb-version.lua"
XID = 0x53524955
CANARY = b"FIXTURE-BSP-PRIVATE"
CLI = None

REQUEST = bytes.fromhex(
    "53524955" "00000000" "00000002" "55555555" "00000001" "00000001"
    "00000000" "00000000" "00000000" "00000000"
    "ffff" "5512" "0000003c" "00000001"
    "00000002" "00000000" "00000000"
)


def opaque(raw):
    pad = (4 - len(raw) % 4) % 4
    return struct.pack(">I", len(raw)) + raw + b"\x00" * pad


def rpc_reply(agent=b"2.0\x00", vxworks=b"VxWorks5.4.2\x00", *, xid=XID,
              msg_type=1, reply_stat=0, verifier=b"", accept_stat=0,
              wdberr=0, include_optional=True):
    verf = struct.pack(">II", 0, len(verifier)) + verifier \
        + b"\x00" * ((4 - len(verifier) % 4) % 4)
    reply = struct.pack(">III", xid, msg_type, reply_stat) + verf \
        + struct.pack(">I", accept_stat)
    reply += struct.pack(">III", 60, 1, wdberr)
    if agent is not None:
        reply += opaque(agent)
    if include_optional:
        reply += struct.pack(">III", 1500, 0, 1)
        if vxworks is not None:
            reply += opaque(vxworks)
        reply += CANARY + b"\x00" * 16
    return reply


@contextmanager
def loopback(host, replies):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.bind((host, 0))
        requests, errors = [], []
        done = Event()

        def serve():
            try:
                while not done.is_set():
                    ready, _, _ = select.select([udp], [], [], 0.01)
                    if not ready:
                        continue
                    packet, peer = udp.recvfrom(65535)
                    requests.append(packet)
                    index = len(requests) - 1
                    if index < len(replies) and replies[index] is not None:
                        udp.sendto(replies[index], peer)
                    if len(requests) >= len(replies):
                        return
            except OSError as error:
                errors.append(error)

        worker = Thread(target=serve)
        worker.start()
        try:
            yield udp.getsockname()[1], requests
        finally:
            done.set()
            worker.join()
            if errors:
                raise errors[0]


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


class WDBVersionTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), output)
        self.assertNotIn(CANARY.decode(), output)
        self.assertNotIn("VULNERABLE", output)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def fixture(self, reply, *, host="127.0.0.1", args=None, options=(),
                expect_request=True):
        with loopback(host, [reply]) as (port, requests):
            proc = invoke("--host", host, "--port", str(port),
                          "--protocol", "udp", "--state", "open",
                          "--timeout", "5s",
                          "--args", json.dumps(args or {}), *options)
        row = self.decode(proc)
        if expect_request:
            self.assertEqual(requests, [REQUEST])
            self.assertEqual(len(REQUEST), 64)
        else:
            self.assertEqual(requests, [])
        return row["output"]["data"]

    def bare(self, host, *options, args=None, port=17185):
        proc = invoke("--host", host, "--port", str(port), "--protocol", "udp",
                      "--state", "open", "--timeout", "1s",
                      "--args", json.dumps(args or {}), *options)
        return self.decode(proc)["output"]["data"]

    def assert_inconclusive(self, data, code):
        assessment = data["assessment"]
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"], {
            "status": "unknown", "code": code, "detail": assessment["summary"]})

    def test_valid_reply(self):
        data = self.fixture(rpc_reply())
        self.assertEqual(data["assessment"]["observations"], {
            "wdb_connect_accepted": True,
            "agent_version": "2.0",
            "vxworks_version": "VxWorks5.4.2",
        })
        self.assertEqual(data["reason"]["code"], "observed")

    def test_optional_fields_absent(self):
        data = self.fixture(rpc_reply(include_optional=False))
        self.assertEqual(data["assessment"]["observations"],
                         {"wdb_connect_accepted": True, "agent_version": "2.0"})
        data = self.fixture(rpc_reply(agent=b"", vxworks=b""))
        self.assertEqual(data["assessment"]["observations"],
                         {"wdb_connect_accepted": True})
        data = self.fixture(rpc_reply(vxworks=b"\x00\x00"))
        self.assertEqual(data["assessment"]["observations"],
                         {"wdb_connect_accepted": True, "agent_version": "2.0"})

    def test_ipv6_loopback(self):
        data = self.fixture(rpc_reply(), host="::1")
        self.assertEqual(data["assessment"]["observations"]["agent_version"], "2.0")

    def test_invalid_replies(self):
        cases = {
            "wrong_xid": (rpc_reply(xid=1), "invalid_response"),
            "not_reply": (rpc_reply(msg_type=0), "invalid_response"),
            "msg_denied": (rpc_reply(reply_stat=1), "invalid_response"),
            "not_accepted": (rpc_reply(accept_stat=1), "invalid_response"),
            "wdb_error": (rpc_reply(wdberr=0xC0000000), "invalid_response"),
            "nonprintable_agent": (rpc_reply(agent=b"2.0\xff\x00"), "invalid_response"),
            "long_agent": (rpc_reply(agent=b"A" * 97), "invalid_response"),
            "garbage": (b"\xff" * 40, "invalid_response"),
        }
        for label, (reply, code) in cases.items():
            with self.subTest(label=label):
                self.assert_inconclusive(self.fixture(reply), code)

    def test_truncated_replies(self):
        good = rpc_reply()
        for reply in (good[:20], good[:30], good[:65]):
            with self.subTest(length=len(reply)):
                self.assert_inconclusive(self.fixture(reply), "response_incomplete")

    def test_guards_without_network(self):
        for host in ("0.0.0.0", "224.0.0.1", "255.255.255.255", "::",
                     "ff02::1", "fixture.invalid"):
            with self.subTest(host=host):
                self.assert_inconclusive(self.bare(host), "unicast_ip_required")
        self.assert_inconclusive(
            self.bare("127.0.0.1", "--tls"), "tls_forbidden")
        self.assert_inconclusive(
            self.bare("127.0.0.1", args={"unexpected": 1}), "invalid_args")

    def test_cli_metadata(self):
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        listing = invoke("--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["udp"]})
        self.assertEqual(row["warnings"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", required=True)
    options, rest = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *rest])
