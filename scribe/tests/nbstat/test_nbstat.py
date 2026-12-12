#!/usr/bin/env python3
"""Verify the NBSTAT observation with loopback UDP fixtures."""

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
SCRIPT = HERE.parents[1] / "nbstat.lua"
QUERY = bytes.fromhex("1337000000010000000000002041414141414141414141414141414141414141414141414141414141414141410000210001")
CANARY_NAME = b"FIXTURESERVER"
CANARY_MAC = bytes.fromhex("deadbeef0011")
CLI = None


def nbstat_reply(names=(), *, trn=0x1337, flags=0x8000, ancount=1,
                 echoed=None, rtype=0x0021, rclass=1, rdlength=None,
                 stats=None, name_count=None):
    if stats is None:
        stats = CANARY_MAC + b"\x00" * 46
    count = len(names) if name_count is None else name_count
    rdata = bytes([count]) + b"".join(
        name.ljust(15, b" ")[:15] + bytes([suffix]) + struct.pack(">H", fl)
        for name, suffix, fl in names) + stats
    if rdlength is None:
        rdlength = len(rdata)
    name = b"\x20" + b"A" * 32 + b"\x00" if echoed is None else echoed
    return (struct.pack(">HHHHHH", trn, flags, 1, ancount, 0, 0) + name
            + struct.pack(">HHIH", rtype, rclass, 0, rdlength) + rdata)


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
    run = dict(capture_output=True, text=True, timeout=15)
    if source is None:
        return subprocess.run([*command, "--script", str(SCRIPT)], **run)
    with tempfile.TemporaryFile() as stream:
        stream.write(source)
        stream.seek(0)
        fd = stream.fileno()
        return subprocess.run([*command, "--script", f"/dev/fd/{fd}"],
                              pass_fds=(fd,), **run)


class NbstatTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, output)
        self.assertNotIn(CANARY_NAME.decode(), output)
        self.assertNotIn(CANARY_MAC.hex(), output)
        self.assertNotIn("de:ad:be:ef", output)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def fixture(self, *replies, host="127.0.0.1", options=(), args=None, timeout="1s"):
        with loopback(host, replies) as (port, requests):
            proc = invoke("--host", host, "--port", str(port), "--protocol", "udp",
                          "--state", "open", "--timeout", timeout,
                          "--args", json.dumps(args or {}), *options)
        row = self.decode(proc)
        return row["output"]["data"], requests

    def bare(self, host, *options, args=None, port=137):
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
            "status": "unknown", "code": code,
            "detail": assessment["summary"]})

    def assert_observed(self, data, count):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], "high")
        self.assertEqual(assessment["observations"], {"registered_name_count": count})
        self.assertEqual(data["reason"]["code"], "observed")

    def test_valid_reply_counts_names_only(self):
        names = [(CANARY_NAME, 0x20, 0x0400), (CANARY_NAME, 0x00, 0x0400),
                 (b"WORKGROUP", 0x00, 0x8400)]
        data, requests = self.fixture(nbstat_reply(names))
        self.assertEqual(requests, [QUERY])
        self.assertEqual(len(QUERY), 50)
        self.assert_observed(data, 3)

    def test_zero_names(self):
        data, _ = self.fixture(nbstat_reply(()))
        self.assert_observed(data, 0)

    def test_ipv6_loopback(self):
        data, requests = self.fixture(nbstat_reply([(b"X", 0x20, 0x0400)]), host="::1")
        self.assertEqual(requests, [QUERY])
        self.assert_observed(data, 1)

    def test_invalid_replies(self):
        good = nbstat_reply([(CANARY_NAME, 0x20, 0x0400)])
        cases = {
            "wrong_trn": (nbstat_reply(trn=0x1338), "invalid_response"),
            "not_response": (nbstat_reply(flags=0x0000), "invalid_response"),
            "truncated_flag": (nbstat_reply(flags=0x8200), "response_incomplete"),
            "error_code": (nbstat_reply(flags=0x8001), "invalid_response"),
            "no_answer": (nbstat_reply(ancount=0), "invalid_response"),
            "two_answers": (nbstat_reply(ancount=2), "invalid_response"),
            "wrong_name": (nbstat_reply(echoed=b"\x20" + b"B" * 32 + b"\x00"),
                           "invalid_response"),
            "wrong_type": (nbstat_reply(rtype=0x0020), "invalid_response"),
            "wrong_class": (nbstat_reply(rclass=2), "invalid_response"),
            "short_rdlength": (nbstat_reply([(CANARY_NAME, 0x20, 0x0400)], rdlength=5),
                               "invalid_response"),
            "garbage": (b"\xff" * 60, "invalid_response"),
            "short": (good[:40], "response_incomplete"),
            "cut_rdata": (good[:-10], "response_incomplete"),
        }
        for label, (reply, code) in cases.items():
            with self.subTest(label=label):
                data, requests = self.fixture(reply)
                self.assertEqual(requests, [QUERY])
                self.assert_inconclusive(data, code)

    def test_no_reply_is_transport_error(self):
        # udp.exchange waits up to five seconds; the deadline must exceed it.
        data, requests = self.fixture(None, timeout="7s")
        self.assertEqual(requests, [QUERY])
        self.assert_inconclusive(data, "transport_error")

    def test_guards_without_network(self):
        for host in ("0.0.0.0", "0.1.2.3", "224.0.0.1", "239.1.1.1",
                     "240.0.0.1", "255.255.255.255", "::", "ff02::1",
                     "::ffff:224.0.0.1", "::ffff:0.0.0.1", "fixture.invalid"):
            with self.subTest(host=host):
                self.assert_inconclusive(self.bare(host), "unicast_ip_required")
        self.assert_inconclusive(self.bare("127.0.0.1", "--tls"), "tls_forbidden")
        data = self.bare("127.0.0.1", args={"unexpected": 1})
        self.assert_inconclusive(data, "invalid_args")

    def test_tcp_is_skipped_by_planner(self):
        proc = invoke("--host", "127.0.0.1", "--port", "137", "--protocol", "tcp",
                      "--state", "open", "--timeout", "1s", "--args", "{}")
        self.decode(proc, status="skipped")

    def test_malformed_hex_from_capability(self):
        for payload in ('"zz"', '"abc"', 'nil'):
            with self.subTest(payload=payload):
                fake = ("local sirius = { call = function() return { data_hex = "
                        + payload + " } end }\n").encode()
                proc = invoke("--host", "127.0.0.1", "--protocol", "udp",
                              "--port", "33848", source=fake + SCRIPT.read_bytes())
                data = self.decode(proc)["output"]["data"]
                self.assert_inconclusive(data, "invalid_response")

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
