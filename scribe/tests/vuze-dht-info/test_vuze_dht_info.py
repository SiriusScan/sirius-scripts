#!/usr/bin/env python3
"""Verify the Vuze DHT observation with loopback UDP fixtures."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
from threading import Event, Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "vuze-dht-info.lua"
CONN = bytes.fromhex("aabbccddeeff0011")
ERROR_IP = "203.0.113.66"
ERROR_PORT = 54321
CLI = None


def ping_request(trans=1, ip=b"\x00\x00\x00\x00", port=0):
    return (bytes.fromhex("ff00000000000000")
            + struct.pack(">II", 1024, trans)
            + struct.pack(">BBIB", 0x32, 0, 0, 0x32)
            + bytes([4]) + ip
            + struct.pack(">HIQ", port, 1, 0))


def response(action, trans, *, proto=50, vendor=0, network=0, extra=b""):
    return (struct.pack(">II", action, trans) + CONN
            + struct.pack(">BBII", proto, vendor, network, 999) + extra)


def error_response(ip=ERROR_IP, port=ERROR_PORT, *, err_type=1, addr_len=4):
    extra = struct.pack(">I", err_type) + bytes([addr_len])
    if addr_len == 4:
        extra += socket.inet_aton(ip) + struct.pack(">H", port)
    else:
        extra += b"\x00" * addr_len + struct.pack(">H", port)
    return response(1032, 1, extra=extra)


@contextmanager
def loopback(replies):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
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


def invoke(*options):
    return subprocess.run(
        [CLI, "--dialect", "sirius", *options, "--script", str(SCRIPT)],
        capture_output=True, text=True, timeout=15)


class VuzeDhtInfoTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, output)
        self.assertNotIn(CONN.hex(), output)
        self.assertNotIn(ERROR_IP, output)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def fixture(self, *replies, args=None, timeout="1s"):
        with loopback(replies) as (port, requests):
            proc = invoke("--host", "127.0.0.1", "--port", str(port),
                          "--protocol", "udp", "--state", "open",
                          "--timeout", timeout, "--args", json.dumps(args or {}))
        row = self.decode(proc)
        # The announced ERROR port must not leak into the returned data.
        self.assertNotIn(str(ERROR_PORT), json.dumps(row["output"]["data"]))
        return row["output"]["data"], requests

    def bare(self, host, *options, args=None):
        proc = invoke("--host", host, "--port", "17555", "--protocol", "udp",
                      "--state", "open", "--timeout", "1s",
                      "--args", json.dumps(args or {}), *options)
        return self.decode(proc)["output"]["data"]

    def assert_inconclusive(self, data, code):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"]["code"], code)

    def assert_observed(self, data, proto, vendor, network):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], "high")
        self.assertEqual(assessment["observations"], {
            "protocol_version": proto, "vendor_id": vendor, "network_id": network})
        self.assertEqual(data["reason"]["code"], "observed")

    def test_direct_ping(self):
        self.assertEqual(len(ping_request()), 42)
        data, requests = self.fixture(response(1025, 1, proto=50, vendor=0, network=0))
        self.assertEqual(requests, [ping_request(1)])
        self.assert_observed(data, 50, 0, 0)

    def test_wrong_address_retry(self):
        data, requests = self.fixture(
            error_response(),
            response(1025, 2, proto=51, vendor=1, network=1))
        self.assertEqual(requests, [
            ping_request(1),
            ping_request(2, socket.inet_aton(ERROR_IP), ERROR_PORT)])
        self.assert_observed(data, 51, 1, 1)

    def test_wrong_address_retry_failures(self):
        for second in (response(1025, 1), response(1029, 2), b"\x00" * 30, None):
            with self.subTest(second=second and second[:8]):
                data, requests = self.fixture(
                    error_response(), second, timeout="7s" if second is None else "1s")
                self.assertEqual(len(requests), 2)
                self.assert_inconclusive(data, "wrong_address")

    def test_error_variants_do_not_retry(self):
        for reply in (error_response(err_type=2),
                      error_response(addr_len=16),
                      response(1032, 2, extra=struct.pack(">I", 1))):
            with self.subTest(reply=reply[:12]):
                data, requests = self.fixture(reply)
                self.assertEqual(requests, [ping_request(1)])
                self.assert_inconclusive(data, "invalid_response")

    def test_invalid_first_replies(self):
        for reply in (response(1025, 2), response(1024, 1), response(1029, 1),
                      response(1025, 1)[:25], b"\xff" * 40):
            with self.subTest(reply=reply[:12]):
                data, requests = self.fixture(reply)
                self.assertEqual(requests, [ping_request(1)])
                self.assert_inconclusive(data, "invalid_response")

    def test_no_reply(self):
        data, requests = self.fixture(None, timeout="7s")
        self.assertEqual(requests, [ping_request(1)])
        self.assert_inconclusive(data, "transport_error")

    def test_guards(self):
        self.assert_inconclusive(self.bare("::1"), "ipv4_required")
        self.assert_inconclusive(self.bare("::ffff:127.0.0.1"), "ipv4_required")
        self.assert_inconclusive(self.bare("224.0.0.1"), "unicast_ip_required")
        self.assert_inconclusive(self.bare("0.0.0.0"), "unicast_ip_required")
        self.assert_inconclusive(self.bare("fixture.invalid"), "unicast_ip_required")
        self.assert_inconclusive(self.bare("127.0.0.1", "--tls"), "tls_forbidden")
        self.assert_inconclusive(self.bare("127.0.0.1", args={"x": 1}), "invalid_args")

    def test_cli_metadata(self):
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        listing = invoke("--list-modules")
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["udp"]})
        self.assertEqual(row["warnings"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", required=True)
    options, rest = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *rest])
