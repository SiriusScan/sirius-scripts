#!/usr/bin/env python3
"""Verify the NBNS interfaces observation with loopback UDP fixtures."""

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
SCRIPT = HERE.parents[1] / "nbns-interfaces.lua"
NBSTAT_QUERY = bytes.fromhex("1337000000010000000000002041414141414141414141414141414141414141414141414141414141414141410000210001")
GROUP_NAME = b"GROUPFIXTURE"
SERVER_NAME = b"UNIQUESERVER"
PRIVATE_IPS = ("10.99.0.1", "10.99.0.2", "10.99.0.3")
CLI = None


def encode_name(name15):
    raw = name15.ljust(15, b" ")[:15] + b"\x20"
    return b"".join(bytes([0x41 + (b >> 4), 0x41 + (b & 15)]) for b in raw)


def nb_query(name15):
    return (struct.pack(">HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
            + b"\x20" + encode_name(name15) + b"\x00"
            + struct.pack(">HH", 0x0020, 1))


def nbstat_reply(names):
    stats = bytes.fromhex("deadbeef0011") + b"\x00" * 46
    rdata = bytes([len(names)]) + b"".join(
        name.ljust(15, b" ")[:15] + bytes([suffix]) + struct.pack(">H", fl)
        for name, suffix, fl in names) + stats
    return (struct.pack(">HHHHHH", 0x1337, 0x8000, 1, 1, 0, 0)
            + b"\x20" + b"A" * 32 + b"\x00"
            + struct.pack(">HHIH", 0x0021, 1, 0, len(rdata)) + rdata)


def nb_reply(answers, *, qd=1, trn=0x1337, flags=0x8500, ancount=None,
             name15=SERVER_NAME, qname=None):
    """answers: list of (rtype, rdata). Names use a pointer to the question."""
    encoded = encode_name(name15)
    header = struct.pack(">HHHHHH", trn, flags, qd,
                         len(answers) if ancount is None else ancount, 0, 0)
    question = b""
    if qd == 1:
        question = (b"\x20" + (encoded if qname is None else qname) + b"\x00"
                    + struct.pack(">HH", 0x0020, 1))
    body = b""
    for rtype, rdata in answers:
        owner = b"\xc0\x0c" if qd == 1 else b"\x20" + encoded + b"\x00"
        body += owner + struct.pack(">HHIH", rtype, 1, 0, len(rdata)) + rdata
    return header + question + body


def addr_rdata(*ips):
    return b"".join(struct.pack(">H", 0) + socket.inet_aton(ip) for ip in ips)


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


class NbnsInterfacesTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, output)
        for secret in (GROUP_NAME.decode(), SERVER_NAME.decode(), *PRIVATE_IPS):
            self.assertNotIn(secret, output)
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
        return self.decode(proc)["output"]["data"], requests

    def bare(self, host, *options, args=None):
        proc = invoke("--host", host, "--port", "137", "--protocol", "udp",
                      "--state", "open", "--timeout", "1s",
                      "--args", json.dumps(args or {}), *options)
        return self.decode(proc)["output"]["data"]

    def assert_inconclusive(self, data, code):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"]["code"], code)

    def valid_first(self):
        # A group (0x8000) suffix-0x20 entry precedes the unique server name;
        # selection must skip it, as in netbios.lua get_server_name callers.
        return nbstat_reply([
            (GROUP_NAME, 0x20, 0x8400), (SERVER_NAME, 0x20, 0x0400),
            (SERVER_NAME, 0x00, 0x0400)])

    def test_valid_flow_counts_addresses_only(self):
        second = nb_reply([
            (0x0020, addr_rdata(PRIVATE_IPS[0], PRIVATE_IPS[1])),
            (0x0001, socket.inet_aton(PRIVATE_IPS[2])),
            (0x0020, addr_rdata(PRIVATE_IPS[2])),
        ])
        data, requests = self.fixture(self.valid_first(), second)
        self.assertEqual(requests, [NBSTAT_QUERY, nb_query(SERVER_NAME)])
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], "high")
        self.assertEqual(assessment["observations"], {"advertised_address_count": 3})
        self.assertEqual(data["reason"]["code"], "observed")

    def test_questionless_reply(self):
        second = nb_reply([(0x0020, addr_rdata(PRIVATE_IPS[0]))], qd=0)
        data, requests = self.fixture(self.valid_first(), second)
        self.assertEqual(len(requests), 2)
        self.assertEqual(data["assessment"]["observations"],
                         {"advertised_address_count": 1})

    def test_no_server_name(self):
        first = nbstat_reply([(SERVER_NAME, 0x00, 0x0400),
                              (GROUP_NAME, 0x20, 0x8400)])
        data, requests = self.fixture(first)
        self.assertEqual(requests, [NBSTAT_QUERY])
        self.assert_inconclusive(data, "no_server_name")

    def test_second_reply_invalid_variants(self):
        good = nb_reply([(0x0020, addr_rdata(PRIVATE_IPS[0]))])
        cycle = (struct.pack(">HHHHHH", 0x1337, 0x8500, 0, 1, 0, 0)
                 + b"\xc0\x0c" + struct.pack(">HHIH", 0x0020, 1, 0, 6)
                 + addr_rdata(PRIVATE_IPS[0]))
        cases = {
            "wrong_id": (nb_reply([(0x0020, addr_rdata(PRIVATE_IPS[0]))], trn=9),
                         "invalid_response"),
            "not_response": (nb_reply([(0x0020, addr_rdata(PRIVATE_IPS[0]))], flags=0x0500),
                             "invalid_response"),
            "truncated_flag": (nb_reply([(0x0020, addr_rdata(PRIVATE_IPS[0]))], flags=0x8700),
                               "response_incomplete"),
            "error_code": (nb_reply([(0x0020, addr_rdata(PRIVATE_IPS[0]))], flags=0x8503),
                           "invalid_response"),
            "no_answers": (nb_reply([], ancount=0), "invalid_response"),
            "question_mismatch": (nb_reply([(0x0020, addr_rdata(PRIVATE_IPS[0]))],
                                           qname=b"B" * 32), "invalid_response"),
            "cycle_pointer": (cycle, "invalid_response"),
            "rdlength_5": (nb_reply([(0x0020, b"\x00" * 5)]), "invalid_response"),
            "rdlength_7": (nb_reply([(0x0020, b"\x00" * 7)]), "invalid_response"),
            "no_nb_answer": (nb_reply([(0x0001, socket.inet_aton(PRIVATE_IPS[0]))]),
                             "invalid_response"),
            "cut": (good[:-3], "response_incomplete"),
        }
        for label, (reply, code) in cases.items():
            with self.subTest(label=label):
                data, requests = self.fixture(self.valid_first(), reply)
                self.assertEqual(len(requests), 2)
                self.assert_inconclusive(data, code)

    def test_first_reply_failure_stops(self):
        data, requests = self.fixture(b"\xff" * 60)
        self.assertEqual(requests, [NBSTAT_QUERY])
        self.assert_inconclusive(data, "invalid_response")
        data, requests = self.fixture(None, timeout="7s")
        self.assertEqual(requests, [NBSTAT_QUERY])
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
