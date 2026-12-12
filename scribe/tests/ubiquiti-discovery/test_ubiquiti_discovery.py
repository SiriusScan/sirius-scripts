#!/usr/bin/env python3
"""Verify the native Ubiquiti discovery observation with loopback and in-memory fixtures."""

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
SCRIBE = HERE.parents[1]
SCRIPT = SCRIBE / "ubiquiti-discovery.lua"
CLI = str(SCRIBE.parent.parent / "scribe-cli")
V1 = bytes.fromhex("01000000")
V2 = bytes.fromhex("02080000")
FINAL_LINE = "return { api_version = 1, action = action }"

MAC = bytes.fromhex("802aa8aef163")
PRIVATE = {
    "hostname": b"ubnt-fixture-private-host",
    "essid": b"fixture-private-essid",
    "user": b"fixture-private-user",
}
SECRETS = ("802aa8", "80:2a:a8", "192.168.77.", "fixture-private", "113144", "8443")


def tlv(kind, value):
    return bytes([kind]) + struct.pack(">H", len(value)) + value


def packet(version, cmd, *tlvs, length=None):
    body = b"".join(tlvs)
    return bytes([version, cmd]) + struct.pack(">H", len(body) if length is None else length) + body


def edge_router(*extra):
    return packet(
        0x01, 0x00,
        tlv(0x02, MAC + socket.inet_aton("192.168.77.1")),
        tlv(0x01, MAC),
        tlv(0x0a, struct.pack(">I", 113144)),
        tlv(0x0b, PRIVATE["hostname"]),
        tlv(0x0c, b"ER-X"),
        tlv(0x03, b"EdgeRouter.ER-e50.v1.10.7.5127989.181001.1227"),
        tlv(0x0d, PRIVATE["essid"]),
        tlv(0x0f, struct.pack(">I", 8443)),
        tlv(0x06, PRIVATE["user"]),
        tlv(0x17, b"\x01"),
        tlv(0x18, b"\xff"),
        *extra,
    )


def cloud_key(cmd=0x06):
    return packet(
        0x02, cmd,
        tlv(0x01, MAC),
        tlv(0x02, MAC + socket.inet_aton("192.168.77.30")),
        tlv(0x03, b"UCK.mtk7623.v0.12.0.29a26c9.181001.1444"),
        tlv(0x15, b"UCK-v2"),
        tlv(0x16, b"5.9.29"),
        tlv(0x17, b"\x00"),
    )


@contextmanager
def loopback(host, respond):
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.bind((host, 0))
        requests = []
        done = Event()
        errors = []

        def serve():
            try:
                while True:
                    ready, _, _ = select.select([udp], [], [], 0.01)
                    if ready:
                        data, peer = udp.recvfrom(65535)
                        requests.append(data)
                        reply = respond(data, len(requests) - 1)
                        if reply is not None:
                            udp.sendto(reply, peer)
                    elif done.is_set():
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
    run_options = dict(capture_output=True, text=True, timeout=20)
    if source is None:
        return subprocess.run([*command, "--script", str(SCRIPT)], **run_options)
    with tempfile.TemporaryFile() as stream:
        stream.write(source)
        stream.seek(0)
        fd = stream.fileno()
        return subprocess.run([*command, "--script", f"/dev/fd/{fd}"],
                              pass_fds=(fd,), **run_options)


def fake_source(replies):
    """Replace sirius.call with a scripted fake. Each reply is a hex string, or
    None to raise a transport error. Records the probes it receives."""
    entries = ", ".join("false" if r is None else json.dumps(r) for r in replies)
    prefix = f"""local probes = {{}}
local scripted = {{ {entries} }}
local sirius = {{ call = function(capability, probe, limit, opts)
  assert(capability == "udp.exchange" and limit == 2048 and opts.encoding == "hex")
  probes[#probes + 1] = probe
  local reply = scripted[#probes]
  if not reply then error("timeout") end
  return {{ data_hex = reply }}
end }}
""".encode()
    wrapper = b"""return {
  api_version = 1,
  action = function(target, args)
    if args.host ~= nil then target.host = args.host end
    if args.ip ~= nil then target.ip = args.ip end
    if args.protocol ~= nil then target.protocol = args.protocol end
    if args.tls ~= nil then target.tls = args.tls end
    local output = action(target, args.module_args or {})
    return { verdict = "unknown", data = {
      probes = table.concat(probes, ","), code = output.data.reason.code,
      observations = output.data.assessment.observations } }
  end,
}"""
    source = SCRIPT.read_bytes()
    assert source.count(FINAL_LINE.encode()) == 1
    return prefix + source.replace(FINAL_LINE.encode(), wrapper)


class UbiquitiDiscoveryTest(unittest.TestCase):
    def decode(self, proc, status="completed"):
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, int(status == "error"), output)
        row, = map(json.loads, proc.stdout.splitlines())
        # The script digest is hex and could contain a short hex secret by chance.
        output = json.dumps({k: v for k, v in row.items() if k != "script_sha256"}) + proc.stderr
        for secret in SECRETS:
            self.assertNotIn(secret, output)
        self.assertEqual(row["status"], status, row)
        self.assertEqual(row["verdict"], "unknown", row)
        self.assertFalse(row.get("findings"))
        self.assertFalse(row.get("output", {}).get("findings"))
        return row

    def run_fixture(self, respond, *, host="127.0.0.1", args=None, timeout="2s"):
        with loopback(host, respond) as (port, requests):
            proc = invoke("--host", host, "--port", str(port), "--protocol", "udp",
                          "--state", "open", "--timeout", timeout,
                          "--args", json.dumps(args or {}))
        return self.decode(proc)["output"]["data"], requests

    def run_fake(self, replies, args=None):
        proc = invoke("--host", "127.0.0.1", "--protocol", "udp", "--port", "10001",
                      "--args", json.dumps(args or {}), source=fake_source(replies))
        return self.decode(proc)["output"]["data"]

    def assert_data(self, data, observations=None, reason=None):
        self.assertEqual(data["schema_version"], 1)
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], "observed" if observations else "inconclusive")
        self.assertEqual(assessment["confidence"], "high" if observations else "none")
        if observations is None:
            self.assertNotIn("observations", assessment)
        else:
            self.assertEqual(assessment["observations"], observations)
        self.assertEqual(data["reason"]["status"], "unknown")
        self.assertEqual(data["reason"]["code"], reason or "observed")

    def test_v1_reply_and_privacy(self):
        data, requests = self.run_fixture(lambda p, i: edge_router())
        self.assert_data(data, {
            "discovery_reply_observed": True, "protocol": "v1", "model": "ER-X",
            "firmware_version": "v1.10.7.5127989.181001.1227",
        })
        self.assertEqual(requests, [V1])

    def test_v1_echo_falls_back_to_v2(self):
        for cmd in (0x06, 0x09, 0x0b):
            with self.subTest(cmd=cmd):
                data, requests = self.run_fixture(
                    lambda p, i, cmd=cmd: p if i == 0 else cloud_key(cmd))
                self.assert_data(data, {
                    "discovery_reply_observed": True, "protocol": "v2", "model": "UCK-v2",
                    "firmware_version": "v0.12.0.29a26c9.181001.1444",
                })
                self.assertEqual(requests, [V1, V2])

    def test_v2_reply_to_v1_probe(self):
        data, requests = self.run_fixture(lambda p, i: cloud_key())
        self.assertEqual(data["assessment"]["observations"]["protocol"], "v2")
        self.assertEqual(requests, [V1])

    def test_v1_timeout_then_v2(self):
        # udp.exchange waits up to five seconds; the script deadline must exceed it.
        data, requests = self.run_fixture(lambda p, i: None if i == 0 else cloud_key(),
                                          timeout="8s")
        self.assertEqual(data["assessment"]["observations"]["protocol"], "v2")
        self.assertEqual(requests, [V1, V2])

    def test_v1_invalid_then_v2_timeout_reports_invalid(self):
        data, requests = self.run_fixture(lambda p, i: b"\x01\x00\x00\x01" if i == 0 else None,
                                          timeout="8s")
        self.assert_data(data, reason="invalid_response")
        self.assertEqual(requests, [V1, V2])

    def test_transport_outcomes_without_network(self):
        echo, good = V1.hex(), cloud_key().hex()
        cases = [
            ([None, None], "transport_error", "01000000,02080000"),
            (["", ""], "transport_error", "01000000,02080000"),
            (["", None], "transport_error", "01000000,02080000"),
            ([None, good], "observed", "01000000,02080000"),
            (["", good], "observed", "01000000,02080000"),
            ([echo, None], "invalid_response", "01000000,02080000"),
            ([echo, ""], "invalid_response", "01000000,02080000"),
            ([None, echo], "invalid_response", "01000000,02080000"),
            (["zz", None], "invalid_response", "01000000,02080000"),
            (["010", None], "invalid_response", "01000000,02080000"),
            ([echo, echo], "invalid_response", "01000000,02080000"),
            ([good.upper()], "observed", "01000000"),
        ]
        for replies, code, probes in cases:
            with self.subTest(replies=replies):
                data = self.run_fake(replies)
                self.assertEqual(data["code"], code)
                self.assertEqual(data["probes"], probes)

    def test_wire_empty_and_oversized(self):
        data, requests = self.run_fixture(lambda p, i: b"" if i == 0 else cloud_key())
        self.assertEqual(data["assessment"]["observations"]["protocol"], "v2")
        self.assertEqual(requests, [V1, V2])
        data, requests = self.run_fixture(
            lambda p, i: packet(1, 0, tlv(0x0c, b"x" * 2045)) if i == 0 else cloud_key())
        self.assertEqual(data["assessment"]["observations"]["protocol"], "v2")
        self.assertEqual(requests, [V1, V2])
        data, _ = self.run_fixture(lambda p, i: packet(1, 0, tlv(0x0c, b"x" * 2041)))
        self.assert_data(data, {"discovery_reply_observed": True, "protocol": "v1"})

    def test_grammar_rejections(self):
        good_tlv = tlv(0x0c, b"ER-X")
        cases = {
            "short": b"\x01\x00\x00",
            "echo_v1": V1, "echo_v2": V2,
            "version": packet(0x03, 0x00, good_tlv),
            "v1_cmd": packet(0x01, 0x01, good_tlv),
            "v2_cmd": packet(0x02, 0x08, good_tlv),
            "len_over": packet(0x01, 0x00, good_tlv, length=8),
            "len_under": packet(0x01, 0x00, good_tlv, length=6),
            "trailing": packet(0x01, 0x00, good_tlv) + b"\x00",
            "short_tlv_header": packet(0x01, 0x00, good_tlv, b"\x0c\x00"),
            "tlv_overrun": packet(0x01, 0x00, b"\x0c\x00\x09ER-X"),
            "unrecognized_only": packet(0x01, 0x00, tlv(0x0a, b"\x00\x00\x00\x01")),
            "mac_wrong_len": packet(0x01, 0x00, tlv(0x01, MAC[:5])),
            "macip_wrong_len": packet(0x01, 0x00, tlv(0x02, MAC + b"\x01\x02\x03")),
            "empty_model": packet(0x01, 0x00, tlv(0x0c, b"")),
        }
        for name, reply in cases.items():
            with self.subTest(case=name):
                data, requests = self.run_fixture(lambda p, i, reply=reply: reply)
                self.assert_data(data, reason="invalid_response")
                self.assertEqual(requests, [V1, V2])

    def test_minimal_recognized_tlvs(self):
        for kind, value in ((0x01, MAC), (0x02, MAC + b"\x0a\x00\x00\x01"),
                            (0x03, b"\x00\x01"), (0x0c, b"\x01"), (0x14, b"\x02"),
                            (0x15, b"\x03"), (0x16, b"\x04")):
            with self.subTest(kind=kind):
                data, requests = self.run_fixture(lambda p, i: packet(1, 0, tlv(kind, value)))
                self.assert_data(data, {"discovery_reply_observed": True, "protocol": "v1"})
                self.assertEqual(requests, [V1])

    def test_model_and_firmware_selection(self):
        cases = [
            ([tlv(0x14, b"M14"), tlv(0x15, b"M15"), tlv(0x0c, b"M0c")], {"model": "M15"}),
            ([tlv(0x14, b"M14"), tlv(0x0c, b"M0c")], {"model": "M14"}),
            ([tlv(0x15, b"bad\x01"), tlv(0x14, b"  M14  ")], {"model": "M14"}),
            ([tlv(0x15, b"x" * 97), tlv(0x0c, b"x" * 96)], {"model": "x" * 96}),
            ([tlv(0x15, "café".encode())], {}),
            ([tlv(0x15, b"   ")], {}),
            ([tlv(0x15, b"A"), tlv(0x15, b"B")], {"model": "A"}),
            ([tlv(0x03, b"Plain-Firmware 1")], {"firmware_version": "Plain-Firmware 1"}),
            ([tlv(0x03, b"Plain"), tlv(0x16, b"4.3.2")], {"firmware_version": "4.3.2"}),
            ([tlv(0x03, b"XC.qca.v8.7.1.4.1"), tlv(0x16, b"9.9.9")],
             {"firmware_version": "v8.7.1.4.1"}),
            ([tlv(0x03, b"v1.2.3-no-dot-prefix")], {"firmware_version": "v1.2.3-no-dot-prefix"}),
            ([tlv(0x03, b"bad\nfirmware"), tlv(0x16, b"5.0.0")], {"firmware_version": "5.0.0"}),
            ([tlv(0x03, b"bad\x00"), tlv(0x16, b"bad\x7f")], {}),
        ]
        for tlvs, extra in cases:
            with self.subTest(tlvs=tlvs):
                data, _ = self.run_fixture(lambda p, i, tlvs=tlvs: packet(1, 0, *tlvs))
                self.assert_data(data, {"discovery_reply_observed": True, "protocol": "v1",
                                        **extra})

    def test_ipv6_loopback(self):
        data, requests = self.run_fixture(lambda p, i: edge_router(), host="::1")
        self.assertEqual(data["assessment"]["observations"]["model"], "ER-X")
        self.assertEqual(requests, [V1])

    def test_rejected_args_send_nothing(self):
        for args in ({"x": 1}, {"probe": "v2"}):
            with self.subTest(args=args):
                data, requests = self.run_fixture(lambda p, i: edge_router(), args=args)
                self.assert_data(data, reason="invalid_args")
                self.assertEqual(requests, [])

    def test_guards_without_network(self):
        good = edge_router().hex()
        cases = [
            ({"host": "127.0.0.1"}, "observed"), ({"host": "::1"}, "observed"),
            ({"host": "10.0.0.255"}, "observed"), ({"host": "2001:db8::1"}, "observed"),
            ({"host": "::ffff:10.0.0.1"}, "observed"),
            ({"host": "fixture.invalid", "ip": "127.0.0.1"}, "observed"),
            ({"host": "0.0.0.0"}, "unicast_ip_required"),
            ({"host": "0.255.255.255"}, "unicast_ip_required"),
            ({"host": "224.0.0.1"}, "unicast_ip_required"),
            ({"host": "233.89.188.1"}, "unicast_ip_required"),
            ({"host": "240.0.0.1"}, "unicast_ip_required"),
            ({"host": "255.255.255.255"}, "unicast_ip_required"),
            ({"host": "::"}, "unicast_ip_required"),
            ({"host": "ff02::1"}, "unicast_ip_required"),
            ({"host": "::ffff:0.0.0.0"}, "unicast_ip_required"),
            ({"host": "::ffff:233.89.188.1"}, "unicast_ip_required"),
            ({"host": "::FFFF:FFFF:FFFF"}, "unicast_ip_required"),
            ({"host": "::ffff:240.0.0.1"}, "unicast_ip_required"),
            ({"host": "fixture.invalid"}, "unicast_ip_required"),
            ({"host": "127.0.0.1", "ip": "255.255.255.255"}, "unicast_ip_required"),
            ({"host": "1.2.3"}, "unicast_ip_required"),
            ({"host": "1.2.3.256"}, "unicast_ip_required"),
            ({"protocol": "tcp"}, "endpoint_mismatch"),
            ({"tls": True}, "tls_forbidden"),
            ({"module_args": {"x": 1}}, "invalid_args"),
        ]
        for args, code in cases:
            with self.subTest(args=args):
                data = self.run_fake([good], args=args)
                self.assertEqual(data["code"], code)
                self.assertEqual(data["probes"], "01000000" if code == "observed" else "")

    def test_cli_metadata(self):
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        listing = invoke("--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["udp"]})
        self.assertEqual(row["warnings"], [])
        self.assertTrue(SCRIPT.read_text().startswith(
            "-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT\n"
            '-- scribe: {"match":{"protocols":["udp"]}}\n'))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, unittest_args = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *unittest_args])
