#!/usr/bin/env python3
"""Verify the OT and clinical exposure policy against loopback TCP fixtures."""

import argparse
import json
from pathlib import Path
from select import select
from socket import SHUT_WR
from socketserver import BaseRequestHandler, TCPServer
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "ot-clinical-exposure-policy.lua"
CLI = None
HOST = "127.0.0.1"
CALLING_AET, CALLED_AET = "ECHOSCU", "ANY-SCP"
HART_INIT = bytes.fromhex("010000000001000d0100004e20")
HART_CMD0 = bytes.fromhex("010003000002000d0280000082")
MODBUS_OBJECTS = (
    (0, b"PRIVATE-VENDOR"), (1, b"PRIVATE-PRODUCT"),
    (2, b"PRIVATE-FIRMWARE"), (3, b"PRIVATE-EXTENDED"),
)
HART_CANARY = b"PRIVATE-HART-TAG"
DICOM_CANARY = b"PRIVATE-IMPL-UID"
FIXTURE_PRODUCT = "loopback-exposure-fixture"
PRIVATE_TOKENS = (
    *(value.decode() for _, value in MODBUS_OBJECTS),
    HART_CANARY.decode(), HART_CANARY.hex(), "dd4ee3", "expanded_device_type_code",
    "manufacturer_id_code", "device_revision", "software_revision",
    CALLING_AET, CALLED_AET, DICOM_CANARY.decode(),
)


def modbus_request(unit_id):
    return bytes.fromhex("000000000005") + bytes([int(unit_id)]) + bytes.fromhex("2b0e0100")


def mbap(payload, *, tx=0, proto=0, mbap_len=None):
    size = len(payload) if mbap_len is None else mbap_len
    return struct.pack(">HHH", tx, proto, size) + payload


def modbus_reply(unit_id=1, objects=MODBUS_OBJECTS, *, func=0x2B, mei=0x0E,
                 read_code=1, more=0, num_objects=None, **header):
    count = len(objects) if num_objects is None else num_objects
    payload = bytes([unit_id, func, mei, read_code, 1, more, 0, count])
    payload += b"".join(bytes([obj_id, len(value)]) + value for obj_id, value in objects)
    return mbap(payload, **header)


def modbus_exception(code, extra=b""):
    return mbap(bytes([1, 0xAB, code]) + extra)


def hart_header(msg_id, seq, payload=b"", *, version=1, msg_type=1, status=0, byte_count=None):
    size = 8 + len(payload) if byte_count is None else byte_count
    return struct.pack(">BBBBHH", version, msg_type, msg_id, status, seq, size) + payload


def init_reply(msg_id=0, seq=1, **header):
    return hart_header(msg_id, seq, bytes.fromhex("0100004e20"), **header)


def cmd0_reply(*, delimiter=0x06, cmd=0, hart_count=None, resp_code=0,
               marker=0xFE, bad_checksum=False, msg_id=3, seq=2, **header):
    # Status bytes, marker, expanded device type, preambles, revisions, flags,
    # three-byte device ID, counters, and manufacturer/distributor codes.
    device_fields = bytes.fromhex("b013050745580300dd4ee30505000c00b1c2b1c201")
    body = bytes([resp_code, 0, marker]) + device_fields + HART_CANARY
    count = len(body) if hart_count is None else hart_count
    frame = bytes([delimiter, 0x80, cmd, count]) + body
    lrc = 0
    for byte in frame:
        lrc ^= byte
    return hart_header(msg_id, seq, frame + bytes([lrc ^ int(bad_checksum)]), **header)


def dicom_pdu(pdu_type, body, *, declared=None):
    size = len(body) if declared is None else declared
    return struct.pack(">BBI", pdu_type, 0, size) + body


def dicom_request(calling, called):
    # Exact negotiation items expected after the fixed request fields.
    app = bytes.fromhex("10000015") + b"1.2.840.10008.3.1.1.1"
    pres = (bytes.fromhex("2000002e0100000030000011") + b"1.2.840.10008.1.1"
            + bytes.fromhex("40000011") + b"1.2.840.10008.1.2")
    user = (bytes.fromhex("5000003a51000004000040005200001b") + b"1.2.276.0.7230010.3.0.3.6.2"
            + bytes.fromhex("5500000f") + b"OFFIS_DCMTK_362")
    fixed = b"\x00\x01\x00\x00" + called.encode().ljust(16) + calling.encode().ljust(16) + bytes(32)
    return dicom_pdu(1, fixed + app + pres + user)


class ExchangeHandler(BaseRequestHandler):
    def handle(self):
        server, conn = self.server, self.request
        wire = bytearray()
        server.connections.append(wire)
        if len(server.connections) != 1 or not server.steps:
            return
        conn.settimeout(4)
        try:
            for expected_request, reply in server.steps:
                end = len(wire) + len(expected_request)
                while len(wire) < end:
                    chunk = conn.recv(end - len(wire))
                    if not chunk:
                        return
                    wire.extend(chunk)
                if reply is not None:
                    conn.sendall(reply)
            # End the response without throwing away any extra requests from the client.
            conn.shutdown(SHUT_WR)
            while chunk := conn.recv(4096):
                wire.extend(chunk)
        except OSError as error:
            server.errors.append(error)


def invoke(*options, pass_fds=(), script=SCRIPT):
    return subprocess.run(
        [CLI, "--dialect", "sirius", "--script", str(script), *options],
        pass_fds=pass_fds, capture_output=True, text=True, timeout=15,
    )


def fd_path(stream, data):
    stream.write(data)
    stream.flush()
    stream.seek(0)
    return f"/dev/fd/{stream.fileno()}"


class ExposurePolicyTest(unittest.TestCase):
    def fixture(self, check, steps=(), *, args=None, facts=None, omit=(),
                allow_udp=False, identify_product=False, status="completed", private_tokens=(),
                after_eof=b""):
        with TCPServer((HOST, 0), ExchangeHandler) as server, tempfile.TemporaryFile() as fact_file:
            host, port = server.server_address
            target = {"host": host, "ip": host, "port": port, "protocol": "tcp", "state": "open",
                      "tls": False, **(facts or {})}
            policy = {"endpoint_ip": host, "endpoint_port": port, "check": check,
                      "policy_id": "site.Policy-1", "vantage_class": "loopback",
                      "disallow_exposure": True}
            if check == "modbus":
                policy["unit_id"] = 1
            elif check == "dicom":
                policy.update(calling_aet=CALLING_AET, called_aet=CALLED_AET)
            policy.update(args or {})
            for key in omit:
                del policy[key]

            # The planner excludes UDP before Lua runs. It also suppresses clean
            # verdicts without a declared product match. For those unit cases,
            # change only the hints in a temporary copy, preserving the Lua body.
            match = {"protocols": ["tcp", "udp"] if allow_udp else ["tcp"]}
            if identify_product:
                match["products"] = [FIXTURE_PRODUCT]
                target["product"] = FIXTURE_PRODUCT

            server.steps, server.connections, server.errors = steps, [], []
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                path = fd_path(fact_file, json.dumps([target]).encode())
                options = ("--facts", path, "--args", json.dumps(policy), "--timeout", "3s")
                if allow_udp or identify_product:
                    hint = b"-- scribe: " + json.dumps({"match": match}).encode()
                    lines = SCRIPT.read_bytes().split(b"\n", 2)
                    self.assertEqual(lines[1], b'-- scribe: {"match":{"protocols":["tcp"]}}')
                    source = b"\n".join((lines[0], hint, lines[2]))
                    with tempfile.TemporaryFile() as script_file:
                        script = fd_path(script_file, source)
                        proc = invoke(*options, script=script,
                                      pass_fds=(fact_file.fileno(), script_file.fileno()))
                else:
                    proc = invoke(*options, pass_fds=(fact_file.fileno(),))
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(server.errors, [])
            self.assertFalse(select([server.socket], [], [], 0)[0], "unexpected queued TCP connection")
            expected = [b"".join(request for request, _ in steps) + after_eof] if steps else []
            self.assertEqual(server.connections, expected)

        transcript = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, transcript)
        for token in (*PRIVATE_TOKENS, *private_tokens):
            self.assertNotIn(token, transcript)
        row, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(row["status"], status, row)
        return row

    def assert_result(self, row, verdict, **data):
        self.assertEqual(row["verdict"], verdict, row)
        self.assertEqual(row["output"]["data"], data)
        if verdict != "vulnerable":
            self.assertFalse(row.get("findings"))
            self.assertFalse(row["output"].get("findings"))

    def assert_unknown(self, row, reason, *, outcome="inconclusive"):
        self.assert_result(row, "unknown", outcome=outcome, reason=reason, observation_complete=False)

    def assert_not_matched(self, row, protocol, reason, **extra):
        self.assert_result(row, "not_vulnerable", outcome="not_matched", protocol=protocol,
                           reason=reason, observation_complete=True, **extra)

    def assert_matched(self, row, finding_id, condition_id, **observations):
        self.assert_result(row, "vulnerable", outcome="matched", observation_complete=True, **observations)
        finding, = row["output"]["findings"]
        self.assertEqual(finding["id"], finding_id)
        self.assertEqual(finding["severity"], "high")
        self.assertTrue(finding["title"])
        self.assertTrue(finding["evidence"])
        self.assertEqual(len(finding["references"]), 2)
        self.assertEqual(finding["metadata"], {
            "condition_id": condition_id, "authenticated": False, "transport_encrypted": False,
            "policy_id": "site.Policy-1", "vantage_class": "loopback", "policy_match": True,
            "observation_complete": True, **observations,
        })

    def test_modbus_matched(self):
        for unit_id, more in ((1, 0), (246, 0xFF), (1.0, 0)):
            with self.subTest(unit_id=unit_id, more=more):
                request = modbus_request(unit_id)
                self.assertEqual(len(request), 11)
                row = self.fixture("modbus", [(request, modbus_reply(int(unit_id), more=more))],
                                   args={"unit_id": unit_id})
                self.assert_matched(row, "modbus-mei-exposed",
                                    "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-MODBUS-MEI-EXPOSED",
                                    protocol="modbus_tcp", unit_id=int(unit_id), basic_object_count=3,
                                    total_object_count=4, more_follows=more == 0xFF)

    def test_modbus_not_matched(self):
        request = modbus_request(1)
        for code in (11, 1):
            with self.subTest(exception=code):
                row = self.fixture("modbus", [(request, modbus_exception(code))], identify_product=True)
                self.assert_not_matched(row, "modbus_tcp", "modbus_exception", unit_id=1,
                                        basic_object_count=0, exception_code=code)
        for objects in ((), MODBUS_OBJECTS[-1:]):
            with self.subTest(objects=objects):
                row = self.fixture("modbus", [(request, modbus_reply(objects=objects))], identify_product=True)
                self.assert_not_matched(row, "modbus_tcp", "no_device_id_objects", unit_id=1,
                                        basic_object_count=0, total_object_count=len(objects),
                                        more_follows=False)

    def test_modbus_inconclusive(self):
        invalid, incomplete = "invalid_response", "response_incomplete"
        good = modbus_reply()
        cases = {
            "zero exception": (modbus_exception(0), invalid),
            "long exception": (modbus_exception(11, b"\x00"), invalid),
            "transaction ID": (modbus_reply(tx=1), invalid),
            "protocol ID": (modbus_reply(proto=1), invalid),
            "unit ID": (modbus_reply(unit_id=2), invalid),
            "MBAP length below minimum": (modbus_reply(mbap_len=1), invalid),
            "MBAP length too small": (modbus_reply(mbap_len=len(good) - 7), invalid),
            "MBAP length too large": (modbus_reply(mbap_len=len(good) - 5), incomplete),
            "unexpected function": (modbus_reply(func=0x2C), invalid),
            "unexpected MEI": (modbus_reply(mei=0x0D), invalid),
            "unexpected read code": (modbus_reply(read_code=2), invalid),
            "bad more flag": (modbus_reply(more=1), invalid),
            "duplicate basic object": (modbus_reply(objects=MODBUS_OBJECTS + MODBUS_OBJECTS[:1]), invalid),
            "missing object header": (modbus_reply(objects=(), num_objects=1), invalid),
            "object overruns payload": (mbap(good[6:-1]), invalid),
            "trailing bytes in payload": (mbap(good[6:] + b"\x00"), invalid),
            "bytes past MBAP length": (good + b"\x00", invalid),
            "short header": (good[:8], incomplete),
            "short MEI fields": (mbap(good[6:13]), incomplete),
            "truncated reply": (good[:-1], incomplete),
            "transport close": (None, "transport_error"),
        }
        for name, (reply, reason) in cases.items():
            with self.subTest(case=name):
                self.assert_unknown(self.fixture("modbus", [(modbus_request(1), reply)]), reason)

    def test_hartip_matched(self):
        self.assertEqual((len(HART_INIT), len(HART_CMD0)), (13, 13))
        row = self.fixture("hartip", [(HART_INIT, init_reply()), (HART_CMD0, cmd0_reply())])
        self.assert_matched(row, "hartip-exposed", "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-HARTIP-EXPOSED",
                            protocol="hartip", session_initiated=True, command0_ack=True,
                            hart_protocol_major_revision=7)

    def test_hartip_not_matched(self):
        cases = (
            (init_reply(status=16), cmd0_reply(), "hartip_session_rejected",
             {"session_initiated": False, "hartip_status": 16}),
            (init_reply(), hart_header(3, 2, status=8), "hartip_command_rejected",
             {"session_initiated": True, "command0_ack": False, "hartip_status": 8}),
            (init_reply(), cmd0_reply(resp_code=64), "hart_command_error",
             {"session_initiated": True, "command0_ack": False, "response_code": 64}),
        )
        for first, second, reason, extra in cases:
            with self.subTest(reason=reason):
                row = self.fixture("hartip", [(HART_INIT, first), (HART_CMD0, second)], identify_product=True)
                self.assert_not_matched(row, "hartip", reason, **extra)

    def test_hartip_inconclusive(self):
        invalid, incomplete = "invalid_response", "response_incomplete"
        init, cmd = init_reply(), cmd0_reply()
        header_cases = (
            ("version", {"version": 2}, invalid),
            ("message type", {"msg_type": 0}, invalid),
            ("message ID", {"msg_id": 1}, invalid),
            ("sequence", {"seq": 4}, invalid),
            ("short byte count", {"byte_count": 7}, invalid),
            ("large byte count", {"byte_count": 999}, incomplete),
        )
        for label, options, reason in header_cases:
            with self.subTest(phase="initiate", case=label):
                steps = [(HART_INIT, init_reply(**options)), (HART_CMD0, cmd)]
                self.assert_unknown(self.fixture("hartip", steps), reason)
            with self.subTest(phase="command", case=label):
                steps = [(HART_INIT, init), (HART_CMD0, cmd0_reply(**options))]
                self.assert_unknown(self.fixture("hartip", steps), reason)
        frame_cases = {
            "delimiter": (init, cmd0_reply(delimiter=0x02), invalid),
            "wrong command": (init, cmd0_reply(cmd=20), invalid),
            "HART count": (init, cmd0_reply(hart_count=0x7F), invalid),
            "marker": (init, cmd0_reply(marker=0), invalid),
            "bad checksum": (init, cmd0_reply(bad_checksum=True), invalid),
            "nonzero status with bad checksum": (init, cmd0_reply(resp_code=64, bad_checksum=True), invalid),
            "truncated session header": (init[:4], cmd, incomplete),
            "truncated command header": (init, cmd[:4], incomplete),
            "truncated command frame": (init, cmd[:-1], incomplete),
            "complete header with short ACK": (init, hart_header(3, 2, cmd[8:20]), incomplete),
            "close on command": (init, None, "transport_error"),
        }
        for label, (first, second, reason) in frame_cases.items():
            with self.subTest(case=label):
                self.assert_unknown(self.fixture("hartip", [(HART_INIT, first), (HART_CMD0, second)]), reason)
        # Even after EOF on the first read, the multi-step transport writes Command 0.
        row = self.fixture("hartip", [(HART_INIT, None)], after_eof=HART_CMD0)
        self.assert_unknown(row, "transport_error")

    def test_dicom_matched(self):
        for calling, called in ((CALLING_AET, CALLED_AET), ("A", "B-1.x_y"), ("A" * 16, "B" * 16)):
            with self.subTest(calling=calling, called=called):
                request = dicom_request(calling, called)
                self.assertEqual(len(request), 211)
                reply = dicom_pdu(2, bytes(68) + DICOM_CANARY)
                row = self.fixture("dicom", [(request, reply)], args={"calling_aet": calling, "called_aet": called},
                                   private_tokens=(json.dumps(calling), json.dumps(called)))
                self.assert_matched(row, "dicom-unauth-associate",
                                    "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-DICOM-UNAUTH-ASSOCIATE",
                                    protocol="dicom", pdu_type=2, association_accepted=True)

    def test_dicom_not_matched(self):
        row = self.fixture("dicom", [(dicom_request(CALLING_AET, CALLED_AET), dicom_pdu(3, b"\x00\x01\x01\x07"))],
                           identify_product=True, private_tokens=("Called AET",))
        self.assert_not_matched(row, "dicom", "association_rejected", pdu_type=3,
                                association_accepted=False, association_rejected=True)

    def test_cli_suppresses_unidentified_clean_verdict(self):
        row = self.fixture("modbus", [(modbus_request(1), modbus_exception(11))], status="skipped")
        self.assertEqual(row["verdict"], "unknown")
        self.assertEqual(row["output"]["skip_reason"],
                         "clean verdict requires a matching declared product identification")
        self.assertFalse(row.get("findings"))
        self.assertFalse(row["output"].get("findings"))

    def test_dicom_inconclusive(self):
        invalid, incomplete = "invalid_response", "response_incomplete"
        good = dicom_pdu(2, bytes(68) + DICOM_CANARY)
        cases = {
            "unexpected PDU": (dicom_pdu(4, bytes(10)), "unexpected_pdu"),
            "short accept": (dicom_pdu(2, bytes(67)), invalid),
            "bad reject length": (dicom_pdu(3, bytes(5)), invalid),
            "trailing bytes": (good + b"\x00", invalid),
            "too small length": (dicom_pdu(2, bytes(68), declared=3), invalid),
            "too large length": (dicom_pdu(2, bytes(68), declared=128001), invalid),
            "truncated header": (good[:5], incomplete),
            "truncated body": (good[:-1], incomplete),
            "transport close": (None, incomplete),
        }
        request = dicom_request(CALLING_AET, CALLED_AET)
        for label, (reply, reason) in cases.items():
            with self.subTest(case=label):
                self.assert_unknown(self.fixture("dicom", [(request, reply)]), reason)

    def test_endpoint_guards_make_zero_connections(self):
        cases = (
            ({}, {"tls": True}, "tls_forbidden"),
            ({"disallow_exposure": False}, {}, "policy_disabled"),
            ({"endpoint_ip": "127.0.0.2"}, {}, "endpoint_mismatch"),
            ({"endpoint_port": 1}, {}, "endpoint_mismatch"),
            ({}, {"ip": ""}, "endpoint_mismatch"),
            ({}, {"state": "closed"}, "endpoint_not_open"),
            ({}, {"protocol": "udp"}, "protocol_mismatch"),
        )
        for check in ("modbus", "hartip", "dicom"):
            for args, facts, reason in cases:
                with self.subTest(check=check, args=args, facts=facts):
                    udp = facts.get("protocol") == "udp"
                    if udp:
                        row = self.fixture(check, facts=facts, status="skipped")
                        self.assertFalse(row.get("findings"))
                    row = self.fixture(check, args=args, facts=facts, allow_udp=udp)
                    self.assert_unknown(row, reason, outcome="not_assessed")

    def test_common_invalid_args_make_zero_connections(self):
        invalid_values = {
            "check": ("unknown", True),
            "policy_id": ("", "-leading", "has space", "a" * 254),
            "vantage_class": ("remote", 1),
            "disallow_exposure": ("true", 1),
            "endpoint_ip": ("", "127.0.0.1 ", "127.0.0.1\x00", "127.0.0.1\x7f", "ñ", "a" * 254, 12),
            "endpoint_port": (0, 65536, 1.5, "1", True),
        }
        for check in ("modbus", "hartip", "dicom"):
            with self.subTest(check=check, forged="policy_match"):
                row = self.fixture(check, args={"policy_match": True})
                self.assert_unknown(row, "invalid_args", outcome="not_assessed")
            for key in invalid_values:
                with self.subTest(check=check, missing=key):
                    row = self.fixture(check, omit=(key,))
                    self.assert_unknown(row, "invalid_args", outcome="not_assessed")
        for key, values in invalid_values.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    row = self.fixture("modbus", args={key: value})
                    self.assert_unknown(row, "invalid_args", outcome="not_assessed")

    def test_check_specific_invalid_args_make_zero_connections(self):
        cases = [
            *(("modbus", {"unit_id": value}, ()) for value in (0, 247, 1.5, "1", True)),
            ("modbus", {}, ("unit_id",)),
            ("hartip", {"unit_id": 1}, ()),
            ("dicom", {"unit_id": 1}, ()),
            *((check, {key: "Arg"}, ()) for check in ("modbus", "hartip")
              for key in ("calling_aet", "called_aet")),
            *(("dicom", {key: value}, ()) for key in ("calling_aet", "called_aet")
              for value in ("", "A" * 17, "-LEAD", "HAS SPACE", 1)),
            ("dicom", {}, ("calling_aet",)),
            ("dicom", {}, ("called_aet",)),
        ]
        for check, args, omit in cases:
            with self.subTest(check=check, args=args, omit=omit):
                row = self.fixture(check, args=args, omit=omit)
                self.assert_unknown(row, "invalid_args", outcome="not_assessed")

    def test_cli_metadata_and_hart_commands(self):
        checked = invoke("--check")
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        listing = invoke("--list-modules")
        self.assertEqual(listing.returncode, 0, listing.stdout + listing.stderr)
        row, = map(json.loads, listing.stdout.splitlines())
        self.assertEqual(row["match"], {"protocols": ["tcp"]})
        self.assertEqual(row["warnings"], [])
        source = SCRIPT.read_text(encoding="utf-8").lower()
        for forbidden in ("001182", "5402", "028014", "028054"):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", required=True)
    options, unittest_args = parser.parse_known_args()
    CLI = str(Path(options.scribe_cli).resolve())
    unittest.main(argv=[sys.argv[0], *unittest_args])
