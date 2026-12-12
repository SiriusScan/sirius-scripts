#!/usr/bin/env python3
"""Verify the native MQTT $SYS/broker/version observation against loopback fixtures."""

import argparse
import json
from pathlib import Path
from select import select
from socketserver import BaseRequestHandler, TCPServer
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "mqtt-subscribe.lua"
CONNECT = bytes.fromhex("100c00044d5154540402001e0000")
SUBSCRIBE = bytes.fromhex("821800010013245359532f62726f6b65722f76657273696f6e00")
DISCONNECT = bytes.fromhex("e000")
VERSION_TOPIC = b"$SYS/broker/version"
CANARY = "fixture-private-mqtt"
CLI = None

REFUSALS = {
    1: "unacceptable_protocol_version", 2: "identifier_rejected", 3: "server_unavailable",
    4: "bad_username_or_password", 5: "not_authorized",
}


def connack(rc=0, session_present=0):
    return bytes((0x20, 0x02, session_present, rc))


def suback(rc=0, packet_id=1, first=0x90):
    return bytes((first, 0x03)) + struct.pack(">H", packet_id) + bytes((rc,))


def remaining_length(value):
    out = bytearray()
    while True:
        byte, value = value & 0x7F, value >> 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def publish(topic, payload, qos=0, retain=0, packet_id=1):
    body = struct.pack(">H", len(topic)) + topic
    if qos:
        body += struct.pack(">H", packet_id)
    body += payload
    return bytes((0x30 | (qos << 1) | retain,)) + remaining_length(len(body)) + body


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


class Handler(BaseRequestHandler):
    """Runs one scripted list of ("read", n) / ("send", bytes) / ("close",) ops per connection."""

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


def session(after_subscribe, after_disconnect=b""):
    """A broker that accepts, answers SUBSCRIBE, then closes after DISCONNECT."""
    return [("read", len(CONNECT)), ("send", connack()), ("read", len(SUBSCRIBE)),
            ("send", after_subscribe), ("read", len(DISCONNECT)),
            ("send", after_disconnect), ("close",)]


class MqttSubscribeTest(unittest.TestCase):
    def run_fixture(self, *scripts, args=None, connections=None, **facts):
        with TCPServer(("127.0.0.1", 0), Handler) as server, \
                tempfile.TemporaryDirectory() as directory:
            host, port = server.server_address
            self.assertNotIn(port, (1883, 8883))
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
                     "--args", json.dumps(args or {}), "--timeout", "4s"],
                    capture_output=True, text=True, timeout=20,
                )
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
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["status"], "completed", record)
        self.assertEqual(record["verdict"], "unknown")
        self.assertFalse(record.get("findings"))
        output = record["output"]
        self.assertFalse(output.get("findings"))
        data = output["data"]
        self.assertEqual(set(data), {"schema_version", "assessment", "reason"})
        self.assertEqual(data["assessment"]["verdict"], "unknown")
        self.assertEqual(data["reason"]["status"], "unknown")
        for wire in self.records:
            self.assertNotIn(b"#", wire)
        return data

    def assert_inconclusive(self, data, code):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "inconclusive")
        self.assertEqual(assessment["confidence"], "none")
        self.assertNotIn("observations", assessment)
        self.assertEqual(data["reason"]["code"], code)

    def observed(self, data, **extra):
        assessment = data["assessment"]
        self.assertEqual(assessment["outcome"], "observed")
        self.assertEqual(assessment["confidence"], "high")
        expected = {
            "connection_accepted": True, "connack_return_code": 0,
            "subscription_granted": True, "granted_qos": 0, "version_observed": False,
            "credentials_sent": False, "unexpected_topic_count": 0,
        }
        expected.update(extra)
        expected = {k: v for k, v in expected.items() if v is not None}
        self.assertEqual(assessment["observations"], expected)

    def test_fixed_packets_are_anonymous_and_literal(self):
        # CONNECT: protocol "MQTT", level 4, flags 0x02 (CleanSession only: no
        # username, password, or will), keep-alive 30, empty client identifier.
        self.assertEqual(CONNECT[0], 0x10)
        self.assertEqual(CONNECT[1], len(CONNECT) - 2)
        self.assertEqual(CONNECT[2:8], b"\x00\x04MQTT")
        self.assertEqual((CONNECT[8], CONNECT[9]), (4, 0x02))
        self.assertEqual(struct.unpack(">H", CONNECT[10:12])[0], 30)
        self.assertEqual(CONNECT[12:], b"\x00\x00")
        # SUBSCRIBE: fixed header 0x82, packet id 1, one literal topic, QoS 0.
        self.assertEqual((SUBSCRIBE[0], SUBSCRIBE[1]), (0x82, len(SUBSCRIBE) - 2))
        self.assertEqual(SUBSCRIBE[2:4], b"\x00\x01")
        self.assertEqual(SUBSCRIBE[4:6], struct.pack(">H", len(VERSION_TOPIC)))
        self.assertEqual(SUBSCRIBE[6:-1], VERSION_TOPIC)
        self.assertEqual(SUBSCRIBE[-1], 0)
        self.assertNotIn(b"#", SUBSCRIBE)
        self.assertNotIn(b"+", SUBSCRIBE)
        source = SCRIPT.read_text(encoding="utf-8")
        for constant in (CONNECT, SUBSCRIBE, DISCONNECT):
            self.assertIn('"' + constant.hex() + '"', source)
        self.assertEqual(source.count("sirius.call"), 2)
        self.assertIn("{ { CONNECT_HEX, 4 }, { SUBSCRIBE_HEX, 5 }, { DISCONNECT_HEX, -1 } }", source)
        self.assertIn("{ { CONNECT_HEX, 4 }, { DISCONNECT_HEX, 0 } }", source)

    def test_version_observed(self):
        for packet in (
            publish(VERSION_TOPIC, b"mosquitto version 2.0.18"),
            publish(VERSION_TOPIC, b"mosquitto version 2.0.18", retain=1),
            publish(VERSION_TOPIC, b"mosquitto version 2.0.18", qos=1, packet_id=7),
        ):
            with self.subTest(packet=packet[:2]):
                data = self.run_fixture(session(suback() + packet))
                self.assertEqual(self.records, [CONNECT + SUBSCRIBE + DISCONNECT])
                self.observed(data, version_observed=True,
                              broker_version="mosquitto version 2.0.18")
                self.assertEqual(data["reason"]["code"], "observed")
        # Data arriving after DISCONNECT is walked as part of the same stream.
        data = self.run_fixture(session(suback(), publish(VERSION_TOPIC, b"VerneMQ 1.13")))
        self.observed(data, version_observed=True, broker_version="VerneMQ 1.13")

    def test_version_sanitizing(self):
        data = self.run_fixture(session(suback() + publish(VERSION_TOPIC, b"\t v1\x00\r\n2 ")))
        self.observed(data, version_observed=True, broker_version="v1 2")
        data = self.run_fixture(session(suback() + publish(VERSION_TOPIC, b"v" * 400)))
        self.observed(data, version_observed=True, broker_version="v" * 256)
        data = self.run_fixture(session(suback() + publish(VERSION_TOPIC, "café 1".encode())))
        self.observed(data, version_observed=True, broker_version="caf 1")
        for payload in (b"\xff\xfe", b"", b"\x01\x02"):
            with self.subTest(payload=payload):
                data = self.run_fixture(session(suback() + publish(VERSION_TOPIC, payload)))
                self.observed(data)
        # Only the first version payload is used.
        data = self.run_fixture(session(suback() + publish(VERSION_TOPIC, b"first")
                                        + publish(VERSION_TOPIC, b"second")))
        self.observed(data, version_observed=True, broker_version="first")

    def test_other_topics_are_discarded_and_counted(self):
        noise = (publish(b"sensors/" + CANARY.encode(), CANARY.encode() * 20)
                 + publish(b"$SYS/broker/uptime", CANARY.encode(), qos=2, packet_id=9))
        data = self.run_fixture(session(noise + suback() + noise
                                        + publish(VERSION_TOPIC, b"2.0.18")))
        self.observed(data, version_observed=True, broker_version="2.0.18",
                      unexpected_topic_count=4)
        # A version publish before SUBACK is ignored; SUBACK is still required.
        data = self.run_fixture(session(publish(VERSION_TOPIC, CANARY.encode()) + suback()))
        self.observed(data)
        # Multi-byte remaining length on a large discarded publish.
        data = self.run_fixture(session(suback() + publish(b"big", CANARY.encode() * 600)))
        self.observed(data, unexpected_topic_count=1)

    def test_suback_codes(self):
        for rc, granted in ((0, 0), (1, 1), (2, 2)):
            with self.subTest(rc=rc):
                self.observed(self.run_fixture(session(suback(rc))), granted_qos=granted)
        self.observed(self.run_fixture(session(suback(0x80))),
                      subscription_granted=False, granted_qos=None)

    def test_malformed_streams(self):
        cases = (
            (suback(3), "invalid_response"),
            (suback(packet_id=2), "invalid_response"),
            (suback(first=0x92), "invalid_response"),
            (bytes((0x90, 0x04, 0, 1, 0, 0)), "invalid_response"),
            (suback() + suback(), "invalid_response"),
            (suback() + bytes((0xD0, 0x00)), "invalid_response"),
            (suback() + bytes((0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F)), "invalid_response"),
            (suback() + bytes((0x36, 0x05, 0, 1, 0x61, 0, 1)), "invalid_response"),
            (suback() + bytes((0x30, 0x03, 0x00, 0x10, 0x61)), "invalid_response"),
            (suback() + bytes((0x32, 0x04, 0x00, 0x01, 0x61, 0x00)), "invalid_response"),
            (suback() + bytes((0x32, 0x06, 0x00, 0x01, 0x61, 0x00, 0x00, 0x76)), "invalid_response"),
            (suback() + publish(VERSION_TOPIC, b"1.0", qos=1, packet_id=0), "invalid_response"),
            (suback() + bytes((0x30, 0x03, 0x00, 0x00, 0x76)), "invalid_response"),
            (bytes((0x90, 0x83, 0x00, 0x00, 0x01, 0x00)), "invalid_response"),
            (suback() + bytes((0x30, 0x01, 0x00)), "invalid_response"),
            (suback() + bytes((0x30, 0x10, 0x00)), "response_incomplete"),
            (suback() + bytes((0x30, 0x80)), "response_incomplete"),
            (publish(b"t", CANARY.encode()), "response_incomplete"),
            (suback() + publish(b"t", b"x" * 17000), "invalid_response"),
        )
        for stream, code in cases:
            with self.subTest(stream=stream[:8], code=code):
                self.assert_inconclusive(self.run_fixture(session(stream)), code)

    def test_primary_connack_validation(self):
        for first in (connack(session_present=1), b"\x20\x03\x00\x00", connack(rc=6),
                      b"HTTP"):
            with self.subTest(first=first):
                script = [("read", len(CONNECT)), ("send", first), ("read", len(SUBSCRIBE)),
                          ("send", suback()), ("read", 2), ("close",)]
                self.assert_inconclusive(self.run_fixture(script), "not_mqtt")
        # A broker that refuses but keeps the session open is classified directly.
        script = [("read", len(CONNECT)), ("send", connack(5)), ("read", len(SUBSCRIBE)),
                  ("send", b"\0" * 5), ("read", 2), ("close",)]
        data = self.run_fixture(script)
        self.assertEqual(data["assessment"]["observations"]["refusal_reason"], "not_authorized")

    def test_refusals_use_fallback(self):
        for rc, reason in REFUSALS.items():
            with self.subTest(rc=rc):
                refuse = [("read", len(CONNECT)), ("send", connack(rc)), ("close",)]
                data = self.run_fixture(refuse, [("read", len(CONNECT)), ("send", connack(rc))])
                self.assertTrue(self.records[0].startswith(CONNECT))
                self.assertEqual(self.records[1], CONNECT + DISCONNECT)
                assessment = data["assessment"]
                self.assertEqual((assessment["outcome"], assessment["confidence"]),
                                 ("observed", "high"))
                self.assertEqual(assessment["observations"], {
                    "connection_accepted": False, "connack_return_code": rc,
                    "refusal_reason": reason, "credentials_sent": False,
                })
                self.assertEqual(data["reason"]["code"], "connection_refused")

    def test_fallback_outcomes(self):
        incomplete = [("read", len(CONNECT)), ("send", connack()), ("read", len(SUBSCRIBE)),
                      ("close",)]
        accept = [("read", len(CONNECT)), ("send", connack())]
        data = self.run_fixture(incomplete, accept)
        self.assertEqual(self.records[1], CONNECT + DISCONNECT)
        self.assert_inconclusive(data, "subscribe_session_incomplete")
        self.assert_inconclusive(self.run_fixture([("close",)], [("close",)]), "transport_error")
        self.assert_inconclusive(
            self.run_fixture([("close",)], [("read", len(CONNECT)), ("send", b"\x20\x02\x00\x09")]),
            "not_mqtt")

    def test_tls_target_uses_tls_transport(self):
        # The stock CLI verifies certificates, so a loopback fixture cannot finish
        # the handshake. It still proves target.tls is honored: both attempts open
        # with a TLS ClientHello and no cleartext MQTT bytes cross the wire.
        reject = [("read", 5), ("close",)]
        data = self.run_fixture(reject, reject, tls=True)
        self.assert_inconclusive(data, "transport_error")
        for record in self.records:
            self.assertEqual(record[:3], b"\x16\x03\x01")
            self.assertNotIn(b"MQTT", record)
        self.assertNotIn("tls_forbidden", SCRIPT.read_text(encoding="utf-8"))

    def test_zero_connection_rejections(self):
        for args in ({"topic": "#"}, {"topic": "$SYS/#"}, {"username": "u"}, {"x": 1}):
            with self.subTest(args=args):
                self.assert_inconclusive(self.run_fixture(args=args, connections=0),
                                         "invalid_args")
        proc = subprocess.run(
            [CLI, "--list-modules", "--dialect", "sirius", "--script", str(SCRIPT)],
            check=True, capture_output=True, text=True, timeout=10,
        )
        record, = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(record["match"], {"protocols": ["tcp"]})
        self.assertEqual(record["warnings"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scribe-cli", required=True)
    options, unittest_args = parser.parse_known_args()
    CLI = options.scribe_cli
    unittest.main(argv=[sys.argv[0], *unittest_args])
