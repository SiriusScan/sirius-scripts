#!/usr/bin/env python3
"""Check the saved PC-Duo observation and its loopback traffic."""

import argparse
import json
import os
from pathlib import Path
from select import select
import socket
from socketserver import BaseRequestHandler, TCPServer
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "broadcast-pc-duo.lua"
PORTS = (1505, 2303)
HOST = "127.0.0.1"
HOST_ROLE = "pc_duo_host_responder"
GATEWAY_ROLE = "pc_duo_gateway_responder"
CANARY = "pc-duo-fixture-private-sentinel"
CLI = os.environ.get("SCRIBE_CLI", "scribe")


class BroadcastPcDuoTest(unittest.TestCase):
    invocation_count = 0

    @classmethod
    def setUpClass(cls):
        cls.listeners = []
        for port in PORTS:
            tcp = cls.enterClassContext(TCPServer((HOST, port), BaseRequestHandler))
            udp = cls.enterClassContext(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp.bind((HOST, port))
            cls.listeners.extend((tcp, udp))

    @classmethod
    def tearDownClass(cls):
        if not select(cls.listeners, [], [], 0)[0]:
            print(
                f"{cls.invocation_count} CLI invocations, zero TCP connections "
                f"or UDP datagrams on loopback ports {PORTS[0]} and {PORTS[1]}"
            )

    def invoke(self, *flags):
        run = subprocess.run(
            [CLI, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertFalse(select(self.listeners, [], [], 0)[0], "unexpected loopback traffic")
        type(self).invocation_count += 1
        transcript = run.stdout + run.stderr
        self.assertEqual(run.returncode, 0, transcript)
        self.assertNotIn(CANARY, transcript)
        return json.loads(run.stdout)

    def check_case(self, args, *, observations=None, reason=None, port=0, skipped=False):
        with self.subTest(args=args, port=port):
            result = self.invoke(
                "--host", HOST, "--port", str(port), "--protocol", "udp" if port else "",
                "--args", json.dumps(args),
            )
            self.assertEqual(result["target"].get("port", 0), port)
            self.assertEqual(result["verdict"], "unknown")
            self.assertFalse(result.get("findings"))
            self.assertFalse(result["output"].get("findings"))
            self.assertFalse(result.get("logs"))
            if skipped:
                self.assertEqual(result["status"], "skipped")
                self.assertFalse(result["output"].get("data"))
                return

            self.assertEqual(result["status"], "completed")
            assessment = {"verdict": "unknown", "outcome": "inconclusive", "observations": {}}
            expected = {"schema_version": 1, "assessment": assessment}
            actual = result["output"]["data"]
            if reason:
                expected["reason"] = {"status": "unknown", "code": reason}
            else:
                assessment.update(
                    outcome="observed",
                    source="nmap_service_detection",
                    observations=observations,
                )
                for key in observations:
                    self.assertIs(actual["assessment"]["observations"][key], True)
            self.assertEqual(actual, expected)

    def test_syntax_and_metadata(self):
        self.assertEqual(self.invoke("--check")["status"], "checked")
        metadata = self.invoke("--list-modules")
        self.assertEqual(metadata["dialect"], "sirius")
        self.assertEqual(metadata["match"], {})
        self.assertFalse(metadata.get("warnings"))
        self.assertFalse(metadata.get("capabilities"))

    def test_observed(self):
        for observations in ({HOST_ROLE: True}, {GATEWAY_ROLE: True}, {HOST_ROLE: True, GATEWAY_ROLE: True}):
            self.check_case({"pc_duo_discovery": observations}, observations=observations)
            self.check_case(
                {"pc_duo_discovery": observations, "dispatch_mode": "permissive"},
                observations=observations,
            )

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for measurement in (
            False, [], {}, [True], {HOST_ROLE: False}, {GATEWAY_ROLE: False},
            {HOST_ROLE: 0}, {HOST_ROLE: 1}, {GATEWAY_ROLE: "true"}, {GATEWAY_ROLE: None},
            {HOST_ROLE: True, GATEWAY_ROLE: False}, {HOST_ROLE: {"name": CANARY}},
            {HOST_ROLE: True, "server_name": CANARY},
            {GATEWAY_ROLE: True, "hostname": CANARY},
            {HOST_ROLE: True, GATEWAY_ROLE: True, "xml": f"<nmaprun>{CANARY}</nmaprun>"},
        ):
            self.check_case({"pc_duo_discovery": measurement}, reason="invalid_measurement")

    def test_invalid_args(self):
        args = {"pc_duo_discovery": {HOST_ROLE: True}}
        self.check_case({**args, "server_name": CANARY}, reason="invalid_args")
        self.check_case({**args, "dispatch_mode": CANARY}, reason="invalid_args")
        self.check_case({**args, "dispatch_mode": False}, reason="invalid_args")

    def test_skipped_tasks(self):
        args = {"pc_duo_discovery": {HOST_ROLE: True, GATEWAY_ROLE: True}}
        for port in PORTS:
            self.check_case(args, port=port, skipped=True)
        self.check_case({**args, "dispatch_mode": "disabled"}, skipped=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, unittest_args = parser.parse_known_args()
    CLI = options.scribe_cli
    unittest.main(argv=[sys.argv[0], *unittest_args])
