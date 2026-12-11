#!/usr/bin/env python3
"""Check the saved Sybase SQL Anywhere observation and its loopback traffic."""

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


SCRIPT = Path(__file__).resolve().parents[2] / "broadcast-sybase-asa-discover.lua"
PORT = 2638
HOST = "127.0.0.1"
CANARY = "fixture-private-sentinel"
CLI = os.environ.get("SCRIBE_CLI", "scribe")


def measurement(responder=True, **extra):
    return {"sybase_discovery": {"sql_anywhere_responder": responder, **extra}}


class BroadcastSybaseASADiscoverTest(unittest.TestCase):
    invocation_count = 0
    unexpected_traffic = False

    @classmethod
    def setUpClass(cls):
        cls.tcp = cls.enterClassContext(TCPServer((HOST, PORT), BaseRequestHandler))
        cls.udp = cls.enterClassContext(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        cls.udp.bind((HOST, PORT))

    @classmethod
    def tearDownClass(cls):
        if cls.unexpected_traffic:
            return
        print(f"{cls.invocation_count} CLI invocations, zero TCP connections or UDP datagrams on loopback port {PORT}")

    def invoke(self, *flags):
        run = subprocess.run(
            [CLI, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        type(self).invocation_count += 1
        if select([self.tcp, self.udp], [], [], 0)[0]:
            type(self).unexpected_traffic = True
            self.fail("unexpected loopback traffic")
        transcript = run.stdout + run.stderr
        self.assertEqual(run.returncode, 0, transcript)
        self.assertNotIn(CANARY, transcript)
        return json.loads(run.stdout)

    def check_case(self, args, *, reason=None, port=0, skipped=False):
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
                    observations={"sql_anywhere_responder": True},
                )
                self.assertIs(actual["assessment"]["observations"]["sql_anywhere_responder"], True)
            self.assertEqual(actual, expected)

    def test_syntax_and_metadata(self):
        self.assertEqual(self.invoke("--check")["status"], "checked")
        metadata = self.invoke("--list-modules")
        self.assertEqual(metadata["dialect"], "sirius")
        self.assertEqual(metadata["match"], {})
        self.assertFalse(metadata.get("warnings"))
        self.assertFalse(metadata.get("capabilities"))

    def test_observed(self):
        self.check_case(measurement())
        self.check_case({**measurement(), "dispatch_mode": "permissive"})

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for args in (
            {"sybase_discovery": False},
            {"sybase_discovery": []},
            {"sybase_discovery": {}},
            measurement(False), measurement(0), measurement(1), measurement("true"), measurement(None),
            measurement(instance_name=CANARY),
            measurement(advertised_port=41321),
            measurement(version=CANARY),
            measurement(cpe=CANARY),
            measurement(xml=f"<nmaprun>{CANARY}</nmaprun>"),
        ):
            self.check_case(args, reason="invalid_measurement")

    def test_invalid_args(self):
        self.check_case({**measurement(), "instance_name": CANARY}, reason="invalid_args")
        self.check_case({**measurement(), "dispatch_mode": CANARY}, reason="invalid_args")
        self.check_case({**measurement(), "dispatch_mode": False}, reason="invalid_args")

    def test_skipped_tasks(self):
        self.check_case(measurement(), port=PORT, skipped=True)
        self.check_case({**measurement(), "dispatch_mode": "disabled"}, skipped=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scribe-cli", default=CLI)
    options, unittest_args = parser.parse_known_args()
    CLI = options.scribe_cli
    unittest.main(argv=[sys.argv[0], *unittest_args])
