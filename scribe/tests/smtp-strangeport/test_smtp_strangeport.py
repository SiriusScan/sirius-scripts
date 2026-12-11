#!/usr/bin/env python3
"""Run loopback fixtures with SCRIBE_CLI=/path/to/scribe-cli (or scribe on PATH)."""

import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "smtp-strangeport.lua"
CLI = os.environ.get("SCRIBE_CLI", "scribe")


class SMTPStrangeportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tcp = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen()
        self.port = self.tcp.getsockname()[1]
        self.udp = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.udp.bind(("127.0.0.1", 0))

    def fact(self, **overrides):
        return {"host": "127.0.0.1", "protocol": "tcp", "port": self.port,
                "state": "open", **overrides}

    def run_facts(self, *facts, args=None, script=SCRIPT, exit_code=0):
        path = self.tmp / "facts.json"
        path.write_text(json.dumps(facts), encoding="utf-8")
        result = subprocess.run(
            [CLI, "--dialect", "sirius", "--script", str(script), "--facts", str(path),
             "--args", json.dumps(args or {})],
            capture_output=True, text=True, timeout=15, check=False,
        )
        # Any TCP connection or UDP datagram sent during the run remains queued.
        readable, _, _ = select.select([self.tcp, self.udp], [], [], 0)
        self.assertNotIn(self.tcp, readable, "unexpected TCP connection")
        self.assertNotIn(self.udp, readable, "unexpected UDP datagram")
        self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
        records = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(records), len(facts), result.stdout)
        for record in records:
            self.assertEqual(record["verdict"], "unknown")
            self.assertFalse(record["output"].get("findings"))
        return records, result.stderr

    def assert_comparison(self, record, comparison, outcome):
        self.assertEqual(record["status"], "completed")
        data = record["output"]["data"]
        self.assertEqual(data["module"]["id"], "smtp-strangeport")
        self.assertEqual(data["identity"]["observed"], {"confidence": "none"})
        self.assertEqual(data["io"], {
            "max_requests": 0, "requests_attempted": 0, "requests_succeeded": 0,
            "requests_failed": 0, "bytes_received": 0,
        })
        assessment = data["assessment"]
        self.assertEqual(assessment["verdict"], "unknown")
        self.assertEqual(assessment["outcome"], outcome)
        self.assertTrue(assessment["summary"].startswith("Supplied-label comparison:"))
        self.assertEqual(assessment["observations"], {
            "evidence_kind": "supplied_label_comparison",
            "comparison": comparison,
            "port": record["target"]["port"],
        })
        return data

    def assert_skip(self, record, code):
        self.assertEqual(record["status"], "skipped")
        self.assertIn(f"code={code}", record["output"]["logs"])

    def assert_no_label_echo(self, record, stderr, label):
        # The CLI itself serializes the input target, and the core exposes
        # supplied identity in its output. Neither is derived evidence.
        output = record["output"]
        supplied = output.get("data", {}).get("identity", {}).pop("supplied", {})
        if record["status"] == "completed":
            self.assertEqual(supplied["service"], label)
        self.assertNotIn(label.lower(), (json.dumps(output) + stderr).lower())

    def test_canonical_aliases_and_port_set(self):
        cases = [
            (25, "smtp", {}),
            (465, "smtps", {"tls": True}),
            (587, "submission", {}),
            (465, "submissions", {}),
            (25, "  SSL/SMTP  ", {}),
            (self.port, "smtp", {}),
            (self.port, "  SUBMISSION  ", {"confidence": 0}),
            (self.port, "ssl/smtp", {"confidence": 0.1, "product": "unrelated product"}),
        ]
        for port, label, metadata in cases:
            with self.subTest(port=port, label=label, metadata=metadata):
                (record,), _ = self.run_facts(self.fact(port=port, service=label, **metadata))
                if port == self.port:
                    self.assert_comparison(record, "nonstandard_port", "observed")
                else:
                    self.assert_comparison(record, "standard_port", "not_matched")

    def test_missing_and_unfamiliar_labels(self):
        for label in (None, "unknown", " ", "smtpd", "smtp-proxy-PRIVATE",
                      "smtps/ssl", "ssl /smtp", "http"):
            with self.subTest(label=label):
                metadata = {} if label is None else {"service": label}
                (record,), stderr = self.run_facts(
                    self.fact(product="smtp", confidence=0.99, **metadata)
                )
                data = self.assert_comparison(record, "inconclusive", "inconclusive")
                missing = label in (None, "unknown", " ")
                self.assertEqual(data["reason"]["code"],
                                 "service_missing" if missing else "service_unrecognized")
                if not missing:
                    self.assert_no_label_echo(record, stderr, label)

    def test_dispatch_controls(self):
        (record,), _ = self.run_facts(self.fact(service="smtp"), args={"dispatch_mode": "disabled"})
        self.assert_skip(record, "dispatch_disabled")
        args = {"dispatch_mode": "identity-filtered", "skip_conflicting_product_at": 0.9}
        (record,), _ = self.run_facts(
            self.fact(service="  SUBMISSIONS  ", product="unrelated", confidence=0.99),
            args=args,
        )
        data = self.assert_comparison(record, "nonstandard_port", "observed")
        self.assertEqual(data["module"]["dispatch_mode"], "identity-filtered")
        (record,), _ = self.run_facts(self.fact(product="smtp"), args=args)
        self.assert_skip(record, "identity_missing")
        label = "private-smtp-near-miss"
        (record,), stderr = self.run_facts(self.fact(service=label, product="smtp"), args=args)
        self.assert_skip(record, "identity_mismatch")
        self.assert_no_label_echo(record, stderr, label)

    def test_udp_and_nonopen_endpoints(self):
        fact = self.fact(port=self.udp.getsockname()[1], protocol="udp", service="smtp")
        (record,), _ = self.run_facts(fact)
        self.assertEqual(record["status"], "skipped")
        self.assertIn("script hints exclude", record["output"]["skip_reason"])

        # Broaden only the planner hint to exercise the Lua guard through the CLI.
        runtime = self.tmp / SCRIPT.name
        source = SCRIPT.read_text(encoding="utf-8")
        hint = '-- scribe: {"match":{"protocols":["tcp"]}}'
        self.assertIn(hint, source)
        runtime.write_text(source.replace(hint, '-- scribe: {"match":{"protocols":["tcp","udp"]}}'),
                           encoding="utf-8")
        (record,), _ = self.run_facts(fact, script=runtime)
        self.assert_skip(record, "protocol_mismatch")

        for state, code in (("closed", "endpoint_closed"), ("open|filtered", "endpoint_not_open"),
                            ("", "endpoint_not_open")):
            with self.subTest(state=state):
                (record,), _ = self.run_facts(self.fact(service="smtp", state=state))
                self.assert_skip(record, code)

    def test_invalid_arguments_fail_before_comparison(self):
        cases = [
            ({"probe": "PRIVATE-ARG", "dispatch_mode": "disabled"}, "invalid args"),
            ({"dispatch_mode": "invalid"}, "unsupported dispatch_mode"),
            ({"skip_conflicting_product_at": 0}, "skip_conflicting_product_at"),
            ({"skip_conflicting_product_at": "0.9"}, "skip_conflicting_product_at"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                (record,), stderr = self.run_facts(self.fact(service="smtp"), args=args, exit_code=1)
                self.assertEqual(record["status"], "error")
                self.assertIn(expected, record["error"])
                self.assertNotIn("PRIVATE-ARG", json.dumps(record) + stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
