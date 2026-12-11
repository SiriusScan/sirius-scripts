#!/usr/bin/env python3
"""Exercise the saved-report inventory observer with synthetic facts."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "targets-xml.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)


class TargetsXMLTest(unittest.TestCase):
    def invoke(self, cli, *flags):
        run = subprocess.run(
            [cli, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertNotIn("private-sentinel", run.stderr + run.stdout)
        return json.loads(run.stdout)

    def check_case(self, args, *, counts=None, reason=None, skipped=False, **target):
        fact = {"host": "scan", "port": 0, "protocol": "", **target}
        for cli in CLIS:
            with self.subTest(cli=cli):
                with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as facts:
                    json.dump([fact], facts)
                    facts.flush()
                    result = self.invoke(cli, "--facts", facts.name, "--args", json.dumps(args))
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertFalse(result["output"].get("findings"), result)
                self.assertFalse(result.get("logs"), result)
                if skipped:
                    self.assertEqual(result["status"], "skipped", result)
                    self.assertFalse(result["output"].get("data"), result)
                    continue

                self.assertEqual(result["status"], "completed", result)
                data = result["output"]["data"]
                self.assertEqual(data["schema_version"], 1, result)
                expected = {"source": "saved_nmap_xml", "report_complete": counts is not None}
                if counts is not None:
                    expected.update(counts)
                self.assertEqual(
                    data["assessment"],
                    {
                        "verdict": "unknown",
                        "outcome": "inconclusive" if reason else "observed",
                        "observations": expected,
                    },
                )
                if reason:
                    self.assertEqual(data["reason"], {"status": "unknown", "code": reason})
                else:
                    self.assertNotIn("reason", data)

    def test_check_and_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                checked = self.invoke(cli, "--check")
                self.assertEqual(checked["status"], "checked", checked)
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["dialect"], "sirius", metadata)
                self.assertEqual(metadata["match"], {}, metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_counts_preserve_both_families_and_zeros(self):
        for ipv4, ipv6 in ((3, 2), (0, 0), (0, 1), (1, 0), (99999, 1)):
            counts = {"ipv4": ipv4, "ipv6": ipv6}
            self.check_case({"xml_address_counts": counts, "dispatch_mode": "permissive"}, counts=counts)

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for payload in (
            "private-sentinel",
            {},
            {"ipv4": 0},
            {"ipv6": 0},
            {"ipv4": 0, "ipv6": 0, "path": "private-sentinel"},
            {"ipv4": 0, "ipv6": True},
            {"ipv4": 1.5, "ipv6": 0},
            {"ipv4": 0, "ipv6": "1"},
            {"ipv4": -1, "ipv6": 1},
            {"ipv4": 100001, "ipv6": 0},
            {"ipv4": 100000, "ipv6": 1},
            [0, 0],
        ):
            with self.subTest(payload=payload):
                self.check_case({"xml_address_counts": payload}, reason="invalid_measurement")

    def test_invalid_arguments(self):
        for args in ({"dispatch_mode": "private-sentinel"}, {"path": "private-sentinel"}):
            self.check_case(args, reason="invalid_args")

    def test_only_scan_tasks_are_observed(self):
        counts = {"xml_address_counts": {"ipv4": 1, "ipv6": 0}}
        self.check_case({**counts, "dispatch_mode": "disabled"}, skipped=True)
        self.check_case(counts, host="192.0.2.1", skipped=True)
        self.check_case(counts, port=443, protocol="tcp", skipped=True)
        self.check_case(counts, protocol="tcp", skipped=True)


if __name__ == "__main__":
    unittest.main()
