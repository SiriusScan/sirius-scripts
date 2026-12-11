#!/usr/bin/env python3
"""Exercise the host descriptor with scanner-shaped arguments."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "tor-consensus-checker.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)


class TorConsensusCheckerTest(unittest.TestCase):
    def invoke(self, cli, *flags):
        result = subprocess.run(
            [cli, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertNotIn("private-sentinel", result.stderr + result.stdout)
        return json.loads(result.stdout)

    def check_case(self, args, *, listed=None, reason=None, port=0):
        for cli in CLIS:
            with self.subTest(cli=cli):
                result = self.invoke(
                    cli, "--host", "192.0.2.1", "--port", str(port),
                    "--protocol", "tcp" if port else "", "--args", json.dumps(args),
                )
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertFalse(result["output"].get("findings"), result)
                self.assertFalse(result.get("logs"), result)
                if port:
                    self.assertEqual(result["status"], "skipped", result)
                    self.assertFalse(result["output"].get("data"), result)
                    continue
                self.assertEqual(result["status"], "completed", result)
                assessment = {
                    "verdict": "unknown",
                    "outcome": "inconclusive" if reason else "observed",
                    "observations": {},
                }
                expected = {"schema_version": 1, "assessment": assessment}
                if reason:
                    expected["reason"] = {"status": "unknown", "code": reason}
                else:
                    assessment["source"] = "operator_tor_consensus_snapshot"
                    assessment["observations"]["listed_in_consensus"] = listed
                data = result["output"]["data"]
                self.assertEqual(data, expected)
                if not reason:
                    self.assertIs(
                        data["assessment"]["observations"]["listed_in_consensus"], listed
                    )

    def test_descriptor_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                self.assertEqual(self.invoke(cli, "--check")["status"], "checked")
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["match"], {})
                self.assertFalse(metadata.get("capabilities"), metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_both_boolean_observations(self):
        for listed in (True, False):
            self.check_case(
                {"tor_consensus": {"listed_in_consensus": listed}}, listed=listed
            )

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case({"tor_consensus": None}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for invalid in (
            {}, [], True, False, "true", [True],
            {"listed_in_consensus": None},
            {"listed_in_consensus": "false"},
            {"listed_in_consensus": 0},
            {"listed_in_consensus": {}},
            {"listed_in_consensus": False, "path": "private-sentinel"},
            {"listed_in_consensus": True, "identity": "private-sentinel"},
        ):
            with self.subTest(invalid=invalid):
                self.check_case({"tor_consensus": invalid}, reason="invalid_measurement")

    def test_rejects_per_task_snapshot(self):
        self.check_case(
            {"snapshot_path": "private-sentinel", "tor_consensus": {"listed_in_consensus": True}},
            reason="invalid_args",
        )

    def test_endpoint_is_skipped(self):
        self.check_case({"tor_consensus": {"listed_in_consensus": True}}, port=443)


if __name__ == "__main__":
    unittest.main()
