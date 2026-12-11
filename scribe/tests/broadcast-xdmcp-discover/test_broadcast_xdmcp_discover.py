#!/usr/bin/env python3
"""Exercise the XDMCP willingness host task with offline measurements."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "broadcast-xdmcp-discover.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
confidence_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if confidence_cli and confidence_cli not in CLIS:
    CLIS.append(confidence_cli)


def measurement(willing):
    return {"xdmcp_willingness": {"willing": willing}}


class BroadcastXDMCPDiscoverTest(unittest.TestCase):
    def invoke(self, cli, *flags):
        run = subprocess.run(
            [cli, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertNotIn("private-sentinel", run.stdout + run.stderr)
        return json.loads(run.stdout)

    def check_case(self, args, *, willing=None, reason=None, port=0, skipped=False):
        for cli in CLIS:
            with self.subTest(cli=cli, args=args, port=port):
                result = self.invoke(
                    cli, "--host", "192.0.2.42", "--port", str(port),
                    "--protocol", "udp" if port else "", "--args", json.dumps(args),
                )
                self.assertEqual(result["target"].get("port", 0), port)
                self.assertEqual(result["verdict"], "unknown")
                self.assertFalse(result["output"].get("findings"))
                self.assertFalse(result.get("logs"))
                if skipped:
                    self.assertEqual(result["status"], "skipped")
                    self.assertFalse(result["output"].get("data"))
                    continue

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
                        observations={"willing": willing},
                    )
                    self.assertIs(actual["assessment"]["observations"]["willing"], willing)
                self.assertEqual(actual, expected)

    def test_syntax_and_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                self.assertEqual(self.invoke(cli, "--check")["status"], "checked")
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["dialect"], "sirius")
                self.assertEqual(metadata["match"], {})
                self.assertFalse(metadata.get("warnings"))
                self.assertFalse(metadata.get("capabilities"))

    def test_willing_and_unwilling(self):
        self.check_case(measurement(True), willing=True)
        self.check_case({**measurement(False), "dispatch_mode": "permissive"}, willing=False)

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for args in (
            {"xdmcp_willingness": False},
            {"xdmcp_willingness": []},
            {"xdmcp_willingness": {}},
            {"xdmcp_willingness": {"willing": True, "status": "private-sentinel"}},
            measurement(0), measurement(1), measurement("false"), measurement(None),
        ):
            self.check_case(args, reason="invalid_measurement")

    def test_invalid_args(self):
        self.check_case({**measurement(True), "status": "private-sentinel"}, reason="invalid_args")
        self.check_case({**measurement(True), "dispatch_mode": "private-sentinel"}, reason="invalid_args")

    def test_skipped_tasks(self):
        self.check_case(measurement(True), port=177, skipped=True)
        self.check_case({**measurement(False), "dispatch_mode": "disabled"}, skipped=True)


if __name__ == "__main__":
    unittest.main()
