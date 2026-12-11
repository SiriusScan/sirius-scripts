#!/usr/bin/env python3
"""Exercise the count-only descriptor with scanner-shaped arguments."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "hostmap-crtsh.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)


class HostmapCRTShTest(unittest.TestCase):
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

    def check_case(self, args, *, count=None, reason=None, port=0, skipped=False):
        for cli in CLIS:
            with self.subTest(cli=cli):
                result = self.invoke(
                    cli, "--host", "example.org", "--port", str(port),
                    "--protocol", "tcp" if port else "", "--args", json.dumps(args),
                )
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertFalse(result["output"].get("findings"), result)
                self.assertFalse(result.get("logs"), result)
                if skipped:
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
                    assessment["source"] = "operator_saved_crtsh_response"
                    assessment["observations"]["subdomain_count"] = count
                self.assertEqual(result["output"]["data"], expected)

    def test_descriptor_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                self.assertEqual(self.invoke(cli, "--check")["status"], "checked")
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["match"], {})
                self.assertFalse(metadata.get("capabilities"), metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_observed_counts(self):
        for count in (0, 3, 100000):
            self.check_case(
                {"crtsh_snapshot": {"subdomain_count": count}}, count=count
            )
        self.check_case(
            {"dispatch_mode": "permissive", "crtsh_snapshot": {"subdomain_count": 3}},
            count=3,
        )

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case({"crtsh_snapshot": None}, reason="missing_measurement")

    def test_invalid_measurement(self):
        invalid_measurements = [{}, [], True, "3", [3]]
        invalid_measurements.extend(
            {"subdomain_count": value}
            for value in (None, True, "3", -1, 3.5, 100001, {})
        )
        invalid_measurements.append(
            {"subdomain_count": 3, "names": ["private-sentinel"]}
        )
        for invalid in invalid_measurements:
            with self.subTest(invalid=invalid):
                self.check_case({"crtsh_snapshot": invalid}, reason="invalid_measurement")

    def test_invalid_args(self):
        self.check_case({"path": "private-sentinel"}, reason="invalid_args")
        self.check_case({"dispatch_mode": "private-sentinel"}, reason="invalid_args")

    def test_skipped_dispatch(self):
        args = {"crtsh_snapshot": {"subdomain_count": 2}}
        self.check_case(args, port=443, skipped=True)
        self.check_case(dict(args, dispatch_mode="disabled"), skipped=True)


if __name__ == "__main__":
    unittest.main()
