#!/usr/bin/env python3
"""Exercise the offline host descriptor without any target contacts."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "whois-ip.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)
MEASUREMENT = {"registry": "apnic", "snapshot_date": "2024-02-29"}


class WhoisIPTest(unittest.TestCase):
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

    def check_case(self, args, *, host="192.0.2.3", port=0, observation=None, reason=None):
        for cli in CLIS:
            with self.subTest(cli=cli):
                result = self.invoke(
                    cli, "--host", host, "--port", str(port),
                    "--protocol", "tcp" if port else "", "--args", json.dumps(args),
                )
                self.assertEqual(result["target"]["host"], host)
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
                    "observations": observation or {},
                }
                expected = {"schema_version": 1, "assessment": assessment}
                if reason:
                    expected["reason"] = {"status": "unknown", "code": reason}
                else:
                    assessment["source"] = "operator_rir_delegated_snapshot"
                self.assertEqual(result["output"]["data"], expected)

    def test_descriptor_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                self.assertEqual(self.invoke(cli, "--check")["status"], "checked")
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["match"], {})
                self.assertFalse(metadata.get("capabilities"), metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_host_measurements(self):
        for registry, host in (
            ("afrinic", "192.0.2.3"), ("apnic", "2001:db8::f"), ("arin", "192.0.2.3"),
            ("lacnic", "198.51.100.1"), ("ripencc", "203.0.113.1"),
        ):
            with self.subTest(registry=registry):
                fields = {**MEASUREMENT, "registry": registry}
                self.check_case({"rir_allocation": fields}, host=host, observation=fields)

    def test_endpoint_is_skipped(self):
        self.check_case({"rir_allocation": MEASUREMENT}, port=443)

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case({"rir_allocation": None}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for value in (
            {}, [], False, 4, "private-sentinel", {"registry": "apnic"},
            *({**MEASUREMENT, "registry": registry} for registry in ("iana", "APNIC", "", True, {})),
            *({**MEASUREMENT, "snapshot_date": date} for date in
              ("20240229", "2023-02-29", "1900-02-29", "0000-01-01", "2024-13-01",
               "2024-04-31", "2024-01-00", "2024-02-29\n", 20240229, {})),
        ):
            with self.subTest(value=value):
                self.check_case({"rir_allocation": value}, reason="invalid_measurement")

    def test_rejects_unexpected_fields(self):
        self.check_case(
            {"rir_allocation": MEASUREMENT, "path": "private-sentinel"}, reason="invalid_args",
        )
        for field in ("address", "prefix", "country", "organization", "opaque_id"):
            with self.subTest(field=field):
                self.check_case(
                    {"rir_allocation": {**MEASUREMENT, field: "private-sentinel"}},
                    reason="invalid_measurement",
                )


if __name__ == "__main__":
    unittest.main()
