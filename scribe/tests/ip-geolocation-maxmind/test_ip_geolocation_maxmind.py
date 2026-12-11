#!/usr/bin/env python3
"""Exercise the host descriptor with synthetic arguments and no scanner."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "ip-geolocation-maxmind.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)


class IPGeolocationMaxMindTest(unittest.TestCase):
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

    def check_case(self, args, *, host="192.0.2.1", code=None, reason=None, port=0):
        for cli in CLIS:
            with self.subTest(cli=cli):
                result = self.invoke(
                    cli, "--host", host, "--port", str(port),
                    "--protocol", "tcp" if port else "", "--args", json.dumps(args),
                )
                self.assertEqual(result["target"]["host"], host)
                self.assertEqual(result["target"].get("port", 0), port)
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertFalse(result["output"].get("findings"), result)
                self.assertFalse(result.get("logs"), result)
                if port:
                    self.assertEqual(result["status"], "skipped", result)
                    self.assertFalse(result["output"].get("data"), result)
                    continue
                self.assertEqual(result["status"], "completed", result)
                expected = {
                    "schema_version": 1,
                    "assessment": {
                        "verdict": "unknown",
                        "outcome": "inconclusive" if reason else "observed",
                        "observations": {"country_iso_code": code} if code else {},
                    },
                }
                if reason:
                    expected["reason"] = {"status": "unknown", "code": reason}
                self.assertEqual(result["output"]["data"], expected)

    def test_descriptor_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                self.assertEqual(self.invoke(cli, "--check")["status"], "checked")
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["match"], {})
                self.assertFalse(metadata.get("capabilities"), metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_country_attribution(self):
        self.check_case({"ip_country": {"country_iso_code": "GB"}}, code="GB")
        self.check_case(
            {"ip_country": {"country_iso_code": "SE"}}, host="2001:db8::1", code="SE",
        )

    def test_endpoint_is_skipped(self):
        self.check_case({"ip_country": {"country_iso_code": "GB"}}, port=443)

    def test_missing_attribution(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case({"ip_country": None}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for invalid in (
            {}, [], False, "GB", ["GB"],
            {"country_iso_code": "GB", "registered_country": "US"},
            *({"country_iso_code": code} for code in
              ("", "G", "GBR", "gb", "G1", "É", "ÉB", "GB\n", 42, False, [], None)),
        ):
            with self.subTest(invalid=invalid):
                self.check_case({"ip_country": invalid}, reason="invalid_measurement")

    def test_rejects_per_task_database_path(self):
        self.check_case(
            {"ip_country": {"country_iso_code": "GB"}, "maxmind_db": "private-sentinel"},
            reason="invalid_args",
        )
        self.check_case(
            {"ip_country": {"country_iso_code": "GB", "path": "private-sentinel"}},
            reason="invalid_measurement",
        )


if __name__ == "__main__":
    unittest.main()
