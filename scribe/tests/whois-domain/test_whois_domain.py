#!/usr/bin/env python3
"""Exercise the host descriptor with offline, scanner-shaped measurements."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "whois-domain.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)

REGISTRATION = {"registration_date": "1990-12-31T23:59:59Z"}
EXPIRATION = {"registry_expiration_date": "2016-12-31T23:59:59Z"}
MEASUREMENT = REGISTRATION | EXPIRATION


class WhoisDomainTest(unittest.TestCase):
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

    def check_case(self, args, *, observations=None, reason=None, port=0, skipped=False):
        for cli in CLIS:
            with self.subTest(cli=cli):
                result = self.invoke(
                    cli, "--host", "xn--fo-5ja.example", "--port", str(port),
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
                    "observations": observations or {},
                }
                expected = {"schema_version": 1, "assessment": assessment}
                if reason:
                    expected["reason"] = {"status": "unknown", "code": reason}
                else:
                    assessment["source"] = "operator_saved_rdap_domain"
                self.assertEqual(result["output"]["data"], expected)

    def test_descriptor_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                self.assertEqual(self.invoke(cli, "--check")["status"], "checked")
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["match"], {})
                self.assertFalse(metadata.get("capabilities"), metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_dates_are_independent(self):
        for fields in (MEASUREMENT, REGISTRATION, EXPIRATION,
                       {"registration_date": "2024-02-29T00:00:00.012345678901Z"},
                       {"registry_expiration_date": "2016-12-31T23:59:60.1Z"}):
            self.check_case(
                {"rdap_domain": fields, "dispatch_mode": "permissive"}, observations=fields
            )
        self.check_case(
            {"rdap_domain": MEASUREMENT | {"registration_date": "private-sentinel"}},
            observations=EXPIRATION,
        )
        self.check_case(
            {"rdap_domain": MEASUREMENT | {"registry_expiration_date": "private-sentinel"}},
            observations=REGISTRATION,
        )

    def test_missing_or_invalid_measurement(self):
        for args in ({}, {"rdap_domain": None}):
            self.check_case(args, reason="missing_measurement")
        for value in (
            {}, [], False, 4, "private-sentinel", {"registration_date": True},
            {"registration_date": "2023-02-29T00:00:00Z"},
            {"registration_date": "1900-02-29T00:00:00Z"},
            {"registration_date": "2024-04-31T00:00:00Z"},
            {"registration_date": "2024-12-31T23:59:60Z"},
            {"registration_date": "2024-01-01T24:00:00Z"},
            {"registration_date": "2024-01-01T00:00:00.10Z"},
            {"registration_date": "2024-01-01T00:00:00+01:00"},
            {"registration_date": "2024-01-01T00:00:00Z\n"},
            {"registration_date": "2024-01-01T00:00:00." + "1" * 236 + "Z"},
        ):
            with self.subTest(value=value):
                self.check_case({"rdap_domain": value}, reason="invalid_measurement")

    def test_rejects_unexpected_fields(self):
        self.check_case(
            {"rdap_domain": MEASUREMENT, "path": "private-sentinel"}, reason="invalid_args",
        )
        self.check_case(
            {"rdap_domain": MEASUREMENT, "dispatch_mode": "private-sentinel"},
            reason="invalid_args",
        )
        for key in ("contact", "last_changed", "registrar_expiration_date", "status", "domain"):
            self.check_case(
                {"rdap_domain": MEASUREMENT | {key: "private-sentinel"}},
                reason="invalid_measurement",
            )

    def test_endpoints_and_disabled_hosts_are_skipped(self):
        self.check_case({"rdap_domain": MEASUREMENT}, port=443, skipped=True)
        self.check_case({"rdap_domain": MEASUREMENT, "dispatch_mode": "disabled"}, skipped=True)


if __name__ == "__main__":
    unittest.main()
