#!/usr/bin/env python3
"""Exercise the host descriptor with synthetic arguments and no scanner."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "asn-query.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)


class ASNQueryTest(unittest.TestCase):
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

    def check_case(self, args, *, host="192.0.2.1", asn=None, reason=None, port=0):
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
                        "observations": {"autonomous_system_number": asn} if asn is not None else {},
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

    def test_asn_attribution(self):
        for host, asn in (("192.0.2.1", 15169), ("2001:db8::1", 6730),
                          ("192.0.2.1", 1), ("192.0.2.1", 4294967294)):
            with self.subTest(host=host, asn=asn):
                self.check_case({"ip_asn": {"autonomous_system_number": asn}}, host=host, asn=asn)

    def test_endpoint_is_skipped(self):
        self.check_case({"ip_asn": {"autonomous_system_number": 15169}}, port=443)

    def test_missing_attribution(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case({"ip_asn": None}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for invalid in (
            {}, [], False, 15169, [15169],
            *({"autonomous_system_number": asn} for asn in
              ("15169", "AS15169", 0, -1, 65535, 4294967295, 4294967296, 10.5, False, [], None)),
        ):
            with self.subTest(invalid=invalid):
                self.check_case({"ip_asn": invalid}, reason="invalid_measurement")

    def test_rejects_additional_inputs(self):
        attribution = {"autonomous_system_number": 15169}
        self.check_case(
            {"ip_asn": attribution, "maxmind_db": "private-sentinel"},
            reason="invalid_args",
        )
        for key in ("path", "autonomous_system_organization", "prefix", "peers"):
            with self.subTest(key=key):
                self.check_case(
                    {"ip_asn": {**attribution, key: "private-sentinel"}},
                    reason="invalid_measurement",
                )


if __name__ == "__main__":
    unittest.main()
