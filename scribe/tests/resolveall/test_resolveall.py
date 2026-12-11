#!/usr/bin/env python3
"""Exercise resolveall on supplied host facts with the baseline and confidence CLIs."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "resolveall.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
confidence_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if confidence_cli and confidence_cli not in CLIS:
    CLIS.append(confidence_cli)


def measurement(count):
    return {"dns_resolution": {"other_address_count": count}}


class ResolveAllTest(unittest.TestCase):
    def invoke(self, cli, *flags):
        run = subprocess.run(
            [cli, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertNotIn("private.example.test", run.stdout + run.stderr)
        self.assertNotIn("192.0.2.99", run.stdout + run.stderr)
        return json.loads(run.stdout)

    def check_case(self, args, *, count=None, reason=None, port=0, skipped=False):
        for cli in CLIS:
            with self.subTest(cli=cli, args=args, port=port):
                result = self.invoke(
                    cli, "--host", "192.0.2.1", "--port", str(port),
                    "--protocol", "tcp" if port else "", "--args", json.dumps(args),
                )
                self.assertEqual(result["target"].get("port", 0), port, result)
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertFalse(result["output"].get("findings"), result)
                self.assertFalse(result.get("logs"), result)
                if skipped:
                    self.assertEqual(result["status"], "skipped", result)
                    self.assertFalse(result["output"].get("data"), result)
                    continue
                self.assertEqual(result["status"], "completed", result)
                data = {
                    "schema_version": 1,
                    "assessment": {
                        "verdict": "unknown",
                        "outcome": "inconclusive" if reason else "observed",
                        "observations": {} if reason else {"other_address_count": count},
                    },
                }
                if reason:
                    data["reason"] = {"status": "unknown", "code": reason}
                self.assertEqual(result["output"]["data"], data)

    def test_syntax_and_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                self.assertEqual(self.invoke(cli, "--check")["status"], "checked")
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["dialect"], "sirius")
                self.assertEqual(metadata["match"], {})
                self.assertFalse(metadata.get("warnings"))
                self.assertFalse(metadata.get("capabilities"))

    def test_counts_and_missing_measurement(self):
        self.check_case(measurement(3), count=3)
        self.check_case({**measurement(0), "dispatch_mode": "permissive"}, count=0)
        self.check_case({}, reason="missing_measurement")

    def test_invalid_measurements(self):
        for args in (
            {"dns_resolution": "private.example.test"},
            {"dns_resolution": {}},
            {"dns_resolution": {"other_address_count": 2, "addresses": ["192.0.2.99"]}},
            measurement(-1),
            measurement(1.5),
            measurement("1"),
            measurement(True),
            measurement(9007199254740992),
        ):
            self.check_case(args, reason="invalid_measurement")

    def test_invalid_args(self):
        self.check_case({**measurement(2), "hostname": "private.example.test"}, reason="invalid_args")
        self.check_case({**measurement(2), "dispatch_mode": "private.example.test"}, reason="invalid_args")

    def test_skip_endpoint_and_disabled_host(self):
        self.check_case(measurement(1), port=22, skipped=True)
        self.check_case({**measurement(1), "dispatch_mode": "disabled"}, skipped=True)


if __name__ == "__main__":
    unittest.main()
