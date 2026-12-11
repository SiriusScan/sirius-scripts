#!/usr/bin/env python3
"""Exercise the DB2 discovery release host task with offline measurements."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "broadcast-db2-discover.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
confidence_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if confidence_cli and confidence_cli not in CLIS:
    CLIS.append(confidence_cli)


def measurement(release):
    return {"db2_discovery": {"release": release}}


class DB2DiscoveryTest(unittest.TestCase):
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

    def check_case(self, args, *, release=None, reason=None, port=0, skipped=False):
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
                data = {
                    "schema_version": 1,
                    "assessment": {
                        "verdict": "unknown",
                        "outcome": "inconclusive" if reason else "observed",
                        "observations": {} if reason else {"release": release},
                    },
                }
                if not reason:
                    data["assessment"]["source"] = "nmap_service_detection"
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

    def test_observed_release(self):
        self.check_case(measurement("9.07.0"), release="9.07.0")
        longest = "9.07." + "1" * 73
        self.check_case(measurement(longest), release=longest)
        self.check_case(
            {**measurement("8.01.002"), "dispatch_mode": "permissive"},
            release="8.01.002",
        )

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")

    def test_invalid_measurement(self):
        for args in (
            {"db2_discovery": "9.07.0"},
            {"db2_discovery": []},
            {"db2_discovery": {}},
            {"db2_discovery": {"release": "9.07.0", "hostname": "private-sentinel"}},
            {"db2_discovery": {"release": "9.07.0", "cpe": "private-sentinel"}},
            *(
                measurement(value) for value in (
                    9.07, True, None, [], "", "9.07." + "1" * 74, "10.05.0", "09.07.0", "9.7.0",
                    "9.007.0", "9.07.", "9.07.0.1", "9.07.-1", "9.07.０",
                    " 9.07.0", "9.07.0\n", "IBM DB2 v9.07.0", "SQL09070",
                )
            ),
        ):
            self.check_case(args, reason="invalid_measurement")

    def test_invalid_args(self):
        self.check_case(
            {**measurement("9.07.0"), "credentials": "private-sentinel"},
            reason="invalid_args",
        )
        self.check_case(
            {**measurement("9.07.0"), "dispatch_mode": "private-sentinel"},
            reason="invalid_args",
        )

    def test_skipped_tasks(self):
        self.check_case(measurement("9.07.0"), port=523, skipped=True)
        self.check_case({**measurement("9.07.0"), "dispatch_mode": "disabled"}, skipped=True)


if __name__ == "__main__":
    unittest.main()
