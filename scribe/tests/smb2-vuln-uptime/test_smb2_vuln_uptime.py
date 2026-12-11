#!/usr/bin/env python3
"""Exercise the SMB uptime host task with offline, caller-supplied inputs."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "smb2-vuln-uptime.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
confidence_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if confidence_cli and confidence_cli not in CLIS:
    CLIS.append(confidence_cli)


def measurement(current=1501211277, boot=1500542989):
    return {"smb_uptime": {"current_unix_s": current, "boot_unix_s": boot}}


class SMBUptimeTest(unittest.TestCase):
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

    def check_case(self, args, *, uptime=None, reason=None, port=0, skipped=False):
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
                        "observations": {} if reason else {"uptime_seconds": uptime},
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

    def test_observed_elapsed_seconds(self):
        self.check_case(measurement(), uptime=668288)
        self.check_case({**measurement(8, 8), "dispatch_mode": "permissive"}, uptime=0)
        self.check_case(measurement(253402300799, -11644473599), uptime=265046774398)

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")

    def test_malformed_measurement(self):
        for args in (
            {"smb_uptime": "private-sentinel"},
            {"smb_uptime": {}},
            {"smb_uptime": {"boot_unix_s": 15}},
            {"smb_uptime": {"current_unix_s": 20}},
            {"smb_uptime": {"current_unix_s": 20, "boot_unix_s": 15, "port": 445}},
            measurement(20.5, 15), measurement(20, 15.5), measurement(20, "15"),
            measurement(True, 15), measurement(20, 0), measurement(20, 21),
            measurement(253402300800, 15), measurement(20, -11644473600),
            measurement(20, -11644473601),
        ):
            self.check_case(args, reason="invalid_measurement")

    def test_unknown_args(self):
        self.check_case({**measurement(), "private-sentinel": True}, reason="invalid_args")
        self.check_case({**measurement(), "dispatch_mode": "private-sentinel"}, reason="invalid_args")

    def test_skip_endpoint_and_disabled_host(self):
        self.check_case(measurement(), port=445, skipped=True)
        self.check_case({**measurement(), "dispatch_mode": "disabled"}, skipped=True)


if __name__ == "__main__":
    unittest.main()
