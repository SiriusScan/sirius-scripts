#!/usr/bin/env python3
"""Run the host module with offline, caller-supplied trace measurements."""

import json
import os
from pathlib import Path
import subprocess
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "targets-traceroute.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
confidence_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if confidence_cli and confidence_cli not in CLIS:
    CLIS.append(confidence_cli)


def measurement(count, complete):
    return {"trace_hops": {"count": count, "complete": complete}}


class TargetsTracerouteTest(unittest.TestCase):
    def invoke(self, cli, *flags):
        run = subprocess.run(
            [cli, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertNotIn("198.51.100.20", run.stdout + run.stderr)
        return json.loads(run.stdout)

    def check_case(self, args, *, observation=None, reason=None, port=0, skipped=False):
        for cli in CLIS:
            with self.subTest(cli=cli, args=args, port=port):
                result = self.invoke(
                    cli, "--host", "192.0.2.77", "--port", str(port),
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
                        "observations": {},
                    },
                }
                if observation is not None:
                    count, complete = observation
                    data["assessment"]["observations"] = {
                        "responding_intermediate_ip_count": count,
                        "trace_complete": complete,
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

    def test_observed_complete_and_partial_counts(self):
        for count, complete in ((2, True), (2, False), (0, True), (0, False), (29, True), (30, False)):
            self.check_case(measurement(count, complete), observation=(count, complete))
        self.check_case({**measurement(1, True), "dispatch_mode": "permissive"}, observation=(1, True))

    def test_missing_measurement(self):
        self.check_case({}, reason="missing_measurement")

    def test_malformed_measurement(self):
        for args in (
            {"trace_hops": "198.51.100.20"}, {"trace_hops": {}},
            {"trace_hops": {"count": 0}}, {"trace_hops": {"complete": False}},
            {"trace_hops": {"count": 1, "complete": True, "addresses": ["198.51.100.20"]}},
            measurement(-1, False), measurement(1.5, True), measurement("1", False),
            measurement(True, False), measurement(0, "false"),
            measurement(30, True), measurement(31, False),
        ):
            self.check_case(args, reason="invalid_measurement")

    def test_dispatch_and_unknown_args(self):
        self.check_case(measurement(1, False), port=443, skipped=True)
        self.check_case({**measurement(1, False), "dispatch_mode": "disabled"}, skipped=True)
        self.check_case({**measurement(1, False), "dispatch_mode": "other"}, reason="invalid_args")
        self.check_case({**measurement(1, False), "address": "198.51.100.20"}, reason="invalid_args")


if __name__ == "__main__":
    unittest.main()
