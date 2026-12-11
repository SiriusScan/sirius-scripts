#!/usr/bin/env python3
"""Exercise the native scan inventory module with offline synthetic facts."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "duplicates.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)


def measurement(expected, *pairs, **args):
    return {
        "mac_groups": {
            "expected_hosts": expected,
            "hosts": [{"id": host_id, "group": group} for host_id, group in pairs],
        },
        **args,
    }


def observed(expected, measured, groups, shared_hosts):
    return {
        "expected_hosts": expected,
        "measured_hosts": measured,
        "coverage_complete": expected == measured,
        "shared_group_count": groups,
        "hosts_in_shared_groups": shared_hosts,
    }


class DuplicatesTest(unittest.TestCase):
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

    def check_case(
        self, args, *, observations=None, reason=None, skipped=False,
        host="scan", port=0, protocol="",
    ):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as facts:
            json.dump([{"host": host, "port": port, "protocol": protocol}], facts)
            facts.flush()
            for cli in CLIS:
                with self.subTest(cli=cli):
                    result = self.invoke(cli, "--facts", facts.name, "--args", json.dumps(args))
                    self.assertEqual(result["target"]["host"], host)
                    self.assertEqual(result["target"].get("port", 0), port)
                    self.assertEqual(result["target"].get("protocol", ""), protocol)
                    self.assertEqual(result["verdict"], "unknown", result)
                    self.assertFalse(result["output"].get("findings"), result)
                    self.assertFalse(result.get("logs"), result)
                    if skipped:
                        self.assertEqual(result["status"], "skipped", result)
                        self.assertFalse(result["output"].get("data"), result)
                        continue
                    self.assertEqual(result["status"], "completed", result)
                    expected = {
                        "schema_version": 1,
                        "assessment": {
                            "verdict": "unknown",
                            "outcome": "inconclusive" if reason else "observed",
                            "observations": {"coverage_complete": False} if reason else observations,
                        },
                    }
                    if reason:
                        expected["reason"] = {"status": "unknown", "code": reason}
                    self.assertEqual(result["output"]["data"], expected)

    def test_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                checked = self.invoke(cli, "--check")
                self.assertEqual(checked["status"], "checked", checked)
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["dialect"], "sirius", metadata)
                self.assertEqual(metadata["match"], {}, metadata)
                self.assertFalse(metadata.get("capabilities"), metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_two_matching_hosts(self):
        self.check_case(measurement(2, (2, 42), (1, 42)), observations=observed(2, 2, 1, 2))

    def test_distinct_hosts(self):
        self.check_case(
            measurement(2, (1, 65536), (2, 1), dispatch_mode="permissive"),
            observations=observed(2, 2, 0, 0),
        )

    def test_multiple_groups_and_ties(self):
        self.check_case(
            measurement(6, (6, 8), (2, 3), (3, 7), (1, 8), (4, 3), (5, 8)),
            observations=observed(6, 6, 2, 5),
        )
        self.check_case(
            measurement(4, (1, 8), (2, 3), (3, 3), (4, 8)),
            observations=observed(4, 4, 2, 4),
        )

    def test_partial_coverage(self):
        self.check_case(
            measurement(65536, (65536, 42), (2, 42)), observations=observed(65536, 2, 1, 2)
        )
        self.check_case(measurement(5, (2, 8), (4, 7)), observations=observed(5, 2, 0, 0))
        self.check_case(measurement(3, (3, 1)), observations=observed(3, 1, 0, 0))

    def test_missing_and_empty_measurements(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case(measurement(2), reason="missing_measurement")
        self.check_case(measurement(0), observations=observed(0, 0, 0, 0))

    def test_duplicate_ids_invalidate_the_frame(self):
        for group in (8, 3):
            with self.subTest(group=group):
                self.check_case(
                    measurement(4, (1, 8), (2, 8), (1, group)), reason="invalid_measurement"
                )

    def test_payload_bounds(self):
        self.check_case({"mac_groups": {"input_limit": True}}, reason="input_limit")
        self.check_case(
            measurement(256, *((i, 10) for i in range(1, 257))),
            observations=observed(256, 256, 1, 256),
        )
        self.check_case(
            measurement(257, *((i, 10) for i in range(1, 258))), reason="input_limit"
        )

    def test_invalid_measurements(self):
        for payload in (
            "private-sentinel",
            [],
            {"hosts": []},
            {"expected_hosts": 2},
            {"expected_hosts": 2, "hosts": [], "private-sentinel": True},
            {"expected_hosts": 2, "hosts": {"1": {"id": 1, "group": 1}}},
            {"expected_hosts": 2, "hosts": ["private-sentinel"]},
            {"expected_hosts": 2, "hosts": [{"id": 1, "group": 1, "ip": "private-sentinel"}]},
            {"expected_hosts": 2, "hosts": [{"id": 1}]},
            {"expected_hosts": 2, "hosts": [{"group": 1}]},
        ):
            with self.subTest(payload=payload):
                self.check_case({"mac_groups": payload}, reason="invalid_measurement")

        for count in (-1, 65537, 1.5, False, "2"):
            with self.subTest(count=count):
                self.check_case(measurement(count), reason="invalid_measurement")

        for host_id, group in ((0, 1), (3, 1), (1.5, 1), ("1", 1), (1, 0), (1, 65537),
                               (1, 1.5), (1, False), (1, "private-sentinel")):
            with self.subTest(host_id=host_id, group=group):
                self.check_case(measurement(2, (2, 1), (host_id, group)), reason="invalid_measurement")

    def test_invalid_arguments(self):
        self.check_case(measurement(0, dispatch_mode="private-sentinel"), reason="invalid_args")
        self.check_case(measurement(0, extra="private-sentinel"), reason="invalid_args")

    def test_rule_skips_disabled_and_wrong_targets(self):
        self.check_case(measurement(2, (1, 8), (2, 8), dispatch_mode="disabled"), skipped=True)
        args = measurement(2, (1, 8), (2, 8))
        self.check_case(args, host="192.0.2.1", skipped=True)
        self.check_case(args, host="192.0.2.1", port=80, protocol="tcp", skipped=True)
        self.check_case(args, port=80, skipped=True)
        self.check_case(args, protocol="tcp", skipped=True)


if __name__ == "__main__":
    unittest.main()
