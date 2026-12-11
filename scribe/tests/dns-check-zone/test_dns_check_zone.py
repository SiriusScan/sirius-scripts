#!/usr/bin/env python3
"""Replay the scanner's reduced SOA timer argument through the Scribe CLI."""

import json
import os
from pathlib import Path
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "dns-check-zone.lua"
BASELINE = SCRIPT.parents[2] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)

FIELDS = ("refresh_seconds", "retry_seconds", "expire_seconds")
LOWER = dict(zip(FIELDS, (1200, 180, 1209600)))


class DNSTimerTest(unittest.TestCase):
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

    def check_case(self, args, *, expected=None, reason=None, port=0, skipped=False):
        for cli in CLIS:
            with self.subTest(cli=cli):
                result = self.invoke(
                    cli, "--host", "198.51.100.53", "--port", str(port),
                    "--protocol", "udp" if port else "", "--args", json.dumps(args),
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
                    "observations": expected or {},
                }
                data = {"schema_version": 1, "assessment": assessment}
                if reason:
                    data["reason"] = {"status": "unknown", "code": reason}
                else:
                    assessment["source"] = "operator_saved_soa_pcap"
                self.assertEqual(result["output"]["data"], data)

    def test_descriptor_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                self.assertEqual(self.invoke(cli, "--check")["status"], "checked")
                metadata = self.invoke(cli, "--list-modules")
                self.assertEqual(metadata["match"], {})
                self.assertFalse(metadata.get("capabilities"), metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_legacy_comparisons(self):
        cases = (
            ((1200, 180, 1209600), (True, True, True)),
            ((43200, 180, 2419200), (True, True, True)),
            ((1199, 179, 1209599), (False, False, False)),
            ((43201, 181, 2419201), (False, True, False)),
            ((86400, 900, 2419200), (False, True, True)),
            ((0, 0, 0), (False, False, False)),
            ((4294967295,) * 3, (False, True, False)),
        )
        for seconds, verdicts in cases:
            with self.subTest(seconds=seconds):
                measurement = dict(zip(FIELDS, seconds))
                observations = dict(measurement)
                for name, meets in zip(FIELDS, verdicts):
                    observations[name.removesuffix("_seconds") + "_meets_legacy_advisory"] = meets
                self.check_case({"soa_timers": measurement}, expected=observations)

    def test_observation_time(self):
        for timestamp in ("2026-12-11T12:34:58.123456789Z", "2024-02-29T12:34:56Z"):
            measurement = dict(LOWER, observed_at=timestamp)
            expected = dict(
                measurement, refresh_meets_legacy_advisory=True,
                retry_meets_legacy_advisory=True, expire_meets_legacy_advisory=True,
            )
            self.check_case({"soa_timers": measurement, "dispatch_mode": "permissive"}, expected=expected)

    def test_unusable_evidence(self):
        for args in ({}, {"soa_timers": None}):
            self.check_case(args, reason="missing_measurement")
        for invalid in (
            {}, [], True, "private-sentinel", [1200, 180, 1209600],
            dict(LOWER, refresh_seconds=-1), dict(LOWER, retry_seconds="180"),
            dict(LOWER, expire_seconds=4294967296), dict(LOWER, expire_seconds=1209600.5),
            dict(LOWER, refresh_seconds=True), dict(LOWER, peer="private-sentinel"),
            dict(LOWER, observed_at="private-sentinel"), dict(LOWER, observed_at="2026-02-29T12:00:00Z"),
            dict(LOWER, observed_at="2026-12-11T12:34:58.1234567890Z"),
        ):
            with self.subTest(invalid=invalid):
                self.check_case({"soa_timers": invalid}, reason="invalid_measurement")
        self.check_case({"path": "private-sentinel"}, reason="invalid_args")
        self.check_case({"dispatch_mode": "private-sentinel"}, reason="invalid_args")

    def test_skipped_dispatch(self):
        args = {"soa_timers": LOWER}
        self.check_case(args, port=53, skipped=True)
        self.check_case(dict(args, dispatch_mode="disabled"), skipped=True)


if __name__ == "__main__":
    unittest.main()
