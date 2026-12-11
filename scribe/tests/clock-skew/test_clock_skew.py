#!/usr/bin/env python3
"""Run the host reduction against supplied facts in the native CLI."""

import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "clock-skew.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)

MAX_DELTA = 315537897599
MAX_SRTT = 2147483647


def sample(delta, port=80, source="http-date"):
    return {"source": source, "port": port, "delta_seconds": delta}


def measurement(*samples, srtt=None, **args):
    collection = {"samples": samples}
    if srtt is not None:
        collection["srtt_us"] = srtt
    return {"clock_samples": collection, **args}


class ClockSkewTest(unittest.TestCase):
    def invoke(self, cli, *flags, ok=True):
        run = subprocess.run(
            [cli, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run.returncode, 0 if ok else 1, run.stderr + run.stdout)
        return run

    def check_case(self, args, *, stats=None, reported_srtt=False, reason=None, port=0,
                   skipped=False, host_flags=False):
        protocol = "tcp" if port else ""
        for cli in CLIS:
            with self.subTest(cli=cli):
                if host_flags:
                    run = self.invoke(
                        cli, "--host", "192.0.2.1", "--port", str(port), "--protocol", protocol,
                        "--args", json.dumps(args),
                    )
                else:
                    with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as facts:
                        json.dump([{"host": "192.0.2.1", "port": port, "protocol": protocol}], facts)
                        facts.flush()
                        run = self.invoke(cli, "--facts", facts.name, "--args", json.dumps(args))

                result = json.loads(run.stdout)
                self.assertEqual(result["target"].get("port", 0), port)
                self.assertEqual(result["target"].get("protocol", ""), protocol)
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertFalse(result["output"].get("findings"), result)
                self.assertFalse(result.get("logs"), result)
                for value in ("private-sentinel", "http-date", "ssl-date"):
                    self.assertNotIn(value, run.stdout + run.stderr)
                if skipped:
                    self.assertEqual(result["status"], "skipped", result)
                    self.assertFalse(result["output"].get("data"), result)
                    continue

                self.assertEqual(result["status"], "completed", result)
                data = result["output"]["data"]
                self.assertEqual(data["schema_version"], 1, result)
                expected_observations = {}
                if stats is not None:
                    fields = ("count", "mean_seconds", "stddev_seconds", "median_seconds")
                    expected_observations = dict(zip(fields, stats))
                    expected_observations["srtt_basis"] = (
                        "reported_host_srtt" if reported_srtt else "unavailable"
                    )
                    observations = data["assessment"]["observations"]
                    for field in fields:
                        self.assertIs(type(observations[field]), int, result)
                    self.assertIsNone(re.search(r":\s*-0(?=[,}])", run.stdout), run.stdout)
                self.assertEqual(data["assessment"], {
                    "verdict": "unknown",
                    "outcome": "inconclusive" if reason else "observed",
                    "observations": expected_observations,
                })
                if reason:
                    self.assertEqual(set(data), {"schema_version", "assessment", "reason"})
                    self.assertEqual(data["reason"], {"status": "unknown", "code": reason})
                else:
                    self.assertEqual(set(data), {"schema_version", "assessment"})

    def test_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                checked = json.loads(self.invoke(cli, "--check").stdout)
                self.assertEqual(checked["status"], "checked", checked)
                metadata = json.loads(self.invoke(cli, "--list-modules").stdout)
                self.assertEqual(metadata["dialect"], "sirius", metadata)
                self.assertEqual(metadata["match"], {}, metadata)
                self.assertFalse(metadata.get("capabilities"), metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_upstream_fixtures(self):
        self.check_case(measurement(
            sample(6), sample(-2, 80, "ssl-date"), sample(8, 8080), sample(3, 443, "ssl-date"),
            srtt=400000, dispatch_mode="permissive",
        ), stats=(4, 3, 4, 2), reported_srtt=True)
        self.check_case(measurement(sample(-2), srtt=400000), stats=(1, -2, 0, -2),
                        reported_srtt=True, host_flags=True)
        self.check_case(measurement(sample(-4), sample(-2, 81), sample(1, 82), srtt=400000),
                        stats=(3, -1, 2, -2), reported_srtt=True)

    def test_sample_deviation_lower_median_and_outlier(self):
        cases = (
            ([0, 3], (2, 1, 2, 0)),
            ([12, 10, 0, 8], (4, 7, 5, 8)),
            ([0, 0, 1000, 0], (4, 250, 500, 0)),
        )
        for deltas, expected in cases:
            with self.subTest(deltas=deltas):
                self.check_case(measurement(*(sample(delta, port)
                                              for port, delta in enumerate(deltas, 1))),
                                stats=expected)

    def test_zero_and_srtt_basis(self):
        self.check_case(measurement(sample(0)), stats=(1, 0, 0, 0))
        self.check_case(measurement(sample(0), srtt=0), stats=(1, 0, 0, 0), reported_srtt=True)
        self.check_case(measurement(sample(0), srtt=400000), stats=(1, 0, 0, 0), reported_srtt=True)
        self.check_case(measurement(sample(0, 65535, "ssl-date"), srtt=MAX_SRTT),
                        stats=(1, -1073, 0, -1073), reported_srtt=True)

    def test_precision_at_integer_boundaries(self):
        self.check_case(measurement(sample(MAX_DELTA), sample(MAX_DELTA - 2, 81),
                                    sample(MAX_DELTA - 1, 82), srtt=1),
                        stats=(3, MAX_DELTA - 2, 1, MAX_DELTA - 2), reported_srtt=True)
        self.check_case(measurement(sample(-MAX_DELTA), srtt=1999999),
                        stats=(1, -MAX_DELTA, 0, -MAX_DELTA), reported_srtt=True)
        # The exact variance is 58063278153^2 - 2/3.
        self.check_case(measurement(sample(0), sample(100568547815, 81), sample(0, 82)),
                        stats=(3, 33522849271, 58063278152, 0))

    def test_sample_limit_and_wide_variance(self):
        samples = [sample(MAX_DELTA if port % 2 else -MAX_DELTA, port) for port in range(1, 257)]
        deviation = math.isqrt(256 * MAX_DELTA**2 // 255)
        self.check_case(measurement(*samples), stats=(256, 0, deviation, -MAX_DELTA))
        self.check_case(measurement(*samples, sample(0, 257)), reason="input_limit")

    def test_missing_and_malformed_collections(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case(measurement(), reason="missing_measurement")
        for collection in (
            "private-sentinel",
            {},
            {"samples": "private-sentinel"},
            {"samples": {"2": sample(1)}},
            {"samples": [], "private-sentinel": True},
            *({"samples": [sample(1)], "srtt_us": bad}
              for bad in (-1, MAX_SRTT + 1, 0.25, True, "private-sentinel")),
        ):
            with self.subTest(collection=collection):
                self.check_case({"clock_samples": collection}, reason="invalid_measurement")

    def test_invalid_samples_discard_entire_collection(self):
        for bad in (
            "private-sentinel",
            {"port": 81, "delta_seconds": 9},
            {"source": "ssl-date", "port": 81},
            {"source": "ssl-date", "delta_seconds": 9},
            {**sample(3, 81), "protocol": "tcp"},
            sample(1, 81, "private-sentinel"),
            sample(1, 81, False),
            sample(1, 81, {}),
            sample(9),  # Duplicate even with a different delta.
            *(sample(3, port) for port in (0, -1, 65536, 81.0, 81.5, True, "81")),
            *(sample(delta, 81) for delta in (-MAX_DELTA - 1, MAX_DELTA + 1, 1.5, True, "1")),
        ):
            with self.subTest(sample=bad):
                self.check_case(measurement(sample(3), bad), reason="invalid_measurement")

    def test_invalid_args_and_skipped_tasks(self):
        self.check_case({"dispatch_mode": "private-sentinel"}, reason="invalid_args")
        self.check_case({"private-sentinel": "private-sentinel"}, reason="invalid_args")
        self.check_case(measurement(sample(3), dispatch_mode="disabled"), skipped=True)
        self.check_case(measurement(sample(3)), port=443, skipped=True)

    def test_sdk_rejects_null_array_entry(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                run = self.invoke(
                    cli, "--host", "192.0.2.1", "--port", "0", "--protocol", "",
                    "--args", json.dumps(measurement(sample(3), None)), ok=False,
                )
                result = json.loads(run.stdout)
                self.assertEqual(result["status"], "error", result)
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertEqual(result["output"], {})
                self.assertIn("nil array entries cannot be represented in Lua", result["error"])


if __name__ == "__main__":
    unittest.main()
