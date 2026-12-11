#!/usr/bin/env python3
"""Exercise scan-end reduction through the offline Scribe CLI."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "reverse-index.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)


def row(protocol, ports):
    return {"protocol": protocol, "ports": ports}


def host(ordinal, *rows, complete=True):
    return {"id": ordinal, "complete": complete, "rows": rows}


def measurement(expected, *hosts, **args):
    return {"port_index": {"expected_hosts": expected, "hosts": hosts}, **args}


class ReverseIndexTest(unittest.TestCase):
    def invoke(self, cli, *flags, ok=True):
        run = subprocess.run(
            [cli, "--dialect", "sirius", "--script", str(SCRIPT), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run.returncode, 0 if ok else 1, run.stderr + run.stdout)
        return run

    def check_case(
        self, args, *, observed=None, reason=None, target_host="scan", port=0,
        protocol="", skipped=False,
    ):
        for cli in CLIS:
            with self.subTest(cli=cli):
                with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as facts:
                    json.dump([{"host": target_host, "port": port, "protocol": protocol}], facts)
                    facts.flush()
                    run = self.invoke(cli, "--facts", facts.name, "--args", json.dumps(args))
                result = json.loads(run.stdout)
                self.assertEqual(result["target"]["host"], target_host)
                self.assertEqual(result["target"].get("port", 0), port)
                self.assertEqual(result["target"].get("protocol", ""), protocol)
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertFalse(result["output"].get("findings"), result)
                self.assertFalse(result.get("logs"), result)
                self.assertNotIn("private-sentinel", run.stdout + run.stderr)
                if skipped:
                    self.assertEqual(result["status"], "skipped", result)
                    self.assertFalse(result["output"].get("data"), result)
                    continue

                self.assertEqual(result["status"], "completed", result)
                data = result["output"]["data"]
                self.assertEqual(data["schema_version"], 1, result)
                self.assertEqual(
                    data["assessment"],
                    {
                        "verdict": "unknown",
                        "outcome": "inconclusive" if reason else "observed",
                        "observations": {"coverage_complete": False} if reason else observed,
                    },
                )
                if reason:
                    self.assertEqual(data["reason"], {"status": "unknown", "code": reason})
                else:
                    self.assertNotIn("reason", data)

    def test_metadata(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                checked = json.loads(self.invoke(cli, "--check").stdout)
                self.assertEqual(checked["status"], "checked", checked)
                metadata = json.loads(self.invoke(cli, "--list-modules").stdout)
                self.assertEqual(metadata["dialect"], "sirius", metadata)
                self.assertEqual(metadata["match"], {}, metadata)
                self.assertFalse(metadata.get("warnings"), metadata)

    def test_offline_fixture(self):
        self.check_case(
            measurement(
                2,
                host(2, row("tcp", "443")),
                host(1, row("udp", "53,5300-5301"), row("tcp", "443"),
                     row("tcp", "443-443"), row("udp", "5301")),
            ),
            observed={
                "expected_hosts": 2,
                "measured_hosts": 2,
                "coverage_complete": True,
                "counts": {"tcp": {"443": 2}, "udp": {"53": 1, "5300": 1, "5301": 1}},
            },
        )

    def test_port_bounds_and_transport_separation(self):
        self.check_case(
            measurement(1, host(1, row("tcp", "0"), row("udp", "0,65535"))),
            observed={
                "expected_hosts": 1,
                "measured_hosts": 1,
                "coverage_complete": True,
                "counts": {"tcp": {"0": 1}, "udp": {"0": 1, "65535": 1}},
            },
        )

    def test_incomplete_coverage_and_missing_host(self):
        self.check_case(
            measurement(2, host(1, row("tcp", "443"), complete=False), host(2)),
            observed={"expected_hosts": 2, "measured_hosts": 2, "coverage_complete": False,
                      "counts": {"tcp": {"443": 1}}},
        )
        self.check_case(
            measurement(2, host(2, row("tcp", "443"))),
            observed={"expected_hosts": 2, "measured_hosts": 1, "coverage_complete": False,
                      "counts": {"tcp": {"443": 1}}},
        )

    def test_empty_and_missing_measurements(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case(measurement(1), reason="missing_measurement")
        for expected, supplied in ((0, ()), (1, (host(1),))):
            self.check_case(
                measurement(expected, *supplied, dispatch_mode="permissive"),
                observed={"expected_hosts": expected, "measured_hosts": expected,
                          "coverage_complete": True, "counts": {}},
            )

    def test_duplicate_host_rejects_all_counts(self):
        self.check_case(
            measurement(2, host(1, row("tcp", "443")), host(1, row("udp", "53"))),
            reason="duplicate_host",
        )

    def test_skips_disabled_dispatch_and_wrong_scope(self):
        self.check_case(measurement(1, host(1), dispatch_mode="disabled"), skipped=True)
        args = measurement(1, host(1))
        self.check_case(args, target_host="192.0.2.1", skipped=True)
        self.check_case(args, port=443, protocol="tcp", skipped=True)
        self.check_case(args, protocol="tcp", skipped=True)

    def test_malformed_args_and_measurements(self):
        self.check_case({"private-sentinel": True}, reason="invalid_args")
        self.check_case(measurement(0, dispatch_mode="private-sentinel"), reason="invalid_args")
        for payload in (
            "private-sentinel",
            {"expected_hosts": 1},
            {"expected_hosts": 1, "hosts": {"1": host(1)}},
            {"expected_hosts": 1, "hosts": [], "private-sentinel": True},
            *(measurement(expected)["port_index"] for expected in (-1, 1.5, "1", 65537)),
            *(measurement(1, host(ordinal))["port_index"] for ordinal in (0, 2, 1.5, "1")),
            measurement(1, {**host(1), "complete": "true"})["port_index"],
            measurement(1, {**host(1), "ip": "private-sentinel"})["port_index"],
            measurement(1, {**host(1), "rows": {"1": row("tcp", "22")}})["port_index"],
        ):
            with self.subTest(payload=payload):
                self.check_case({"port_index": payload}, reason="invalid_measurement")

    def test_malformed_rows_discard_earlier_counts(self):
        malformed = (
            row("sctp", "22"), row("tcp", 22), {**row("tcp", "22"), "state": "open"},
            "private-sentinel", {"protocol": "udp"},
        )
        bad_csv = ("", "65536", "0-65536", "4-2", "-1", "00", "1e2", "22, 23", "22,",
                   ",22", "22,,23", "22-23-24", "２２")
        for bad_row in (*malformed, *(row("tcp", csv) for csv in bad_csv)):
            with self.subTest(row=bad_row):
                self.check_case(
                    measurement(2, host(1, row("tcp", "443")), host(2, bad_row)),
                    reason="invalid_measurement",
                )

    def test_work_and_output_bounds(self):
        self.check_case({"port_index": {"input_limit": True}}, reason="input_limit")
        self.check_case(measurement(1, host(1, row("tcp", "0-65535"))), reason="input_limit")
        hosts = [host(ordinal, row("tcp", "0-511")) for ordinal in range(1, 17)]
        self.check_case(
            measurement(16, *hosts),
            observed={"expected_hosts": 16, "measured_hosts": 16, "coverage_complete": True,
                      "counts": {"tcp": {str(port): 16 for port in range(512)}}},
        )
        self.check_case(measurement(17, *hosts, host(17, row("tcp", "0"))), reason="input_limit")
        args = (row("tcp", "0-511"), row("udp", "0-511"))
        self.check_case(
            measurement(1, host(1, *args)),
            observed={"expected_hosts": 1, "measured_hosts": 1, "coverage_complete": True,
                      "counts": {protocol: {str(port): 1 for port in range(512)}
                                 for protocol in ("tcp", "udp")}},
        )
        self.check_case(measurement(1, host(1, *args, row("udp", "512"))), reason="output_limit")
        hosts = [host(ordinal) for ordinal in range(1, 257)]
        self.check_case(
            measurement(65536, *hosts[:-1], host(65536)),
            observed={"expected_hosts": 65536, "measured_hosts": 256,
                      "coverage_complete": False, "counts": {}},
        )
        self.check_case(measurement(257, *hosts, host(257)), reason="input_limit")

    def test_text_near_cli_limit(self):
        csv = ",".join(["65535-65535"] * 4900 + ["0"] * 3292)
        self.check_case(
            measurement(1, host(1, row("tcp", csv))),
            observed={"expected_hosts": 1, "measured_hosts": 1, "coverage_complete": True,
                      "counts": {"tcp": {"0": 1, "65535": 1}}},
        )
        for cli in CLIS:
            with self.subTest(cli=cli):
                with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as facts:
                    json.dump([{"host": "scan", "port": 0, "protocol": ""}], facts)
                    facts.flush()
                    args = measurement(1, host(1, row("tcp", "1" * 65536)))
                    run = self.invoke(cli, "--facts", facts.name, "--args", json.dumps(args), ok=False)
                self.assertIn("--args must be at most 64 KiB", run.stderr)
                self.assertEqual(run.stdout, "")


if __name__ == "__main__":
    unittest.main()
