#!/usr/bin/env python3
"""Run the native host task against supplied facts without a scanner or sockets."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


TEST_DIR = Path(__file__).resolve().parent
SCRIPT = TEST_DIR.parents[1] / "port-states.lua"
BASELINE = TEST_DIR.parents[3] / "scribe-cli"
CLIS = [os.environ.get("SCRIBE_CLI", str(BASELINE) if BASELINE.is_file() else "scribe")]
second_cli = os.environ.get("SCRIBE_CONFIDENCE_CLI")
if second_cli and second_cli not in CLIS:
    CLIS.append(second_cli)


def row(protocol, state, ports):
    return {"protocol": protocol, "state": state, "ports": ports}


def measurement(*rows, complete=True, **args):
    return {"port_states": {"complete": complete, "rows": rows}, **args}


class PortStatesTest(unittest.TestCase):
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
        self, args, *, states=None, complete=False, reason=None, port=0, skipped=False,
        host_flags=False,
    ):
        for cli in CLIS:
            with self.subTest(cli=cli):
                if host_flags:
                    run = self.invoke(
                        cli, "--host", "192.0.2.1", "--port", str(port), "--protocol", "",
                        "--args", json.dumps(args),
                    )
                else:
                    with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as facts:
                        json.dump([{"host": "192.0.2.1", "port": port, "protocol": ""}], facts)
                        facts.flush()
                        run = self.invoke(cli, "--facts", facts.name, "--args", json.dumps(args))
                result = json.loads(run.stdout)
                self.assertEqual(result["target"].get("port", 0), port)
                self.assertFalse(result["target"].get("protocol"))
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
                        "observations": {
                            "membership_complete": complete,
                            "states": states if states is not None else {},
                        },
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
                row("tcp", "closed", "27,23,26"),
                row("udp", "open", "53"),
                row("tcp", "filtered", "28,24"),
                row("tcp", "open", "22"),
            ),
            complete=True,
            states={"tcp": {"open": "22", "closed": "23,26-27", "filtered": "24,28"},
                    "udp": {"open": "53"}},
        )

    def test_partial_and_all_states(self):
        self.check_case(
            measurement(
                row("tcp", "open|filtered", "53"),
                row("tcp", "unfiltered", "54"),
                row("udp", "open", "53"),
                row("sctp", "closed|filtered", "65535"),
                complete=False,
                dispatch_mode="permissive",
            ),
            states={"tcp": {"open|filtered": "53", "unfiltered": "54"},
                    "udp": {"open": "53"}, "sctp": {"closed|filtered": "65535"}},
            host_flags=True,
        )

    def test_zero_and_all_ports(self):
        self.check_case(
            measurement(row("tcp", "filtered", "0-65535"), row("udp", "open", "0")),
            complete=True,
            states={"tcp": {"filtered": "0-65535"}, "udp": {"open": "0"}},
        )

    def test_merge_overlaps_adjacency_and_duplicates(self):
        self.check_case(
            measurement(
                row("tcp", "closed", "11,3-7,19-19,5,10"),
                row("tcp", "closed", "8-10,0-3,20,19-20"),
                row("tcp", "filtered", "12"),
            ),
            complete=True,
            states={"tcp": {"closed": "0-11,19-20", "filtered": "12"}},
        )

    def test_conflicts_invalidate_the_whole_measurement(self):
        for first, second in (("3-7", "7-9"), ("7-9", "7"), ("3-9", "4-6")):
            with self.subTest(first=first, second=second):
                self.check_case(
                    measurement(row("udp", "open", "53"), row("tcp", "closed", first),
                                row("tcp", "open", second)),
                    reason="conflicting_states",
                )

    def test_missing_or_empty_measurement(self):
        self.check_case({}, reason="missing_measurement")
        self.check_case(measurement(complete=False), reason="missing_measurement")
        self.check_case(measurement(), complete=True)

    def test_invalid_args_and_rows_are_discarded(self):
        for args in (
            {"private-sentinel": "private-sentinel"},
            {"dispatch_mode": "private-sentinel"},
        ):
            self.check_case(args, reason="invalid_args")

        for payload in (
            "private-sentinel",
            {"complete": "true", "rows": []},
            {"complete": True},
            {"complete": True, "rows": {"1": row("tcp", "open", "22")}},
            {"complete": True, "rows": [], "private-sentinel": True},
        ):
            with self.subTest(payload=payload):
                self.check_case({"port_states": payload}, reason="invalid_measurement")

        invalid = (
            row("private-sentinel", "open", "22"),
            row("tcp", "private-sentinel", "22"),
            {**row("tcp", "open", "22"), "private-sentinel": True},
            row("tcp", "open", 22),
        )
        bad_csv = (
            "", "00", "01-2", "22-022", "65536", "0-65536", "4-2", "-1", "+1", "1e2",
            "2.2", "22, 23", "22\n", "22,", ",22", "22,,23", "22-23-24", "２２",
            "123456789012345",
        )
        for extra in (*invalid, *(row("tcp", "closed", csv) for csv in bad_csv)):
            with self.subTest(row=extra):
                self.check_case(
                    measurement(row("udp", "open", "53"), extra), reason="invalid_measurement",
                )

    def test_frame_bounds(self):
        within = ",".join(str(port) for port in range(10000, 15460, 2))
        self.assertEqual(len(within), 16379)
        self.check_case(
            measurement(row("tcp", "open", within), row("udp", "open", "65535")),
            complete=True,
            states={"tcp": {"open": within}, "udp": {"open": "65535"}},
        )
        self.check_case(
            measurement(row("tcp", "open", within), row("udp", "open", "65534-65535")),
            reason="output_limit",
        )
        self.check_case(measurement(row("sctp", "open", "1," * 4096 + "1")),
                        reason="input_limit")
        self.check_case(measurement(*([row("sctp", "open", "1")] * 513)), reason="input_limit")
        for cli in CLIS:
            with self.subTest(cli=cli):
                run = self.invoke(
                    cli, "--host", "192.0.2.1", "--port", "0",
                    "--args", json.dumps(measurement(row("tcp", "open", "1" * 65536))),
                    ok=False,
                )
                self.assertIn("--args must be at most 64 KiB", run.stderr)
                self.assertEqual(run.stdout, "")

    def test_sdk_hard_budget_exhaustion_returns_no_measurement(self):
        for cli in CLIS:
            with self.subTest(cli=cli):
                run = self.invoke(cli, "--host", "192.0.2.1", "--port", "0", "--cpu", "100",
                                  ok=False)
                result = json.loads(run.stdout)
                self.assertEqual(result["status"], "error", result)
                self.assertEqual(result["verdict"], "unknown", result)
                self.assertEqual(result["output"], {})
                self.assertIn("CPU limit of 100 exceeded", result["error"])

    def test_rule_skips_endpoint_and_disabled_dispatch(self):
        self.check_case(measurement(row("tcp", "open", "22")), port=22, skipped=True)
        self.check_case(measurement(row("tcp", "open", "22"), dispatch_mode="disabled"),
                        skipped=True)


if __name__ == "__main__":
    unittest.main()
