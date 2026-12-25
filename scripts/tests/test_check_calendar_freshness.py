"""Run with: python3 -B -m unittest discover -s scripts/tests"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_calendar_freshness as freshness  # noqa: E402

LUA = '''-- === BEGIN SCRIBE OBSERVATION CORE ===
local core = "1999-01-01"
-- === END SCRIBE OBSERVATION CORE ===
local CALENDAR_REVIEWED_ON = "2026-12-24"
local CALENDAR_VALID_THROUGH = "2027-06-30" -- last trusted day
-- recheck_by = "2020-01-01" is only a comment
local calendar = {
  ["1"] = { cutoff = "2027-04", url = "https://example.com/a--b" },
  ["2"] = { recheck_by = "2027-03-31" },
}
'''


def record(**changes):
    return {
        "reviewed_on": "2026-12-24",
        "valid_through": "2027-06-30",
        "recheck_by": {"Product 2": "2027-03-31"},
        "next_cutoffs": {"Product 1": "2027-04"},
        "sources": ["https://example.com/a--b"],
        **changes,
    }


class FreshnessTest(unittest.TestCase):
    def run_check(self, today, *options, lua=LUA, records=None, env=None):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "demo.lua").write_text(lua)
            (Path(folder) / "calendars.json").write_text(
                json.dumps({"modules": {"demo": record()} if records is None else records}))
            output = io.StringIO()
            with mock.patch.dict(os.environ, env or {}), contextlib.redirect_stdout(output):
                if env is None:
                    os.environ.pop("GITHUB_ACTIONS", None)
                code = freshness.main(["--today", today, "--scribe-dir", folder, *options])
            return code, output.getvalue()

    def test_dates(self):
        for today, options, code, status in (
            ("2026-12-24", (), 0, "OK"),
            ("2027-02-13", (), 0, "OK"),  # 46 days before the recheck
            ("2027-02-14", (), 0, "WARN"),
            ("2027-02-14", ("--strict",), 1, "WARN"),
            ("2027-02-14", ("--warn-days", "10"), 0, "OK"),
            ("2027-03-31", (), 0, "WARN"),
            ("2027-04-01", (), 1, "FAIL"),
        ):
            with self.subTest(today=today, options=options):
                result, output = self.run_check(today, *options)
                self.assertEqual(result, code, output)
                self.assertTrue(output.startswith(status), output)

    def test_module_horizon(self):
        lua = LUA.replace('recheck_by = "2027-03-31"', "")
        records = {"demo": record(recheck_by={})}
        for today, code in (("2027-06-30", 0), ("2027-07-01", 1)):
            result, output = self.run_check(today, lua=lua, records=records)
            self.assertEqual(result, code, output)

    def test_cutoff_is_only_a_note(self):
        lua = LUA.replace('recheck_by = "2027-03-31"', "")
        records = {"demo": record(recheck_by={})}
        for today, text in (("2027-04-30", "2027-04 is near"),
                            ("2027-05-01", "2027-04 has passed")):
            result, output = self.run_check(today, "--strict", lua=lua, records=records)
            self.assertEqual(result, 0, output)
            self.assertIn("NOTE: Product 1: published end date " + text, output)

    def test_module_without_horizon(self):
        lua = LUA.replace('local CALENDAR_VALID_THROUGH = "2027-06-30"', "").replace(
            'recheck_by = "2027-03-31"', "")
        records = {"demo": record(valid_through=None, recheck_by={}, next_cutoffs={})}
        lua = lua.replace('cutoff = "2027-04"', 'cutoff = "2026-04"')
        self.assertEqual(self.run_check("2040-01-01", "--strict", lua=lua, records=records)[0], 0)
        self.assertEqual(self.run_check("2026-12-24", records=records)[0], 1)

    def test_drift_is_an_error(self):
        for name, changes in {
            "review date": {"reviewed_on": "2026-12-23"},
            "horizon": {"valid_through": "2027-07-31"},
            "recheck missing": {"recheck_by": {}},
            "recheck differs": {"recheck_by": {"Product 2": "2027-03-30"}},
            "cutoff unknown to the Lua": {"next_cutoffs": {"Product 1": "2027-05"}},
            "cutoff before review": {"next_cutoffs": {"Product 1": "2026-11"}},
            "not a date": {"valid_through": "2027-06-31"},
            "no sources": {"sources": []},
            "unknown field": {"note": "x"},
        }.items():
            with self.subTest(name):
                code, output = self.run_check("2026-12-24", records={"demo": record(**changes)})
                self.assertEqual(code, 1, output)
                self.assertTrue(output.startswith("ERROR"), output)

    def test_unrecorded_module(self):
        code, output = self.run_check("2026-12-24", records={})
        self.assertEqual(code, 1)
        self.assertIn("no record", output)
        undated = "\n".join(LUA.splitlines()[:3]) + "\n-- as of 2026-12-24\n--[[\n2026-12-24\n]]\n"
        self.assertEqual(self.run_check("2026-12-24", lua=undated, records={})[0], 0)

    def test_month_only_module_is_dated(self):
        code, output = self.run_check("2026-12-24", lua='local t = { cutoff = "2027-07" }\n', records={})
        self.assertEqual(code, 1)
        self.assertIn("no record", output)

    def test_unreadable_recheck_by(self):
        for row in ("recheck_by = '2026-12-20'", '["recheck_by"] = "2026-12-20"', "recheck_by = SOON"):
            code, output = self.run_check("2026-12-24", lua=LUA + "local more = { " + row + " }\n")
            self.assertEqual(code, 1)
            self.assertIn("write every recheck_by", output)
        read = "local day = row.recheck_by or CALENDAR_VALID_THROUGH\nlocal same = row.recheck_by == day\n"
        self.assertEqual(self.run_check("2026-12-24", lua=LUA + read)[0], 0)

    def test_null_horizon_needs_ended_releases(self):
        entry = record(valid_through=None, recheck_by={}, next_cutoffs={})
        lua = 'local CALENDAR_REVIEWED_ON = "2026-12-24"\nlocal t = { date = "%s" }\n'
        for date, code in (("2024-03-31", 0), ("2025-01", 0), ("2027-03-31", 1), ("2027-01", 1)):
            self.assertEqual(self.run_check("2026-12-24", lua=lua % date, records={"demo": entry})[0], code, date)

    def test_record_without_module(self):
        code, output = self.run_check(
            "2026-12-24", records={"demo": record(), "gone": record()})
        self.assertEqual(code, 1)
        self.assertIn("scribe/gone.lua does not exist", output)

    def test_annotations(self):
        env = {"GITHUB_ACTIONS": "true"}
        self.assertIn("\n::warning file=", self.run_check("2027-03-31", env=env)[1])
        self.assertIn("\n::error file=", self.run_check("2027-04-01", env=env)[1])
        self.assertNotIn("::", self.run_check("2027-04-01")[1])


if __name__ == "__main__":
    unittest.main()
