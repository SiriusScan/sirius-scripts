"""Verify mysql-greeting (lifecycle and affected-release review) against a Community scanner checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout")
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Run fail-closed verification for checkouts without the release stdlib",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/mysql-greeting.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("mysql-greeting manifest digest is stale")
    if entry.get("enabled_by_default") is not False:
        parser.error("mysql-greeting must set enabled_by_default=false")
    if args.fail_closed:
        test_pattern = "^TestMySQLGreetingAffectedReleaseFailClosed$"
    else:
        # Includes the companion scanner's lifecycle tests (TestMySQLGreetingCalendar,
        # TestMySQLGreetingSourceAndAdmission) when the checkout carries them.
        test_pattern = "^TestMySQLGreeting(Calendar|SourceAndAdmission|AffectedReleaseSavedProfile)$"
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/mysql_greeting_review_profile_test.go"):
                str(fixture / "mysql_greeting_review_profile_test.go"),
        }}))
        run = subprocess.run(
            [
                "go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
                "-count=1", "-run", test_pattern, "-v", "./internal/scan",
            ],
            cwd=scanner,
            env={**os.environ, "MYSQL_GREETING_SCRIPTS": str(catalog), "DB_HOST": temp},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        print(run.stdout, end="")
        if run.returncode != 0:
            raise SystemExit(run.returncode)
        # A skipped top-level test means the checkout did not exercise the mode requested.
        # TestMySQLGreetingSourceAndAdmission (companion scanner test) skips by design
        # when the live clock is outside its positive calendar window.
        skipped = set(re.findall(r"^--- SKIP: (TestMySQLGreeting\w*)", run.stdout, re.M))
        skipped.discard("TestMySQLGreetingSourceAndAdmission")
        if skipped:
            parser.error(f"required MySQL greeting tests were skipped: {sorted(skipped)}")
        if args.fail_closed and "--- PASS: TestMySQLGreetingAffectedReleaseFailClosed" not in run.stdout:
            parser.error("fail-closed verification did not pass")


if __name__ == "__main__":
    main()
