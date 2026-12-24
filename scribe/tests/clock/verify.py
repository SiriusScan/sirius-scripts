"""Run every module's fixed-clock lifecycle cases in the real Scribe runtime."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout")
    parser.add_argument("-run", default=".", help="Go test name pattern")
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    tests = Path(__file__).resolve().parents[1]
    # The package exists only in the overlay, in a folder that has no Go files of
    # its own. The scanner checkout supplies its pinned Scribe version and stays
    # unmodified.
    package = scanner / "internal"
    replace = {str(package / "harness_test.go"): str(tests / "clock/harness_test.go")}
    for case_file in sorted(tests.glob("*/clock_test.go")):
        name = case_file.parent.name.replace("-", "_")
        replace[str(package / f"{name}_clock_test.go")] = str(case_file)

    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replace}))
        env = {**os.environ, "GOWORK": "off", "SCRIBE_CLOCK_REPO": str(tests.parents[1])}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=1", "-run", args.run, "-v",
             "./internal"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
