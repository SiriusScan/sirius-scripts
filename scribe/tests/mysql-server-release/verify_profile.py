"""Verify mysql-server-release against a Community scanner checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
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
    source = catalog / "scribe/mysql-server-release.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("mysql-server-release manifest digest is stale")
    test_pattern = (
        "^TestMySQLServerReleaseFailClosed$"
        if args.fail_closed
        else "^TestMySQLServerReleaseSavedProfile$"
    )
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/mysql_server_release_profile_test.go"):
                str(fixture / "mysql_server_release_profile_test.go"),
        }}))
        subprocess.run(
            [
                "go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
                "-count=1", "-run", test_pattern, "-v", "./internal/scan",
            ],
            cwd=scanner,
            env={**os.environ, "MYSQL_SERVER_RELEASE_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
