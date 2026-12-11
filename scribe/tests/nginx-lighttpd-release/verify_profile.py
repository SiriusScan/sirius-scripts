"""Verify nginx-lighttpd-release against a Community scanner checkout."""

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
        help="Run fail-closed verification when require('release') is absent",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    if not (scanner / "internal/scan/scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe scan phase")
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/nginx-lighttpd-release.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("nginx-lighttpd-release manifest digest is stale")
    test_pattern = (
        "^TestNginxLighttpdReleaseFailClosed$"
        if args.fail_closed
        else "^TestNginxLighttpdReleaseSavedProfile$"
    )
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/nginx_lighttpd_release_profile_test.go"):
                str(fixture / "nginx_lighttpd_release_profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", test_pattern, "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "NGINX_LIGHTTPD_RELEASE_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
