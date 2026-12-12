"""Verify http-runtime-release (lifecycle and affected-release review) against a Community scanner checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

TESTS = ("runtime_release_profile_test.go", "runtime_release_review_profile_test.go")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout")
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Verify that a selected review sends nothing on a scanner without require('release')",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    if not (scanner / "internal/scan/scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe scan phase")
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/http-runtime-release.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("http-runtime-release manifest digest is stale")
    test_pattern = (
        "^TestHTTPRuntimeReleaseReviewFailClosed$"
        if args.fail_closed
        else "^(TestRegisteredHTTPRuntimeReleaseProfile|TestHTTPRuntimeReleaseAffectedReleaseReview)$"
    )
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan" / name): str(fixture / name) for name in TESTS
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", test_pattern, "-v", "./internal/scan"],
            cwd=scanner,
            env={**os.environ, "SIRIUS_RUNTIME_RELEASE_CATALOG": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
