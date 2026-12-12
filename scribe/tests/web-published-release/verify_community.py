"""Run the Web-published release fixture against the Community scanner."""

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
        help="Only check that affected-release review sends no request on a scanner "
        "without the release comparator (app-scanner main)",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/web-published-release.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("web-published-release manifest digest is stale")

    scan = scanner / "internal/scan"
    if not (scan / "scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe capability adapter")
    replace = {str(scan / "catalog_web_published_release_review_test.go"): str(fixture / "affected_release_test.go")}
    pattern = "^TestWebPublishedReleaseReviewFailClosed$"
    if not args.fail_closed:
        replace[str(scan / "catalog_web_published_release_test.go")] = str(fixture / "community_test.go")
        pattern = "^TestWebPublishedRelease(Profile|AdditionalProfiles|AffectedReview|AffectedReviewArgs)$"

    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replace}))
        env = {**os.environ, "WEB_RELEASE_REPO": str(catalog), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-race", "-overlay", str(overlay), "-count=1",
             "-run", pattern, "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
