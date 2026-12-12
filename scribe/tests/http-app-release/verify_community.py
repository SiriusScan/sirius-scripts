"""Run the HTTP application release fixtures against the Community scanner."""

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
        help="Run only the affected-release review fail-closed fixture, for scanners without require('release')",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    package = scanner / "internal/scan"
    if not (package / "scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe capability adapter")

    fixture_dir = Path(__file__).resolve().parent
    catalog = fixture_dir.parents[2]
    source = catalog / "scribe/http-app-release.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("http-app-release manifest digest is stale")

    fixtures = {"catalog_http_app_release_review_test.go": "review_profile_test.go"}
    if args.fail_closed:
        pattern = "^TestHTTPAppReleaseReviewFailClosed$"
    else:
        fixtures["catalog_http_app_release_test.go"] = "community_test.go"
        pattern = "^(TestPublishedHTTPAppRelease|TestHTTPAppReleaseReviewSavedProfile)$"
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(package / name): str(fixture_dir / fixture) for name, fixture in fixtures.items()
        }}))
        env = {**os.environ, "HTTP_APP_RELEASE_REPO": str(catalog), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-race", "-overlay", str(overlay), "-count=1",
             "-run", pattern, "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
