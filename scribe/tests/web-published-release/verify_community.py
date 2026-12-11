"""Run the Web-published release fixture against the Community scanner."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout")
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    destination = scanner / "internal/scan/catalog_web_published_release_test.go"
    if not (destination.parent / "scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe capability adapter")

    fixture = Path(__file__).resolve().with_name("community_test.go")
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(destination): str(fixture)}}))
        env = {**os.environ, "WEB_RELEASE_REPO": str(fixture.parents[3]), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-race", "-overlay", str(overlay), "-count=1",
             "-run", "^TestWebPublishedRelease(Profile|AdditionalProfiles)$", "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
