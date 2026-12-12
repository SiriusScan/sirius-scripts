"""Verify published-server-info against a Community scanner checkout."""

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
        help="Verify that selecting review without require('release') makes zero dials and zero records",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    if not (scanner / "internal/scan/scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe scan phase")
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/published-server-info.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("published-server-info manifest digest is stale")
    if entry.get("enabled_by_default") is not False:
        parser.error("published-server-info must stay opt-in")

    env = {
        **os.environ,
        "PUBLISHED_SERVER_INFO_REPO": str(catalog),
        "REDIS_HELLO_SCRIPTS": str(catalog),
    }
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scribe/published_server_info_module_test.go"):
                str(fixture / "published_server_info_module_test.go"),
            str(scanner / "internal/scan/published_server_info_review_profile_test.go"):
                str(fixture / "published_server_info_review_profile_test.go"),
        }}))
        env["DB_HOST"] = temp
        if args.fail_closed:
            runs = [("./internal/scan", "^TestPublishedServerInfoReviewFailClosed$")]
        else:
            # The TestRedisHello* fixtures ship with the typed HELLO acquisition
            # (app-scanner #53) and keep the default lifecycle behavior pinned.
            runs = [
                ("./internal/scribe", "^(TestPublishedServerInfoReviewModule|TestRedisHello.*)$"),
                ("./internal/scan", "^(TestPublishedServerInfoReviewSavedProfile|TestRedisHelloSourceSubmission)$"),
            ]
        for package, pattern in runs:
            subprocess.run(
                ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
                 "-count=1", "-run", pattern, "-v", package],
                cwd=scanner, env=env, check=True,
            )


if __name__ == "__main__":
    main()
