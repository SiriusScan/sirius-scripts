"""Verify http-server-release against a Community app-scanner checkout.

Default mode (scanner with the pure Go `release` helper and SIRIUS-REVIEW
mapping, app-scanner PR #36) runs the saved-profile affected-release review
suite and the existing admission/mapping suite. `--fail-closed` runs against a
scanner whose Scribe runtime lacks `release` (app-scanner main) and checks that
selecting the review sends zero requests and submits zero records.
"""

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
        help="Run fail-closed verification when the release helper is absent",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    if not (scanner / "internal/scan/scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe scan phase")
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/http-server-release.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("http-server-release manifest digest is stale")

    replace = {
        str(scanner / "internal/scan/http_server_release_review_profile_test.go"):
            str(fixture / "http_server_release_review_profile_test.go"),
    }
    if args.fail_closed:
        test_pattern = "^TestHttpServerReleaseAffectedReleaseReviewFailClosed$"
    else:
        test_pattern = (
            "^(TestHttpServerReleaseAffectedReleaseReviewSavedProfile"
            "|TestHttpServerReleaseScannerAdmissionAndMapping)$"
        )
        # The admission suite uses the receipt-clock runner option from PR #36.
        replace[str(scanner / "internal/scan/http_server_release_admission_test.go")] = str(
            fixture / "scanner_admission_test.go"
        )
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replace}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", test_pattern, "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "HTTP_SERVER_RELEASE_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
