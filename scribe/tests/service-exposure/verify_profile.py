"""Verify service-exposure against a Community scanner checkout.

Default: the echo/QOTD saved-profile suite plus the routed mDNS suite; the
scanner must register net.legacy_probe (app-scanner#58).
--fail-closed: the echo/QOTD saved-profile suite plus the fail-closed suite on a
scanner without net.legacy_probe (app-scanner main).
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
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Verify echo/QOTD and fail-closed mdns-routed on a scanner without net.legacy_probe",
    )
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout")
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/service-exposure.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("service-exposure manifest digest is stale")
    test_pattern = (
        "^TestServiceExposure(SavedProfile|FailClosed)$"
        if args.fail_closed
        else "^TestServiceExposure(SavedProfile|MDNSRoutedSavedProfile)$"
    )
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/service_exposure_profile_test.go"):
                str(fixture / "service_exposure_profile_test.go"),
            str(scanner / "internal/scan/service_exposure_mdns_profile_test.go"):
                str(fixture / "service_exposure_mdns_profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", test_pattern, "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "SERVICE_EXPOSURE_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
