"""Verify tls-wire-posture against a Sirius app-scanner checkout."""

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
        help="Run the fail-closed test against a scanner without tls.wire_probe",
    )
    parser.add_argument("scanner", type=Path, help="app-scanner checkout directory")
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/tls-wire-posture.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("tls-wire-posture manifest digest is stale")

    test_pattern = "^TestTLSWirePostureFailClosed$" if args.fail_closed else "^TestTLSWirePostureSavedProfile$"

    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/tls_wire_posture_profile_test.go"):
                str(fixture / "tls_wire_posture_profile_test.go"),
        }}))
        subprocess.run(
            [
                "go", "test", "-short", "-race", "-mod=readonly",
                "-overlay", str(overlay),
                "-count=1", "-run", test_pattern, "-v", "./internal/scan",
            ],
            cwd=scanner,
            env={**os.environ, "TLS_WIRE_POSTURE_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
