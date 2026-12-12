"""Verify file-service-policy against a Community scanner checkout."""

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
        help="Verify against a scanner without net.legacy_probe: rsync_modules still works, "
             "ipp_jobs sends nothing and records nothing",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/file-service-policy.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("file-service-policy manifest digest is stale")
    if args.fail_closed:
        tests = ["TestFileServicePolicySavedProfile", "TestFileServicePolicyExplicitRsyncCheck",
                 "TestFileServicePolicyIPPJobsFailClosed"]
    else:
        tests = ["TestFileServicePolicySavedProfile", "TestFileServicePolicyExplicitRsyncCheck",
                 "TestFileServicePolicyIPPJobsSavedProfile"]
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/file_service_policy_profile_test.go"):
                str(fixture / "file_service_profile_test.go"),
            str(scanner / "internal/scan/file_service_policy_ipp_profile_test.go"):
                str(fixture / "file_service_ipp_profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", "^(" + "|".join(tests) + ")$", "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "FILE_SERVICE_POLICY_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
