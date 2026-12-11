#!/usr/bin/env python3
"""Verify the registered smb-negotiate module through app-scanner."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Path to app-scanner checkout with smb.negotiate")
    args = parser.parse_args()

    tests_dir = Path(__file__).resolve().parent
    catalog_root = tests_dir.parents[2]
    module_path = catalog_root / "scribe" / "smb-negotiate.lua"
    manifest = json.loads((catalog_root / "scribe" / "manifest.json").read_text(encoding="utf-8"))["modules"]
    entry = manifest.get("smb-negotiate", {})
    digest = hashlib.sha256(module_path.read_bytes()).hexdigest()
    if entry.get("path") != "scribe/smb-negotiate.lua" or entry.get("sha256") != digest:
        parser.error("missing or stale manifest entry for smb-negotiate")

    scanner = args.scanner.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        scribe_dest = scanner / "internal/scribe/catalog_smb_negotiate_test.go"
        overlay = Path(tmp) / "overlay_scribe.json"
        overlay.write_text(json.dumps({"Replace": {str(scribe_dest): str(tests_dir / "smb_scanner_integration_test.go")}}))
        env = {**os.environ, "SMB_CATALOG_REPO": str(catalog_root), "DB_HOST": tmp}
        subprocess.run(
            [
                "go", "test", "-race", "-mod=readonly",
                "-overlay", str(overlay), "-count=1",
                "-run", "^TestRegisteredSMBNegotiateModuleEndToEnd$",
                "-v", "./internal/scribe",
            ],
            cwd=scanner,
            env=env,
            check=True,
        )

        # When the scanner checkout also includes PR #33 (scribe_policy_args),
        # run the full Community profile admission + policy-args + mapper suite.
        if (scanner / "internal/scribe/policy_args.go").is_file():
            scan_dest = scanner / "internal/scan/catalog_smb_profile_policy_test.go"
            overlay_scan = Path(tmp) / "overlay_scan.json"
            overlay_scan.write_text(json.dumps({"Replace": {str(scan_dest): str(tests_dir / "smb_profile_policy_test.go")}}))
            subprocess.run(
                [
                    "go", "test", "-race", "-mod=readonly",
                    "-overlay", str(overlay_scan), "-count=1",
                    "-run", "^TestRegisteredSMBNegotiateCommunityProfilePolicyArgs$",
                    "-v", "./internal/scan",
                ],
                cwd=scanner,
                env=env,
                check=True,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
