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


def go_test(scanner: Path, env: dict, overlay: Path, pattern: str, package: str) -> None:
    subprocess.run(
        [
            "go", "test", "-race", "-mod=readonly",
            "-overlay", str(overlay), "-count=1",
            "-run", pattern,
            "-v", package,
        ],
        cwd=scanner,
        env=env,
        check=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "scanner",
        type=Path,
        help="Path to an app-scanner checkout with smb.negotiate and smb.negotiate_v1",
    )
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Verify against a scanner without smb.negotiate_v1: check_smb1 fails closed with zero "
        "connections and profiles without check_smb1 are unchanged",
    )
    args = parser.parse_args()

    tests_dir = Path(__file__).resolve().parent
    catalog_root = tests_dir.parents[2]
    module_path = catalog_root / "scribe" / "smb-negotiate.lua"
    manifest = json.loads((catalog_root / "scribe" / "manifest.json").read_text(encoding="utf-8"))["modules"]
    entry = manifest.get("smb-negotiate", {})
    digest = hashlib.sha256(module_path.read_bytes()).hexdigest()
    if entry.get("path") != "scribe/smb-negotiate.lua" or entry.get("sha256") != digest:
        parser.error("missing or stale manifest entry for smb-negotiate")
    if "smb1-negotiate" in manifest:
        parser.error("smb1-negotiate was folded into smb-negotiate and must not be registered")

    scanner = args.scanner.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "SMB_CATALOG_REPO": str(catalog_root), "DB_HOST": tmp}
        scan_overlay = Path(tmp) / "overlay_scan.json"
        scan_overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/catalog_smb_profile_policy_test.go"): str(tests_dir / "smb_profile_policy_test.go"),
            str(scanner / "internal/scan/catalog_smb1_profile_test.go"): str(tests_dir / "smb1_profile_test.go"),
        }}))

        if args.fail_closed:
            go_test(scanner, env, scan_overlay, "^TestSMBNegotiateSMB1FailClosed$", "./internal/scan")
            return 0

        scribe_overlay = Path(tmp) / "overlay_scribe.json"
        scribe_overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scribe/catalog_smb_negotiate_test.go"): str(tests_dir / "smb_scanner_integration_test.go"),
        }}))
        go_test(scanner, env, scribe_overlay, "^TestRegisteredSMBNegotiateModuleEndToEnd$", "./internal/scribe")

        # When the scanner checkout also includes PR #33 (scribe_policy_args),
        # run the full Community profile admission + policy-args + mapper suite.
        if (scanner / "internal/scribe/policy_args.go").is_file():
            go_test(
                scanner, env, scan_overlay,
                "^(TestRegisteredSMBNegotiateCommunityProfilePolicyArgs|TestRegisteredSMBNegotiateSMB1SavedProfile)$",
                "./internal/scan",
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
