#!/usr/bin/env python3
"""Verify the registered tls-negotiation Scribe module against Scribe CLI and Community app-scanner."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check_manifest(catalog_root: Path) -> None:
    manifest = json.loads((catalog_root / "scribe/manifest.json").read_text())["modules"]
    entry = manifest.get("tls-negotiation")
    if not entry:
        raise SystemExit("scribe/manifest.json is missing the tls-negotiation entry")
    module_path = catalog_root / entry["path"]
    digest = hashlib.sha256(module_path.read_bytes()).hexdigest()
    if entry["path"] != "scribe/tls-negotiation.lua" or entry["sha256"] != digest:
        raise SystemExit(f"stale manifest digest for {module_path}: {entry['sha256']} != {digest}")
    if entry.get("capabilities") != ["tls.negotiation"]:
        raise SystemExit(f"unexpected capabilities: {entry.get('capabilities')}")
    policy_args = entry.get("policy_args", {})
    required_keys = {"policy_id", "vantage_class", "min_tls_version", "endpoint_ip", "endpoint_port", "sni"}
    if set(policy_args.keys()) != required_keys:
        raise SystemExit(f"unexpected policy_args keys: {sorted(policy_args.keys())}")
    print(f"Manifest OK: tls-negotiation sha256={digest}")


def check_scribe_cli(catalog_root: Path, scribe_cli: Path) -> None:
    module_path = catalog_root / "scribe/tls-negotiation.lua"
    check_out = subprocess.run(
        [str(scribe_cli), "--dialect", "sirius", "--check", "--script", str(module_path)],
        check=True, capture_output=True, text=True,
    )
    check_doc = json.loads(check_out.stdout.strip())
    if check_doc.get("status") != "checked":
        raise SystemExit(f"scribe-cli --check failed: {check_doc}")

    list_out = subprocess.run(
        [str(scribe_cli), "--dialect", "sirius", "--list-modules", "--script", str(module_path)],
        check=True, capture_output=True, text=True,
    )
    list_doc = json.loads(list_out.stdout.strip())
    if list_doc.get("warnings"):
        raise SystemExit(f"scribe-cli --list-modules warnings: {list_doc['warnings']}")
    print("Scribe CLI --check and --list-modules OK")


def run_scanner_overlays(catalog_root: Path, tests_dir: Path, scanner: Path) -> None:
    with tempfile.TemporaryDirectory() as temp:
        # 1. Run internal/scribe loopback suite (works on feat/scribe-tls-negotiation-capability standalone).
        scribe_dest = scanner / "internal/scribe/tls_negotiation_catalog_test.go"
        overlay = Path(temp) / "scribe-overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(scribe_dest): str(tests_dir / "tls_negotiation_scribe_test.go")}}))
        env = {**os.environ, "TLS_NEGOTIATION_REPO": str(catalog_root), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-race", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestTLSNegotiationProductionModuleLoopback$", "-v", "./internal/scribe"],
            cwd=scanner, env=env, check=True,
        )

        # 2. If scanner checkout includes PR #33 policy_args.go, also run full Community profile admission test.
        if (scanner / "internal/scribe/policy_args.go").is_file():
            scan_dest = scanner / "internal/scan/tls_negotiation_catalog_profile_test.go"
            scan_overlay = Path(temp) / "scan-overlay.json"
            scan_overlay.write_text(json.dumps({"Replace": {str(scan_dest): str(tests_dir / "tls_negotiation_profile_test.go")}}))
            subprocess.run(
                ["go", "test", "-race", "-mod=readonly", "-overlay", str(scan_overlay), "-count=1",
                 "-run", "^TestTLSNegotiationCommunityProfileAdmissionEndToEnd$", "-v", "./internal/scan"],
                cwd=scanner, env=env, check=True,
            )
        else:
            print("Note: scanner checkout omits internal/scribe/policy_args.go (app-scanner#33); skipped profile admission overlay.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner source checkout")
    parser.add_argument("--scribe-cli", type=Path, help="Optional compiled scribe CLI binary")
    args = parser.parse_args()

    tests_dir = Path(__file__).resolve().parent
    catalog_root = tests_dir.parents[2]
    check_manifest(catalog_root)
    if args.scribe_cli:
        check_scribe_cli(catalog_root, args.scribe_cli.resolve())
    run_scanner_overlays(catalog_root, tests_dir, args.scanner.resolve())


if __name__ == "__main__":
    main()
