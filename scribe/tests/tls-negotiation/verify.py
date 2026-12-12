#!/usr/bin/env python3
"""Verify the registered tls-negotiation Scribe module against Scribe CLI and Community app-scanner.

Default mode needs a scanner that registers both tls.negotiation (app-scanner#46)
and tls.wire_probe (app-scanner#58). --fail-closed needs a scanner without
tls.wire_probe and proves the wire posture checks fail closed while the default
negotiation check keeps working whenever tls.negotiation is registered.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

POLICY_ARG_KEYS = {
    "policy_id",
    "vantage_class",
    "min_tls_version",
    "endpoint_ip",
    "endpoint_port",
    "sni",
    "check",
    "require_tls12_min",
}


def check_manifest(catalog_root: Path) -> None:
    manifest = json.loads((catalog_root / "scribe/manifest.json").read_text())["modules"]
    entry = manifest.get("tls-negotiation")
    if not entry:
        raise SystemExit("scribe/manifest.json is missing the tls-negotiation entry")
    if "tls-wire-posture" in manifest or (catalog_root / "scribe/tls-wire-posture.lua").exists():
        raise SystemExit("tls-wire-posture must not be published; its checks live in tls-negotiation")
    module_path = catalog_root / entry["path"]
    digest = hashlib.sha256(module_path.read_bytes()).hexdigest()
    if entry["path"] != "scribe/tls-negotiation.lua" or entry["sha256"] != digest:
        raise SystemExit(f"stale manifest digest for {module_path}: {entry['sha256']} != {digest}")
    if entry.get("enabled_by_default") is not False:
        raise SystemExit("tls-negotiation must set enabled_by_default=false")
    if entry.get("capabilities") != ["tls.negotiation", "tls.wire_probe"]:
        raise SystemExit(f"unexpected capabilities: {entry.get('capabilities')}")
    policy_args = entry.get("policy_args", {})
    if set(policy_args.keys()) != POLICY_ARG_KEYS:
        raise SystemExit(f"unexpected policy_args keys: {sorted(policy_args.keys())}")
    if policy_args["check"] != {"type": "enum", "values": ["negotiation", "wire_posture", "all"]}:
        raise SystemExit(f"unexpected check schema: {policy_args['check']}")
    if policy_args["require_tls12_min"] != {"type": "boolean"}:
        raise SystemExit(f"unexpected require_tls12_min schema: {policy_args['require_tls12_min']}")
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


def registered(scanner: Path, needle: str) -> bool:
    for source in (scanner / "internal/scribe").glob("*.go"):
        if source.name.endswith("_test.go"):
            continue
        if needle in source.read_text():
            return True
    return False


def go_test(scanner: Path, env: dict, overlay: Path, pattern: str, package: str) -> None:
    subprocess.run(
        ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay), "-count=1",
         "-run", pattern, "-v", package],
        cwd=scanner, env=env, check=True,
    )


def run_scanner_overlays(catalog_root: Path, tests_dir: Path, scanner: Path, fail_closed: bool) -> None:
    has_negotiation = registered(scanner, "tlsnegcap")
    has_wire_probe = registered(scanner, '"tls.wire_probe"')
    if fail_closed and has_wire_probe:
        raise SystemExit("--fail-closed needs a scanner checkout without tls.wire_probe")
    if not fail_closed and not (has_negotiation and has_wire_probe):
        raise SystemExit(
            "scanner must register tls.negotiation (app-scanner#46) and tls.wire_probe (app-scanner#58); "
            "use --fail-closed for a scanner without tls.wire_probe"
        )
    if not (scanner / "internal/scribe/policy_args.go").is_file():
        raise SystemExit("scanner checkout must include saved-profile policy_args admission (app-scanner#33)")

    with tempfile.TemporaryDirectory() as temp:
        env = {**os.environ, "TLS_NEGOTIATION_REPO": str(catalog_root), "DB_HOST": temp}

        # 1. internal/scribe loopback suite for the default negotiation check.
        if has_negotiation:
            scribe_overlay = Path(temp) / "scribe-overlay.json"
            scribe_overlay.write_text(json.dumps({"Replace": {
                str(scanner / "internal/scribe/tls_negotiation_catalog_test.go"):
                    str(tests_dir / "tls_negotiation_scribe_test.go"),
            }}))
            go_test(scanner, env, scribe_overlay, "^TestTLSNegotiationProductionModuleLoopback$", "./internal/scribe")
        else:
            print("Note: scanner does not register tls.negotiation; skipped the negotiation loopback suite.")

        # 2. internal/scan saved-profile suites.
        scan_overlay = Path(temp) / "scan-overlay.json"
        scan_overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/tls_negotiation_catalog_profile_test.go"):
                str(tests_dir / "tls_negotiation_profile_test.go"),
            str(scanner / "internal/scan/tls_negotiation_catalog_wire_posture_test.go"):
                str(tests_dir / "tls_negotiation_wire_posture_test.go"),
        }}))
        if fail_closed:
            tests = ["TestTLSNegotiationWirePostureFailClosed", "TestTLSNegotiationWirePostureEligibility"]
            if has_negotiation:
                tests.append("TestTLSNegotiationCommunityProfileAdmissionEndToEnd")
        else:
            tests = [
                "TestTLSNegotiationCommunityProfileAdmissionEndToEnd",
                "TestTLSNegotiationWirePostureSavedProfile",
                "TestTLSNegotiationWirePostureEligibility",
                "TestTLSNegotiationWirePostureEnvelope",
                "TestTLSNegotiationAllChecksRealTLS10",
            ]
        go_test(scanner, env, scan_overlay, "^(" + "|".join(tests) + ")$", "./internal/scan")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scanner", type=Path, help="Community app-scanner source checkout")
    parser.add_argument("--scribe-cli", type=Path, help="Optional compiled scribe CLI binary")
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Verify against a scanner without tls.wire_probe (wire checks fail closed, negotiation still runs)",
    )
    args = parser.parse_args()

    tests_dir = Path(__file__).resolve().parent
    catalog_root = tests_dir.parents[2]
    check_manifest(catalog_root)
    if args.scribe_cli:
        check_scribe_cli(catalog_root, args.scribe_cli.resolve())
    run_scanner_overlays(catalog_root, tests_dir, args.scanner.resolve(), args.fail_closed)


if __name__ == "__main__":
    main()
