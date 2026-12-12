"""Verify the published Scribe core catalog with a Community app-scanner checkout."""

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner source checkout")
    args = parser.parse_args()
    tests = Path(__file__).resolve().parent
    # The scanner can fall back to directory discovery and tolerate stale hashes.
    # A catalog release must admit every published entry using its recorded hash.
    catalog_root = tests.parents[2]
    manifest_data = json.loads((catalog_root / "scribe/manifest.json").read_text())
    manifest = manifest_data.get("modules", {})
    if not manifest:
        parser.error("scribe/manifest.json defines no modules")

    disk_modules = {p.stem: p for p in sorted((catalog_root / "scribe").glob("*.lua"))}
    retired_binary_wire_ids = {
        "nbstat", "nbns-interfaces", "vuze-dht-info", "dns-service-discovery", "lexmark-config",
        "broadcast-bjnp-discover", "coap-resources", "ubiquiti-discovery", "db2-das-info",
    }
    present_retired_ids = retired_binary_wire_ids & (manifest.keys() | disk_modules.keys())
    if present_retired_ids:
        parser.error(f"retired binary-wire inventory modules still present: {sorted(present_retired_ids)}")

    if set(disk_modules.keys()) != set(manifest.keys()):
        missing_in_manifest = sorted(set(disk_modules.keys()) - set(manifest.keys()))
        missing_on_disk = sorted(set(manifest.keys()) - set(disk_modules.keys()))
        parser.error(
            f"manifest/disk module mismatch (unlisted={missing_in_manifest}, missing_on_disk={missing_on_disk})"
        )

    for module_id, entry in sorted(manifest.items()):
        rel_path = entry.get("path", "")
        module_file = catalog_root / rel_path
        if entry.get("id") != module_id or rel_path != f"scribe/{module_id}.lua" or not module_file.is_file():
            parser.error(f"invalid or missing manifest path for {module_id}: {rel_path!r}")
        digest = hashlib.sha256(module_file.read_bytes()).hexdigest()
        if entry.get("sha256") != digest:
            parser.error(f"stale manifest digest for {module_id}: manifest={entry.get('sha256')} disk={digest}")
        if entry.get("enabled_by_default") is not False:
            parser.error(f"module {module_id} must set enabled_by_default=false")

    promoted_policies = {
        "ajp-auth": "scribe/debug-protocol-policy.lua",
        "jdwp-version": "scribe/debug-protocol-policy.lua",
        "wdb-version": "scribe/debug-protocol-policy.lua",
        "modbus-discover": "scribe/ot-clinical-exposure-policy.lua",
        "hartip-info": "scribe/ot-clinical-exposure-policy.lua",
        "dicom-ping": "scribe/ot-clinical-exposure-policy.lua",
    }
    seen_promoted_ids = set()
    with (catalog_root / "scribe/porting.csv").open(newline="") as ledger:
        for row in csv.DictReader(ledger):
            legacy_id = row["legacy_id"]
            status = row["native_port_status"]
            native_path = row["native_path"]
            if status.startswith("removed") and native_path:
                parser.error(f"removed ledger row {legacy_id} still has native_path={native_path!r}")
            if legacy_id in promoted_policies:
                expected_path = promoted_policies[legacy_id]
                if status != "native policy" or native_path != expected_path:
                    parser.error(f"ledger row {legacy_id} must declare native policy {expected_path}")
                seen_promoted_ids.add(legacy_id)
            if status in ("native observation", "native policy"):
                module = Path(native_path)
                entry = manifest.get(module.stem, {})
                module_file = catalog_root / module
                if not module_file.is_file():
                    parser.error(f"missing {status} file for {legacy_id}: {native_path}")
                digest = hashlib.sha256(module_file.read_bytes()).hexdigest()
                if entry.get("path") != native_path or entry.get("sha256") != digest:
                    parser.error(f"missing or stale manifest entry for {module}")

    missing_promoted_ids = promoted_policies.keys() - seen_promoted_ids
    if missing_promoted_ids:
        parser.error(f"missing promoted native policy rows: {sorted(missing_promoted_ids)}")

    scanner = args.scanner.resolve()
    if not (scanner / "internal/scan/scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe scan phase")
    destination = scanner / "internal/scan/catalog_core_profile_test.go"
    replace = {str(destination): str(tests / "core_catalog_profile_test.go")}
    legacy_destination = scanner / "internal/scan/catalog_observation_profile_test.go"
    if legacy_destination.exists():
        replace[str(legacy_destination)] = ""

    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replace}))
        # go-api initializes PostgreSQL when imported. This fixture only needs scan admission
        # and catalog/runner verification, so give the driver an unused local Unix socket directory.
        env = {**os.environ, "CORE_CATALOG_REPO": str(catalog_root), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestPublishedCoreCatalog$", "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
