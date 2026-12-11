"""Run the catalog profile fixture with the Community app-scanner checkout."""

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
    # A catalog release must admit the published entries using their recorded hashes.
    catalog_root = tests.parents[2]
    manifest = json.loads((catalog_root / "scribe/manifest.json").read_text())["modules"]
    with (catalog_root / "scribe/porting.csv").open(newline="") as ledger:
        for row in csv.DictReader(ledger):
            if row["native_port_status"] != "native observation":
                continue
            module = Path(row["native_path"])
            entry = manifest.get(module.stem, {})
            digest = hashlib.sha256((catalog_root / module).read_bytes()).hexdigest()
            if entry.get("path") != str(module) or entry.get("sha256") != digest:
                parser.error(f"missing or stale manifest entry for {module}")

    scanner = args.scanner.resolve()
    if not (scanner / "internal/scan/scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe scan phase")
    destination = scanner / "internal/scan/catalog_observation_profile_test.go"
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(destination): str(tests / "observation_profile_test.go")}}))
        # go-api initializes PostgreSQL when imported. This fixture only needs scan admission
        # and execution, so give the driver an unused local Unix socket directory.
        env = {**os.environ, "OBSERVATION_REPO": str(catalog_root), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestPublishedObservationProfile$", "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
