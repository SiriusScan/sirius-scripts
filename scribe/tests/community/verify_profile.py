"""Run the catalog profile fixture with the Community app-scanner checkout."""

import argparse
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
    scanner = args.scanner.resolve()
    if not (scanner / "internal/scan/scribe_phase.go").is_file():
        parser.error("the scanner checkout must include the Community Scribe scan phase")
    destination = scanner / "internal/scan/catalog_observation_profile_test.go"
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(destination): str(tests / "observation_profile_test.go")}}))
        # go-api initializes PostgreSQL when imported. This fixture only needs scan admission
        # and execution, so give the driver an unused local Unix socket directory.
        env = {**os.environ, "OBSERVATION_REPO": str(tests.parents[2]), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestPublishedObservationProfile$", "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
