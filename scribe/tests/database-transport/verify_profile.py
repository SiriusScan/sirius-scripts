"""Exercise the published module through the Community scan runtime."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path)
    scanner = parser.parse_args().scanner.resolve()
    tests = Path(__file__).resolve().parent
    root = tests.parents[2]
    manifest = json.loads((root / "scribe/manifest.json").read_text())
    entry = manifest["modules"]["database-transport"]
    source = root / entry["path"]
    if hashlib.sha256(source.read_bytes()).hexdigest() != entry["sha256"]:
        parser.error("database-transport has a stale manifest hash")

    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        replacements = {
            str(scanner / "internal/scan" / f"database_transport_{name}"): str(tests / name)
            for name in ("profile_test.go", "tds_profile_test.go")
        }
        overlay.write_text(json.dumps({"Replace": replacements}))
        env = {**os.environ, "DATABASE_TRANSPORT_REPO": str(root), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestDatabaseTransport(Profile|TDSSavedProfile)$", "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
