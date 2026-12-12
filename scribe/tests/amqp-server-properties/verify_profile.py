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
    entry = manifest["modules"]["amqp-server-properties"]
    source = root / entry["path"]
    if hashlib.sha256(source.read_bytes()).hexdigest() != entry["sha256"]:
        parser.error("amqp-server-properties has a stale manifest hash")

    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        destination = scanner / "internal/scan/amqp_server_properties_profile_test.go"
        overlay.write_text(json.dumps({"Replace": {str(destination): str(tests / "profile_test.go")}}))
        env = {**os.environ, "AMQP_SERVER_PROPERTIES_REPO": str(root), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestAMQPServerPropertiesProfile$", "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
