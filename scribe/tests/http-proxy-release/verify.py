"""Run the real HTTP proxy policy fixture with a Community app-scanner checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="app-scanner checkout with selected-origin HTTP support")
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    if not (scanner / "internal/scribe/capabilities.go").is_file():
        parser.error("expected an app-scanner source checkout")

    tests = Path(__file__).resolve().parent
    root = tests.parents[2]
    entry = json.loads((root / "scribe/manifest.json").read_text())["modules"]["http-proxy-release"]
    expected_path = "scribe/http-proxy-release.lua"
    if entry["path"] != expected_path or entry["sha256"] != hashlib.sha256((root / expected_path).read_bytes()).hexdigest():
        parser.error("http-proxy-release manifest path or digest is stale")

    fixture = tests / "http_proxy_release_test.go"
    destination = scanner / "internal/scan" / fixture.name
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(destination): str(fixture)}}))
        # The fixture exercises the native runtime, scanner HTTP capability and mapper.
        # Give go-api an unused local socket directory for its database initialization.
        env = {**os.environ, "OBSERVATION_REPO": str(root), "DB_HOST": temp}
        subprocess.run(
            ["go", "test", "-race", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestPublishedHTTPProxyRelease$", "-v", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
