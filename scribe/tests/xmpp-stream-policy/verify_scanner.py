#!/usr/bin/env python3
"""Verify the registered xmpp-stream-policy module through app-scanner."""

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
    parser.add_argument("scanner", type=Path, help="Path to app-scanner checkout with xmpp.features")
    args = parser.parse_args()

    tests_dir = Path(__file__).resolve().parent
    catalog_root = tests_dir.parents[2]
    module_path = catalog_root / "scribe" / "xmpp-stream-policy.lua"
    manifest = json.loads((catalog_root / "scribe" / "manifest.json").read_text(encoding="utf-8"))["modules"]
    entry = manifest.get("xmpp-stream-policy", {})
    digest = hashlib.sha256(module_path.read_bytes()).hexdigest()
    if entry.get("path") != "scribe/xmpp-stream-policy.lua" or entry.get("sha256") != digest:
        parser.error("missing or stale manifest entry for xmpp-stream-policy")

    scanner = args.scanner.resolve()
    destination = scanner / "internal/scribe/catalog_xmpp_stream_policy_test.go"
    with tempfile.TemporaryDirectory() as tmp:
        overlay = Path(tmp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(destination): str(tests_dir / "xmpp_scanner_integration_test.go")}}))
        env = {**os.environ, "XMPP_CATALOG_REPO": str(catalog_root), "DB_HOST": tmp}
        subprocess.run(
            [
                "go", "test", "-race", "-mod=readonly",
                "-overlay", str(overlay), "-count=1",
                "-run", "^TestRegisteredXMPPStreamPolicyModuleEndToEnd$",
                "-v", "./internal/scribe",
            ],
            cwd=scanner,
            env=env,
            check=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
