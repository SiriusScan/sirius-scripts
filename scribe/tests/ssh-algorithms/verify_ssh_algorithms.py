#!/usr/bin/env python3
"""Verify the production scribe/ssh-algorithms.lua module against loopback SSH fixtures."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout with ssh.handshake support")
    parser.add_argument("--scribe-cli", type=Path, default=None, help="Optional standalone scribe CLI binary")
    args = parser.parse_args()

    tests_dir = Path(__file__).resolve().parent
    catalog_root = tests_dir.parents[2]
    module_path = catalog_root / "scribe/ssh-algorithms.lua"
    manifest = json.loads((catalog_root / "scribe/manifest.json").read_text())["modules"]
    entry = manifest.get("ssh-algorithms")
    if not entry:
        parser.error("scribe/manifest.json is missing ssh-algorithms")

    digest = hashlib.sha256(module_path.read_bytes()).hexdigest()
    if entry.get("path") != "scribe/ssh-algorithms.lua" or entry.get("sha256") != digest:
        parser.error(f"manifest digest/path mismatch for ssh-algorithms: expected {digest}")

    scanner = args.scanner.resolve()
    destination = scanner / "internal/scribe/catalog_ssh_algorithms_profile_test.go"
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({
            "Replace": {str(destination): str(tests_dir / "ssh_algorithms_profile_test.go")}
        }))
        env = {
            **os.environ,
            "SSH_ALGORITHMS_CATALOG_REPO": str(catalog_root),
            "DB_HOST": temp,
        }
        if args.scribe_cli is not None:
            env["SSH_ALGORITHMS_SCRIBE_CLI"] = str(args.scribe_cli.resolve())
        subprocess.run(
            [
                "go", "test", "-mod=readonly", "-race",
                "-overlay", str(overlay), "-count=1",
                "-run", "^TestSSHAlgorithmsProductionModuleLoopback$",
                "-v", "./internal/scribe",
            ],
            cwd=scanner,
            env=env,
            check=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
