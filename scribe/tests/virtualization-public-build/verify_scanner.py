#!/usr/bin/env python3
"""Verify scribe/virtualization-public-build.lua through the Community app-scanner test path."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Path to app-scanner checkout with vmware.about registered")
    scanner = parser.parse_args().scanner.resolve()
    root = Path(__file__).resolve().parents[3]

    manifest = json.loads((root / "scribe/manifest.json").read_text())
    entry = manifest["modules"]["virtualization-public-build"]
    source = root / entry["path"]
    actual_sha = hashlib.sha256(source.read_bytes()).hexdigest()
    if actual_sha != entry["sha256"]:
        raise SystemExit(
            f"virtualization-public-build manifest hash mismatch: {entry['sha256']} != {actual_sha}"
        )

    env = {**os.environ, "VIRTUALIZATION_PUBLIC_BUILD_SCRIPTS": str(root)}
    subprocess.run(
        [
            "go", "test", "-race", "-mod=readonly", "-count=1", "-v", "-short",
            "-run", "TestVMwareAbout|TestVirtualizationPublicBuild",
            "./internal/scribe", "./internal/scan",
        ],
        cwd=scanner,
        env=env,
        check=True,
    )


if __name__ == "__main__":
    main()
