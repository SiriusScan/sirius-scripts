#!/usr/bin/env python3
"""Run production web-origin-policy against synthetic services through Community."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from compose_module import HERE, SCRIBE, module_source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="app-scanner checkout with the profile arguments changes")
    parser.add_argument("--adapter", type=Path, help="apply selected-origin GET from a second app-scanner checkout")
    args = parser.parse_args()

    module = SCRIBE / "web-origin-policy.lua"
    source = module.read_bytes()
    entry = json.loads((SCRIBE / "manifest.json").read_text())["modules"][module.stem]
    if source != module_source().encode() or hashlib.sha256(source).hexdigest() != entry["sha256"]:
        parser.error("published module differs from its composed source or manifest hash")

    scanner = args.scanner.resolve()
    replacements = {str(scanner / "internal/scan/web_origin_profile_test.go"): str(HERE / "profile_test.go")}
    if args.adapter:
        capabilities = Path("internal/scribe/capabilities.go")
        replacements[str(scanner / capabilities)] = str(args.adapter.resolve() / capabilities)

    with tempfile.TemporaryDirectory() as directory:
        overlay = Path(directory) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replacements}))
        env = {**os.environ, "WEB_ORIGIN_REPO": str(SCRIBE.parent), "DB_HOST": directory}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-overlay", str(overlay), "-v", "-count=1",
             "-run", "^TestWebOriginPolicy", "./internal/scan"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
