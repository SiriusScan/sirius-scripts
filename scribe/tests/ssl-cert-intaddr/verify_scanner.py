#!/usr/bin/env python3
"""Run the certificate fixture against the scanner's production HTTP HEAD client."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="scanner source checkout")
    scanner = parser.parse_args().scanner.resolve()
    package = scanner / "internal/scribe"
    if not (package / "capabilities.go").is_file():
        parser.error("scanner checkout must contain internal/scribe/capabilities.go")
    fixtures = Path(__file__).resolve().parent
    module = fixtures.parents[1] / "ssl-cert-intaddr.lua"
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(package / "ssl_cert_intaddr_catalog_test.go"): str(fixtures / "scanner_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestCertIntaddrProductionHead$", "-v", "./internal/scribe"],
            cwd=scanner, env={**os.environ, "CERT_INTADDR_MODULE": str(module), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
