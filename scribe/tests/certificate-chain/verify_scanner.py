#!/usr/bin/env python3
"""Run the certificate-chain module against the Community scanner's production runtime."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="app-scanner source checkout with tls.certificate_chain")
    scanner = parser.parse_args().scanner.resolve()
    package = scanner / "internal/scribe"
    if not (package / "tls_cert_chain.go").is_file():
        parser.error("scanner checkout must contain internal/scribe/tls_cert_chain.go")
    fixtures = Path(__file__).resolve().parent
    repo_root = fixtures.parents[2]
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(package / "certificate_chain_catalog_test.go"): str(fixtures / "scanner_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-race", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestCertificateChainAll22ConditionsAndControls$", "-v", "./internal/scribe"],
            cwd=scanner, env={**os.environ, "CERT_CHAIN_REPO": str(repo_root), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
