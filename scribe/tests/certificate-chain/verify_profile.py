#!/usr/bin/env python3
"""Run the saved-profile -> live handshake -> mapping regression for certificate-chain.

Requires an app-scanner checkout containing:
  - SiriusScan/app-scanner#33 (scribe_policy_args / manifest policy_args)
  - SiriusScan/app-scanner#36 (per-finding SIRIUS-REVIEW mapping)
  - SiriusScan/app-scanner#39 (thin tlscap adapter)
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="app-scanner checkout with #33, #36, and #39")
    scanner = parser.parse_args().scanner.resolve()
    scan_pkg = scanner / "internal/scan"
    if not (scan_pkg / "admitted_plan.go").is_file() or not (scanner / "internal/scribe/policy_args.go").is_file():
        parser.error("scanner checkout must include scribe_policy_args (#33) and internal/scan")
    fixtures = Path(__file__).resolve().parent
    repo_root = fixtures.parents[2]
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scan_pkg / "certificate_chain_saved_profile_catalog_test.go"): str(fixtures / "profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-race", "-mod=readonly", "-overlay", str(overlay), "-count=1",
             "-run", "^TestCertificateChainSavedProfileRegression$", "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "CERT_CHAIN_REPO": str(repo_root), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
