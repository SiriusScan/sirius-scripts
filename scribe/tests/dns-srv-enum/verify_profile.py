"""Verify the DNS SRV observation against a Community scanner checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout with dns.query")
    scanner = parser.parse_args().scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/dns-srv-enum.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("dns-srv-enum manifest digest is stale")
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/dns_srv_profile_test.go"):
                str(fixture / "dns_srv_profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", "^TestDNSSRVEnumSavedProfile$", "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "DNS_SRV_ENUM_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
