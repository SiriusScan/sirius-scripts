"""Run the dns-policy loopback signed-DNSSEC fixtures against the Community scanner."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout with dns.dnssec_rrset capability")
    parser.add_argument("--dump-report", type=Path, default=None, help="Optional path to write a Community host/with-source JSON payload")
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    destination = scanner / "internal/scribe/catalog_dns_policy_test.go"
    if not (destination.parent / "dns_dnssec.go").is_file():
        parser.error("the scanner checkout must include the bounded dns.dnssec_rrset capability extension")

    fixture = Path(__file__).resolve().with_name("community_test.go")
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(destination): str(fixture)}}))
        env = {**os.environ, "DNS_POLICY_REPO": str(fixture.parents[3]), "DB_HOST": temp}
        if args.dump_report is not None:
            env["DNS_POLICY_DUMP_REPORT"] = str(args.dump_report.resolve())
        subprocess.run(
            ["go", "test", "-mod=readonly", "-race", "-overlay", str(overlay), "-count=1",
             "-run", "^TestPublishedDNSPolicyDNSSECExpired$", "-v", "./internal/scribe"],
            cwd=scanner, env=env, check=True,
        )


if __name__ == "__main__":
    main()
