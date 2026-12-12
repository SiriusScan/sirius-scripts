"""Verify the opt-in dns-policy checks through app-scanner saved-profile admission.

Without --fail-closed this runs TestDNSPolicySavedProfile, which needs a scanner
with dns.recursion_probe, dns.chaos_txt, dns.axfr_summary, dns.ds_check,
dns.zonemd_verify, dns.dnssec_rrset and the dns-name/dnssec-ds policy argument
rules. With --fail-closed it runs TestDNSPolicyFailClosed, which asserts zero
dials and zero records for every check whose capability the scanner lacks.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout")
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Verify fail-closed behaviour on a scanner lacking some opt-in DNS capabilities",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/dns-policy.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("dns-policy manifest digest is stale")
    test_pattern = "^TestDNSPolicyFailClosed$" if args.fail_closed else "^TestDNSPolicySavedProfile$"
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/dns_policy_profile_test.go"):
                str(fixture / "dns_policy_profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", test_pattern, "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "DNS_POLICY_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
