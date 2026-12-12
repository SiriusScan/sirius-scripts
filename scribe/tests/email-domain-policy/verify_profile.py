"""Verify the opt-in SMTP DANE check of email-domain-policy against a Community scanner checkout.

Without --fail-closed the scanner must register dns.dane_smtp_check
(app-scanner main + SiriusScan/app-scanner#58). With --fail-closed the scanner
must lack it (app-scanner main): the module must stay admissible, keep its
pre-existing DNS findings and request counts, and fail closed on the pinned
SMTP endpoint with zero dials.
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
        help="Verify fail-closed behavior against a scanner without dns.dane_smtp_check",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/email-domain-policy.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("email-domain-policy manifest digest is stale")
    if entry.get("enabled_by_default") is not False:
        parser.error("email-domain-policy must set enabled_by_default=false")
    registry = any(
        '"dns.dane_smtp_check"' in path.read_text(errors="replace")
        for path in (scanner / "internal/scribe").glob("*.go")
        if not path.name.endswith("_test.go")
    )
    if args.fail_closed and registry:
        parser.error("--fail-closed needs a scanner that does not register dns.dane_smtp_check")
    if not args.fail_closed and not registry:
        parser.error("scanner lacks dns.dane_smtp_check; use app-scanner main + SiriusScan/app-scanner#58 or pass --fail-closed")
    if args.fail_closed:
        pattern = "^(TestEmailDomainPolicyDANEFailClosed|TestEmailDomainPolicySavedProfileRegression)$"
    else:
        pattern = ("^(TestEmailDomainPolicyDANESavedProfile|TestEmailDomainPolicyDANECombinedProfile"
                   "|TestEmailDomainPolicySavedProfileRegression)$")
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/catalog_email_domain_policy_dane_test.go"): str(fixture / "dane_profile_test.go"),
            str(scanner / "internal/scan/catalog_email_domain_policy_profile_test.go"): str(fixture / "profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", pattern, "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "EMAIL_DOMAIN_POLICY_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
