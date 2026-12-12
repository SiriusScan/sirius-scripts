"""Verify the directory policy against a Community scanner checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path,
                        help="Community app-scanner checkout with ldap.rootdse and ldap.anon_search")
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Verify against a scanner without ldap.anon_search: ldap_plain_sasl still works, "
             "ldap_anon_search opens no connection and records nothing",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/directory-policy.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("directory-policy manifest digest is stale")
    if args.fail_closed:
        tests = ["TestDirectoryPolicySavedProfile", "TestDirectoryPolicyExplicitPlainSASLCheck",
                 "TestDirectoryPolicyLDAPAnonSearchFailClosed"]
    else:
        tests = ["TestDirectoryPolicySavedProfile", "TestDirectoryPolicyExplicitPlainSASLCheck",
                 "TestDirectoryPolicyLDAPAnonSearchSavedProfile"]
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/directory_ldap_profile_test.go"):
                str(fixture / "ldap_profile_test.go"),
            str(scanner / "internal/scan/directory_ldap_anon_search_profile_test.go"):
                str(fixture / "ldap_anon_search_profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", "^(" + "|".join(tests) + ")$", "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "DIRECTORY_POLICY_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
