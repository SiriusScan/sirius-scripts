"""Verify ldap-anon-search against a Community scanner checkout."""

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
        help="Verify fail-closed behavior against a scanner without ldap.anon_search",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    fixture = Path(__file__).resolve().parent
    catalog = fixture.parents[2]
    source = catalog / "scribe/ldap-anon-search.lua"
    entry = json.loads((catalog / "scribe/manifest.json").read_text())["modules"][source.stem]
    if entry["sha256"] != hashlib.sha256(source.read_bytes()).hexdigest():
        parser.error("ldap-anon-search manifest digest is stale")
    test_regex = "^TestLDAPAnonSearchFailClosed$" if args.fail_closed else "^TestLDAPAnonSearchSavedProfile$"
    with tempfile.TemporaryDirectory() as temp:
        overlay = Path(temp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(scanner / "internal/scan/ldap_anon_search_profile_test.go"):
                str(fixture / "ldap_anon_search_profile_test.go"),
        }}))
        subprocess.run(
            ["go", "test", "-short", "-race", "-mod=readonly", "-overlay", str(overlay),
             "-count=1", "-run", test_regex, "-v", "./internal/scan"],
            cwd=scanner, env={**os.environ, "LDAP_ANON_SEARCH_REPO": str(catalog), "DB_HOST": temp},
            check=True,
        )


if __name__ == "__main__":
    main()
