"""Run the email-domain-policy fixtures against the Community scanner."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", type=Path, help="Community app-scanner checkout with dns.query adapter")
    parser.add_argument(
        "--policy-args-scanner",
        type=Path,
        default=None,
        help="Optional app-scanner checkout with scribe_policy_args admission (PR #33) to run saved-profile end-to-end tests",
    )
    args = parser.parse_args()
    scanner = args.scanner.resolve()
    destination = scanner / "internal/scribe/catalog_email_domain_policy_test.go"
    if not (destination.parent / "dns.go").is_file():
        parser.error("the scanner checkout must include the bounded dns.query capability adapter")

    test_dir = Path(__file__).resolve().parent
    scripts_repo = test_dir.parents[2]
    fixture = test_dir / "community_test.go"
    profile_fixture = test_dir / "profile_test.go"

    with tempfile.TemporaryDirectory() as temp:
        tmp_path = Path(temp).resolve()
        overlay = tmp_path / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(destination): str(fixture)}}))
        env = {**os.environ, "EMAIL_DOMAIN_POLICY_REPO": str(scripts_repo), "DB_HOST": str(tmp_path)}
        subprocess.run(
            ["go", "test", "-mod=readonly", "-race", "-overlay", str(overlay), "-count=1",
             "-run", "^TestPublishedEmailDomainPolicy$", "-v", "./internal/scribe"],
            cwd=scanner, env=env, check=True,
        )

        # Run saved-profile admission regression if the scanner checkout (or --policy-args-scanner) has policy_args.go.
        profile_scanner = args.policy_args_scanner.resolve() if args.policy_args_scanner else scanner
        if (profile_scanner / "internal/scribe/policy_args.go").is_file():
            replaces = {
                str(profile_scanner / "internal/scan/catalog_email_domain_policy_profile_test.go"): str(profile_fixture),
            }
            go_flags = ["-race", "-count=1", "-run", "^TestEmailDomainPolicySavedProfileRegression$", "-v", "./internal/scan"]
            if profile_scanner == scanner:
                go_flags = ["-mod=readonly"] + go_flags
            else:
                replaces[str(profile_scanner / "internal/scribe/dns.go")] = str(scanner / "internal/scribe/dns.go")
                replaces[str(profile_scanner / "internal/scribe/dkim.go")] = str(scanner / "internal/scribe/dkim.go")
                replaces[str(profile_scanner / "internal/scribe/capabilities.go")] = str(scanner / "internal/scribe/capabilities.go")
            profile_overlay = tmp_path / "profile_overlay.json"
            profile_overlay.write_text(json.dumps({"Replace": replaces}))
            subprocess.run(
                ["go", "test", "-overlay", str(profile_overlay), *go_flags],
                cwd=profile_scanner, env=env, check=True,
            )


if __name__ == "__main__":
    main()
