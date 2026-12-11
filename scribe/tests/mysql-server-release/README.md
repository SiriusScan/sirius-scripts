# `mysql-server-release` Saved-Profile Verification Fixture

Exercises the opt-in `mysql-server-release` Scribe module against real loopback binary MySQL protocol v10 TCP handshake listeners through the Community `app-scanner` admission, runner, and review-mapper pipeline.

## Contract Summary

- **Capability**: `tcp.exchange` with standalone plaintext framing `sirius.call("tcp.exchange", "", { frame = "mysql_greeting" })` (backed by `internal/scribe/tcp.go` and `internal/scribe/mysql_greeting.go` in `app-scanner`). Zero client bytes are sent; no authentication or SQL traffic is performed.
- **Policy arguments**: Strict allowlist `endpoint_ip` (`host`) and `endpoint_port` (`integer`, 1..65535), validated in both `rule` and `action` before dialing.
- **Fail-closed guard**: `pcall(require, "release")` is verified before any TCP dial; on scanner builds without the `release` stdlib (`app-scanner/main`), the module returns `verdict = "unknown"`, 0 findings, 0 Lua errors, and 0 dials.
- **Attribution**: Evaluates 30 audited Oracle MySQL Server affected-release catalog rows across `5.5.x`, `5.6.x`, `5.7.x`, `8.0.x`, `8.4.x`, `9.x`, and 2026 CalVer `26.7.0..26.7.1`. Accepts only strict 3-part upstream Oracle MySQL tokens (`X.Y.Z`, `-log`, `-community`, `-gpl`, `-commercial`, `-enterprise-commercial-advanced`, plus `-log` variants). Rejects MariaDB, Percona, TiDB, Aurora, Azure, RDS, distributor/backport indicators (`data.backport_risk = true`), prereleases (`-rc`, `-dmr`, `-m1`..`-m9`, `-alpha`, `-beta`, `-dev`), and unknown suffixes.
- **Findings**: Emits zero-risk `SIRIUS-REVIEW-CVE-*` (`severity = "info"`, `verdict = "unknown"`, `metadata.evidence_class = "affected_release"`, `metadata.review = true`) because component, configuration, privilege, platform, and backport prerequisites cannot be verified from a pre-login greeting.

## Running Verification

Against an `app-scanner` checkout with `release` stdlib and `mysql_greeting` framing (e.g., PR #36 + PR #45):

```bash
python3 verify_profile.py /path/to/app-scanner-pr36-pr45
```

Fail-closed verification against `app-scanner/main` (without `release` stdlib):

```bash
python3 verify_profile.py --fail-closed /path/to/app-scanner-main
```
