# vcenter-release Saved-Profile Verification

`scribe/vcenter-release.lua` audits VMware vCenter Server releases via a single credential-free, read-only `RetrieveServiceContent` SOAP `POST` to `/sdk` (or an operator-configured `path`) using the Scribe `http.post` capability and `require("release")`.

## Attribution & Fail-Closed Guarantees

- **Strict Identity**: Requires HTTP `200`, XML media type, no SOAP fault, a complete `<RetrieveServiceContentResponse>` / `<about>` block, `<apiType>VirtualCenter</apiType>`, and `<productLineId>vpx</productLineId>`. ESXi `<apiType>HostAgent</apiType>`, redirects, `401`/`403`, truncated payloads, and non-XML responses fail closed with `verdict = "unknown"` and zero findings.
- **No Guessed Update Letters**: Maps unambiguous `<fullName>` update labels (e.g., `7.0 Update 3o`, `8.0 Update 2a`, `8.0 Update 3b`, `6.5 Update 1`), verified VMware/Broadcom build numbers, or 4-part `9.x` versions into internal 4-part synthetic numeric tuples (`major.minor.update.letter_index`) passed exclusively to `release.match_rules`. User-facing `observed_release` fields always report the real SOAP `"<version> build-<build>"` string. Unmapped builds lacking an explicit `<fullName>` update label fail closed with `verdict = "unknown"`, `reason = "build_update_ambiguous"`, and zero findings.
- **Review-Only Findings**: Every matched advisory emits an informational `SIRIUS-REVIEW-CVE-*` finding (`severity = "info"`, `review = true`, `evidence_class = "affected_release"`) with `verdict = "unknown"` because plugin enablement, async patches, and vendor workarounds cannot be verified over unauthenticated `/sdk`. Cleanly patched builds return `verdict = "not_vulnerable"` with zero findings.
- **Scanner Compatibility**: Guards `pcall(require, "release")` before dialing so scanner builds lacking the `release` stdlib (`app-scanner/main`) fail closed with zero dials, zero errors, and zero findings.

## Catalog Coverage (36 Rows: 23 Implemented, 13 Evidence-Limited)

### Implemented (23 rows)

CVE-2021-21972, CVE-2026-123890, CVE-2026-59309, CVE-2026-59310, CVE-2021-21986, CVE-2024-38812, CVE-2023-20892, CVE-2023-34048, CVE-2024-37079, CVE-2024-37080, CVE-2024-37087, CVE-2023-20893, CVE-2023-20894, CVE-2023-20895, CVE-2023-20896, CVE-2022-22982, CVE-2022-31698, CVE-2021-21973, CVE-2021-21980, CVE-2021-21985, CVE-2020-3976, CVE-2020-3994, CVE-2017-4927.

### Excluded as `evidence-limited` (13 rows)

The following 13 rows carry only bare major.minor CPE entries (`6.5:-`, `6.7:-`, `7.0:-`) in the catalog workbook without update or build upper bounds. Matching literal GA (`:-`) would miss vulnerable Update 1/2/3 releases, while matching entire branches would false-positive on patched builds:

- **VMSA-2021-0020 (11 rows)**: CVE-2021-22011 (rank 394), CVE-2021-22012 (rank 406), CVE-2021-22005 (rank 722), CVE-2021-22006 (rank 737), CVE-2021-22008 (rank 750), CVE-2021-22009 (rank 766), CVE-2021-22010 (rank 782), CVE-2021-22013 (rank 796), CVE-2021-22017 (rank 810), CVE-2021-22018 (rank 824), CVE-2021-22019 (rank 834).
- **VMSA-2021-0027 (1 row)**: CVE-2021-22049 (rank 850).
- **VMSA-2020-0006 (1 row)**: CVE-2020-3952 (rank 873).

## Verification Commands

```bash
python3 scribe/tests/vcenter-release/verify_profile.py /path/to/app-scanner-pr36
python3 scribe/tests/vcenter-release/verify_profile.py --fail-closed /path/to/app-scanner-main
```
