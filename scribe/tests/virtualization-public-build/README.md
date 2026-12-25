# VMware ESXi Upstream Lifecycle (`virtualization-public-build`)

Implements catalog rank 165 (`SCRIBE-VIRTUALIZATION-PUBLIC-BUILD-VMWARE-ESXI-EOL`).

## Usage & Explicit Role Requirement

This module is opt-in (`enabled_by_default: false`) and requires an explicit operator-configured service role (`service_role = "esxi-host-management"`):

```json
{
  "enabled_scripts": ["scribe:virtualization-public-build"],
  "scribe_policy_args": {
    "virtualization-public-build": {
      "service_role": "esxi-host-management"
    }
  }
}
```

If `service_role` is omitted, set to any other value, or accompanied by unexpected/forged arguments, the module makes **zero** network requests and returns `inconclusive`.

## Protocol & Evidence Assessment

A single normal, credential-free, read-only vSphere Web Services API call (`POST /sdk`, `urn:vim25` `ServiceInstance.RetrieveServiceContent`, `Required Privileges: System.Anonymous`) is sufficient to distinguish an ESXi host (`hostd`) from vCenter Server and other software and obtain an exact published build without creating sessions, authenticating, or querying host/VM inventory:

- **Shared Go capability**: `vmware.about` (`github.com/SiriusScan/scribe/capability/vmwarecap`) sends one fixed SOAP 1.1 `RetrieveServiceContent` request to `/sdk` on the operator-selected TCP endpoint, follows no redirects, sends/stores no cookies or credentials, ignores environment proxies, caps response reads at 64 KiB, rejects XML directives/DTDs and duplicate/nested fields, and extracts only typed `vim.AboutInfo` scalars (never `rootFolder`, `sessionManager`, `propertyCollector`, raw XML bodies, or raw `instanceUuid` values).
- **ESXi/hostd vs vCenter & other software**: Requires `apiType == "HostAgent"`, `productLineId == "embeddedEsx"`, `osType == "vmnix-x86"`, `vendor == "VMware, Inc."` (or `"Broadcom, Inc."` on 9.x), absent `instanceUuid`, `licenseProductName` empty or `"VMware ESX Server"`, exact `fullName == "<name> <version> build-<build>"`, and matching `apiVersion` major.minor and update level.
  - vCenter Server (`apiType == "VirtualCenter"`, `productLineId == "vpx"`, `osType == "linux-x64"`/`"win32-x64"`, `instanceUuid` populated) yields `inconclusive` (`vcenter_server_not_esxi_host`).
  - DPU/SmartNIC ESXio (`productLineId == "esxio"`), ESXi-Arm (`osType == "vmnix-arm64"`), legacy ESX Classic (`productLineId == "esx"`), and VMware Server (`productLineId == "gsx"`) yield `inconclusive` with explicit reasons.
  - Intermediary proxy response headers (`Via`, `Forwarded`, `X-Forwarded-*`), unexpected `Set-Cookie`, HTTP redirects, SOAP Faults, and unknown `<about>` fields yield `inconclusive`.
- **Exact Published Build & Update Attribution (No Numeric Intervals)**:
  - Build verification uses an exact membership table of officially corroborated `(build, branch, version, api_update, published_date)` tuples sourced directly from Broadcom KB 316595 (legacy KB 2143832) and official Broadcom release-notes PDFs (`esxi650-202403001.pdf`, `esxi670-202403001.pdf`).
  - Cross-branch mismatches (for example `version = "7.0.3"` paired with ESXi 8.0 GA build `20513097`), cross-update mismatches (for example `version = "7.0.3"` paired with ESXi 7.0 U1 build `16850804`), contradictory `apiVersion` update levels (for example `version = "7.0.3"` with `apiVersion = "7.0.1.0"`, or ESXi 6.7 U3 build `20497097` with `apiVersion = "6.7.1"`), and any unpublished integer yield `inconclusive` (`version_build_mismatch`, `api_version_mismatch`, or `build_not_in_published_catalog`).
  - Every matched build checks the scanner UTC observation date against **that build's own first publication date** (`build_published_date`); observations predating that build yield `inconclusive` (`observation_precedes_build_publication_date`).

## Upstream Lifecycle & Recorded Documentation Gaps

Under Broadcom/VMware's lifecycle policy, **General Support** is the upstream security-support tier (maintenance updates, bug fixes, and security patches). **Technical Guidance** provides **no new security patches or bug fixes** and Broadcom notes it does not apply to Broadcom contracts (honored only on valid legacy VMware SnS contracts).

Recorded pre-auth and public-documentation gaps (narrowed to officially corroborated branches `6.0`, `6.5`, `6.7`, `7.0`, `8.0`, `9.0`, and `9.1`):
1. **Edition & licensing**: `AboutInfo.licenseProductName` is `"VMware ESX Server"` across Free Hypervisor, Essentials, Standard, Enterprise Plus, and VCF; therefore `edition = "unknown"`.
2. **Extended Support & customer entitlement**: Paid Broadcom Extended Support (e.g., `ESXi650-202403001` build `23084120`, `ESXi670-202403001` build `23084122`, or Extended Support on ESXi 7.0) and customer contract entitlement cannot be verified pre-auth (`extended_support_entitlement_verified = false`, `deployment_support_verified = false`).
3. **Spoofing / reverse-proxy attribution**: A non-ESXi responder or simulator can emit a synthetic `AboutInfo` payload; explicit operator role selection and anti-intermediary controls mitigate misattribution, but cryptographic host attestation is outside pre-auth SOAP.
4. **Public Broadcom lifecycle portal gating & narrowed coverage**: `support.broadcom.com/group/ecx/productlifecycle` returns HTTP 403 without portal login:
   - ESXi `6.0`, `6.5`, `6.7`, `7.0`, and `8.0` EOGS dates are directly corroborated from public Broadcom KBs (`318892`, `326984`, `415405`, `459135`) and `Product_EOTG_Dates.pdf`.
   - ESXi `4.0`, `4.1`, `5.0`, `5.1`, and `5.5` are omitted (`branch_outside_published_catalog`) rather than gap-filled because no live public Broadcom KB states their End of General Support dates.
   - Builds not individually listed in Broadcom KB 316595 or official Broadcom release-notes PDFs (such as recalled releases, unlisted security-only or OEM-custom build numbers, or uncorroborated third-party entries) remain `inconclusive` (`build_not_in_published_catalog`).
   - ESX `9.0` EOGS (`2027-09-17`) is sourced from Broadcom's public October 13, 2026 VCF 9.1.1 blog; ESX `9.1` EOGS is published only to month precision (`August 2028`) in that public blog, so observations during August 2028 are `inconclusive` (`support_cutoff_imprecise`) and the branch counts as ended from `2028-09-01`.

The support dates were reviewed on 2026-12-24. A branch past its end date stays `matched` at any later clock. A branch still in support is `not_matched` through 2027-06-30 and `inconclusive` (`support_calendar_outdated`) after that, with zero findings. Clocks outside `2023-01-01`..`2037-12-31` are `inconclusive` (`unsupported_clock`).

## Verification

- Standalone CLI loopback suite (37 cases):
  ```sh
  python3 scribe/tests/virtualization-public-build/test_virtualization_public_build.py --scribe-cli /path/to/scribe-cli
  ```
- Community `app-scanner` adapter + profile + mapper verification:
  ```sh
  python3 scribe/tests/virtualization-public-build/verify_scanner.py /path/to/app-scanner
  ```
