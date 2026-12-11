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

A single normal, credential-free, read-only vSphere Web Services API call (`POST /sdk`, `urn:vim25` `ServiceInstance.RetrieveServiceContent`, `Required Privileges: System.Anonymous`) is sufficient to distinguish an ESXi host (`hostd`) from vCenter Server and other software and obtain a verifiable published build without creating sessions, authenticating, or querying host/VM inventory:

- **Shared Go capability**: `vmware.about` (`github.com/SiriusScan/scribe/capability/vmwarecap`) sends one fixed SOAP 1.1 `RetrieveServiceContent` request to `/sdk` on the operator-selected TCP endpoint, follows no redirects, sends/stores no cookies or credentials, ignores environment proxies, caps response reads at 64 KiB, rejects XML directives/DTDs and duplicate/nested fields, and extracts only typed `vim.AboutInfo` scalars (never `rootFolder`, `sessionManager`, `propertyCollector`, raw XML bodies, or raw `instanceUuid` values).
- **ESXi/hostd vs vCenter & other software**: Requires `apiType == "HostAgent"`, `productLineId == "embeddedEsx"`, `osType == "vmnix-x86"`, `vendor == "VMware, Inc."`, absent `instanceUuid`, `licenseProductName` empty or `"VMware ESX Server"`, exact `fullName == "<name> <version> build-<build>"`, matching `apiVersion` major.minor, and a published build within Broadcom KB 316595 (legacy KB 2143832).
  - vCenter Server (`apiType == "VirtualCenter"`, `productLineId == "vpx"`, `osType == "linux-x64"`/`"win32-x64"`, `instanceUuid` populated) yields `inconclusive` (`vcenter_server_not_esxi_host`).
  - DPU/SmartNIC ESXio (`productLineId == "esxio"`), ESXi-Arm (`osType == "vmnix-arm64"`), legacy ESX Classic (`productLineId == "esx"`), and VMware Server (`productLineId == "gsx"`) yield `inconclusive` with explicit reasons.
  - Intermediary proxy response headers (`Via`, `Forwarded`, `X-Forwarded-*`), unexpected `Set-Cookie`, HTTP redirects, SOAP Faults, and unknown `<about>` fields yield `inconclusive`.

## Upstream Lifecycle & Recorded Documentation Gaps

Under Broadcom/VMware's lifecycle policy, **General Support** is the upstream security-support tier (maintenance updates, bug fixes, and security patches). **Technical Guidance** provides **no new security patches or bug fixes** and Broadcom notes it does not apply to Broadcom contracts (honored only on valid legacy VMware SnS contracts).

Recorded pre-auth and public-documentation gaps:
1. **Edition & licensing**: `AboutInfo.licenseProductName` is `"VMware ESX Server"` across Free Hypervisor, Essentials, Standard, Enterprise Plus, and VCF; therefore `edition = "unknown"`.
2. **Extended Support & customer entitlement**: Paid Broadcom Extended Support (e.g., post-EOGS patches on ESXi 6.5/6.7 or Extended Support on ESXi 7.0) and customer contract entitlement cannot be verified pre-auth (`extended_support_entitlement_verified = false`, `deployment_support_verified = false`).
3. **Spoofing / reverse-proxy attribution**: A non-ESXi responder or simulator can emit a synthetic `AboutInfo` payload; explicit operator role selection and anti-intermediary controls mitigate misattribution, but cryptographic host attestation is outside pre-auth SOAP.
4. **Public Broadcom lifecycle portal gating**: `support.broadcom.com/group/ecx/productlifecycle` returns HTTP 403 without portal login:
   - ESXi 6.0, 6.5, 6.7, 7.0, and 8.0 EOGS dates are directly sourced from public Broadcom KBs (`318892`, `326984`, `415405`, `459135`) and `Product_EOTG_Dates.pdf`.
   - ESXi 4.0, 4.1, 5.0, 5.1, and 5.5 EOGS dates are sourced from archived official VMware Lifecycle Product Matrix documents corroborated by Broadcom's public `Product_EOTG_Dates.pdf` and KB 316595 final patch dates.
   - ESXi 9.0 EOGS (`2027-09-17`) is sourced from Broadcom's public October 13, 2026 VCF 9.1.1 blog; ESXi 9.1 EOGS is published only to month precision (`August 2028`) in that public blog, so observations in or after `2028-08-01` remain `inconclusive` (`support_cutoff_imprecise`) unless refreshed with an exact public date.

## Verification

- Standalone CLI loopback suite (26 cases):
  ```sh
  python3 scribe/tests/virtualization-public-build/test_virtualization_public_build.py --scribe-cli /path/to/scribe-cli
  ```
- Community `app-scanner` adapter + profile + mapper verification:
  ```sh
  python3 scribe/tests/virtualization-public-build/verify_scanner.py /path/to/app-scanner
  ```
