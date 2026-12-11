# Scribe

## CVE-2026-142748 .NET Framework inventory check

[`dotnet-framework-cve-2026-142748.lua`](dotnet-framework-cve-2026-142748.lua)
compares endpoint inventory with the affected ranges in the
[Microsoft advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748).
It covers the advisory's standalone .NET Framework 4.8 and 4.8.1 entries.
Supply the exact Microsoft product name and installed servicing version in Scribe
target facts, and the exact Windows platform label in the `windows_platform`
script argument. Run a task per host and product using a single matching inventory
record. The script makes no network requests.

A positive verdict establishes that the supplied inventory matches an affected
range. Missing facts, unsupported combinations, and versions outside the
supported ranges yield an inconclusive result. The separate NSE manifest does
not register this Scribe module.

## MS17-010 Windows SMB patch inventory

[`ms17-010-srv-inventory.lua`](ms17-010-srv-inventory.lua) follows
[Microsoft's srv.sys patch verification guidance](https://support.microsoft.com/help/4023262).
Supply `Windows SMB Server` as the Scribe target product, the installed
`srv.sys` file version as the target version, and the endpoint inventory's
`smb1_server_enabled` Boolean as a script argument. Supply facts from the same
host. An affected version plus confirmed SMBv1 server enablement yields a
positive verdict. A version at or above the first fixed revision on the same
supported build yields a patched verdict. Unknown builds and missing evidence
remain inconclusive. The check makes no network requests.
