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
