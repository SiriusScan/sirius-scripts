# NSE

The root manifest lists the NSE checks available to SiriusScan. Nuclei and Scribe
have their own directories and do not appear in this manifest.

The catalog includes vulnerability checks, protocol negotiation, and service
identification. Existing entries keep their script IDs and source files.
The original `smb-vuln-ms17-010` script is included for MS17-010.

These files are unchanged from the
[legacy SiriusScan catalog](https://github.com/SiriusScan/sirius-nse/tree/a58e8c5330b49bd8f4e93c27e340c43c1fa89fa9/scripts).
The scripts run with the libraries supplied by the [Nmap Security Scanner](https://nmap.org/).
Original author and license declarations are preserved. Most scripts use the
[Nmap license](LICENSE.nmap). Additional licenses represented in the legacy source
include [Simplified BSD](LICENSE.BSD-simplified) and
[BSD-2-Clause-Patent](LICENSE.BSD-2-Clause-Patent).

Retain legacy checks that provide useful vulnerability, configuration, or
service evidence. Document concrete exclusions such as credential guessing,
exploitation, destructive probes, or a dependency the catalog cannot support.


## Retention and selection

[The inventory](retention.csv) reconciles all 612 original IDs and Git blobs.
The root manifest contains the 118 previously registered originals and 43
additional pre-authentication checks. It is a catalog, not a certification
that every existing entry is eligible for every profile. For example,
`smb-vuln-ms17-010` initiates an SMB session.

[The retained sources](../retained/nse/) hold 208 additional originals outside
the root manifest and its NSE directory. Their individual constraints are in
the inventory. Community's manifest sync imports only registered entries.
A profile adding one of these must satisfy its stated scope and transport
conditions. Legacy-reference rows preserve provenance for reviewed originals
whose behavior falls outside the migration; outside-scope rows record the
previous exclusions. Only rows with a path have a body in this repository.
