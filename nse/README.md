# NSE

The root manifest lists the NSE checks available to SiriusScan. Nuclei and Scribe
have their own directories and do not appear in this manifest.

The catalog includes vulnerability checks, protocol negotiation, and service
identification. Existing entries keep their script IDs and source files.
The original `smb-vuln-ms17-010` script is included for MS17-010.

These files are unchanged from the
[legacy SiriusScan catalog](https://github.com/SiriusScan/sirius-nse/tree/a58e8c5330b49bd8f4e93c27e340c43c1fa89fa9/scripts).
The scripts run with the libraries supplied by the [Nmap Security Scanner](https://nmap.org/).
Each file retains its upstream license notice. Most use the [Nmap Public Source License](LICENSE.nmap).
John R. Bond's `dns-nsid` uses the [Simplified BSD license](LICENSE.BSD-simplified).

Retain legacy checks that provide useful vulnerability, configuration, or
service evidence. Document concrete exclusions such as credential guessing,
exploitation, destructive probes, or a dependency the catalog cannot support.
