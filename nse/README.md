# NSE

The root manifest lists the NSE checks available to SiriusScan. Nuclei and Scribe
have their own directories and do not appear in this manifest.

| Check | Evidence |
| --- | --- |
| `rsa-vuln-roca` | Tests public key material from SSH or TLS for ROCA (CVE-2017-15361). |
| `smb2-security-mode` | Reports whether negotiated SMB2/SMB3 dialects require message signing. |
| `sshv1` | Reports SSH protocol version 1 support. |
| `ssl-dh-params` | Reports weak Diffie–Hellman parameter configurations. |
| `ssl-poodle` | Reports negotiation of SSLv3 with a CBC cipher (CVE-2014-3566). |
| `http-cookie-flags` | Reports session cookies missing security flags. |
| `http-security-headers` | Reports web security headers through an HTTP HEAD request. |
| `rdp-enum-encryption` | Identifies supported RDP security layers and encryption settings. |
| `smb-protocols` | Reports supported SMB dialects, including SMBv1. |
| `ssh2-enum-algos` | Reports configured SSH algorithms for policy comparison. |
| `ssl-known-key` | Compares the public TLS key against a list of known-compromised keys. |
| `telnet-encryption` | Checks whether Telnet supports its encryption option. |
| `amqp-info` | AMQP protocol and server properties. |
| `dns-nsid` | DNS server identity and advertised software version. |
| `dns-recursion` | Whether the DNS service answers recursive queries. |
| `ftp-syst` | FTP server system type and status. |
| `http-server-header` | Advertised HTTP server identity. |
| `http-title` | HTTP page title for service identification. |
| `imap-capabilities` | IMAP capability and authentication advertisements. |
| `mysql-info` | MySQL initial handshake and server version. |
| `pop3-capabilities` | POP3 capabilities advertised before authentication. |
| `rfc868-time` | RFC 868 time service response. |
| `rtsp-methods` | RTSP methods advertised through OPTIONS. |
| `smb2-time` | Server time from negotiation of an SMB2 session. |
| `smtp-commands` | SMTP extensions advertised before authentication. |
| `ssh-hostkey` | Public SSH host keys and fingerprints. |
| `ssl-cert` | Public TLS certificate metadata. |
| `ssl-date` | Timestamp observation from a TLS handshake. |
| `sslv2` | Whether the service negotiates obsolete SSLv2. |
| `tls-alpn` | Application protocols advertised during ALPN negotiation. |
| `tls-nextprotoneg` | Application protocols advertised during legacy NPN negotiation. |
| `vnc-info` | VNC protocol version and advertised security types. |
| `xmpp-info` | XMPP protocol and stream capability information. |
| `smb-vuln-ms17-010` | The original Nmap SMBv1 MS17-010 status check. |

These files are unchanged from the
[legacy SiriusScan catalog](https://github.com/SiriusScan/sirius-nse/tree/a58e8c5330b49bd8f4e93c27e340c43c1fa89fa9/scripts).
They are distributed under the [Nmap Public Source License](LICENSE.nmap) and
run with the libraries supplied by the [Nmap Security Scanner](https://nmap.org/).

Propose checks that directly identify a vulnerability or an insecure
configuration. Describe the evidence and any limits in the pull request.
General discovery, credential guessing, and exploit-based probes are outside
the scope of this catalog.
