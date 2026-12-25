# Scribe

Native Sirius modules live directly in this directory and are indexed in [manifest.json](manifest.json).

All 45 published modules set `enabled_by_default: false`. The catalog follows an opt-in policy and verification architecture: modules run only when explicitly selected in a scan profile (`scribe:<id>`) and, for policy modules, configured with validated `policy_args`.

## Published modules

| Module | Capabilities | Scope and evidence |
| --- | --- | --- |
| [amqp-negotiation](amqp-negotiation.lua) | `amqp.negotiate` | Checks whether a selected AMQP broker advertises SASL `PLAIN` over plaintext TCP under a named transport policy. |
| [amqp-server-properties](amqp-server-properties.lua) | `amqp.negotiate` | Compares the RabbitMQ release declared in the initial `Connection.Start` with the upstream Community support calendar. |
| [certificate-chain](certificate-chain.lua) | `tls.certificate_chain` | Evaluates local X.509 chain conditions from one TLS handshake without remote trust lookups or inventory fallbacks. |
| [cleartext-services](cleartext-services.lua) | `net.legacy_probe` | Checks Telnet, rexecd, and XDMCP for cleartext exposure without credentials or retention of raw banners, usernames, or hostnames. |
| [cve-2026-142748](cve-2026-142748.lua) | `http.get`, `tcp.exchange` | Active marker probe and passive classic ASP.NET triage for NemesIIS (`CVE-2026-142748`) on IIS endpoints. |
| [data-service-policy](data-service-policy.lua) | `http.get`, `tcp.exchange`, `udp.exchange` | Evaluates credential-free Redis `INFO`, MongoDB REST, Elasticsearch `_cat/indices`, CouchDB `_all_dbs`, Memcached TCP stats, and Memcached UDP transport exposure without retaining database names, index names, UUIDs, or file paths. |
| [database-transport](database-transport.lua) | `tcp.exchange`, `tds.prelogin` | Compares a selected MySQL greeting or TDS PRELOGIN exchange with an explicit TLS policy. |
| [debug-protocol-policy](debug-protocol-policy.lua) | `tcp.exchange`, `udp.exchange` | Evaluates cleartext JDWP debugger (TCP), VxWorks WDB target debug agent (UDP), and AJP13 servlet connector (TCP) exposure without retaining VM descriptions, bootlines, BSPs, cookies, auth tokens, or response bodies. |
| [directory-policy](directory-policy.lua) | `ldap.rootdse`, `ldap.anon_search` | Checks the selected cleartext LDAP Root DSE for a disallowed SASL `PLAIN` advertisement by default. With `check=ldap_anon_search`, checks whether an anonymous `typesOnly` base-object search can see a policy-designated protected attribute without retrieving its value. |
| [dns-policy](dns-policy.lua) | `dns.dnssec_rrset`, `dns.recursion_probe`, `dns.chaos_txt`, `dns.axfr_summary`, `dns.ds_check`, `dns.zonemd_verify` | Checks trust-anchored DNSSEC signature validity by default. Opt-in checks cover open recursion, CHAOS `version.bind` disclosure, unauthenticated zone transfers (counts only), parent DS and child DNSKEY mismatch, and ZONEMD verification. |
| [dtls-negotiation](dtls-negotiation.lua) | `dtls.wire_probe` | Checks whether a selected UDP endpoint accepts deprecated DTLS 1.0 before authentication. |
| [email-domain-policy](email-domain-policy.lua) | `dns.query`, `dns.dane_smtp_check` | Evaluates authoritative non-recursive `TXT` (SPF duplicate, reachable `+all`, configured-sender absence), `_dmarc` `TXT` (monitoring-only and RFC 9989 policy discovery), `<selector>._domainkey` `TXT` (DKIM RSA key length), and `MX` (null MX conflict) RRsets for an operator-designated mail domain. With `check_dane=true`, compares supplied DNSSEC-validated TLSA associations with the SMTP STARTTLS chain on one pinned endpoint without retaining certificates. |
| [file-service-policy](file-service-policy.lua) | `tcp.exchange`, `net.legacy_probe` | Checks unauthenticated rsync module-list disclosure by default, retaining counts only. With `check=ipp_jobs`, checks unauthenticated IPP/IPPS `Get-Jobs` metadata exposure, retaining attribute category names and counts only. |
| [ftp-capabilities](ftp-capabilities.lua) | `tcp.exchange` | Checks a cleartext FTP endpoint via greeting and `USER` command without sending `PASS` to determine whether plaintext password exchange is offered. |
| [http-app-release](http-app-release.lua) | `http.get` | Evaluates Elasticsearch upstream security maintenance (`SCRIBE-HTTP-APP-RELEASE-ELASTICSEARCH-EOL`) from one selected-origin root response. |
| [http-auth-policy](http-auth-policy.lua) | `http.get` | Evaluates origin authentication and static password-form transport on one credentialless HTTP response. |
| [http-container-release](http-container-release.lua) | `http.get` | Evaluates dated upstream Apache Tomcat and Eclipse Jetty end-of-life branches (`SCRIBE-HTTP-CONTAINER-RELEASE-APACHE-TOMCAT-EOL`, `SCRIBE-HTTP-CONTAINER-RELEASE-ECLIPSE-JETTY-EOL`) from one selected-origin GET. |
| [http-content-exposure](http-content-exposure.lua) | `http.get` | Evaluates a single endpoint-bound HTTP GET for directory autoindex, Apache `mod_status`, `phpinfo`, or nginx `stub_status` exposure without retaining file names, request rows, or configuration values. |
| [http-cookie-policy](http-cookie-policy.lua) | `http.get` | Checks session cookie attributes, cookie prefix rules, and recognizable BIG-IP persistence disclosure from one credential-free response. |
| [http-cross-domain](http-cross-domain.lua) | `http.get` | Evaluates Flash and Silverlight cross-domain policies and reports effective wildcard grants only under an explicit restrictive policy. |
| [http-proxy-policy](http-proxy-policy.lua) | `http.get` | Checks one response from the selected listener for HTTP 407 with a valid Basic challenge on a cleartext client connection. |
| [http-response-extras](http-response-extras.lua) | `http.get`, `http.head`, `tcp.exchange` | Evaluates server-generated HTTP response headers for internal RFC1918 IPv4 disclosure and verifies whether HTTP `TRACE` returns an affirmative `message/http` echo of the request. |
| [http-response-policy](http-response-policy.lua) | `http.get`, `tcp.exchange` | Checks browser security headers and active mixed-content declarations from one selected-origin GET, with opt-in checks for internal IPv4 disclosure and confirmed HTTP `TRACE` echo. |
| [http-runtime-release](http-runtime-release.lua) | `http.get` | Compares a declared PHP release from one selected-origin GET with the upstream security calendar (`SCRIBE-HTTP-RUNTIME-RELEASE-PHP-RUNTIME-EOL`); the Node.js role stays inconclusive. |
| [http-server-release](http-server-release.lua) | `http.head`, `http.get` | Reads one bounded HTTP `Server` header and evaluates upstream Apache HTTP Server and NGINX Open Source end-of-support lifecycle (`SCRIBE-HTTP-SERVER-RELEASE-*-EOL`) through Scribe's pure Go `release` library. |
| [ipsec-negotiation](ipsec-negotiation.lua) | `ipsec.ike_probe` | Checks pre-authentication IPsec IKEv1 Main Mode for acceptance under a deprecation policy and for weak DES or MODP groups. |
| [mail-capabilities](mail-capabilities.lua) | `mail.capabilities` | Checks pre-TLS password authentication and required STARTTLS or STLS from SMTP, IMAP, or POP3 capability replies without logging in. |
| [management-read-policy](management-read-policy.lua) | `http.get` | Evaluates unauthenticated management API read exposure across Kubernetes, Kubelet, Docker, etcd, Prometheus, Consul, RabbitMQ, Spring Boot Actuator, HDFS NameNode, and HBase Master without retaining resource names, secrets, or hostnames. |
| [mqtt-policy](mqtt-policy.lua) | `tcp.exchange` | Checks an MQTT endpoint for credentialless `CONNECT` acceptance when deployment policy requires client authentication. |
| [mysql-greeting](mysql-greeting.lua) | `tcp.exchange` | Reads one classic MySQL protocol v10 greeting and records upstream MySQL or MariaDB Server end of security support (`SCRIBE-MYSQL-GREETING-MYSQL-SERVER-EOL`, `SCRIBE-MYSQL-GREETING-MARIADB-SERVER-EOL`). |
| [nfs-policy](nfs-policy.lua) | `net.legacy_probe` | Checks unauthenticated ONC-RPC MOUNT `EXPORT` replies over TCP or UDP for unrestricted NFS exports without retaining export paths or client hostnames. |
| [ntp-control](ntp-control.lua) | `net.legacy_probe` | Checks whether a selected UDP endpoint answers an unauthenticated NTP mode 6 control request, recording only the reply class. |
| [ot-clinical-exposure-policy](ot-clinical-exposure-policy.lua) | `tcp.exchange` | Evaluates unauthenticated cleartext Modbus TCP MEI Read Device Identification, HART-IP Session Initiate + Command 0, and DICOM A-ASSOCIATE-RQ acceptance exposure without retaining device strings, serial IDs, AE titles, or implementation UIDs. |
| [published-server-info](published-server-info.lua) | `tcp.exchange` | Compares an exact credential-free Redis `HELLO 3` declaration with the pinned upstream security lifecycle (`SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL`). |
| [rdp-negotiation](rdp-negotiation.lua) | `rdp.negotiate` | Checks a selected Remote Desktop endpoint for non-NLA modes and weak legacy Standard RDP encryption. |
| [rfb-security](rfb-security.lua) | `tcp.exchange` | Evaluates pre-auth RFB 3.7/3.8 security-type offers for `None` authentication and unencrypted security types on non-TLS transports. |
| [service-exposure](service-exposure.lua) | `tcp.exchange`, `udp.exchange`, `net.legacy_probe` | Checks legacy echo (RFC 862) and QOTD (RFC 865) exposure on cleartext endpoints. With `check=mdns-routed`, checks for unicast mDNS replies from an endpoint declared outside the local segment without retaining record names. |
| [smb-negotiate](smb-negotiate.lua) | `smb.negotiate`, `smb.negotiate_v1` | Checks SMB2/3 signing requirements and support for encryption-capable dialects from pre-session negotiation; `check_smb1=true` also checks whether SMBv1 is accepted. |
| [ssh-algorithms](ssh-algorithms.lua) | `ssh.handshake` | Checks algorithm offers, strict KEX, negotiated algorithms, and host key size from one bounded SSHv2 handshake without authenticating. |
| [tds-prelogin-build](tds-prelogin-build.lua) | `tds.prelogin` | Checks the Microsoft Fixed Lifecycle for SQL Server using a live TDS PRELOGIN build declaration without authentication. |
| [tls-negotiation](tls-negotiation.lua) | `tls.negotiation`, `tls.wire_probe` | Checks the negotiated TLS version against policy. An opt-in wire posture check assesses obsolete protocols, weak cipher suites and key exchange, and compression with bounded handshakes. |
| [virtualization-public-build](virtualization-public-build.lua) | `vmware.about` | Evaluates VMware ESXi General and Security Support from one credential-free, read-only vSphere observation under an explicit endpoint role. |
| [web-origin-policy](web-origin-policy.lua) | `http.get` | Records null-origin with credentials and wildcard CORS declarations from one credential-free GET of an explicitly scoped private resource. |
| [web-published-release](web-published-release.lua) | `http.get`, `http.post` | Reads one operator-selected public resource per invocation and evaluates Drupal core (whole-major `X-Generator`), MediaWiki (Action API Siteinfo), and Zabbix frontend API (`apiinfo.version`) upstream security support. |
| [xmpp-stream-policy](xmpp-stream-policy.lua) | `xmpp.features` | Checks pre-authentication stream features for missing required STARTTLS or an unencrypted SASL `PLAIN` advertisement. |

Each policy module's fixtures and verification harness live under [tests/](tests/), and shared authoring conventions are documented in [authoring/README.md](authoring/README.md).

## Removed legacy NSE inventory ports

30 legacy zero-finding NSE inventory ports were removed from the published Scribe catalog in favor of risk-carrying policy and verification modules:

### Superseded by policy modules (10 removed)

| Removed legacy module | Superseding policy module | Status |
| --- | --- | --- |
| `http-internal-ip-disclosure` | [http-response-extras](http-response-extras.lua) (`SCRIBE-HTTP-RESPONSE-POLICY-INTERNAL-IP`) | Merged on `main` |
| `http-ls` | [http-content-exposure](http-content-exposure.lua) (`check=autoindex`, `SCRIBE-HTTP-CONTENT-EXPOSURE-AUTOINDEX`) | Merged on `main` |
| `http-apache-server-status` | [http-content-exposure](http-content-exposure.lua) (`check=apache_status`, `SCRIBE-HTTP-CONTENT-EXPOSURE-APACHE-STATUS`) | Merged on `main` |
| `hadoop-namenode-info` | [management-read-policy](management-read-policy.lua) (`check=hadoop_nodes`, `SCRIBE-MANAGEMENT-READ-POLICY-HADOOP-NODES`) | Merged on `main` |
| `hbase-master-info` | [management-read-policy](management-read-policy.lua) (`check=hbase_master`, `SCRIBE-MANAGEMENT-READ-POLICY-HBASE-MASTER`) | Merged on `main` |
| `http-cross-domain-policy` | [http-cross-domain](http-cross-domain.lua) (`SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD`, `SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD`) | Merged on branch |
| `http-auth` | [http-auth-policy](http-auth-policy.lua) (`SCRIBE-HTTP-AUTH-POLICY-BASIC-OVER-HTTP`, `SCRIBE-HTTP-AUTH-POLICY-DIGEST-MD5`) | Merged on branch |
| `http-auth-finder` | [http-auth-policy](http-auth-policy.lua) (`SCRIBE-HTTP-AUTH-POLICY-PASSWORD-HTTP`) | Merged on branch |
| `http-bigip-cookie` | [http-cookie-policy](http-cookie-policy.lua) (`SCRIBE-HTTP-COOKIE-POLICY-BIGIP-TOPOLOGY`) | Published |
| `http-cors` | [web-origin-policy](web-origin-policy.lua) (`SCRIBE-WEB-ORIGIN-POLICY-CORS-WILDCARD`, `SCRIBE-WEB-ORIGIN-POLICY-CORS-NULL`) | Merged on branch |

### Removed zero-risk inventory ports (20 removed)

`cups-info`, `flume-master-info`, `hadoop-datanode-info`, `hadoop-jobtracker-info`, `hadoop-secondary-namenode-info`, `hadoop-tasktracker-info`, `hbase-region-info`, `http-apache-negotiation`, `http-comments-displayer`, `http-devframework`, `http-errors`, `http-gitweb-projects-enum`, `http-methods`, `http-referer-checker`, `http-robots-txt`, `http-sitemap-generator`, `http-webdav-scan`, `smtp-strangeport`, `ssl-cert-intaddr`, `unusual-port`.

## Ledgers

The [native port ledger](porting.csv) tracks all 251 NSE originals from the legacy restoration, marking the 30 removed scripts as `removed (zero-risk inventory)` or `removed (superseded)` with empty native paths while retaining the remaining protocol, scope, segment-discovery, scan-fact, and separate-profile review entries. The six promoted binary-wire exposures are recorded as `native policy`: `jdwp-version`, `wdb-version`, and `ajp-auth` point to `scribe/debug-protocol-policy.lua`; `modbus-discover`, `hartip-info`, and `dicom-ping` point to `scribe/ot-clinical-exposure-policy.lua`. The [retention ledger](../nse/retention.csv) records catalog membership for all 612 legacy IDs.

## Community catalog verification

From this checkout, run the catalog verification fixture against a Community `app-scanner` checkout with the Scribe scan phase. It verifies manifest SHA-256 digests against disk, asserts exact membership of the 45 published modules with `enabled_by_default: false`, checks that retired and superseded IDs are absent, and verifies saved-profile admission and binary-wire loopback behavior:

```sh
python3 -B scribe/tests/community/verify_profile.py /path/to/app-scanner
```

To run the tests of every published module with one command, build the Scribe CLI at the version in the scanner's `go.mod` and run:

```sh
python3 scripts/run_module_tests.py --scanner /path/to/app-scanner --scribe-cli /path/to/scribe [--only id,id] [--jobs N] [--strict]
```

It checks each module, recomposes the ones with a spec, and runs the tests in `scribe/tests/<id>/`, the ones app-scanner keeps for that module, and the fixed-clock cases. It prints one line per module, plus `catalog` for the fixture above, and exits 1 if any fails. `SKIP` means that no test ran. A `PASS` line names whatever was skipped, for example because Lua 5.4, Python 3.10 or OpenSSL is missing. `--strict` fails on those too. "Not applicable" tests need an older scanner or CLI, or a live server.

## Vendor support calendars

Some modules hold vendor support dates in their Lua. [calendars.json](calendars.json) is the one reviewed list of them: `reviewed_on`, the last day the calendar is trusted (`valid_through`, `null` if every listed release had already ended), releases that need an earlier look (`recheck_by`), the next published end dates (`next_cutoffs`) and the vendor pages (`sources`). Check it with:

```sh
python3 scripts/check_calendar_freshness.py [--today YYYY-MM-DD] [--warn-days 45] [--strict]
```

It fails when a module with dates is not listed, when the list and the Lua disagree, or when a `valid_through` or `recheck_by` date has passed. It warns 45 days ahead, and `--strict` turns those warnings into failures. It checks that each `next_cutoffs` date occurs in the Lua, not which release it belongs to. A published end date is only a note, because the module applies it by itself.

To renew a calendar, read its vendor pages, change the Lua (for a composed module its `.spec.lua`, then compose) and `calendars.json` together, and update the digest in `manifest.json`.

## AMQP transport policy

Select `scribe:amqp-negotiation` on a profile for a known AMQP broker.
The scan uses the endpoint's `amqp`, `amqps` or `ssl/amqp` service label and
does one AMQP 0-9-1 `Connection.Start` exchange. TLS uses certificate
verification. The module stops before `Connection.Start-Ok`, which carries the
client's SASL response. Only a complete plaintext greeting with an exact
`PLAIN` mechanism and a named policy requiring transport protection produces
`SCRIBE-AMQP-NEGOTIATION-PLAIN`.

```json
{
  "enabled_scripts": ["scribe:amqp-negotiation"],
  "scribe_policy_args": {
    "amqp-negotiation": {
      "policy_id": "broker-transport",
      "require_transport_protection": true
    }
  }
}
```

## Binary-wire exposure policies

`debug-protocol-policy` and `ot-clinical-exposure-policy` use `{encoding = "hex"}` binary transport frames. Catalog loading, SHA-256 verification, and `policy_args` admission work on baseline `app-scanner` `main`. Live Community scan execution of these two modules requires the `app-scanner` hex transport upgrade (`scribe >= v1.141.0`). On older runtimes the exchange call fails inside `pcall`, and the modules fail closed with zero findings.

- [Debug protocol policy](tests/debug-protocol-policy/README.md): JDWP, WDB, and AJP13 exposure checks and policy arguments.
- [OT and clinical exposure policy](tests/ot-clinical-exposure-policy/README.md): Modbus TCP, HART-IP, and DICOM exposure checks and policy arguments.
