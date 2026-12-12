# Scribe

Native Sirius modules live directly in this directory and are indexed in [manifest.json](manifest.json).

All 33 published modules set `enabled_by_default: false`. The catalog follows an opt-in policy and verification architecture: modules run only when explicitly selected in a scan profile (`scribe:<id>`) and, for policy modules, configured with validated `policy_args`.

## Published modules

| Module | Capabilities | Scope and evidence |
| --- | --- | --- |
| [amqp-negotiation](amqp-negotiation.lua) | `amqp.negotiate` | Checks whether a selected AMQP broker advertises SASL `PLAIN` over plaintext TCP under a named transport policy. |
| [amqp-server-properties](amqp-server-properties.lua) | `amqp.negotiate` | Compares the RabbitMQ release declared in the initial `Connection.Start` with the upstream Community support calendar. |
| [certificate-chain](certificate-chain.lua) | `tls.certificate_chain` | Evaluates local X.509 chain conditions from one TLS handshake without remote trust lookups or inventory fallbacks. |
| [cve-2026-142748](cve-2026-142748.lua) | `http.get`, `tcp.exchange` | Active marker probe and passive classic ASP.NET triage for NemesIIS (`CVE-2026-142748`) on IIS endpoints. |
| [data-service-policy](data-service-policy.lua) | `http.get`, `tcp.exchange`, `udp.exchange` | Evaluates credential-free Redis `INFO`, MongoDB REST, Elasticsearch `_cat/indices`, CouchDB `_all_dbs`, Memcached TCP stats, and Memcached UDP transport exposure without retaining database names, index names, UUIDs, or file paths. |
| [database-transport](database-transport.lua) | `tcp.exchange`, `tds.prelogin` | Compares a selected MySQL greeting or TDS PRELOGIN exchange with an explicit TLS policy. |
| [debug-protocol-policy](debug-protocol-policy.lua) | `tcp.exchange`, `udp.exchange` | Evaluates cleartext JDWP debugger (TCP), VxWorks WDB target debug agent (UDP), and AJP13 servlet connector (TCP) exposure without retaining VM descriptions, bootlines, BSPs, cookies, auth tokens, or response bodies. |
| [directory-policy](directory-policy.lua) | `ldap.rootdse` | Checks the selected cleartext LDAP Root DSE for a SASL `PLAIN` advertisement disallowed by policy. |
| [email-domain-policy](email-domain-policy.lua) | `dns.query` | Evaluates authoritative non-recursive `TXT` (SPF duplicate, reachable `+all`, configured-sender absence), `_dmarc` `TXT` (monitoring-only and RFC 9989 policy discovery), `<selector>._domainkey` `TXT` (DKIM RSA key length), and `MX` (null MX conflict) RRsets for an operator-designated mail domain. |
| [file-service-policy](file-service-policy.lua) | `tcp.exchange` | Checks a cleartext rsync daemon for unauthenticated module-list disclosure disallowed by policy, retaining module counts only. |
| [ftp-capabilities](ftp-capabilities.lua) | `tcp.exchange` | Checks a cleartext FTP endpoint via greeting and `USER` command without sending `PASS` to determine whether plaintext password exchange is offered. |
| [http-app-release](http-app-release.lua) | `http.get` | Evaluates Elasticsearch upstream security maintenance (`SCRIBE-HTTP-APP-RELEASE-ELASTICSEARCH-EOL`) from one selected-origin root response. |
| [http-auth-policy](http-auth-policy.lua) | `http.get` | Evaluates origin authentication and static password-form transport on one credentialless HTTP response. |
| [http-container-release](http-container-release.lua) | `http.get` | Evaluates dated upstream Apache Tomcat and Eclipse Jetty end-of-life branches (`SCRIBE-HTTP-CONTAINER-RELEASE-APACHE-TOMCAT-EOL`, `SCRIBE-HTTP-CONTAINER-RELEASE-ECLIPSE-JETTY-EOL`) from one selected-origin GET. |
| [http-content-exposure](http-content-exposure.lua) | `http.get` | Evaluates a single endpoint-bound HTTP GET for directory autoindex, Apache `mod_status`, `phpinfo`, or nginx `stub_status` exposure without retaining file names, request rows, or configuration values. |
| [http-cross-domain](http-cross-domain.lua) | `http.get` | Evaluates Flash and Silverlight cross-domain policies and reports effective wildcard grants only under an explicit restrictive policy. |
| [http-proxy-policy](http-proxy-policy.lua) | `http.get` | Checks one response from the selected listener for HTTP 407 with a valid Basic challenge on a cleartext client connection. |
| [http-response-extras](http-response-extras.lua) | `http.get`, `http.head`, `tcp.exchange` | Evaluates server-generated HTTP response headers for internal RFC1918 IPv4 disclosure and verifies whether HTTP `TRACE` returns an affirmative `message/http` echo of the request. |
| [http-runtime-release](http-runtime-release.lua) | `http.get` | Compares a declared PHP release from one selected-origin GET with the upstream security calendar (`SCRIBE-HTTP-RUNTIME-RELEASE-PHP-RUNTIME-EOL`); the Node.js role stays inconclusive. |
| [http-server-release](http-server-release.lua) | `http.head`, `http.get` | Reads one bounded HTTP `Server` header and evaluates upstream Apache HTTP Server and NGINX Open Source end-of-support lifecycle (`SCRIBE-HTTP-SERVER-RELEASE-*-EOL`) through Scribe's pure Go `release` library. |
| [mail-capabilities](mail-capabilities.lua) | `mail.capabilities` | Checks pre-TLS password authentication and required STARTTLS or STLS from SMTP, IMAP, or POP3 capability replies without logging in. |
| [management-read-policy](management-read-policy.lua) | `http.get` | Evaluates unauthenticated management API read exposure across Kubernetes, Kubelet, Docker, etcd, Prometheus, Consul, RabbitMQ, Spring Boot Actuator, HDFS NameNode, and HBase Master without retaining resource names, secrets, or hostnames. |
| [mqtt-policy](mqtt-policy.lua) | `tcp.exchange` | Checks an MQTT endpoint for credentialless `CONNECT` acceptance when deployment policy requires client authentication. |
| [mysql-greeting](mysql-greeting.lua) | `tcp.exchange` | Reads one classic MySQL protocol v10 greeting and records upstream MySQL or MariaDB Server end of security support (`SCRIBE-MYSQL-GREETING-MYSQL-SERVER-EOL`, `SCRIBE-MYSQL-GREETING-MARIADB-SERVER-EOL`). |
| [ot-clinical-exposure-policy](ot-clinical-exposure-policy.lua) | `tcp.exchange` | Evaluates unauthenticated cleartext Modbus TCP MEI Read Device Identification, HART-IP Session Initiate + Command 0, and DICOM A-ASSOCIATE-RQ acceptance exposure without retaining device strings, serial IDs, AE titles, or implementation UIDs. |
| [published-server-info](published-server-info.lua) | `tcp.exchange` | Compares an exact credential-free Redis `HELLO 3` declaration with the pinned upstream security lifecycle (`SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL`). |
| [rfb-security](rfb-security.lua) | `tcp.exchange` | Evaluates pre-auth RFB 3.7/3.8 security-type offers for `None` authentication and unencrypted security types on non-TLS transports. |
| [service-exposure](service-exposure.lua) | `tcp.exchange`, `udp.exchange` | Checks cleartext TCP or UDP endpoints for legacy echo (RFC 862) and bounded QOTD (RFC 865) exposure under operator policy. |
| [ssh-algorithms](ssh-algorithms.lua) | `ssh.handshake` | Checks algorithm offers, strict KEX, negotiated algorithms, and host key size from one bounded SSHv2 handshake without authenticating. |
| [tds-prelogin-build](tds-prelogin-build.lua) | `tds.prelogin` | Checks the Microsoft Fixed Lifecycle for SQL Server using a live TDS PRELOGIN build declaration without authentication. |
| [virtualization-public-build](virtualization-public-build.lua) | `vmware.about` | Evaluates VMware ESXi General and Security Support from one credential-free, read-only vSphere observation under an explicit endpoint role. |
| [web-origin-policy](web-origin-policy.lua) | `http.get` | Records null-origin with credentials and wildcard CORS declarations from one credential-free GET of an explicitly scoped private resource. |
| [web-published-release](web-published-release.lua) | `http.get`, `http.post` | Reads one operator-selected public resource per invocation and evaluates Drupal core (whole-major `X-Generator`), MediaWiki (Action API Siteinfo), and Zabbix frontend API (`apiinfo.version`) upstream security support. |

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
| `http-bigip-cookie` | `http-cookie-policy` (`SCRIBE-HTTP-COOKIE-POLICY-BIGIP-TOPOLOGY`) | Catalog policy PR |
| `http-cors` | [web-origin-policy](web-origin-policy.lua) (`SCRIBE-WEB-ORIGIN-POLICY-CORS-WILDCARD`, `SCRIBE-WEB-ORIGIN-POLICY-CORS-NULL`) | Merged on branch |

### Removed zero-risk inventory ports (20 removed)

`cups-info`, `flume-master-info`, `hadoop-datanode-info`, `hadoop-jobtracker-info`, `hadoop-secondary-namenode-info`, `hadoop-tasktracker-info`, `hbase-region-info`, `http-apache-negotiation`, `http-comments-displayer`, `http-devframework`, `http-errors`, `http-gitweb-projects-enum`, `http-methods`, `http-referer-checker`, `http-robots-txt`, `http-sitemap-generator`, `http-webdav-scan`, `smtp-strangeport`, `ssl-cert-intaddr`, `unusual-port`.

## Ledgers

The [native port ledger](porting.csv) tracks all 251 NSE originals from the legacy restoration, marking the 30 removed scripts as `removed (zero-risk inventory)` or `removed (superseded)` with empty native paths while retaining the remaining protocol, scope, segment-discovery, scan-fact, and separate-profile review entries. The six promoted binary-wire exposures are recorded as `native policy`: `jdwp-version`, `wdb-version`, and `ajp-auth` point to `scribe/debug-protocol-policy.lua`; `modbus-discover`, `hartip-info`, and `dicom-ping` point to `scribe/ot-clinical-exposure-policy.lua`. The [retention ledger](../nse/retention.csv) records catalog membership for all 612 legacy IDs.

## Community catalog verification

From this checkout, run the catalog verification fixture against a Community `app-scanner` checkout with the Scribe scan phase. It verifies manifest SHA-256 digests against disk, asserts exact membership of the 39 published modules with `enabled_by_default: false`, checks that removed legacy IDs, retired and superseded binary-wire IDs, and folded standalone release IDs are absent, and verifies saved-profile admission and binary-wire loopback behavior:

```sh
python3 -B scribe/tests/community/verify_profile.py /path/to/app-scanner
```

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
