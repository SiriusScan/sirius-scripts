# Scribe

Native Sirius modules live directly in this directory and are indexed in [manifest.json](manifest.json).

All 13 published modules set `enabled_by_default: false`. The catalog follows an opt-in policy and verification architecture: modules run only when explicitly selected in a scan profile (`scribe:<id>`) and, for policy modules, configured with validated `policy_args`.

## Published modules

| Module | Capabilities | Scope and evidence |
| --- | --- | --- |
| [cve-2026-142748](cve-2026-142748.lua) | `http.get`, `tcp.exchange` | Active marker probe and passive classic ASP.NET triage for NemesIIS (`CVE-2026-142748`) on IIS endpoints. |
| [data-service-policy](data-service-policy.lua) | `http.get`, `tcp.exchange`, `udp.exchange` | Evaluates credential-free Redis `INFO`, MongoDB REST, Elasticsearch `_cat/indices`, CouchDB `_all_dbs`, Memcached TCP stats, and Memcached UDP transport exposure without retaining database names, index names, UUIDs, or file paths. |
| [directory-policy](directory-policy.lua) | `ldap.rootdse` | Checks the selected cleartext LDAP Root DSE for a SASL `PLAIN` advertisement disallowed by policy. |
| [email-domain-policy](email-domain-policy.lua) | `dns.query` | Evaluates authoritative non-recursive `TXT` (SPF duplicate, reachable `+all`, configured-sender absence), `_dmarc` `TXT` (monitoring-only and RFC 9989 policy discovery), `<selector>._domainkey` `TXT` (DKIM RSA key length), and `MX` (null MX conflict) RRsets for an operator-designated mail domain. |
| [file-service-policy](file-service-policy.lua) | `tcp.exchange` | Checks a cleartext rsync daemon for unauthenticated module-list disclosure disallowed by policy, retaining module counts only. |
| [ftp-capabilities](ftp-capabilities.lua) | `tcp.exchange` | Checks a cleartext FTP endpoint via greeting and `USER` command without sending `PASS` to determine whether plaintext password exchange is offered. |
| [http-app-release](http-app-release.lua) | `http.get` | Evaluates Elasticsearch upstream security maintenance (`SCRIBE-HTTP-APP-RELEASE-ELASTICSEARCH-EOL`) from one selected-origin root response. With `review_product` and a pinned `endpoint_ip`/`endpoint_port`, it also reviews Elasticsearch, Apache CouchDB, Apache Solr, Grafana, Kibana or Apache OFBiz releases against advisory ranges as prerequisite-only `SIRIUS-REVIEW-CVE-*` findings. |
| [http-container-release](http-container-release.lua) | `http.get` | Evaluates dated upstream Apache Tomcat and Eclipse Jetty end-of-life branches (`SCRIBE-HTTP-CONTAINER-RELEASE-APACHE-TOMCAT-EOL`, `SCRIBE-HTTP-CONTAINER-RELEASE-ECLIPSE-JETTY-EOL`) from one selected-origin GET. Opt-in `review_affected_releases`, pinned to one endpoint, reuses that response to match an explicit upstream Apache Tomcat release against 73 affected-release advisories as informational `SIRIUS-REVIEW-<CVE>` records. |
| [http-content-exposure](http-content-exposure.lua) | `http.get` | Evaluates a single endpoint-bound HTTP GET for directory autoindex, Apache `mod_status`, `phpinfo`, or nginx `stub_status` exposure without retaining file names, request rows, or configuration values. |
| [http-response-extras](http-response-extras.lua) | `http.get`, `http.head`, `tcp.exchange` | Evaluates server-generated HTTP response headers for internal RFC1918 IPv4 disclosure and verifies whether HTTP `TRACE` returns an affirmative `message/http` echo of the request. |
| [http-runtime-release](http-runtime-release.lua) | `http.get` | Compares a declared PHP release from one selected-origin GET with the upstream security calendar (`SCRIBE-HTTP-RUNTIME-RELEASE-PHP-RUNTIME-EOL`); the Node.js role stays inconclusive. Opt-in `review_affected_releases` matches the same response's exact upstream PHP release against 38 PHP advisories as zero-risk `SIRIUS-REVIEW-CVE-*` records without another request. |
| [http-server-release](http-server-release.lua) | `http.head`, `http.get` | Reads one bounded HTTP `Server` header and evaluates upstream Apache HTTP Server and NGINX Open Source lifecycle (`SCRIBE-HTTP-SERVER-RELEASE-*-EOL`) plus zero-risk Apache HTTP Server affected-release review signals (`SIRIUS-REVIEW-CVE-*`) through Scribe's pure Go `release` library; `affected_release_review = "all"` adds NGINX Open Source and lighttpd review signals from the same response. |
| [management-read-policy](management-read-policy.lua) | `http.get` | Evaluates unauthenticated management API read exposure across Kubernetes, Kubelet, Docker, etcd, Prometheus, Consul, RabbitMQ, Spring Boot Actuator, HDFS NameNode, and HBase Master without retaining resource names, secrets, or hostnames. |
| [mqtt-policy](mqtt-policy.lua) | `tcp.exchange` | Checks an MQTT endpoint for credentialless `CONNECT` acceptance when deployment policy requires client authentication. |
| [mysql-greeting](mysql-greeting.lua) | `tcp.exchange` | Reads one classic MySQL protocol v10 greeting and records upstream MySQL or MariaDB Server end of security support (`SCRIBE-MYSQL-GREETING-MYSQL-SERVER-EOL`, `SCRIBE-MYSQL-GREETING-MARIADB-SERVER-EOL`). With `review_affected_releases`, the same greeting is checked against 30 Oracle MySQL Server affected-release rows, which emit `SIRIUS-REVIEW-CVE-*` review signals. |
| [published-server-info](published-server-info.lua) | `tcp.exchange` | Compares an exact credential-free Redis `HELLO 3` declaration with the pinned upstream security lifecycle (`SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL`). With `review_affected_releases`, also reviews the declared Redis release against upstream advisories as zero-risk `SIRIUS-REVIEW-CVE-*` records, reusing the HELLO declaration and sending one `INFO server` exchange only when HELLO is unanswered; MongoDB Server review is evidence-limited and never dials. |
| [rfb-security](rfb-security.lua) | `tcp.exchange` | Evaluates pre-auth RFB 3.7/3.8 security-type offers for `None` authentication and unencrypted security types on non-TLS transports. |
| [service-exposure](service-exposure.lua) | `tcp.exchange`, `udp.exchange` | Checks cleartext TCP or UDP endpoints for legacy echo (RFC 862) and bounded QOTD (RFC 865) exposure under operator policy. |
| [web-published-release](web-published-release.lua) | `http.get`, `http.post` | Reads one operator-selected public resource per invocation. Evaluates Drupal core (whole-major `X-Generator`), MediaWiki (Action API Siteinfo) and Zabbix frontend API (`apiinfo.version`) upstream security support, and with `review_affected_releases=true` reviews WordPress, Drupal, Joomla and phpMyAdmin core releases against 121 cataloged affected ranges as zero-risk `SIRIUS-REVIEW-<CVE>` records. Drupal review reuses the lifecycle response. |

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
| `http-cross-domain-policy` | `http-cross-domain` (`SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD`, `SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD`) | Catalog policy PR |
| `http-auth` | `http-auth-policy` (`SCRIBE-HTTP-AUTH-POLICY-BASIC-OVER-HTTP`, `SCRIBE-HTTP-AUTH-POLICY-DIGEST-MD5`) | Catalog policy PR |
| `http-auth-finder` | `http-auth-policy` (`SCRIBE-HTTP-AUTH-POLICY-PASSWORD-HTTP`) | Catalog policy PR |
| `http-bigip-cookie` | `http-cookie-policy` (`SCRIBE-HTTP-COOKIE-POLICY-BIGIP-TOPOLOGY`) | Catalog policy PR |
| `http-cors` | `web-origin-policy` (`SCRIBE-WEB-ORIGIN-POLICY-CORS-WILDCARD`, `SCRIBE-WEB-ORIGIN-POLICY-CORS-NULL`) | Catalog policy PR |

### Removed zero-risk inventory ports (20 removed)

`cups-info`, `flume-master-info`, `hadoop-datanode-info`, `hadoop-jobtracker-info`, `hadoop-secondary-namenode-info`, `hadoop-tasktracker-info`, `hbase-region-info`, `http-apache-negotiation`, `http-comments-displayer`, `http-devframework`, `http-errors`, `http-gitweb-projects-enum`, `http-methods`, `http-referer-checker`, `http-robots-txt`, `http-sitemap-generator`, `http-webdav-scan`, `smtp-strangeport`, `ssl-cert-intaddr`, `unusual-port`.

## Ledgers

The [native port ledger](porting.csv) tracks all 251 NSE originals from the legacy restoration, marking the 30 removed scripts as `removed (zero-risk inventory)` or `removed (superseded)` with empty native paths while retaining the remaining protocol, scope, segment-discovery, scan-fact, and separate-profile review entries. The [retention ledger](../nse/retention.csv) records catalog membership for all 612 legacy IDs.

## Community catalog verification

From this checkout, run the catalog verification fixture against a Community `app-scanner` checkout with the Scribe scan phase. It verifies manifest SHA-256 digests against disk, asserts exact membership of the 13 published modules with `enabled_by_default: false`, confirms none of the 30 removed legacy inventory IDs remain, and checks saved-profile admission with a live Scribe runner:

```sh
python3 scribe/tests/community/verify_profile.py /path/to/app-scanner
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
