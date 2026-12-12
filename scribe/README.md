# Scribe

Native Sirius modules live directly in this directory. The following HTTP observations use the [shared authoring template](authoring/README.md). All requests are credential-free and stay on the selected endpoint. The cross-domain policy module can request two documents. Each other HTTP observation makes at most one GET or HEAD call. The host HTTP transport can retry a request if a reused connection drops. Their default dispatch mode includes endpoints with missing or conflicting service labels and endpoints on nonstandard ports.

| Module | Evidence and interpretation |
| --- | --- |
| [http-auth](http-auth.lua) | Records the authentication schemes advertised by a 401 or 407 response. Accepts GET or HEAD. Incomplete challenges are inconclusive. |
| [http-robots-txt](http-robots-txt.lua) | Summarizes directives from one GET of `/robots.txt`. Listed paths and sitemaps are never fetched. |
| [http-apache-server-status](http-apache-server-status.lua) | Identifies Apache status pages using corroborating fields. Reports an observation by default. Set `require_private_status=true` to report confirmed unauthenticated access as a policy finding. |
| [http-bigip-cookie](http-bigip-cookie.lua) | Identifies the cleartext IPv4 persistence-cookie format. Reports address scopes and counts. Backend endpoints, pool names and cookie values are omitted. |
| [http-cross-domain-policy](http-cross-domain-policy.lua) | Reads the Flash and Silverlight policy documents at their standard paths. Reports declared wildcards and scoped rules without fetching external resources. |
| [hadoop-datanode-info](hadoop-datanode-info.lua) | Recognizes a legacy Hadoop DataNode status page. Records whether it links to a local log directory. |
| [hadoop-tasktracker-info](hadoop-tasktracker-info.lua) | Recognizes a legacy MapReduce TaskTracker status page and records corroborated version and build information. Worker names and task details are omitted. |
| [http-cors](http-cors.lua) | Classifies CORS response headers on an ordinary GET or HEAD. A response without CORS headers leaves origin-specific and preflight behavior unresolved. |
| [http-ls](http-ls.lua) | Identifies common directory index pages and counts entries in the inspected response. Listed files are never fetched. |
| [hadoop-jobtracker-info](hadoop-jobtracker-info.lua) | Corroborates a legacy JobTracker status page. Reports its version and aggregate section indicators without reading job history. |
| [hadoop-namenode-info](hadoop-namenode-info.lua) | Reads the legacy NameNode health page. Records version and aggregate storage and node counts without following links to peers. |
| [hbase-master-info](hbase-master-info.lua) | Identifies the HBase Master role from the legacy `/master.jsp` page and reports validated HBase and Hadoop versions. |
| [hbase-region-info](hbase-region-info.lua) | Reads `/rs-status` for the RegionServer role, software versions and aggregate metrics. Region names and peer addresses are omitted. |
| [hadoop-secondary-namenode-info](hadoop-secondary-namenode-info.lua) | Reads `/status.jsp` for the secondary NameNode role, build information and checkpoint statistics. Directory lists contribute counts only. |
| [http-mcmp](http-mcmp.lua) | Reads the mod_cluster version explicitly advertised in the Server header on HEAD /. MCMP management availability remains unknown. |
| [http-useragent-tester](http-useragent-tester.lua) | Reads whether a complete named Vary list on HEAD / explicitly includes User-Agent. A wildcard leaves the selection fields unspecified. |
| [http-methods](http-methods.lua) | Records standard methods advertised in `Allow` on a HEAD or GET of `/`. An absent field leaves the method policy unknown. |
| [http-internal-ip-disclosure](http-internal-ip-disclosure.lua) | Classifies the address scope declared in an ordinary redirect from `/`. Only scope and comparison metadata are returned. The module sends HEAD by default and accepts GET. |
| [http-webdav-scan](http-webdav-scan.lua) | Reads declared WebDAV compliance classes from the `DAV` header on HEAD `/`. A missing header leaves WebDAV support unknown. |
| [http-apache-negotiation](http-apache-negotiation.lua) | Reads negotiation headers on HEAD `/`. A standard `TCN` response type declares transparent negotiation. `Vary: Negotiate` alone records only the cache key. |
| [http-referer-checker](http-referer-checker.lua) | Counts cross-origin script references in the HTML returned by GET `/`. Counts describe static markup and cover only the inspected prefix when parsing reaches a limit. |
| [flume-master-info](flume-master-info.lua) | Identifies the legacy Apache Flume Master role from `/flumemaster.jsp`. Reports the numeric version when available. Environment and configuration pages stay outside its scope. |
| [http-auth-finder](http-auth-finder.lua) | Counts forms with password inputs on GET `/` and records whether a 401 or 407 includes a challenge. Login, registration and reset forms can all contain password inputs. |
| [http-devframework](http-devframework.lua) | Records recognized software families named by a generator declaration in the root page’s HTML head. Versions are omitted and runtime identity stays unconfirmed. |
| [http-errors](http-errors.lua) | Records the HTTP status and class of the root resource. A 4xx or 5xx on GET `/` records an HTTP error at that resource. |
| [http-comments-displayer](http-comments-displayer.lua) | Counts complete HTML markup comments in the first 16 KiB returned by GET `/`. A partial count is a lower bound. Comment text stays private. |
| [cups-info](cups-info.lua) | Counts idle, processing, stopped and unknown queues on the first English CUPS printer listing page. A recognized empty listing reports zero. |
| [http-sitemap-generator](http-sitemap-generator.lua) | Counts declared URL or child-sitemap entries in the first 16 KiB of `/sitemap.xml`. Counts from truncated documents are lower bounds. Listed URLs are never fetched. |
| [ssl-cert-intaddr](ssl-cert-intaddr.lua) | Counts named leaf subject and issuer attributes whose entire value is an RFC1918 IPv4 literal. The draft scanner supplies the certificate on HTTPS. Stock CLI responses omit it and yield an inconclusive result. |
| [ssl-enum-ciphers](ssl-enum-ciphers.lua) | Reports the TLS version and cipher suite used for a single HTTPS session. The draft scanner supplies handshake metadata on HEAD `/`. Stock CLI builds yield an inconclusive result. |
| [http-gitweb-projects-enum](http-gitweb-projects-enum.lua) | Counts project rows on a corroborated Gitweb root index. A truncated page can supply a lower bound. Repository and owner details are omitted. |
| [http-svn-info](http-svn-info.lua) | Recognizes the public Subversion root directory index on GET `/`. An explicit repository revision is reported as an exact decimal string. |
| [ovs-agent-version](ovs-agent-version.lua) | Recognizes the Oracle Virtual Server Agent public documentation page on GET `/`. Its title and heading have a historical association with version 2.2. |
| [bitcoinrpc-info](bitcoinrpc-info.lua) | Reads the active-chain height declared by the Bitcoin REST endpoint at `/rest/chaininfo.json`. Genesis has height zero. |
| [couchdb-databases](couchdb-databases.lua) | Counts entries in the string array on GET `/_all_dbs`. The count can be a lower bound on a truncated response. Entry names are omitted. |
| [http-traceroute](http-traceroute.lua) | Counts entries declared in complete `Via` fields on HEAD `/`. Multiple entries can describe the same intermediary. |
| [cups-queue-info](cups-queue-info.lua) | Counts displayed active jobs on the first English CUPS `/jobs/` page. The CGI can return the same page for an empty queue and a denied query, so that page yields an inconclusive result. |
| [xmlrpc-methods](xmlrpc-methods.lua) | Counts method rows on the default CPython 3.14 XML-RPC documentation page returned by GET `/`. A complete empty Methods section reports zero. |
| [http-grep](http-grep.lua) | Counts distinct canonical IPv4 tokens in the complete HTML or plain text returned by GET `/`, up to 16 KiB. |
| [http-drupal-enum](http-drupal-enum.lua) | Counts script and stylesheet references under the conventional Drupal 7 module and theme directories on the root page. Aggregated assets can hide individual references. |
| [mongodb-info](mongodb-info.lua) | Reads the release displayed on a corroborated legacy MongoDB HTTP status page at `/`. |
| [upnp-info](upnp-info.lua) | Reads the public device description at `/rootDesc.xml` and reports its declared UPnP specification major and minor numbers. |
| [http-wordpress-enum](http-wordpress-enum.lua) | Counts script and stylesheet references to conventional WordPress plugin and theme paths in the root HTML. The counts describe references on that page. |

The plaintext TCP observations each open one connection to the selected endpoint, except `weblogic-t3-info`, which opens a second connection when checking a `12.1.2` or `12.1.2.0` response for version echoing.

| Module | Evidence and interpretation |
| --- | --- |
| [auth-spoof](auth-spoof.lua) | Reports a valid unsolicited Ident reply on an eligible plaintext endpoint. The client sends zero application bytes. An empty or unusable reply is inconclusive. |
| [gopher-ls](gopher-ls.lua) | Sends the empty Gopher selector and counts selectable entries by type on a complete root menu of up to 16 KiB. |
| [gpsd-info](gpsd-info.lua) | Reads the unsolicited JSON `VERSION` greeting and reports the advertised software release and protocol version. The client sends zero application bytes. |
| [nbd-info](nbd-info.lua) | Reads the 18-byte NBD server greeting and reports the advertised newstyle variant and zero-padding flag. The client closes before negotiation. |
| [redis-info](redis-info.lua) | Reads the numeric `redis_version` declaration from an INFO SERVER reply. Compatible servers can advertise a Redis compatibility version in this field. |
| [rsync-list-modules](rsync-list-modules.lua) | Counts listing-shaped rows in the public rsync daemon menu. A welcome-message row can count when its formatting matches a listing row. |
| [uptime-agent-info](uptime-agent-info.lua) | Sends the Uptime agent’s `ver` command and reads its public version line. |
| [weblogic-t3-info](weblogic-t3-info.lua) | Sends the WebLogic T3 text handshake on plaintext TCP with an echo check for `12.1.2` candidates, reporting T3 response codes and validated server versions. |

Select `scribe:auth-spoof` explicitly. Community publishes the endpoint port, protocol, module ID, and outcome in Scribe tool-execution metadata under `endpoint_observations`. A valid reply adds `observations.pre_query_reply_observed: true`. Inconclusive results omit the field. Metadata includes `endpoint_observations_truncated: true` if the scanner drops entries beyond the 128-per-host cap. The output contains no reply port pair, account name, or raw reply. See the [module notes](tests/auth-spoof/README.md).

The following opt-in endpoint observations require explicit policy arguments, use the scanner's typed cleartext LDAP or DNS capabilities, and publish bounded nonnegative integer counts under `endpoint_observations` with zero findings.

| Module | Evidence and interpretation |
| --- | --- |
| [dns-srv-enum](dns-srv-enum.lua) | Sends one non-recursive (`RD=0`) `IN SRV` query over cleartext UDP or TCP (`dns.query`) for an explicitly allowed `service` token, `domain`, `resolver_transport`, `endpoint_ip`, and `endpoint_port`, publishing `observations.srv_record_count` (`0..64`) from a complete authoritative reply while omitting queried names and SRV targets. See the [module notes](tests/dns-srv-enum/README.md). |
| [ldap-search](ldap-search.lua) | Sends one anonymous base-object Root DSE search over cleartext TCP (`ldap.rootdse`) for the matching `endpoint_ip` and `endpoint_port` policy arguments, publishing `observations.naming_contexts_count` (`>= 0`) from a complete Root DSE reply while omitting distinguished names and diagnostic text. See the [module notes](tests/ldap-search/README.md). |

The unicast UDP observations send fixed payloads to the selected plaintext UDP endpoint and omit raw advertised locations and instance identifiers.

| Module | Evidence and interpretation |
| --- | --- |
| [broadcast-jenkins-discover](broadcast-jenkins-discover.lua) | Sends one fixed `JENKINSUDP` datagram and reports the validated version and optional `agent_port` from a complete `<hudson>` document. See the [module notes](tests/broadcast-jenkins-discover/README.md). |
| [ms-sql-info](ms-sql-info.lua) | Sends one unicast UDP request for the SQL Browser default instance and reports the Browser-declared instance version. See the [module notes](tests/ms-sql-info/README.md) for supported response formats and the IPv4 subnet prefix option. |
| [wsdd-discover](wsdd-discover.lua) | Sends directed WS-Discovery 2005/04 device and 2009/01 WCF probes and reports correlated `ProbeMatch` counts and field-presence booleans. See the [module notes](tests/wsdd-discover/README.md). |

The following opt-in standalone binary-wire observations use `SiriusScan/scribe` `v1.141.0` `{encoding = "hex"}` over `tcp.exchange` or connected unicast `udp.exchange`, publish a single scalar `endpoint_observations` field under `unknown` verdicts with zero findings, and omit raw payloads, identifiers, and credentials. Multi-exchange UDP modules require CLI `--timeout` of at least `6s` per internal `udp.exchange` timeout (the scanner's `25s` script budget already exceeds this), and single-read TCP binary modules (`nil` selector) report replies split across segments as `response_incomplete`.

| Module | Transport and scope | Published `endpoint_observations` field |
| --- | --- | --- |
| [coap-resources](coap-resources.lua) | Cleartext unicast UDP `GET /.well-known/core` with deterministic MIDs and Block2 pagination up to 16 blocks. Omits URIs and attributes. | `resource_count` (`integer`) |
| [ubiquiti-discovery](ubiquiti-discovery.lua) | Cleartext unicast UDP v1/v2 discovery probes. Reports sanitized model/firmware only; omits MACs, IPs, hostnames, ESSIDs, uptime, and auth tags. | `discovery_reply_observed` (`boolean`) |
| [db2-das-info](db2-das-info.lua) | Five-step cleartext TCP DB2 DAS session (UDP `DB2GETADDR` is covered by `broadcast-db2-discover`). Reports release/platform codes only. | `das_profile_observed` (`boolean`) |
| [jdwp-version](jdwp-version.lua) | Cleartext TCP JDWP handshake + Version command only (opt-in debugger attach). Rejects echo frames; reports bounded JVM version fields. | `jdwp_detected` (`boolean`) |
| [mqtt-subscribe](mqtt-subscribe.lua) | Cleartext or TLS TCP (`target.tls`), zero credentials, clean-session `CONNECT`, `$SYS/broker/version` `SUBSCRIBE` only, and 2-connection refusal classification. | `connection_accepted` (`boolean`) |
| [ajp-auth](ajp-auth.lua) | Cleartext TCP `GET /` framed on `END_RESPONSE`, extracting safe `WWW-Authenticate` schemes/parameters while omitting nonces, opaque tokens, and cookies. | `auth_required` (`boolean`) |
| [nbstat](nbstat.lua) | Cleartext unicast UDP NBSTAT wildcard query. Counts registered names while omitting NetBIOS names, suffixes, MACs, and statistics. | `registered_name_count` (`integer`) |
| [nbns-interfaces](nbns-interfaces.lua) | Two-step cleartext IPv4 UDP NBSTAT + RFC 1001 unique `0x20` server-name NB query. Counts advertised addresses while omitting names and IPs. | `advertised_address_count` (`integer`) |
| [vuze-dht-info](vuze-dht-info.lua) | Cleartext IPv4 UDP deterministic PING with at most one wrong-address retry. Omits connection/transaction/instance IDs and contact addresses. | `protocol_version` (`integer`) |
| [dns-service-discovery](dns-service-discovery.lua) | Directed unicast UDP PTR query for `_services._dns-sd._udp.local` (follow-up SRV/TXT and multicast replies stay out of scope). | `service_type_count` (`integer`) |
| [lexmark-config](lexmark-config.lua) | Directed unicast UDP root PTR query. Counts TXT records and detects `PRINTERVIDPID` while omitting all TXT strings. | `txt_record_count` (`integer`) |
| [broadcast-bjnp-discover](broadcast-bjnp-discover.lua) | Directed unicast UDP BJNP identity queries (`0x81` printer / `0x82` scanner reply bits). Counts known KVP keys while omitting values. | `bjnp_identity_attribute_count` (`integer`) |
| [smb-security-mode](smb-security-mode.lua) | Direct-hosted cleartext TCP SMB1 `NT LM 0.12` Negotiate (`TCP/445` scope). Rejects SMB2; omits GUIDs, domains, and challenges. | `smb1_security_mode` (`integer`) |
| [dicom-ping](dicom-ping.lua) | Cleartext TCP DICOM `A-ASSOCIATE-RQ` requiring `calling_aet` and `called_aet` `policy_args` (`identifier`). No C-ECHO; omits AE titles and UIDs. | `dicom_association_accepted` (`boolean`) |
| [wdb-version](wdb-version.lua) | Cleartext unicast UDP ONC RPC `WDB_TARGET_CONNECT` (OT/ICS opt-in, no disconnect). Omits bootline, BSP, CPU, memory, and MTU metadata. | `wdb_connect_accepted` (`boolean`) |
| [modbus-discover](modbus-discover.lua) | Cleartext TCP single-unit MEI Read Device Identification requiring `unit_id` `policy_args` (`1..246`, no enumeration). Reports basic objects `0x00..0x02` or exceptions. | `modbus_device_id_objects` (`integer`) |
| [hartip-info](hartip-info.lua) | Cleartext TCP Session Initiate + Command 0 (OT/ICS opt-in; Commands 20/84 out of scope). Reports numeric HART/device/manufacturer/revision codes only. | `hart_protocol_major_revision` (`integer`) |
| [mongodb-databases](mongodb-databases.lua) | Unauthenticated cleartext TCP legacy `OP_QUERY` `listDatabases` (MongoDB 5.1+ returns inconclusive). Counts databases while omitting names and sizes. | `mongodb_database_count` (`integer`) |

[clock-skew](clock-skew.lua) summarizes the offsets emitted by already-selected `http-date` and `ssl-date` contributors. With no paired samples the host result is inconclusive. The [module notes](tests/clock-skew/README.md) describe the timing source and calculations.

[port-states](port-states.lua) runs once per host and groups the ports named in Nmap’s existing XML by protocol and state. A count-only group leaves membership incomplete. The [module notes](tests/port-states/README.md) describe the scanner dependency and offline CLI input.

[smb2-vuln-uptime](smb2-vuln-uptime.lua) reports elapsed seconds from the structured `date` and `start_date` fields of an already-selected `smb2-time` result. Missing or unusable timestamps leave the result inconclusive. The vulnerability verdict is always `unknown`, with zero findings. The native module runs offline. See the [module notes](tests/smb2-vuln-uptime/README.md) for the contributor’s format.

The following opt-in modules run once per host with zero network capabilities. They report an `unknown` verdict and zero findings. A missing measurement yields an inconclusive result. Selecting these modules leaves target scheduling and collection to the scanner.

| Module | Evidence and interpretation |
| --- | --- |
| [resolveall](resolveall.lua) | Counts other distinct IP addresses of the same family from the first supplied hostname associated with the host during normal Community target preparation. A sole address in that family reports zero. IP-only targets without a hostname measurement are inconclusive. |
| [broadcast-xdmcp-discover](broadcast-xdmcp-discover.lua) | Reports an explicit willing or unwilling response from a probed XDMCP service on UDP port 177 in existing Nmap XML. The SDK input is `xdmcp_willingness.willing`. |
| [broadcast-db2-discover](broadcast-db2-discover.lua) | Reports the release recorded by Nmap service detection for a DB2 DAS response on UDP port 523. The SDK input is `db2_discovery.release`. |
| [broadcast-pc-anywhere](broadcast-pc-anywhere.lua) | Reports whether probed Symantec pcAnywhere service evidence is present on UDP port 5632 in existing Nmap XML while omitting server names. The SDK input is `pcanywhere_discovery.pcanywhere_responder`. |
| [broadcast-pc-duo](broadcast-pc-duo.lua) | Reports whether probed Vector PC-Duo host (`1505/udp`) or gateway (`2303/udp`) service evidence is present in existing Nmap XML while omitting server names. The SDK input fields are `pc_duo_discovery.pc_duo_host_responder` and `pc_duo_discovery.pc_duo_gateway_responder`. |
| [broadcast-sybase-asa-discover](broadcast-sybase-asa-discover.lua) | Reports whether probed Sybase SQL Anywhere service evidence is present on UDP port 2638 in existing Nmap XML while omitting instance names and advertised ports. The SDK input is `sybase_discovery.sql_anywhere_responder`. |
| [dns-check-zone](dns-check-zone.lua) | Reports apex SOA refresh, retry, and expire timers, legacy advisory checks, and the response timestamp when available from a saved capture. |
| [snmp-info](snmp-info.lua) | Reports the structured SNMPv3 `snmpEngineBoots` value from an eligible UDP port in existing Nmap XML. Zero is a valid value. The SDK accepts `snmp_engine_boots` input and the scanner parser supports saved XML. The normal Community Nmap invocation has no UDP scan option. Selecting the NSE script separately leaves this live observation without a UDP measurement. |
| [targets-traceroute](targets-traceroute.lua) | Counts distinct responding intermediate IP addresses, excluding the destination and its aliases. The trace is complete when every hop through the destination replies. A direct trace reports zero intermediate addresses. The SDK accepts `trace_hops` input and the scanner parser supports saved XML. The normal Community Nmap invocation has no traceroute option, so live runs lack this measurement. |

Stock Community does not perform UDP service detection. The XDMCP, DB2, pcAnywhere,
PC-DUO, and SQL Anywhere observations require pre-existing measurements or supplied
Nmap XML. Each result describes one server. The modules perform no segment discovery.

The opt-in [ip-geolocation-maxmind](ip-geolocation-maxmind.lua) host module reads
country attribution for the literal target IP from an operator-supplied
GeoIP2-Country or GeoLite2-Country MMDB v2 file. Set `SIRIUS_GEOIP_COUNTRY_DB`
to the readable file path before starting the scanner and restart after
replacing it. An unavailable `country.iso_code` yields an inconclusive
observation. The lookup runs offline with an unknown verdict and zero findings.
See the [module notes](tests/ip-geolocation-maxmind/README.md).

[asn-query](asn-query.lua) reports the numeric ASN attributed to the literal target IPv4 or IPv6 address in a local GeoLite2-ASN MMDB v2 file. Set `SIRIUS_GEOIP_ASN_DB` before startup and restart to load a replacement. The value describes the database's attribution. An unavailable database or missing attribution yields an inconclusive observation. See the [module notes](tests/asn-query/README.md).

[tor-consensus-checker](tor-consensus-checker.lua) reports whether the literal target IPv4 address is a primary relay address in a Tor v3 unflavored consensus. Set `SIRIUS_TOR_CONSENSUS_FILE` to a local snapshot whose exact bytes your Tor client authenticated, then start the scanner. A valid snapshot yields a boolean, including `false` for an absent IPv4 address, with source `operator_tor_consensus_snapshot`. Missing or rejected snapshots, times outside `valid-after <= now < valid-until`, and unsupported addresses yield inconclusive results. Restart the scanner to load a replacement. See the [module notes](tests/tor-consensus-checker/README.md).

[whois-ip](whois-ip.lua) reports the registry and snapshot date for a literal IPv4 or IPv6 address uniquely covered by an allocated or assigned record in an operator-supplied RIR delegated statistics file. Set `SIRIUS_RIR_DELEGATED_FILE` before scanner startup. Missing or rejected snapshots and addresses without an eligible measurement yield an inconclusive result. The lookup is offline and omits IPs, prefixes and organizations. See the [module notes](tests/whois-ip/README.md).

[hostmap-crtsh](hostmap-crtsh.lua) counts distinct strict subdomains in an operator's saved crt.sh JSON response. Before startup set `SIRIUS_CRTSH_FILE`, `SIRIUS_CRTSH_DOMAIN` to the exact DNS query domain, and `SIRIUS_CRTSH_SUBJECT` to the exact owner subject ID. An empty subject is global-only. Community supplies a count, including zero, only when the subject and the hostname recorded during target preparation match the snapshot. Missing, rejected, or mismatched inputs yield an inconclusive result. The lookup is offline and the payload omits names. Restart the scanner to load either replacement snapshot. See the [module notes](tests/hostmap-crtsh/README.md).

[whois-domain](whois-domain.lua) reports registration and registry expiration dates available in an operator's saved RDAP domain object. Before startup set `SIRIUS_RDAP_DOMAIN_FILE` to the response path, `SIRIUS_RDAP_DOMAIN` to the exact domain, and `SIRIUS_RDAP_DOMAIN_SUBJECT` to the exact owner subject ID. An empty subject is global-only. Community uses the hostname recorded during target preparation. A matching snapshot can report either date independently. Missing or mismatched measurements are inconclusive. The lookup is offline and the result contains only the available dates. Restart the scanner to load a replacement.

Select `scribe:dns-check-zone` explicitly. Before startup, set `SIRIUS_DNS_SOA_PCAP` to the saved capture path, `SIRIUS_DNS_SOA_ZONE` to the exact zone, and `SIRIUS_DNS_SOA_SUBJECT` to the exact owner subject ID. An empty subject applies only to global scans. The scheduled target IP must exactly match the captured DNS peer IP. Missing, rejected, or mismatched measurements yield an inconclusive result with empty observations. Restart the scanner to load a replacement capture or configuration.

The scanner reads uncompressed classic PCAP v2.4 with Ethernet link type 1, up to 16 MiB and 65,536 frames. It requires a single unambiguous authoritative apex SOA exchange over unfragmented IPv4 UDP port 53. The module uses the saved evidence offline, with no live DNS queries or packet captures.

The following opt-in scan modules publish once at Community network subscan completion under `scribe_observations` in network subscan metadata. They run offline with an `unknown` vulnerability verdict and zero findings.

| Module | Evidence and interpretation |
| --- | --- |
| [reverse-index](reverse-index.lua) | Counts distinct measured hosts per named `open` or `open\|filtered` TCP or UDP port, including named compressed Nmap ranges. Incomplete coverage makes the counts lower bounds. |
| [duplicates](duplicates.lua) | Counts groups sharing a directly measured unicast MAC and the hosts in those groups. Hosts without a usable MAC reduce coverage. Results omit MACs and IPs. Certificate, SSH key and NetBIOS comparisons are outside the module’s scope. |
| [targets-xml](targets-xml.lua) | Counts IPv4 and IPv6 address row occurrences for up hosts in a saved Nmap XML report. Duplicate rows count separately and a complete empty report yields two zeros. The module adds zero targets. |

For `targets-xml`, set `SIRIUS_NMAP_XML_FILE` to the saved report path before scanner startup. Set `SIRIUS_NMAP_XML_SUBJECT` to the exact resource owner subject ID permitted to receive the counts. An unset or empty subject binds the report to global scans only. A missing, rejected, or differently scoped report yields an inconclusive result with `report_complete` false and omits both counts. The payload identifies its source as `saved_nmap_xml` and omits IPs, names, and file paths. `report_complete` describes parsing of the saved report through EOF. Restart the scanner to load a replacement. See the [module notes](tests/targets-xml/README.md).

The following modules compare existing endpoint facts and send zero requests.

| Module | Evidence and interpretation |
| --- | --- |
| [unusual-port](unusual-port.lua) | Compares a supplied service label with a versioned map of 29 TCP and 10 UDP ports. A recognized service and a supplied confidence of at least 0.7 are required for a match or difference. An unmapped port, unknown label or missing score is inconclusive. The draft Community runner supplies no measurement confidence. |
| [smtp-strangeport](smtp-strangeport.lua) | Reports whether a supplied SMTP-family label on open TCP uses port 25, 465 or 587. This comparison describes the caller’s label. It does not establish that SMTP is running. |

When invoking a module with Scribe, set `dispatch_mode` to `identity-filtered` to require matching service or product hints, or to `disabled` to skip before sending. Each module's [fixtures and authoring spec](tests/) document its evidence and limits.

The [native port ledger](porting.csv) covers the 251 NSE originals added in this restoration. Each completed row links the native module to its original and describes the evidence it preserves. The remaining rows identify protocol and scope reviews, segment discovery, scan-fact requirements and separate profiles. The [retention ledger](../nse/retention.csv) records catalog membership for all 612 legacy IDs.

## Community profile verification

From this checkout, run the fixture against a Community app-scanner checkout with host and scan Scribe observations and the startup loaders documented above. It admits explicit module selections and verifies requests, zero vulnerability records, and `endpoint_observations` projections against loopback HTTP, plaintext TCP (including WebLogic T3 negotiation), permissive TLS TCP (`mqtt-subscribe`), the 18 standalone binary-wire TCP/UDP fixtures (including `dicom-ping` and `modbus-discover` `policy_args`), SQL Browser UDP, directed WS-Discovery UDP, and legacy Jenkins UDP discovery fixtures. Saved Nmap XML exercises host port membership, paired clocks, SMB2 uptime, SNMP engine boots, and traceroute hops. Synthetic DNS answers exercise target preparation. Scanner startup cases cover pinned synthetic Country and ASN databases, IPv4 membership and absence in a structurally valid Tor test snapshot, snapshots outside their validity window, IPv4 and IPv6 RIR attribution, and missing or rejected inputs. The saved crt.sh cases verify hostname and subject binding, including global scans, mismatches, and an observed zero from an empty response. The Ident loopback checks that the client sends zero application bytes with both unsolicited and empty responses.

The scan-scoped cases schedule two documentation IPs through the network worker with a mocked Nmap call. They check completion metadata for full, partial, and missing measurements and verify saved XML counts for duplicates, an empty report, and matching global or subject-scoped jobs. Jobs with different scopes receive no counts. These cases check that the observation payloads omit raw IPs, MACs, names, and paths, and that the runs create zero vulnerability records. Scan state and inventory submissions use fakes, and the local database socket is intentionally unused.

```sh
python3 scribe/tests/community/verify_profile.py /path/to/app-scanner
```
