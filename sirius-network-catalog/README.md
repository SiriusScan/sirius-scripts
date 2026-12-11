# Sirius network vulnerability condition catalog

**1,000 ranked conditions across 50 proposed Scribe collector groups.** Start with the workbook’s **Conditions** sheet. Filter by **Evidence class** to see what an unauthenticated observation can establish. Filter by **Collector** to see which findings can share the same exchange. The CSV contains the same 1,000 rows. The workbook also contains the collector plan, individual Tenable relationships, source-attributed CVSS base ratings, product release ranges and research sources. [Workbook](network-conditions.xlsx) · [CSV](conditions.csv)

The implementation plan specifies live acquisition by each Scribe module, product-family rule ownership and verification status. [Implementation plan](implementation-plan.md) · [1,000-condition worklist](implementation-plan.csv)

## Where to start

| Collector | Conditions | What one set of observations buys |
| --- | ---: | --- |
| Certificate chain | 22 | The same presented chain can establish leaf expiry, future validity, key size and signature properties. Name validation additionally needs the intended identity. Trust validation needs the chosen trust store. |
| TLS negotiation | 15 | A bounded set of negotiated protocol/suite combinations supports separate TLS 1.0, TLS 1.1, SSLv3, RC4, NULL and other findings. POODLE specifically requires SSLv3 **and** CBC in the same negotiation. |
| SSH algorithms | 9 | A server offer supports CBC, weak MAC and deprecated KEX findings. Host-key size requires an actual key. The Terrapin prerequisite also depends on negotiation and mitigation context. |
| SMB and RDP negotiation | 5 | An SMB negotiation exposes dialect and signing policy. An RDP negotiation can establish acceptance of a non-NLA security mode. A service banner establishes neither. |
| HTTP response, cookie and authentication policy | 18 | One scoped response can provide HSTS state, session-cookie flags and the authentication scheme. Host, path, transport and cookie role matter. |
| Mail capabilities and email-domain policy | 16 | SMTP, POP3 and IMAP advertisements expose cleartext mechanism and upgrade policy. Public DNS or published mail policy provides SPF, DMARC, DKIM and related checks. |
| Application release advisories | 828 across all release collectors | One exact, attributable server build can feed many advisory comparisons locally. A hidden build, downstream backport or unknown component can leave every one of those comparisons inconclusive. |

A shared fact can support multiple distinct findings. A 3DES suite, for example, can satisfy a medium-strength cipher policy and a separate 64-bit block-size predicate. The evidence overlaps. Two plugin IDs describing the same predicate do not create a second catalog row. The Tenable crosswalk preserves the relationship. [Medium-strength cipher policy](https://www.tenable.com/plugins/nessus/42873) · [64-bit block-size condition](https://www.tenable.com/plugins/nessus/94437) · [Rapid7 POODLE entry](https://www.rapid7.com/db/vulnerabilities/cve-2014-3566/)

## What counts as a positive

| Evidence class | Rows | Positive means |
| --- | ---: | --- |
| Observed | 71 | The precise property in the row was measured at the named endpoint or vantage. For certificate expiry, the observation time exceeds the leaf’s validity end. |
| Policy | 65 | A measured property violates a stated deployment policy. A public metrics page can be intentional. The role and trust boundary determine whether to create a finding. |
| Prerequisite | 13 | The stated capability or exposure exists. An advertised cleartext auth mechanism establishes that advertisement. It gives no evidence that credentials work. |
| Lifecycle | 23 | A public release identifier maps to a branch past its applicable security support date. Distributor and extended-support arrangements can change applicability. |
| Affected release | 828 | An exact, attributable network-observed build falls in an advisory range. Product, edition, feature, packaging and mitigations determine whether the underlying vulnerability applies. |

The **decision scope** column defines the question each yes/no answers. Record **unknown** when the measurement is missing, contradictory or truncated. Record the build-range match separately when part of the applicability decision remains unknown. A timeout, denied request or missing version is insufficient for a clean vulnerability verdict.

**FTP defaults** illustrate the boundary. A cleartext FTP authentication policy is discoverable before a successful login. A banner saying “anonymous welcome” cannot confirm that an anonymous or default account works. Credential validation and SNMP community-string trials are outside this catalog. **Next.js** illustrates a different boundary. The catalog counts CVE-2025-55182 once for the affected server-side React packages. Next.js applicability depends on the downstream deployment and App Router release. A browser React version or a Next.js header leaves the finding unknown. [Tenable FTP cleartext](https://www.tenable.com/plugins/nessus/34324) · [Tenable anonymous FTP](https://www.tenable.com/plugins/nessus/10079) · [Google OSV](https://osv.dev/vulnerability/GHSA-fv66-9v8q-g76r) · [React advisory](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components) · [Next.js advisory](https://nextjs.org/blog/CVE-2025-66478)

## How the research was ranked

The December 11, 2026 snapshot combines public Tenable family listings across 14 families, targeted product searches, individual plugin descriptions and dependencies, NVD annual feeds from 2002–2026, CVE Program records, vendor and protocol sources, and release lifecycle data. NVD feed contents were checked against the SHA-256 in each official metadata file. Rapid7 corroborates the POODLE predicate. Google OSV and the upstream advisories establish the React package scope. VulnCheck supplies the public Webmin/Usermin advisory. CISA KEV membership is a separate field. [Tenable](https://www.tenable.com/plugins/nessus) · [NVD feeds](https://nvd.nist.gov/vuln/data-feeds) · [CVE Program records](https://github.com/CVEProject/cvelistV5) · [VulnCheck advisory](https://www.vulncheck.com/advisories/webmin-before-2.680-and-usermin-before-2.580-authentication-bypass-via-miniserv-external-authentication-newline-injection) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

1. Shared protocol and configuration evidence comes first. The early ranks prioritize broadly deployed protocols and inexpensive observations. The ordering is editorial, informed by collection cost and reuse. A higher rank does not assert that a finding occurs more frequently on customer networks.
2. One lifecycle row represents a product’s release calendar. The catalog counts one CVE once, including advisories with multiple affected branches, product aliases or relevant Nessus plugins.
3. The product-advisory expansion required an applicable product CPE with a bounded range or exact release, a Tenable product/version description and a recognizable remote discovery dependency. It screened for consistent network, no-privileges, no-user-interaction vectors at the newest available CVSS generation with those metrics. Product, endpoint role, client-only issues, contradictory credential requirements and obvious post-auth features were additionally filtered. Particularly recognizable advisories were researched individually against vendor sources. They can have a different Tenable crosswalk or none.
4. Advisory ordering favors an observable release, corroboration, a shared collector, and representation across products. Successive entries for the same product receive diminishing priority. A CVSS vector describes attack characteristics. It does not prove that a scanner can see the relevant component before login.
5. The version summary and **Affected ranges** sheet contain product-specific NVD CPE fragments. They are research inputs. The original NVD configuration logic can also require other software, platforms or conditions. Reconcile those with the vendor matrix before shipping a rule. Check branch-specific ordering for suffixes, fix packs, release candidates and distribution revisions.

**888 conditions link to 779 distinct Nessus plugins.** “Aligned” means the public description closely matches the row’s predicate. “Subset” and “related” describe narrower or adjacent comparisons. Single-CVE and bundled citations establish a reference relationship. A plugin may require elevated reporting settings, combine local and remote evidence, cover other CVEs, or use a different test. A missing mapping means none was assigned in this research. The 80% target belongs to the side-by-side trial. Neither the row count nor the crosswalk count supplies a fleet denominator. [Tenable plugins](https://www.tenable.com/plugins/nessus)

## Send typed findings to Sirius

A composed module defines `MODULE_SPEC.observe(ctx)` and returns `ObservationCore.compose(MODULE_SPEC)`. Return **one element in `findings` for each affirmative condition**, with a stable `id`, `title`, `severity` and a `metadata` table. Put the values the scanner should save with that vulnerability in **`findings[i].metadata`**. Use `assessment.observations` for shared run context. The native engine converts tables, booleans, integers, arrays and strings. The scanner calls `MapResult`, submits the host report, and the Community API persists the source-specific finding. The script makes no database call. [Authoring guide](https://github.com/SiriusScan/sirius-scripts/blob/main/scribe/authoring/typed-findings.md)

The offline persistence fixture emits `id = "expired"` under module `certificate-chain`. Sirius maps that to `SCRIBE-CERTIFICATE-CHAIN-EXPIRED`, matching the catalog row. It stores the leaf issuer DN and SHA-256 fingerprint, UTC validity times, observation time, boolean expiry, schema version and trust-evaluation state. The issuer DN identifies the certificate’s stated issuer. A verified trust anchor needs independent path-validation evidence. For well-established CVE findings, the mapper accepts a CVE ID directly. Declare each field at its natural type and omit unavailable fields. The workbook’s typed fields describe the group’s vocabulary; an individual finding only needs the fields relevant to its predicate. A version obtained in the current exchange can support a release review. An unresolved prerequisite leaves the CVE unconfirmed. [Executable spec](certificate-expiry.spec.lua) · [Synthetic input](certificate-fixture.json) · [Finding read back from Sirius](certificate-finding.json)

| Consumer | Field for the issuer DN |
| --- | --- |
| Lua hook | `findings[1].metadata.leaf.issuer_dn` |
| Native CLI | `.output.findings[0].metadata.leaf.issuer_dn` |
| Scanner host report | `.host.vulnerabilities[0].metadata.finding_metadata.leaf.issuer_dn` |
| PostgreSQL | `hv.finding #>> '{metadata,finding_metadata,leaf,issuer_dn}'` |
| Community source-aware host response | `.vulnerability_sources[].finding.metadata.finding_metadata.leaf.issuer_dn`, selecting the Scribe source and VID |

This query returns typed JSON values for each matching host association. A dashboard can filter directly on the boolean and use the timestamps as numbers.

```sql
SELECT hv.host_id, hv.port,
       hv.finding #>> '{metadata,finding_metadata,leaf,issuer_dn}' AS issuer_dn,
       hv.finding #> '{metadata,finding_metadata,leaf,not_after_unix}' AS not_after_unix,
       hv.finding #> '{metadata,finding_metadata,expired}' AS expired
FROM host_vulnerabilities AS hv
JOIN vulnerabilities AS v ON v.id = hv.vulnerability_id
WHERE hv.source = 'scribe'
  AND hv.status = 'active'
  AND v.v_id = 'SCRIBE-CERTIFICATE-CHAIN-EXPIRED'
  AND hv.finding @> '{"metadata":{"finding_metadata":{"expired":true}}}';
```

The fixture ran through the native CLI, the scanner mapper, the in-process Community `POST /host/with-source` handler, disposable PostgreSQL 16.12 and `GET /host/127.0.0.1/sources`. The stored JSONB types were string for issuer, number for validity end, and boolean for expiry. The positive case emitted one finding with zero network requests. Equal-to-expiry, still-valid and missing-certificate fixtures emitted zero findings. A string timestamp failed argument validation. This verifies the output path using synthetic facts. Live peer-certificate acquisition is a separate capability. [Source-aware API result](certificate-finding.json)

To replay the certificate fixture, set `SCRIBE_CATALOG` to a checkout of `SiriusScan/sirius-scripts` and `SCRIBE_CLI` to the native CLI binary. Run the following from this research guide’s directory. The CLI writes a typed result to stdout. Community scanner ingestion performs the database submission.

```sh
out=$(mktemp -d)
python3 "$SCRIBE_CATALOG/scribe/authoring/compose.py" \
  --spec certificate-expiry.spec.lua --output "$out/certificate-chain.lua" \
  --check-with "$SCRIBE_CLI"
"$SCRIBE_CLI" --dialect sirius --script "$out/certificate-chain.lua" \
  --host 127.0.0.1 --port 443 --protocol tcp \
  --args "$(cat certificate-fixture.json)"
```

## Production collection and efficiency

**Certificate facts differ by embedder.** The Community scanner’s HTTP capability exposes `tls.issuer`, `subject`, `not_before`, `not_after`, protocol and suite, with `verified = false`. In the merged observation template, a successful `ctx.http_head(path)` or `ctx.http_get(path)` response exposes the issuer as `view.certificate_name("issuer")`. Check its accompanying state before using the value. The view currently exposes bounded certificate names. A production chain analyzer needs an explicit bounded fact interface for timestamps, leaf fingerprint, presented chain, intended SNI and validation policy. The standalone CLI’s HTTP capability differs. Its verified TCP exchange exposes certificate metadata after successful TLS 1.2+ negotiation, which cannot supply an expired or otherwise rejected peer chain. Preserve the reason for missing facts. [Community HTTP capability](https://github.com/SiriusScan/app-scanner/blob/main/internal/scribe/capabilities.go) · [Observation core](https://github.com/SiriusScan/sirius-scripts/blob/main/scribe/authoring/observation_template.lua) · [Scribe TCP capability](https://github.com/SiriusScan/scribe/blob/main/capability/tcpcap/tcp.go)

**Collect once per endpoint context and compare locally.** A prior Community loopback profile for 30 existing modules completed 30 tasks, including 10 GETs and 5 HEADs to the root path. The same profile happened to produce zero vulnerability records on that fixture. Each module acquires its own live evidence. Combine rules for the same product or protocol inside that invocation so they can reuse that response. Keep authorization context and virtual hosts isolated. Record actual connections as well as Scribe calls. Community’s HTTP capability may retry once on a scheme mismatch. Grouping TLS rules also requires tracking which combinations were offered, selected or inconclusive. [Existing engine and persistence measurements](https://github.com/SiriusScan/sirius-scripts/blob/main/scribe/authoring/measurements.md)

**Bound the number of findings per invocation.** The observation template defaults to eight findings and permits at most 32. Exceeding its configured limit fails normalization. A collector with 179 candidate advisory rules is a planning group, not a promise that one hook can emit 179 results. Keep the release observed by this module within this invocation and evaluate its bounded rule batches there, and test a fixture with more than 32 simultaneously applicable conditions before enabling a broad release family. The scanner independently bounds encoded run data and per-finding metadata at 8 KiB. A short issuer, fingerprint and structured metrics fit comfortably. [Template](https://github.com/SiriusScan/sirius-scripts/blob/main/scribe/authoring/observation_template.lua) · [Scanner mapping](https://github.com/SiriusScan/app-scanner/blob/main/internal/scribe/mapping.go)

**Compare at the right granularity.** During the side-by-side trial, inspect the source-specific finding and endpoint context. The current database conflict key is host, vulnerability ID and source. The same VID on two ports of one host shares one current snapshot. The normal scan summary also has a different field projection from the source-aware endpoint. Inventory-only modules such as the existing HTTP auth or BIG-IP cookie observers can supply relevant signals while emitting zero vulnerability rows. Actual undercounting can therefore come from acquisition, rule applicability, finding emission, or storage identity. The included catalog and fixture are research deliverables. Deployable coverage requires implementing or adapting the relevant collectors and verifying affirmative findings on their normal scanner path. [Typed-finding guide](https://github.com/SiriusScan/sirius-scripts/blob/main/scribe/authoring/typed-findings.md)
