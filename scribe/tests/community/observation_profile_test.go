package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/nse"
	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/contracts/message"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/miekg/dns"
)

type observationFixtureLogger struct {
	memoryScanLogger
	result      map[string]any
	starts      []string
	scribeCalls int
}

func (l *observationFixtureLogger) LogToolExecution(_ string, _ string, tool string, _ time.Duration, _ bool, result map[string]any) {
	l.result = result
	if tool == scribe.SourceName {
		l.scribeCalls++
	}
}

func (l *observationFixtureLogger) LogScanStarted(id string, _ []string, _ map[string]any) {
	l.starts = append(l.starts, id)
}

func TestPublishedObservationProfile(t *testing.T) {
	root := os.Getenv("OBSERVATION_REPO")
	ids := []string{
		"http-auth", "http-apache-server-status", "http-robots-txt", "http-bigip-cookie",
		"http-cross-domain-policy", "hadoop-datanode-info", "hadoop-tasktracker-info",
		"http-cors", "http-ls", "hadoop-jobtracker-info", "hadoop-namenode-info",
		"hbase-master-info", "hbase-region-info", "hadoop-secondary-namenode-info",
		"http-methods", "http-internal-ip-disclosure", "http-webdav-scan",
		"http-apache-negotiation", "http-referer-checker", "flume-master-info", "http-auth-finder",
		"http-devframework", "unusual-port", "smtp-strangeport", "http-errors", "http-comments-displayer",
		"http-gitweb-projects-enum", "cups-info", "http-sitemap-generator", "ssl-cert-intaddr",
		"http-svn-info", "ovs-agent-version", "couchdb-databases", "http-traceroute", "cups-queue-info",
		"http-wordpress-enum", "ssl-enum-ciphers", "http-drupal-enum", "http-grep", "xmlrpc-methods", "upnp-info", "mongodb-info",
		"bitcoinrpc-info", "http-useragent-tester", "http-mcmp",
	}
	expected := map[string]int{
		"GET /master.jsp":             1,
		"GET /dfshealth.jsp":          1,
		"GET /jobtracker.jsp":         1,
		"GET /":                       17,
		"HEAD /":                      9,
		"GET /robots.txt":             1,
		"GET /server-status":          1,
		"GET /crossdomain.xml":        1,
		"GET /clientaccesspolicy.xml": 1,
		"GET /tasktracker.jsp":        1,
		"GET /browseDirectory.jsp":    1,
		"GET /rs-status":              1,
		"GET /status.jsp":             1,
		"GET /flumemaster.jsp":        1,
		"GET /printers/":              1,
		"GET /jobs/":                  1,
		"GET /rootDesc.xml":           1,
		"GET /sitemap.xml":            1,
		"GET /rest/chaininfo.json":    1,
		"GET /_all_dbs":               1,
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	logger := &observationFixtureLogger{}
	manager := &ScanManager{logger: logger, scribe: &scribeRuntime{catalog: catalog, runner: runner}}
	var mu sync.Mutex
	seen := map[string]int{}
	page, err := os.ReadFile(filepath.Join(root, "scribe/tests/http-apache-server-status/fixtures/positive_basic.html"))
	if err != nil {
		t.Fatal(err)
	}
	upnpDescription, err := os.ReadFile(filepath.Join(root, "scribe/tests/upnp-info/miniupnpd-root-desc.xml"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Method+" "+r.RequestURI]++
		mu.Unlock()
		for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
			if len(r.Header.Values(name)) > 0 {
				t.Errorf("unexpected %s header", name)
			}
		}
		switch r.URL.Path {
		case "/rootDesc.xml":
			w.Header().Set("Content-Type", "text/xml")
			w.Write(upnpDescription)
		case "/":
			if r.Method == http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				w.Header().Set("DAV", "1, 3")
				w.Header().Set("Via", "1.1 fixture-a, 1.1 fixture-b")
				w.Header().Set("TCN", "choice")
				w.Header().Set("Location", "/landing")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.Header().Set("WWW-Authenticate", "Basic realm=\"fixture\"")
			w.WriteHeader(401)
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintln(w, "User-agent: *\nDisallow: /fixture")
		case "/rest/chaininfo.json":
			w.Header().Set("Content-Type", "application/json")
			http.ServeFile(w, r, filepath.Join(root, "scribe/tests/bitcoinrpc-info/bitcoin-core-v29-regtest-genesis.json"))
		case "/_all_dbs":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `["fixture-a","fixture-b"]`)
		case "/sitemap.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>http://%s/child.xml</loc></sitemap></sitemapindex>`, r.Host)
		case "/crossdomain.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, `<cross-domain-policy><site-control permitted-cross-domain-policies="none"/></cross-domain-policy>`)
		case "/master.jsp":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>HBase Master</title><h1>HBase Master</h1><h2>Master Attributes</h2>
				<table><tr><td>HBase Version</td><td>2.4.17</td></tr></table></html>`)
		case "/rs-status":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>HBase RegionServer</title><h1>RegionServer</h1><h2>Online Regions</h2></html>`)
		case "/flumemaster.jsp":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>Flume Master</title><b>ServerID:</b> 1<br><h2>Node status</h2></html>`)
		case "/status.jsp":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>Hadoop SecondaryNameNode</title><pre>Checkpoint Period: 3600 seconds
Checkpoint Transactions: 500</pre></html>`)
		case "/jobs/", "/printers/", "/dfshealth.jsp", "/jobtracker.jsp", "/clientaccesspolicy.xml", "/tasktracker.jsp", "/browseDirectory.jsp":
			http.NotFound(w, r)
		case "/server-status":
			w.Header().Set("Content-Type", "text/html")
			w.Write(page)
		default:
			t.Errorf("unexpected path")
		}
	}))
	defer srv.Close()
	runObservationProfile(t, manager, logger, ids, srv.Listener.Addr())
	mu.Lock()
	if !maps.Equal(seen, expected) {
		t.Errorf("HTTP requests = %v, want %v", seen, expected)
	}
	t.Logf("HTTP requests: %v", seen)
	mu.Unlock()

	const hostIP = "192.0.2.77"
	runHostWithError := func(t *testing.T, xml, ports string, modules, nseScripts []string, prepare func(*ScanManager), wantError string) map[string]any {
		t.Helper()
		previousRepo := moduleRepoPath
		moduleRepoPath = func() string { return root }
		t.Cleanup(func() { moduleRepoPath = previousRepo })
		selection := slices.Clone(nseScripts)
		for _, id := range modules {
			selection = append(selection, "scribe:"+id)
		}
		plan := admit(t, Template{EnabledScripts: selection}, manager.scribeResolver())
		if !slices.Equal(plan.scribeSelection, modules) || !slices.Equal(plan.scriptSelection, nseScripts) {
			t.Fatalf("unexpected selection: NSE %v, Scribe %v", plan.scriptSelection, plan.scribeSelection)
		}
		previous := nmapScanWithConfig
		nmapCalls := 0
		nmapScanWithConfig = func(c nmap.ScanConfig) (sirius.Host, error) {
			nmapCalls++
			if c.Target != hostIP || c.PortRange != ports ||
				!slices.Equal(c.ScriptList, nseScripts) || c.ServiceDetectionOnly != (len(nseScripts) == 0) ||
				len(c.Protocols) != 0 || c.SkipHostDiscovery {
				t.Fatalf("unexpected Nmap configuration: %+v", c)
			}
			return nmap.ParseScanOutput(c.Ctx, xml)
		}
		t.Cleanup(func() { nmapScanWithConfig = previous })
		ctx := context.Background()
		kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
		factory := NewScanToolFactory()
		factory.SetOptions(plan.currentScanOptions)
		t.Setenv("SIRIUS_API_KEY_FILE", "")
		t.Setenv("SIRIUS_API_KEY", "test-key")
		hostManager := &ScanManager{ctx: ctx, currentScanID: "a", apiBaseURL: "http://fixture.invalid", apiHTTPClient: inventoryFixtureClient(http.StatusOK, "{}"), scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger, scribe: manager.scribe, admittedScanPlan: plan, toolFactory: factory}
		if prepare != nil {
			prepare(hostManager)
		}
		logger.result = nil
		previousScribeCalls := logger.scribeCalls
		err := hostManager.runVulnerabilityPhase(ctx, hostIP, ports, nil, &inventoryReportTally{})
		if (wantError == "" && err != nil) || (wantError != "" && (err == nil || !strings.Contains(err.Error(), wantError))) {
			t.Fatalf("vulnerability phase error = %v, want %q", err, wantError)
		}
		if nmapCalls != 1 || logger.scribeCalls != previousScribeCalls+1 {
			t.Fatalf("tool calls: Nmap=%d, Scribe=%d", nmapCalls, logger.scribeCalls-previousScribeCalls)
		}
		meta := logger.result
		if meta["completed"] != len(modules) || meta["tasks"] != len(modules) || meta["targets"] != 1 || meta["records"] != 0 || meta["skipped"] != 0 || meta["failed"] != 0 || meta["cancelled"] != 0 {
			t.Fatalf("host task summary: %v", meta)
		}
		outputs, _ := meta["host_observations"].(map[string]any)
		return outputs
	}
	runHost := func(t *testing.T, xml, ports string, modules, nseScripts []string, prepare func(*ScanManager)) map[string]any {
		t.Helper()
		return runHostWithError(t, xml, ports, modules, nseScripts, prepare, "")
	}
	t.Run("measured_host_states", func(t *testing.T) {
		const xml = `<nmaprun><host><address addr="192.0.2.77" addrtype="ipv4"/><ports>
			<port protocol="tcp" portid="22"><state state="open"/></port>
			<port protocol="tcp" portid="23"><state state="closed"/></port>
			<port protocol="udp" portid="53"><state state="open"/></port>
			<extraports state="closed" count="2"><extrareasons count="2" proto="tcp" ports="26-27"/></extraports>
			<extraports state="filtered" count="2"><extrareasons count="2" proto="tcp" ports="24,28"/></extraports>
		</ports></host></nmaprun>`
		outputs := runHost(t, xml, "22-24,26-28,53", []string{"port-states"}, nil, nil)
		data, _ := outputs["port-states"].(map[string]any)
		assessment, _ := data["assessment"].(map[string]any)
		got, _ := assessment["observations"].(map[string]any)
		want := map[string]any{"tcp": map[string]any{"open": "22", "closed": "23,26-27", "filtered": "24,28"}, "udp": map[string]any{"open": "53"}}
		if assessment["verdict"] != "unknown" || assessment["outcome"] != "observed" || got["membership_complete"] != true || !reflect.DeepEqual(got["states"], want) {
			t.Fatalf("unexpected measured states: %+v", assessment)
		}
		t.Logf("admitted=[port-states] states=%v", got["states"])
	})
	t.Run("paired_clocks", func(t *testing.T) {
		// The http-date fields and SRTT were emitted by Nmap 7.991 on a private
		// loopback HTTP fixture. The second contributor is synthetic.
		const xml = `<nmaprun><host><address addr="192.0.2.77" addrtype="ipv4"/><ports>
			<port protocol="tcp" portid="80"><state state="open"/><script id="http-date">
			<elem key="date">2026-12-11T15:41:45+00:00</elem><elem key="delta">120.0</elem></script></port>
			<port protocol="tcp" portid="443"><state state="open"/><script id="ssl-date">
			<elem key="date">2026-12-11T15:39:43+00:00</elem><elem key="delta">-2.0</elem></script></port>
			</ports><times srtt="215" rttvar="5000" to="100000"/></host></nmaprun>`
		outputs := runHost(t, xml, "80,443", []string{"port-states", "clock-skew"}, []string{"http-date", "ssl-date"}, nil)
		states := outputs["port-states"].(map[string]any)["assessment"].(map[string]any)
		if states["outcome"] != "observed" {
			t.Fatalf("incorrect arguments for port-states: %v", states)
		}
		assessment := outputs["clock-skew"].(map[string]any)["assessment"].(map[string]any)
		want := map[string]any{"count": int64(2), "mean_seconds": int64(58), "stddev_seconds": int64(86), "median_seconds": int64(-2), "srtt_basis": "reported_host_srtt"}
		if assessment["verdict"] != "unknown" || assessment["outcome"] != "observed" || !reflect.DeepEqual(assessment["observations"], want) {
			t.Fatalf("unexpected clock assessment: %+v", assessment)
		}
		t.Logf("paired date observations: %+v", assessment["observations"])
	})
	t.Run("clock_without_contributors", func(t *testing.T) {
		const xml = `<nmaprun><host><address addr="192.0.2.77" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host></nmaprun>`
		outputs := runHost(t, xml, "80", []string{"clock-skew"}, nil, nil)
		assessment := outputs["clock-skew"].(map[string]any)["assessment"].(map[string]any)
		if assessment["outcome"] != "inconclusive" || len(assessment["observations"].(map[string]any)) != 0 {
			t.Fatal(assessment)
		}
	})
	t.Run("smb_uptime", func(t *testing.T) {
		// smb2-time renders sibling UTC fields without a zone suffix and
		// uses N/A for a zero boot FILETIME. These are synthetic responses.
		const hostXML = `<nmaprun><host><address addr="192.0.2.77" addrtype="ipv4"/>
			<ports><port protocol="tcp" portid="445"><state state="open"/></port></ports>%s</host></nmaprun>`
		const hostscript = `<hostscript><script id="smb2-time" output="&#xa;  date: 2017-07-28T03:07:57&#xa;  start_date: %[1]s">
			<elem key="date">2017-07-28T03:07:57</elem><elem key="start_date">%[1]s</elem></script></hostscript>`
		for _, fixture := range []struct {
			name, boot, outcome string
			selected            []string
			observations        map[string]any
		}{
			{"measured", "2017-07-20T09:29:49", "observed", []string{"smb2-time"}, map[string]any{"uptime_seconds": int64(668288)}},
			{"unavailable_boot", "N/A", "inconclusive", []string{"smb2-time"}, map[string]any{}},
			{"without_contributor", "", "inconclusive", nil, map[string]any{}},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				var script string
				if fixture.boot != "" {
					script = fmt.Sprintf(hostscript, fixture.boot)
				}
				outputs := runHost(t, fmt.Sprintf(hostXML, script), "445", []string{"smb2-vuln-uptime"}, fixture.selected, nil)
				data := outputs["smb2-vuln-uptime"].(map[string]any)
				assessment := data["assessment"].(map[string]any)
				if assessment["verdict"] != "unknown" || assessment["outcome"] != fixture.outcome ||
					!reflect.DeepEqual(assessment["observations"], fixture.observations) {
					t.Fatalf("unexpected uptime assessment: %v", assessment)
				}
				if fixture.outcome == "inconclusive" {
					want := map[string]any{"status": "unknown", "code": "missing_measurement"}
					if !reflect.DeepEqual(data["reason"], want) {
						t.Fatalf("uptime reason = %v, want %v", data["reason"], want)
					}
				}
			})
		}
	})
	t.Run("dns_resolution", func(t *testing.T) {
		const id = "resolveall"
		const hostname = "operator-target.example"
		const xml = `<nmaprun><host><address addr="192.0.2.77" addrtype="ipv4"/><ports>
			<port protocol="tcp" portid="80"><state state="open"/></port>
			<port protocol="tcp" portid="443"><state state="open"/></port>
			</ports></host></nmaprun>`
		for _, fixture := range []struct {
			name         string
			answers, ips []string
			observations map[string]any
		}{
			{"same_family", []string{hostIP, "192.0.2.78", "::ffff:192.0.2.78", "2001:db8::1"},
				[]string{hostIP, "192.0.2.78", "2001:db8::1"}, map[string]any{"other_address_count": int64(1)}},
			{"zero", []string{hostIP, "2001:db8::1"}, []string{hostIP, "2001:db8::1"},
				map[string]any{"other_address_count": int64(0)}},
			{"literal", nil, []string{hostIP}, nil},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				outputs := runHost(t, xml, "80,443", []string{id}, nil, func(sm *ScanManager) {
					target := Target{Type: DNSName, Value: hostname}
					if fixture.answers == nil {
						target = Target{Type: SingleIP, Value: hostIP}
					}
					lookups := 0
					ips, err := sm.prepareScanTargetsWithLookup([]Target{target}, func(name string) ([]net.IP, error) {
						lookups++
						if name != hostname || fixture.answers == nil {
							t.Fatalf("unexpected lookup for %q", name)
						}
						var answers []net.IP
						for _, address := range fixture.answers {
							answers = append(answers, net.ParseIP(address))
						}
						return answers, nil
					})
					if err != nil || !slices.Equal(ips, fixture.ips) || (fixture.answers != nil && lookups != 1) {
						t.Fatalf("target preparation = %v, %v with %d lookups, want %v", ips, err, lookups, fixture.ips)
					}
				})
				assertMeasuredHostObservation(t, outputs, id, fixture.observations)
			})
		}
	})
	t.Run("snmp_engine_boots", func(t *testing.T) {
		const id = "snmp-info"
		// A saved UDP response is the source of the measurement. Selecting an
		// NSE script in Community does not add a UDP scan to the Nmap command.
		const xml = `<nmaprun><host><address addr="192.0.2.77" addrtype="ipv4"/><ports>
			<port protocol="tcp" portid="80"><state state="open"/></port>%s
			</ports></host></nmaprun>`
		const udpPort = `<port protocol="udp" portid="161"><state state="open"/><service name="snmp"/>
			<script id="snmp-info" output="snmpEngineBoots: %[1]s">
			<elem key="engineIDData">02:00:00:00:00:01</elem><elem key="snmpEngineBoots">%[1]s</elem></script></port>`
		for _, fixture := range []struct {
			name, udp    string
			observations map[string]any
		}{
			{"measured", fmt.Sprintf(udpPort, "6"), map[string]any{"engine_boots": int64(6)}},
			{"zero", fmt.Sprintf(udpPort, "0"), map[string]any{"engine_boots": int64(0)}},
			{"without_udp", "", nil},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				outputs := runHost(t, fmt.Sprintf(xml, fixture.udp), "80,161", []string{id}, nil, nil)
				assertMeasuredHostObservation(t, outputs, id, fixture.observations)
			})
		}
	})
	t.Run("saved_udp_services", func(t *testing.T) {
		const xdmcpID, db2ID = "broadcast-xdmcp-discover", "broadcast-db2-discover"
		assertOfflineModule(t, manager.scribe, xdmcpID, "host", "xdmcp_willingness")
		assertOfflineModule(t, manager.scribe, db2ID, "host", "db2_discovery")
		const report = `<nmaprun><host><address addr="%s" addrtype="ipv4"/><ports>
			<port protocol="tcp" portid="443"><state state="open"/></port>%s%s
			</ports></host></nmaprun>`
		const xdmcpPort = `<port protocol="udp" portid="177"><state state="open"/><service %s/></port>`
		const db2Port = `<port protocol="udp" portid="523"><state state="open"/><service %s>%s</service></port>`
		xdmcp := func(marker string) string {
			return fmt.Sprintf(xdmcpPort, `name="xdmcp" product="XDMCP" method="probed" conf="10" extrainfo="`+marker+`; status: fixture"`)
		}
		db2 := fmt.Sprintf(db2Port, `name="ibm-db2" product="IBM DB2 Database Server" version="9.07.0" method="probed" conf="10" extrainfo="Hostname: FIXTURE"`, `<cpe>cpe:/a:ibm:db2:9.07.0</cpe>`)
		for _, fixture := range []struct {
			name, ip, xdmcp, db2, phaseError string
			modules, nse                     []string
			observations                     map[string]map[string]any
		}{
			{name: "willing_and_release", ip: hostIP, xdmcp: xdmcp("willing"), db2: db2, modules: []string{xdmcpID, db2ID}, nse: []string{"http-date"},
				observations: map[string]map[string]any{xdmcpID: {"willing": true}, db2ID: {"release": "9.07.0"}}},
			{name: "unwilling_with_db2_unselected", ip: hostIP, xdmcp: xdmcp("unwilling"), db2: db2, modules: []string{xdmcpID},
				observations: map[string]map[string]any{xdmcpID: {"willing": false}}},
			{name: "missing", ip: hostIP, modules: []string{xdmcpID, db2ID}},
			{name: "table_only", ip: hostIP, modules: []string{xdmcpID, db2ID},
				xdmcp: fmt.Sprintf(xdmcpPort, `name="xdmcp" method="table" conf="3"`), db2: fmt.Sprintf(db2Port, `name="ibm-db2" method="table" conf="3"`, "")},
			{name: "wrong_host", ip: "192.0.2.78", xdmcp: xdmcp("willing"), db2: db2, modules: []string{xdmcpID, db2ID},
				phaseError: `Nmap report address "192.0.2.78" differs from scheduled target "192.0.2.77"`},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				xml := fmt.Sprintf(report, fixture.ip, fixture.xdmcp, fixture.db2)
				got := runHostWithError(t, xml, "443", fixture.modules, fixture.nse, nil, fixture.phaseError)
				want := make(map[string]any)
				for _, id := range fixture.modules {
					if fields := fixture.observations[id]; fields != nil {
						data := observationFixtureData(int64(1), "observed", fields)
						data["assessment"].(map[string]any)["source"] = "nmap_service_detection"
						want[id] = data
					} else {
						want[id] = observationFixtureData(int64(1), "inconclusive", map[string]any{})
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("host observations = %#v, want %#v", got, want)
				}
			})
		}
	})
	t.Run("saved_udp_legacy_discovery", func(t *testing.T) {
		const pcAnywhereID, pcDuoID, sybaseID = "broadcast-pc-anywhere", "broadcast-pc-duo", "broadcast-sybase-asa-discover"
		assertOfflineModule(t, manager.scribe, pcAnywhereID, "host", "pcanywhere_discovery")
		assertOfflineModule(t, manager.scribe, pcDuoID, "host", "pc_duo_discovery")
		assertOfflineModule(t, manager.scribe, sybaseID, "host", "sybase_discovery")
		const report = `<nmaprun><host><address addr="%s" addrtype="ipv4"/><ports>
			<port protocol="tcp" portid="443"><state state="open"/></port>%s
			</ports></host></nmaprun>`
		pcAnywherePort := func(serviceAttrs string) string {
			return fmt.Sprintf(`<port protocol="udp" portid="5632"><state state="open"/><service %s/></port>`, serviceAttrs)
		}
		pcDuoHostPort := func(serviceAttrs string) string {
			return fmt.Sprintf(`<port protocol="udp" portid="1505"><state state="open"/><service %s/></port>`, serviceAttrs)
		}
		pcDuoGWPort := func(serviceAttrs string) string {
			return fmt.Sprintf(`<port protocol="udp" portid="2303"><state state="open"/><service %s/></port>`, serviceAttrs)
		}
		sybasePort := func(serviceAttrs string) string {
			return fmt.Sprintf(`<port protocol="udp" portid="2638"><state state="open"/><service %s/></port>`, serviceAttrs)
		}
		allPorts := pcAnywherePort(`name="pc-anywhere" product="Symantec pcAnywhere" method="probed" conf="10" extrainfo="Servername: FIXTURE-PC"`) +
			pcDuoHostPort(`name="pc-duo" product="Vector PC-Duo" method="probed" conf="10" extrainfo="Servername: FIXTURE-HOST"`) +
			pcDuoGWPort(`name="pc-duo-gw" product="Vector PC-Duo Gateway Server" method="probed" conf="10" extrainfo="Servername: FIXTURE-GW"`) +
			sybasePort(`name="sybaseanywhere" product="Sybase SQL Anywhere" method="probed" conf="10" extrainfo="Instance name: FIXTURE-ASA"`)
		gwOnlyPorts := pcDuoGWPort(`name="pc-duo-gw" product="Vector PC-Duo Gateway Server" method="probed" conf="10" extrainfo="Servername: FIXTURE-GW"`) +
			sybasePort(`name="sybaseanywhere" product="Sybase SQL Anywhere" method="probed" conf="10" extrainfo="Instance name: FIXTURE-ASA"`)
		tablePorts := pcAnywherePort(`name="pc-anywhere" method="table" conf="3"`) +
			pcDuoHostPort(`name="pc-duo" method="table" conf="3"`) +
			pcDuoGWPort(`name="pc-duo-gw" method="table" conf="3"`) +
			sybasePort(`name="sybaseanywhere" method="table" conf="3"`)
		for _, fixture := range []struct {
			name, ip, ports, phaseError string
			modules, nse                []string
			observations                map[string]map[string]any
		}{
			{
				name: "all_responders", ip: hostIP, ports: allPorts, modules: []string{pcAnywhereID, pcDuoID, sybaseID}, nse: []string{"http-date"},
				observations: map[string]map[string]any{
					pcAnywhereID: {"pcanywhere_responder": true},
					pcDuoID:      {"pc_duo_host_responder": true, "pc_duo_gateway_responder": true},
					sybaseID:     {"sql_anywhere_responder": true},
				},
			},
			{
				name: "gateway_only_with_unselected", ip: hostIP, ports: gwOnlyPorts, modules: []string{pcDuoID},
				observations: map[string]map[string]any{
					pcDuoID: {"pc_duo_gateway_responder": true},
				},
			},
			{name: "missing", ip: hostIP, modules: []string{pcAnywhereID, pcDuoID, sybaseID}},
			{name: "table_only", ip: hostIP, ports: tablePorts, modules: []string{pcAnywhereID, pcDuoID, sybaseID}},
			{
				name: "wrong_host", ip: "192.0.2.78", ports: allPorts, modules: []string{pcAnywhereID, pcDuoID, sybaseID},
				phaseError: `Nmap report address "192.0.2.78" differs from scheduled target "192.0.2.77"`,
			},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				xml := fmt.Sprintf(report, fixture.ip, fixture.ports)
				got := runHostWithError(t, xml, "443", fixture.modules, fixture.nse, nil, fixture.phaseError)
				want := make(map[string]any)
				for _, id := range fixture.modules {
					if fields := fixture.observations[id]; fields != nil {
						data := observationFixtureData(int64(1), "observed", fields)
						data["assessment"].(map[string]any)["source"] = "nmap_service_detection"
						want[id] = data
					} else {
						want[id] = observationFixtureData(int64(1), "inconclusive", map[string]any{})
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("host observations = %#v, want %#v", got, want)
				}
				rendered := fmt.Sprint(got)
				for _, secret := range []string{"FIXTURE-PC", "FIXTURE-HOST", "FIXTURE-GW", "FIXTURE-ASA"} {
					if strings.Contains(rendered, secret) {
						t.Fatalf("fixture secret %q escaped into host observations: %s", secret, rendered)
					}
				}
			})
		}
	})
	t.Run("trace_hops", func(t *testing.T) {
		const id = "targets-traceroute"
		const xml = `<nmaprun><host><address addr="192.0.2.77" addrtype="ipv4"/>
			<ports><port protocol="tcp" portid="443"><state state="open"/></port></ports>
			%s</host></nmaprun>`
		const complete = `<trace proto="tcp" port="443">
			<hop ttl="1" ipaddr="198.51.100.20" rtt="--"/>
			<hop ttl="2" ipaddr="198.51.100.20" rtt="0.35"/>
			<hop ttl="3" ipaddr="192.0.2.77" rtt="0.87"/>
			</trace>`
		const direct = `<trace proto="tcp" port="443"><hop ttl="1" ipaddr="192.0.2.77" rtt="0.87"/></trace>`
		for _, fixture := range []struct {
			name, trace  string
			observations map[string]any
		}{
			{"complete", complete, map[string]any{"responding_intermediate_ip_count": int64(1), "trace_complete": true}},
			{"partial", strings.Replace(complete, `<hop ttl="2" ipaddr="198.51.100.20" rtt="0.35"/>`, "", 1),
				map[string]any{"responding_intermediate_ip_count": int64(1), "trace_complete": false}},
			{"direct", direct, map[string]any{"responding_intermediate_ip_count": int64(0), "trace_complete": true}},
			{"without_trace", "", nil},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				outputs := runHost(t, fmt.Sprintf(xml, fixture.trace), "443", []string{id}, nil, nil)
				assertMeasuredHostObservation(t, outputs, id, fixture.observations)
			})
		}
	})
	t.Run("ip_geolocation_maxmind", func(t *testing.T) {
		runCountryObservationProfile(t, root)
	})
	t.Run("asn_query", func(t *testing.T) {
		runASNObservationProfile(t, root)
	})
	t.Run("tor_consensus_checker", func(t *testing.T) {
		runTorObservationProfile(t, root)
	})
	t.Run("RIR_allocation", func(t *testing.T) {
		runRIRObservationProfile(t, root)
	})
	t.Run("saved_crtsh", func(t *testing.T) {
		runCRTShObservationProfile(t, root)
	})
	t.Run("saved_rdap_domain", func(t *testing.T) {
		runRDAPDomainObservationProfile(t, root)
	})
	t.Run("saved_dns_soa", func(t *testing.T) {
		runDNSSOATimerObservationProfile(t, root)
	})
	t.Run("scan_observations", func(t *testing.T) {
		runScanObservationProfile(t, root, manager.scribe)
	})

	t.Run("sql_browser_UDP", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		const record = "ServerName;Fixture;InstanceName;MSSQLSERVER;IsClustered;No;Version;9.00.1399.06;tcp;57137;;"
		reply := append([]byte{5, byte(len(record)), 0}, record...)
		done := make(chan int, 1)
		go func() {
			var packet [256]byte
			requests := 0
			for {
				n, peer, err := conn.ReadFromUDP(packet[:])
				if err != nil {
					done <- requests
					return
				}
				requests++
				if string(packet[:n]) != "\x04MSSQLSERVER\x00" {
					t.Errorf("unexpected SQL Browser request %x", packet[:n])
				}
				if _, err := conn.WriteToUDP(reply, peer); err != nil {
					t.Error(err)
				}
			}
		}()
		t.Cleanup(func() {
			conn.Close()
			if n := <-done; n != 1 {
				t.Errorf("SQL Browser received %d datagrams, want 1", n)
			}
		})
		runObservationProfile(t, manager, logger, []string{"ms-sql-info"}, conn.LocalAddr())
	})
	t.Run("wsdd_UDP", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		const devicesProbe = `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><env:Header><wsd:AppSequence InstanceId="1285624958737" MessageNumber="1" SequenceId="urn:uuid:00000000-0000-4000-8000-000000000001"/><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:00000000-0000-4000-8000-000000000001</wsa:MessageID></env:Header><env:Body><wsd:Probe/></env:Body></env:Envelope>`
		const wcfProbe = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing"><s:Header><a:Action s:mustUnderstand="1">http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01/Probe</a:Action><a:MessageID>urn:uuid:00000000-0000-4000-8000-000000000002</a:MessageID><a:To s:mustUnderstand="1">urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01</a:To></s:Header><s:Body><Probe xmlns="http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"><Duration xmlns="http://schemas.microsoft.com/ws/2008/06/discovery">PT20S</Duration></Probe></s:Body></s:Envelope>`
		const devicesReply = `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><env:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action><wsa:RelatesTo>urn:uuid:00000000-0000-4000-8000-000000000001</wsa:RelatesTo></env:Header><env:Body><wsd:ProbeMatches><wsd:ProbeMatch><wsa:EndpointReference><wsa:Address>urn:uuid:fixture-dev</wsa:Address></wsa:EndpointReference><wsd:Types>wsd:Device</wsd:Types><wsd:Scopes>ldap:///ou=fixture</wsd:Scopes><wsd:XAddrs>http://fixture.invalid:8080/wsdd</wsd:XAddrs></wsd:ProbeMatch></wsd:ProbeMatches></env:Body></env:Envelope>`
		const wcfReply = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:d="http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"><s:Header><a:Action>http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01/ProbeMatches</a:Action><a:RelatesTo>urn:uuid:00000000-0000-4000-8000-000000000002</a:RelatesTo></s:Header><s:Body><d:ProbeMatches><d:ProbeMatch><a:EndpointReference><a:Address>urn:uuid:fixture-wcf</a:Address></a:EndpointReference><d:Types>Service</d:Types><d:XAddrs>http://fixture.invalid:8081/wcf</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>`
		type wsddCounts struct{ devices, wcf, unexpected int }
		done := make(chan wsddCounts, 1)
		go func() {
			var packet [1024]byte
			var counts wsddCounts
			for {
				n, peer, err := conn.ReadFromUDP(packet[:])
				if err != nil {
					done <- counts
					return
				}
				switch string(packet[:n]) {
				case devicesProbe:
					counts.devices++
					if _, err := conn.WriteToUDP([]byte(devicesReply), peer); err != nil {
						t.Error(err)
					}
				case wcfProbe:
					counts.wcf++
					if _, err := conn.WriteToUDP([]byte(wcfReply), peer); err != nil {
						t.Error(err)
					}
				default:
					counts.unexpected++
					t.Errorf("unexpected WSDD request %q", string(packet[:n]))
				}
			}
		}()
		t.Cleanup(func() {
			conn.Close()
			if c := <-done; c.devices != 1 || c.wcf != 1 || c.unexpected != 0 {
				t.Errorf("WSDD received devices=%d wcf=%d unexpected=%d, want 1/1/0", c.devices, c.wcf, c.unexpected)
			}
		})
		runObservationProfile(t, manager, logger, []string{"wsdd-discover"}, conn.LocalAddr())
	})
	t.Run("jenkins_UDP", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		const reply = `<hudson><version>2.164.1</version><url>http://fixture.invalid/</url><server-id>fixture-id</server-id><slave-port>50000</slave-port></hudson>`
		done := make(chan int, 1)
		go func() {
			var packet [256]byte
			requests := 0
			for {
				n, peer, err := conn.ReadFromUDP(packet[:])
				if err != nil {
					done <- requests
					return
				}
				requests++
				if string(packet[:n]) != "JENKINSUDP" {
					t.Errorf("unexpected Jenkins UDP request %q", string(packet[:n]))
				}
				if _, err := conn.WriteToUDP([]byte(reply), peer); err != nil {
					t.Error(err)
				}
			}
		}()
		t.Cleanup(func() {
			conn.Close()
			if n := <-done; n != 1 {
				t.Errorf("Jenkins UDP received %d datagrams, want 1", n)
			}
		})
		runObservationProfile(t, manager, logger, []string{"broadcast-jenkins-discover"}, conn.LocalAddr())
	})
	t.Run("binary_wire_profiles", func(t *testing.T) {
		runBinaryWireObservationProfiles(t, catalog, manager, logger)
	})
	t.Run("Ident_receive_only", func(t *testing.T) {
		const id = "auth-spoof"
		module, ok := catalog.Lookup(id)
		const signal = "pre_query_reply_observed"
		if !ok || module.TargetScope != "endpoint" || module.EnabledByDefault ||
			module.EndpointObservation != signal || !slices.Equal(module.Capabilities, []string{"tcp.exchange"}) {
			t.Fatalf("unexpected Ident manifest entry: %+v", module.ManifestEntry)
		}
		defaults := admit(t, Template{EnabledScripts: []string{defaultsSelectionEntry}}, manager.scribeResolver())
		if !defaults.includeDefaultModules || slices.Contains(defaults.scribeSelection, id) {
			t.Fatalf("unexpected defaults selection: %v", defaults.scribeSelection)
		}
		for _, reply := range []struct{ name, line string }{
			{"unsolicited_reply", "0 , 0 : USERID : UNIX : fixture-account\r\n"},
			{"empty_reply", ""},
		} {
			t.Run(reply.name, func(t *testing.T) {
				port := runTCPObservationProfile(t, manager, logger, []string{id}, map[string]int{"": 1},
					func(conn *net.TCPConn) (string, error) {
						if reply.line == "" {
							// End the server's write stream while still checking for client bytes.
							if err := conn.CloseWrite(); err != nil {
								conn.Close()
								return "", err
							}
						}
						return sendGreeting(conn, reply.line)
					})
				outputs, _ := logger.result["endpoint_observations"].([]scribe.EndpointObservation)
				if len(outputs) != 1 || outputs[0].Port != port || logger.result["endpoint_observations_truncated"] != nil {
					t.Fatalf("Ident endpoint observations = %+v", outputs)
				}
				want := scribe.EndpointObservation{ModuleID: id, Port: port, Protocol: "tcp", Outcome: "inconclusive"}
				if reply.line != "" {
					want.Outcome = "observed"
					want.Observations = map[string]any{signal: true}
				}
				if !reflect.DeepEqual(outputs[0], want) {
					t.Fatalf("Ident observation = %+v, want %+v", outputs[0], want)
				}
			})
		}
	})
	const redisInfo = "*2\r\n$4\r\nINFO\r\n$6\r\nSERVER\r\n"
	const weblogicHandshake = "t3 12.1.2\nAS:2048\nHL:19\n\n"
	t.Run("plaintext_TCP", func(t *testing.T) {
		runTCPObservationProfile(t, manager, logger, []string{"gopher-ls", "uptime-agent-info", "rsync-list-modules", "redis-info", "weblogic-t3-info"},
			map[string]int{"\r\n": 1, "ver\n": 1, "@RSYNCD: 29\n\n": 1, redisInfo: 1, weblogicHandshake: 1}, answerObservationRequest)
	})
	for _, greeting := range []struct {
		module string
		data   string
	}{
		{"gpsd-info", `{"class":"VERSION","release":"3.25","proto_major":3,"proto_minor":15}` + "\n"},
		{"nbd-info", "NBDMAGICIHAVEOPT\x00\x03"},
	} {
		t.Run(greeting.module, func(t *testing.T) {
			runTCPObservationProfile(t, manager, logger, []string{greeting.module}, map[string]int{"": 1},
				func(conn *net.TCPConn) (string, error) { return sendGreeting(conn, greeting.data) })
		})
	}
}

func assertMeasuredHostObservation(t *testing.T, outputs map[string]any, id string, observations map[string]any) {
	t.Helper()
	outcome := "observed"
	if observations == nil {
		outcome = "inconclusive"
		observations = map[string]any{}
	}
	want := observationFixtureData(int64(1), outcome, observations)
	if got := outputs[id]; len(outputs) != 1 || !reflect.DeepEqual(got, want) {
		t.Fatalf("host observations = %#v, want %s: %#v", outputs, id, want)
	}
}

func runCountryObservationProfile(t *testing.T, root string) {
	t.Helper()
	const id = "ip-geolocation-maxmind"
	fixturePath, err := filepath.Abs("../scribe/testdata/maxmind-country/GeoIP2-Country-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fixturePath); err != nil {
		t.Fatal(err)
	}
	unconfigured := startObservationRuntime(t, root, map[string]string{"SIRIUS_GEOIP_COUNTRY_DB": ""})
	configured := startObservationRuntime(t, root, map[string]string{"SIRIUS_GEOIP_COUNTRY_DB": fixturePath})
	assertOfflineModule(t, configured, id, "host", "ip_country")
	for _, fixture := range []struct {
		name, ip, country string
		runtime           *scribeRuntime
	}{
		{"ipv4_country_gb_registered_us", "81.2.69.142", "GB", configured},
		{"ipv6_country_se_registered_de", "2001:220::", "SE", configured},
		{"registered_country_only", "5.83.124.1", "", configured},
		{"address_absent", "192.0.2.1", "", configured},
		{"database_unconfigured", "81.2.69.142", "", unconfigured},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			outputs := runStartupHostObservation(t, fixture.runtime, id, fixture.ip)
			var observations map[string]any
			if fixture.country != "" {
				observations = map[string]any{"country_iso_code": fixture.country}
			}
			assertMeasuredHostObservation(t, outputs, id, observations)
		})
	}
}

func observationFixtureData(schemaVersion any, outcome string, observations map[string]any) map[string]any {
	data := map[string]any{
		"schema_version": schemaVersion,
		"assessment":     map[string]any{"verdict": "unknown", "outcome": outcome, "observations": observations},
	}
	if outcome == "inconclusive" {
		data["reason"] = map[string]any{"status": "unknown", "code": "missing_measurement"}
	}
	return data
}

func startObservationRuntime(t *testing.T, root string, startupEnv map[string]string) *scribeRuntime {
	t.Helper()
	previousBase := nse.NSEBasePath
	nse.NSEBasePath = root
	t.Cleanup(func() { nse.NSEBasePath = previousBase })
	for _, name := range []string{"SIRIUS_GEOIP_COUNTRY_DB", "SIRIUS_GEOIP_ASN_DB", "SIRIUS_TOR_CONSENSUS_FILE", "SIRIUS_NMAP_XML_FILE", "SIRIUS_NMAP_XML_SUBJECT",
		"SIRIUS_RIR_DELEGATED_FILE", "SIRIUS_CRTSH_FILE", "SIRIUS_CRTSH_DOMAIN", "SIRIUS_CRTSH_SUBJECT",
		"SIRIUS_RDAP_DOMAIN_FILE", "SIRIUS_RDAP_DOMAIN", "SIRIUS_RDAP_DOMAIN_SUBJECT",
		"SIRIUS_DNS_SOA_PCAP", "SIRIUS_DNS_SOA_ZONE", "SIRIUS_DNS_SOA_SUBJECT"} {
		t.Setenv(name, startupEnv[name])
	}
	runtime := newScribeRuntime(nil)
	if runtime.runner == nil {
		t.Fatal("Scribe runner unavailable")
	}
	t.Cleanup(runtime.runner.Close)
	return runtime
}

func assertOfflineModule(t *testing.T, runtime *scribeRuntime, id, scope, input string) {
	t.Helper()
	module, ok := runtime.catalog.Lookup(id)
	moduleInput := module.HostInput
	if scope == "scan" {
		moduleInput = module.ScanInput
	}
	if !ok || module.TargetScope != scope || moduleInput != input || module.EnabledByDefault || len(module.Capabilities) != 0 {
		t.Fatalf("unexpected catalog entry for %s: %+v", id, module.ManifestEntry)
	}
	defaults := admit(t, Template{EnabledScripts: []string{defaultsSelectionEntry}}, runtime)
	if !defaults.includeDefaultModules || slices.Contains(defaults.scribeSelection, id) {
		t.Fatalf("unexpected defaults selection: %v", defaults.scribeSelection)
	}
}

func runStartupHostObservation(t *testing.T, runtime *scribeRuntime, id, ip string) map[string]any {
	t.Helper()
	plan := admit(t, Template{EnabledScripts: []string{"scribe:" + id}}, runtime)
	if !slices.Equal(plan.scribeSelection, []string{id}) || len(plan.scriptSelection) != 0 || len(plan.droppedScribe) != 0 {
		t.Fatalf("unexpected selection: NSE=%v Scribe=%v dropped=%v", plan.scriptSelection, plan.scribeSelection, plan.droppedScribe)
	}
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	nmapCalls := 0
	previousScan := nmapScanWithConfig
	nmapScanWithConfig = func(c nmap.ScanConfig) (sirius.Host, error) {
		nmapCalls++
		if c.Target != ip || len(c.ScriptList) != 0 || !c.ServiceDetectionOnly {
			t.Fatalf("unexpected Nmap configuration: %+v", c)
		}
		return sirius.Host{IP: c.Target}, nil
	}
	t.Cleanup(func() { nmapScanWithConfig = previousScan })
	apiCalls := 0
	api := &http.Client{Transport: inventoryRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		apiCalls++
		var reported SourcedHostRequest
		if err := json.NewDecoder(req.Body).Decode(&reported); err != nil {
			return nil, err
		}
		if reported.Host.IP != ip || reported.Source.Name != "nmap" || len(reported.Host.Vulnerabilities) != 0 {
			t.Errorf("unexpected inventory request: %+v", reported)
		}
		body := fmt.Sprintf(`{"message":"Host added successfully with source attribution","host_ip":%q,"source":"nmap"}`, ip)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	logger := &observationFixtureLogger{}
	kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
	factory := NewScanToolFactory()
	factory.SetOptions(plan.currentScanOptions)
	ctx := context.Background()
	manager := &ScanManager{
		ctx: ctx, currentScanID: "a", apiBaseURL: "http://fixture.invalid", apiHTTPClient: api,
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: runtime, admittedScanPlan: plan, toolFactory: factory,
	}
	if err := manager.runVulnerabilityPhase(ctx, ip, "443", nil, &inventoryReportTally{}); err != nil {
		t.Fatal(err)
	}
	meta := logger.result
	if nmapCalls != 1 || apiCalls != 1 || logger.scribeCalls != 1 ||
		meta["completed"] != 1 || meta["tasks"] != 1 || meta["targets"] != 1 || meta["records"] != 0 ||
		meta["failed"] != 0 || meta["skipped"] != 0 || meta["cancelled"] != 0 {
		t.Fatalf("Nmap=%d inventory=%d Scribe=%d summary=%v", nmapCalls, apiCalls, logger.scribeCalls, meta)
	}
	outputs, _ := meta["host_observations"].(map[string]any)
	t.Logf("admitted=%v host observations=%v; zero findings", plan.scribeSelection, outputs)
	return outputs
}

func runASNObservationProfile(t *testing.T, root string) {
	t.Helper()
	const id = "asn-query"
	const primaryIP = "1.0.0.1"
	path, err := filepath.Abs("../scribe/testdata/maxmind-asn/GeoLite2-ASN-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic fixture from MaxMind-DB commit b01eaf5e62593e193c0028e6ee01601f1d092b05.
	const pin = "a0f9e8614ad582ba1af3eeb18ead666f73ad6e4cbd5280f80d5d4d95bbe6c3f1"
	if sum := fmt.Sprintf("%x", sha256.Sum256(data)); sum != pin {
		t.Fatalf("ASN fixture SHA-256 = %s, want %s", sum, pin)
	}
	configured := startObservationRuntime(t, root, map[string]string{"SIRIUS_GEOIP_ASN_DB": path})
	unconfigured := startObservationRuntime(t, root, nil)
	assertOfflineModule(t, configured, id, "host", "ip_asn")
	for _, fixture := range []struct {
		name, ip string
		runtime  *scribeRuntime
		asn      int64
	}{
		{"ipv4", primaryIP, configured, 15169},
		{"ipv6", "2001:1700::1", configured, 6730},
		{"address_absent", "192.0.2.1", configured, 0},
		{"database_unconfigured", primaryIP, unconfigured, 0},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			outputs := runStartupHostObservation(t, fixture.runtime, id, fixture.ip)
			var observations map[string]any
			if fixture.asn != 0 {
				observations = map[string]any{"autonomous_system_number": fixture.asn}
			}
			assertMeasuredHostObservation(t, outputs, id, observations)
		})
	}
}

func writeObservationFixture(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runTorObservationProfile(t *testing.T, root string) {
	t.Helper()
	const id = "tor-consensus-checker"
	// One authority, relay and signature block from the Tor-generated Chutney
	// consensus in scanner internal/scribe/tor_consensus_test.go, sourced from
	// https://github.com/torproject/stem/blob/d5012a1039f05c69ebe832723ce96ecbe8f79fe1/test/unit/descriptor/data/cached-consensus
	// The abbreviated document and shifted timestamps exercise structural
	// startup parsing. The signature cannot authenticate this edited fixture.
	const consensus = `network-status-version 3
vote-status consensus
consensus-method 26
valid-after %s
fresh-until %s
valid-until %s
voting-delay 2 2
known-flags Authority Exit Fast Guard HSDir NoEdConsensus Running Stable V2Dir Valid
dir-source test001a 596CD48D61FDA4E868F4AA10FF559917BE3B1A35 127.0.0.1 127.0.0.1 7001 5001
contact auth1@test.test
vote-digest 2E7177224BBA39B505F7608FF376C07884CF926F
r test002r NIIl+DyFR5ay3WNk5lyxibM71pY UzQp+EE8G0YCKtNlZVy+3h5tv0Q %s 127.0.0.1 5002 7002
s Exit Fast Guard HSDir Running Stable V2Dir Valid
v Tor 0.3.0.7
pr Cons=1-2 Desc=1-2 DirCache=1-2 HSDir=1-2 HSIntro=3-4 HSRend=1-2 Link=1-4 LinkAuth=1,3 Microdesc=1-2 Relay=1-2
w Bandwidth=0 Unmeasured=1
p accept 1-65535
directory-footer
bandwidth-weights Wbd=3333 Wbe=0 Wbg=0 Wbm=10000 Wdb=10000 Web=10000 Wed=3333 Wee=10000 Weg=3333 Wem=10000 Wgb=10000 Wgd=3333 Wgg=10000 Wgm=10000 Wmb=10000 Wmd=3333 Wme=0 Wmg=0 Wmm=10000
directory-signature 596CD48D61FDA4E868F4AA10FF559917BE3B1A35 9FBF54D6A62364320308A615BF4CF6B27B254FAD
-----BEGIN SIGNATURE-----
Ho0rLojfLHs9cSPFxe6znuGuFU8BvRr6gnH1gULTjUZO0NSQvo5N628KFeAsq+pT
ElieQeV6UfwnYN1U2tomhBYv3+/p1xBxYS5oTDAITxLUYvH4pLYz09VutwFlFFtU
r/satajuOMST0M3wCCBC4Ru5o5FSklwJTPJ/tWRXDCEHv/N5ZUUkpnNdn+7tFSZ9
eFrPxPcQvB05BESo7C4/+ZnZVO/wduObSYu04eWwTEog2gkSWmsztKoXpx1QGrtG
sNL22Ws9ySGDO/ykFFyxkcuyB5A8oPyedR7DrJUfCUYyB8o+XLNwODkCFxlmtFOj
ci356fosgLiM1sVqCUkNdA==
-----END SIGNATURE-----
`
	now := time.Now().UTC()
	start := func(validAfter time.Time) *scribeRuntime {
		const layout = time.DateTime
		text := fmt.Sprintf(consensus, validAfter.Format(layout), validAfter.Add(time.Hour).Format(layout),
			validAfter.Add(2*time.Hour).Format(layout), validAfter.Add(-20*time.Second).Format(layout))
		path := writeObservationFixture(t, "cached-consensus", text)
		return startObservationRuntime(t, root, map[string]string{"SIRIUS_TOR_CONSENSUS_FILE": path})
	}
	configured := start(now.Add(-30 * time.Minute))
	expired := start(now.Add(-3 * time.Hour))
	future := start(now.Add(time.Hour))
	unconfigured := startObservationRuntime(t, root, nil)
	assertOfflineModule(t, configured, id, "host", "tor_consensus")
	for _, fixture := range []struct {
		name, ip string
		runtime  *scribeRuntime
		observed bool
		listed   bool
	}{
		{"listed_ipv4", "127.0.0.1", configured, true, true},
		{"unlisted_ipv4", "192.0.2.1", configured, true, false},
		{"ipv6", "2001:db8::1", configured, false, false},
		{"snapshot_expired", "127.0.0.1", expired, false, false},
		{"snapshot_not_yet_valid", "127.0.0.1", future, false, false},
		{"snapshot_unconfigured", "127.0.0.1", unconfigured, false, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			outputs := runStartupHostObservation(t, fixture.runtime, id, fixture.ip)
			if !fixture.observed {
				assertMeasuredHostObservation(t, outputs, id, nil)
				return
			}
			want := observationFixtureData(int64(1), "observed", map[string]any{"listed_in_consensus": fixture.listed})
			want["assessment"].(map[string]any)["source"] = "operator_tor_consensus_snapshot"
			if !reflect.DeepEqual(outputs, map[string]any{id: want}) {
				t.Fatalf("Tor observations = %#v, want %#v", outputs, want)
			}
		})
	}
}

func runRIRObservationProfile(t *testing.T, root string) {
	t.Helper()
	const id = "whois-ip"
	const delegated = `2|arin|20261210|2|20261210|20261210|+0000
arin|*|ipv4|*|1|summary
arin|*|ipv6|*|1|summary
arin|US|ipv4|192.0.2.0|256|20261210|allocated
arin|US|ipv6|2001:db8:1::|48|20261210|allocated
`
	path := writeObservationFixture(t, "delegated-arin", delegated)
	rejected := writeObservationFixture(t, "invalid-delegated", delegated+"invalid\n")
	configured := startObservationRuntime(t, root, map[string]string{"SIRIUS_RIR_DELEGATED_FILE": path})
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	unconfigured := startObservationRuntime(t, root, nil)
	invalid := startObservationRuntime(t, root, map[string]string{"SIRIUS_RIR_DELEGATED_FILE": rejected})
	assertOfflineModule(t, configured, id, "host", "rir_allocation")
	for _, fixture := range []struct {
		name, ip string
		runtime  *scribeRuntime
		observed bool
	}{
		{"ipv4", "192.0.2.17", configured, true},
		{"ipv6", "2001:db8:1::17", configured, true},
		{"uncovered", "2001:db8:2::17", configured, false},
		{"missing", "192.0.2.17", unconfigured, false},
		{"rejected", "192.0.2.17", invalid, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			outputs := runStartupHostObservation(t, fixture.runtime, id, fixture.ip)
			if !fixture.observed {
				assertMeasuredHostObservation(t, outputs, id, nil)
				return
			}
			want := observationFixtureData(int64(1), "observed", map[string]any{
				"registry": "arin", "snapshot_date": "2026-12-10",
			})
			want["assessment"].(map[string]any)["source"] = "operator_rir_delegated_snapshot"
			if !reflect.DeepEqual(outputs, map[string]any{id: want}) {
				t.Fatalf("RIR observations = %#v, want %#v", outputs, want)
			}
		})
	}
}

func runCRTShObservationProfile(t *testing.T, root string) {
	t.Helper()
	const id = "hostmap-crtsh"
	const domain = "fixture.example"
	const ip = "192.0.2.77"
	const subject = "fixture-owner"
	const child = "leaf." + domain
	path := writeObservationFixture(t, "crtsh.json", `[{"name_value":"fixture.example\n*.leaf.fixture.example"},{"name_value":"Leaf.fixture.example.\noutside.example"}]`)
	empty := writeObservationFixture(t, "empty-crtsh.json", "[]")
	rejected := writeObservationFixture(t, "invalid-crtsh.json", `[{"name_value":"leaf.fixture.example"}`)
	start := func(path, queryDomain, owner string) *scribeRuntime {
		return startObservationRuntime(t, root, map[string]string{
			"SIRIUS_CRTSH_FILE": path, "SIRIUS_CRTSH_DOMAIN": queryDomain, "SIRIUS_CRTSH_SUBJECT": owner,
		})
	}
	global := start(path, domain, "")
	scoped := start(path, domain, subject)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	assertOfflineModule(t, scoped, id, "host", "crtsh_snapshot")

	dnsTarget := func(value string) Target { return Target{Type: DNSName, Value: value} }
	for _, fixture := range []struct {
		name, owner string
		runtime     *scribeRuntime
		targets     []Target
		count       int
	}{
		{"matching_owner_and_domain", subject, scoped, []Target{dnsTarget("Fixture.Example.")}, 1},
		{"matching_global", "", global, []Target{dnsTarget(domain)}, 1},
		{"global_snapshot_for_scoped_run", subject, global, []Target{dnsTarget(domain)}, -1},
		{"scoped_snapshot_for_global_run", "", scoped, []Target{dnsTarget(domain)}, -1},
		{"different_owner", "Fixture-Owner", scoped, []Target{dnsTarget(domain)}, -1},
		{"different_domain", subject, scoped, []Target{dnsTarget(child)}, -1},
		{"conflicting_shared_address", subject, scoped, []Target{dnsTarget(child), dnsTarget(domain)}, -1},
		{"untrusted_nmap_hostname", subject, scoped, []Target{{Type: SingleIP, Value: ip}}, -1},
		{"empty_snapshot", subject, start(empty, domain, subject), []Target{dnsTarget(domain)}, 0},
		{"missing_domain", subject, start(empty, "", subject), []Target{dnsTarget(domain)}, -1},
		{"missing_file", subject, start("", "", ""), []Target{dnsTarget(domain)}, -1},
		{"rejected_snapshot", subject, start(rejected, domain, subject), []Target{dnsTarget(domain)}, -1},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := context.Background()
			logger := &observationFixtureLogger{}
			manager := &ScanManager{ctx: ctx, logger: logger, scribe: fixture.runtime, subjectID: fixture.owner}
			lookupCalls := 0
			lookup := func(string) ([]net.IP, error) {
				lookupCalls++
				return []net.IP{net.ParseIP(ip)}, nil
			}
			before, err := manager.prepareScanTargetsWithLookup(fixture.targets, lookup)
			if err != nil || !slices.Equal(before, []string{ip}) {
				t.Fatalf("unselected worklist = %v, %v", before, err)
			}
			host := sirius.Host{IP: ip, Hostname: domain}
			manager.runScribePhase(ctx, ip, host, nil, nil, nil)
			if logger.scribeCalls != 0 {
				t.Fatal("unselected module ran")
			}
			previousLookups := lookupCalls
			manager.admittedScanPlan = admit(t, Template{EnabledScripts: []string{"scribe:" + id}}, manager.scribeResolver())
			after, err := manager.prepareScanTargetsWithLookup(fixture.targets, lookup)
			if err != nil || !slices.Equal(before, after) || lookupCalls != 2*previousLookups {
				t.Fatalf("selected worklist = %v, %v, lookups before=%d after=%d", after, err, previousLookups, lookupCalls-previousLookups)
			}
			manager.forHostPorts("").runScribePhase(ctx, ip, host, nil, nil, nil)
			meta := logger.result
			if logger.scribeCalls != 1 || meta["completed"] != 1 || meta["tasks"] != 1 || meta["targets"] != 1 ||
				meta["records"] != 0 || meta["failed"] != 0 || meta["skipped"] != 0 || meta["cancelled"] != 0 {
				t.Fatalf("crt.sh task summary = %v", meta)
			}
			outputs, _ := meta["host_observations"].(map[string]any)
			if fixture.count < 0 {
				assertMeasuredHostObservation(t, outputs, id, nil)
				return
			}
			want := observationFixtureData(int64(1), "observed", map[string]any{"subdomain_count": int64(fixture.count)})
			want["assessment"].(map[string]any)["source"] = "operator_saved_crtsh_response"
			if !reflect.DeepEqual(outputs, map[string]any{id: want}) {
				t.Fatalf("crt.sh observations = %#v, want %#v", outputs, want)
			}
		})
	}
}

func runRDAPDomainObservationProfile(t *testing.T, root string) {
	t.Helper()
	const id, domain, subject, ip = "whois-domain", "fixture.example", "fixture-owner", "192.0.2.77"
	const registrationEvent = `{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"}`
	const expirationEvent = `{"eventAction":"expiration","eventDate":"2027-08-13T04:00:00Z"}`
	const registrationDate, expirationDate = "1995-08-14T04:00:00Z", "2027-08-13T04:00:00Z"
	start := func(path, owner string) *scribeRuntime {
		return startObservationRuntime(t, root, map[string]string{
			"SIRIUS_RDAP_DOMAIN_FILE": path, "SIRIUS_RDAP_DOMAIN": domain, "SIRIUS_RDAP_DOMAIN_SUBJECT": owner,
		})
	}
	write := func(events string) string {
		return writeObservationFixture(t, "domain.json", `{"rdapConformance":["rdap_level_0"],"objectClassName":"domain","ldhName":"fixture.example","events":[`+events+`]}`)
	}
	path := write(registrationEvent + "," + expirationEvent)
	global, scoped := start(path, ""), start(path, subject)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	assertOfflineModule(t, scoped, id, "host", "rdap_domain")
	both := map[string]any{"registration_date": registrationDate, "registry_expiration_date": expirationDate}
	for _, fixture := range []struct {
		name, owner, hostname string
		runtime               *scribeRuntime
		observations          map[string]any
	}{
		{"matching_scoped_snapshot", subject, "Fixture.Example.", scoped, both},
		{"matching_global_snapshot", "", domain, global, both},
		{"registration_only", subject, domain, start(write(registrationEvent), subject), map[string]any{"registration_date": registrationDate}},
		{"expiration_only", subject, domain, start(write(expirationEvent), subject), map[string]any{"registry_expiration_date": expirationDate}},
		{"global_snapshot_for_scoped_run", subject, domain, global, nil},
		{"scoped_snapshot_for_global_run", "", domain, scoped, nil},
		{"wrong_subject", "Fixture-Owner", domain, scoped, nil},
		{"wrong_domain", subject, "child." + domain, scoped, nil},
		{"ptr_only", subject, "", scoped, nil},
		{"missing_artifact", subject, domain, start(path, subject), nil},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := context.Background()
			logger := &observationFixtureLogger{}
			manager := &ScanManager{ctx: ctx, logger: logger, scribe: fixture.runtime, subjectID: fixture.owner}
			target := Target{Type: DNSName, Value: fixture.hostname}
			wantLookups := 1
			if fixture.hostname == "" {
				target = Target{Type: SingleIP, Value: ip}
				wantLookups = 0
			}
			lookupCalls := 0
			lookup := func(string) ([]net.IP, error) {
				lookupCalls++
				return []net.IP{net.ParseIP(ip)}, nil
			}
			manager.admittedScanPlan = admit(t, Template{EnabledScripts: []string{"scribe:" + id}}, manager.scribeResolver())
			if !slices.Equal(manager.scribeSelection, []string{id}) || len(manager.scriptSelection) != 0 {
				t.Fatalf("unexpected selection: NSE %v, Scribe %v", manager.scriptSelection, manager.scribeSelection)
			}
			worklist, err := manager.prepareScanTargetsWithLookup([]Target{target}, lookup)
			if err != nil || !slices.Equal(worklist, []string{ip}) || lookupCalls != wantLookups {
				t.Fatalf("target preparation = %v, %v with %d lookups", worklist, err, lookupCalls)
			}
			// The Nmap-supplied PTR alone cannot authorize a snapshot lookup.
			host := sirius.Host{IP: ip, Hostname: domain}
			manager.forHostPorts("").runScribePhase(ctx, ip, host, nil, nil, nil)
			meta := logger.result
			if lookupCalls != wantLookups || logger.scribeCalls != 1 || meta["completed"] != 1 || meta["tasks"] != 1 || meta["targets"] != 1 ||
				meta["records"] != 0 || meta["failed"] != 0 || meta["skipped"] != 0 || meta["cancelled"] != 0 {
				t.Fatalf("RDAP task summary = %v with %d lookups", meta, lookupCalls)
			}
			outputs, _ := meta["host_observations"].(map[string]any)
			if fixture.observations == nil {
				assertMeasuredHostObservation(t, outputs, id, nil)
				return
			}
			want := observationFixtureData(int64(1), "observed", fixture.observations)
			want["assessment"].(map[string]any)["source"] = "operator_saved_rdap_domain"
			if !reflect.DeepEqual(outputs, map[string]any{id: want}) {
				t.Fatalf("RDAP observations = %#v, want %#v", outputs, want)
			}
		})
	}
	t.Run("generic_host_input_ignored", func(t *testing.T) {
		facts := scribe.HostFacts{IP: ip, Hostname: domain, HostInputs: map[string]any{
			"rdap_domain": map[string]any{"registration_date": "2000-01-01T00:00:00Z"},
		}}
		for _, dates := range []map[string]any{nil, both} {
			facts.RDAPDomainDates = dates
			records, summary, err := scoped.runner.RunForHost(context.Background(), facts, scribe.Selection{IDs: []string{id}})
			if err != nil || len(records) != 0 || summary.Completed != 1 {
				t.Fatalf("RDAP run summary = %+v, records = %d, error = %v", summary, len(records), err)
			}
			if dates == nil {
				assertMeasuredHostObservation(t, summary.HostObservations, id, nil)
				continue
			}
			want := observationFixtureData(int64(1), "observed", dates)
			want["assessment"].(map[string]any)["source"] = "operator_saved_rdap_domain"
			if !reflect.DeepEqual(summary.HostObservations, map[string]any{id: want}) {
				t.Fatalf("RDAP observations = %#v, want %#v", summary.HostObservations, want)
			}
		}
	})
}

func runDNSSOATimerObservationProfile(t *testing.T, root string) {
	t.Helper()
	const id, zone, subject = "dns-check-zone", "fixture.example.", "fixture-owner"
	const peer, otherIP = "192.0.2.53", "192.0.2.54"
	const observedAt = "2026-12-11T12:34:56.123456789Z"
	replyTime, err := time.Parse(time.RFC3339Nano, observedAt)
	if err != nil {
		t.Fatal(err)
	}
	const refresh, retry, expire = 3600, 179, 1209600
	path := writeSOACaptureFixture(t, zone, peer, replyTime, refresh, retry, expire)
	start := func(path, owner string) *scribeRuntime {
		return startObservationRuntime(t, root, map[string]string{
			"SIRIUS_DNS_SOA_PCAP": path, "SIRIUS_DNS_SOA_ZONE": zone, "SIRIUS_DNS_SOA_SUBJECT": owner,
		})
	}
	global, scoped := start(path, ""), start(path, subject)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	assertOfflineModule(t, scoped, id, "host", "soa_timers")
	assertObservations := func(t *testing.T, outputs map[string]any, observed bool) {
		t.Helper()
		if !observed {
			assertMeasuredHostObservation(t, outputs, id, nil)
			return
		}
		want := observationFixtureData(int64(1), "observed", map[string]any{
			"refresh_seconds": int64(refresh), "retry_seconds": int64(retry), "expire_seconds": int64(expire),
			"refresh_meets_legacy_advisory": true, "retry_meets_legacy_advisory": false,
			"expire_meets_legacy_advisory": true, "observed_at": observedAt,
		})
		want["assessment"].(map[string]any)["source"] = "operator_saved_soa_pcap"
		if !reflect.DeepEqual(outputs, map[string]any{id: want}) {
			t.Fatalf("SOA observations = %#v, want %#v", outputs, want)
		}
	}
	invalid := writeObservationFixture(t, "invalid.pcap", "invalid capture")
	for _, fixture := range []struct {
		name, owner, ip string
		runtime         *scribeRuntime
		observed        bool
	}{
		{"matching_scoped_snapshot", subject, peer, scoped, true},
		{"matching_global_snapshot", "", peer, global, true},
		{"global_snapshot_for_scoped_run", subject, peer, global, false},
		{"scoped_snapshot_for_global_run", "", peer, scoped, false},
		{"wrong_subject", "Fixture-Owner", peer, scoped, false},
		{"wrong_peer_ip", subject, otherIP, scoped, false},
		{"missing_capture", subject, peer, start(path, subject), false},
		{"invalid_capture", subject, peer, start(invalid, subject), false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := context.Background()
			logger := &observationFixtureLogger{}
			manager := &ScanManager{ctx: ctx, logger: logger, scribe: fixture.runtime, subjectID: fixture.owner}
			manager.admittedScanPlan = admit(t, Template{EnabledScripts: []string{"scribe:" + id}}, manager.scribeResolver())
			if !slices.Equal(manager.scribeSelection, []string{id}) || len(manager.scriptSelection) != 0 {
				t.Fatalf("unexpected selection: NSE %v, Scribe %v", manager.scriptSelection, manager.scribeSelection)
			}
			lookup := func(hostname string) ([]net.IP, error) {
				t.Fatalf("unexpected lookup for IP-only target: %s", hostname)
				return nil, nil
			}
			worklist, err := manager.prepareScanTargetsWithLookup([]Target{
				{Type: SingleIP, Value: peer},
				{Type: SingleIP, Value: otherIP},
			}, lookup)
			if err != nil || !slices.Equal(worklist, []string{peer, otherIP}) {
				t.Fatalf("target preparation = %v, %v", worklist, err)
			}
			// A stale Nmap peer address must never authorize a different scheduled IP.
			manager.forHostPorts("").runScribePhase(ctx, fixture.ip, sirius.Host{IP: peer}, nil, nil, nil)
			meta := logger.result
			if logger.scribeCalls != 1 || meta["completed"] != 1 || meta["tasks"] != 1 || meta["targets"] != 1 ||
				meta["records"] != 0 || meta["failed"] != 0 || meta["skipped"] != 0 || meta["cancelled"] != 0 {
				t.Fatalf("SOA task summary = %v", meta)
			}
			outputs, _ := meta["host_observations"].(map[string]any)
			assertObservations(t, outputs, fixture.observed)
		})
	}
	t.Run("generic_host_input_ignored", func(t *testing.T) {
		facts := scribe.HostFacts{IP: peer, HostInputs: map[string]any{
			"soa_timers": map[string]any{
				"refresh_seconds": int64(1), "retry_seconds": int64(2), "expire_seconds": int64(3),
			},
		}}
		for _, observed := range []bool{false, true} {
			if observed {
				facts.SOATimers = map[string]any{
					"refresh_seconds": int64(refresh), "retry_seconds": int64(retry), "expire_seconds": int64(expire),
					"observed_at": observedAt,
				}
			}
			records, summary, err := scoped.runner.RunForHost(context.Background(), facts, scribe.Selection{IDs: []string{id}})
			if err != nil || len(records) != 0 || summary.Completed != 1 {
				t.Fatalf("SOA run summary = %+v, records = %d, error = %v", summary, len(records), err)
			}
			assertObservations(t, summary.HostObservations, observed)
		}
	})
}

func writeSOACaptureFixture(t *testing.T, zone, peer string, replyTime time.Time, refresh, retry, expire uint32) string {
	t.Helper()
	query := new(dns.Msg)
	query.SetQuestion(zone, dns.TypeSOA)
	query.Id = 1
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.Authoritative = true
	reply.Answer = []dns.RR{&dns.SOA{
		Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns:  "ns." + zone, Mbox: "hostmaster." + zone, Serial: 1,
		Refresh: refresh, Retry: retry, Expire: expire, Minttl: 300,
	}}

	var capture bytes.Buffer
	writer := pcapgo.NewWriterNanos(&capture)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	const client = "198.51.100.1"
	for _, packet := range []struct {
		message          *dns.Msg
		timestamp        time.Time
		src, dst         string
		srcPort, dstPort layers.UDPPort
	}{
		{query, replyTime.Add(-time.Second), client, peer, 20123, 53},
		{reply, replyTime, peer, client, 53, 20123},
	} {
		payload, err := packet.message.Pack()
		if err != nil {
			t.Fatal(err)
		}
		ethernet := &layers.Ethernet{
			SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2},
			EthernetType: layers.EthernetTypeIPv4,
		}
		ip := &layers.IPv4{
			Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP,
			SrcIP: net.ParseIP(packet.src), DstIP: net.ParseIP(packet.dst),
		}
		udp := &layers.UDP{SrcPort: packet.srcPort, DstPort: packet.dstPort}
		if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
			ethernet, ip, udp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		frame := buffer.Bytes()
		info := gopacket.CaptureInfo{Timestamp: packet.timestamp, CaptureLength: len(frame), Length: len(frame)}
		if err := writer.WritePacket(info, frame); err != nil {
			t.Fatal(err)
		}
	}
	return writeObservationFixture(t, "soa.pcap", capture.String())
}

func runScanObservationProfile(t *testing.T, root string, runtime *scribeRuntime) {
	t.Helper()
	const firstIP, secondIP = "192.0.2.80", "192.0.2.81"
	const xmlModule = "targets-xml"
	const reportSubject, otherSubject = "report-subject", "other-subject"
	const reportIPv4, reportIPv6, reportHostname = "198.51.100.44", "2001:db8::99", "saved-report.example"
	const report = `<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap">
  <host><status state="up"/>
    <address addr="` + reportIPv4 + `" addrtype="ipv4"/>
    <address addr="` + reportIPv4 + `" addrtype="ipv4"/>
    <address addr="` + reportIPv6 + `" addrtype="ipv6"/>
    <hostnames><hostname name="` + reportHostname + `"/></hostnames>
  </host>
  <host><status state="down"/><address addr="198.51.100.45" addrtype="ipv4"/></host>
</nmaprun>
`
	reportPath := writeObservationFixture(t, "private-report.xml", report)
	zeroPath := writeObservationFixture(t, "empty-report.xml", "<nmaprun/>")
	missingPath := filepath.Join(t.TempDir(), "missing-report.xml")
	startXML := func(path, subject string) *scribeRuntime {
		return startObservationRuntime(t, root, map[string]string{
			"SIRIUS_NMAP_XML_FILE": path, "SIRIUS_NMAP_XML_SUBJECT": subject,
		})
	}
	globalXML := startXML(reportPath, "")
	scopedXML := startXML(reportPath, reportSubject)
	zeroXML := startXML(zeroPath, "")
	missingXML := startXML(missingPath, "")
	unconfiguredXML := startXML("", "")
	assertOfflineModule(t, globalXML, xmlModule, "scan", "xml_address_counts")
	const mac = "02:12:34:56:78:9A"
	const macXML = `<address addr="` + mac + `" addrtype="mac"/>`
	const tcp443 = `<port protocol="tcp" portid="443"><state state="open"/></port>`
	const udp53 = `<port protocol="udp" portid="53"><state state="open"/></port>`
	const namedRange = `<extraports state="open|filtered" count="2"><extrareasons reason="no-response" count="2" proto="udp" ports="5300-5301"/></extraports>`
	const unnamed = `<extraports state="open|filtered" count="2"><extrareasons reason="no-response" count="2"/></extraports>`
	const portRange = "53,443,5300-5301"
	xml := func(ip, link, ports string) string {
		return `<nmaprun><host><status state="up"/><address addr="` + ip + `" addrtype="ipv4"/>` +
			link + `<ports>` + ports + `</ports></host></nmaprun>`
	}
	coverage := func(measured int, complete bool) map[string]any {
		return map[string]any{"expected_hosts": float64(2), "measured_hosts": float64(measured), "coverage_complete": complete}
	}
	index := func(complete bool, udp53Count int) map[string]any {
		observations := coverage(2, complete)
		observations["counts"] = map[string]any{
			"tcp": map[string]any{"443": float64(2)},
			"udp": map[string]any{"53": float64(udp53Count), "5300": float64(1), "5301": float64(1)},
		}
		return observations
	}
	groups := func(measured int, complete bool, shared, hosts int) map[string]any {
		observations := coverage(measured, complete)
		observations["shared_group_count"] = float64(shared)
		observations["hosts_in_shared_groups"] = float64(hosts)
		return observations
	}
	previousRepo := moduleRepoPath
	moduleRepoPath = func() string { return root }
	t.Cleanup(func() { moduleRepoPath = previousRepo })
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	kv := &fakeKVStore{data: map[string]string{}}
	updater := &ScanUpdater{kvStore: kv, keyed: true}
	measuredModules := []string{"scribe:reverse-index", "scribe:duplicates"}
	xmlModules := []string{"scribe:" + xmlModule}
	missing := map[string]any{"coverage_complete": false}
	measured := func(outcome string, index, groups map[string]any) map[string]any {
		return map[string]any{
			"reverse-index": observationFixtureData(float64(1), outcome, index),
			"duplicates":    observationFixtureData(float64(1), outcome, groups),
		}
	}
	xmlCounts := func(complete bool, ipv4, ipv6 float64) map[string]any {
		observations := map[string]any{"report_complete": complete, "source": "saved_nmap_xml"}
		outcome := "inconclusive"
		if complete {
			outcome = "observed"
			observations["ipv4"] = ipv4
			observations["ipv6"] = ipv6
		}
		return map[string]any{xmlModule: observationFixtureData(float64(1), outcome, observations)}
	}
	firstComplete := xml(firstIP, macXML, tcp443+udp53+namedRange)
	secondComplete := xml(secondIP, macXML, tcp443+udp53)
	for _, fixture := range []struct {
		name, firstXML, secondXML, subject string
		runtime                            *scribeRuntime
		modules                            []string
		want                               map[string]any
	}{
		{"complete", firstComplete, secondComplete, "", runtime, measuredModules, measured("observed", index(true, 2), groups(2, true, 1, 2))},
		{"partial", firstComplete, xml(secondIP, "", tcp443+unnamed), "", runtime, measuredModules, measured("observed", index(false, 1), groups(1, false, 0, 0))},
		{"missing", xml(firstIP, "", ""), xml(secondIP, "", ""), "", runtime, measuredModules, measured("inconclusive", missing, missing)},
		{"xml_global_duplicates", firstComplete, secondComplete, "", globalXML, xmlModules, xmlCounts(true, 2, 1)},
		{"xml_scoped_match", firstComplete, secondComplete, reportSubject, scopedXML, xmlModules, xmlCounts(true, 2, 1)},
		{"xml_scoped_mismatch", firstComplete, secondComplete, otherSubject, scopedXML, xmlModules, xmlCounts(false, 0, 0)},
		{"xml_scoped_report_with_global_job", firstComplete, secondComplete, "", scopedXML, xmlModules, xmlCounts(false, 0, 0)},
		{"xml_global_report_with_scoped_job", firstComplete, secondComplete, reportSubject, globalXML, xmlModules, xmlCounts(false, 0, 0)},
		{"xml_zero", firstComplete, secondComplete, "", zeroXML, xmlModules, xmlCounts(true, 0, 0)},
		{"xml_file_missing", firstComplete, secondComplete, "", missingXML, xmlModules, xmlCounts(false, 0, 0)},
		{"xml_unconfigured", firstComplete, secondComplete, "", unconfiguredXML, xmlModules, xmlCounts(false, 0, 0)},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			template := Template{
				ID: "scan-observation-profile", Type: CustomTemplate,
				EnabledScripts: fixture.modules,
				ScanOptions:    TemplateOptions{ScanTypes: []string{"vulnerability"}, PortRange: portRange},
			}
			seedTestTemplate(t, kv, template)
			plan := admit(t, template, fixture.runtime)
			wantIDs := make([]string, 0, len(fixture.modules))
			for _, id := range fixture.modules {
				wantIDs = append(wantIDs, strings.TrimPrefix(id, "scribe:"))
			}
			if !slices.Equal(plan.scribeSelection, wantIDs) || len(plan.droppedScribe) != 0 || len(plan.scriptSelection) != 0 {
				t.Fatalf("admission: selected=%v dropped=%v NSE=%v", plan.scribeSelection, plan.droppedScribe, plan.scriptSelection)
			}
			logger := &observationFixtureLogger{}
			apiCalls := map[string]int{}
			manager := &ScanManager{
				ctx: ctx, kvStore: kv, templateManager: NewTemplateManager(kv),
				logger: logger, scribe: fixture.runtime, apiBaseURL: "http://fixture.invalid",
				scopedIngestURL: "https://fixture.invalid/trusted",
				apiHTTPClient: &http.Client{Transport: inventoryRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					var submission SourcedHostRequest
					if err := json.NewDecoder(req.Body).Decode(&submission); err != nil {
						return nil, err
					}
					if submission.Source.Name != "nmap" || len(submission.Host.Vulnerabilities) != 0 {
						t.Errorf("unexpected inventory submission: source %q, %d vulnerability records", submission.Source.Name, len(submission.Host.Vulnerabilities))
					}
					ip := submission.Host.IP
					apiCalls[ip]++
					if subject := req.Header.Get("X-Sirius-Resource-Subject"); subject != fixture.subject {
						t.Errorf("ingest subject = %q, want %q", subject, fixture.subject)
					}
					if fixture.subject != "" {
						return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: req}, nil
					}
					body := fmt.Sprintf(`{"message":"Host added successfully with source attribution","host_ip":%q,"source":"nmap"}`, ip)
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
				})},
			}
			calls := map[string]int{}
			fixtureXML := map[string]string{firstIP: fixture.firstXML, secondIP: fixture.secondXML}
			previous := nmapScanWithConfig
			nmapScanWithConfig = func(c nmap.ScanConfig) (sirius.Host, error) {
				report, ok := fixtureXML[c.Target]
				if !ok || c.PortRange != portRange || len(c.ScriptList) != 0 || !c.ServiceDetectionOnly {
					t.Errorf("unexpected Nmap configuration: %+v", c)
					return sirius.Host{}, fmt.Errorf("unexpected Nmap configuration")
				}
				calls[c.Target]++
				if c.Target == secondIP {
					progress, _, err := updater.Peek(c.Ctx, fixture.name)
					if err != nil {
						t.Errorf("read network progress before second host: %v", err)
					} else if network := progress.SubScans["network"]; network.Status != "running" ||
						network.Progress.Completed != 1 || strings.Contains(string(network.Metadata), `"scribe_observations":`) {
						t.Errorf("unexpected network progress before second host: %+v", network)
					}
				}
				return nmap.ParseScanOutput(c.Ctx, report)
			}
			t.Cleanup(func() { nmapScanWithConfig = previous })
			manager.workerPool = NewWorkerPool(1, manager)
			job := message.ScanJob{
				ScanID: fixture.name, StateMode: "keyed", Priority: 1,
				Options: message.ScanOptions{TemplateID: template.ID},
				Targets: []message.ScanTarget{{Value: firstIP, Type: string(SingleIP)}, {Value: secondIP, Type: string(SingleIP)}},
			}
			raw := envelopeTestData(t, message.ScanRequested, job, fixture.subject)
			manager.handleMessage(string(raw))
			before, _ := readKeyedTestScan(t, kv, job.ScanID)
			network := before.SubScans["network"]
			if network.Status != "running" || network.Progress.Total != 2 || network.Progress.Completed != 0 ||
				strings.Contains(string(network.Metadata), `"scribe_observations":`) ||
				!slices.Equal(logger.starts, []string{job.ScanID}) {
				t.Fatalf("unexpected network subscan start: %+v, starts=%v", network, logger.starts)
			}
			manager.workerPool.Start(ctx)
			manager.workerPool.Stop()
			after, fields := readKeyedTestScan(t, kv, job.ScanID)
			network = after.SubScans["network"]
			scope, _ := fields["resource_scope"].(map[string]any)
			if subject, _ := scope["owner_subject_id"].(string); subject != fixture.subject {
				t.Fatalf("persisted scope = %v, want %q", scope, fixture.subject)
			}
			if after.Status != "completed" || network.Status != "completed" || after.HostsCompleted != 2 ||
				network.Progress.Total != 2 || network.Progress.Completed != 2 || len(after.Vulnerabilities) != 0 ||
				!slices.Equal(logger.completed, []string{job.ScanID}) {
				t.Fatalf("unexpected scan completion: %+v, completions=%v", after, logger.completed)
			}
			wantCalls := map[string]int{firstIP: 1, secondIP: 1}
			if !maps.Equal(calls, wantCalls) || !maps.Equal(apiCalls, wantCalls) || logger.scribeCalls != 0 {
				t.Fatalf("Nmap=%v, inventory=%v, host Scribe calls=%d", calls, apiCalls, logger.scribeCalls)
			}
			var metadata struct {
				Observations json.RawMessage `json:"scribe_observations"`
			}
			if err := json.Unmarshal(network.Metadata, &metadata); err != nil {
				t.Fatal(err)
			}
			payload := strings.ToLower(string(metadata.Observations))
			for _, identifier := range []string{firstIP, secondIP, strings.ToLower(mac), reportIPv4, reportIPv6, reportHostname,
				strings.ToLower(reportPath), filepath.Base(reportPath), reportSubject, otherSubject} {
				if strings.Contains(payload, identifier) {
					t.Fatalf("raw identifier %q in observation payload: %s", identifier, payload)
				}
			}
			var observations map[string]any
			if err := json.Unmarshal(metadata.Observations, &observations); err != nil {
				t.Fatalf("invalid scan observation metadata %s: %v", network.Metadata, err)
			}
			if !reflect.DeepEqual(observations, fixture.want) {
				t.Fatalf("scan observations = %v, want %v", observations, fixture.want)
			}
			t.Logf("admitted=%v network completed 2/2 hosts with zero findings; scan observations=%s", wantIDs, metadata.Observations)
		})
	}
}

func runTCPObservationProfile(t *testing.T, manager *ScanManager, logger *observationFixtureLogger, ids []string, expected map[string]int, exchange func(*net.TCPConn) (string, error)) int {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	requests := map[string]int{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			request, err := exchange(conn)
			requests[request]++
			if err != nil {
				t.Error(err)
			}
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
		if !maps.Equal(requests, expected) {
			t.Errorf("TCP requests = %q", requests)
		}
	})
	address := listener.Addr().(*net.TCPAddr)
	runObservationProfile(t, manager, logger, ids, address)
	return address.Port
}

func sendGreeting(conn *net.TCPConn, greeting string) (string, error) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return "", err
	}
	if greeting != "" {
		if _, err := io.WriteString(conn, greeting); err != nil {
			return "", err
		}
	}
	// Keep the write side open. The client should close after reading the greeting.
	var b [1]byte
	n, err := conn.Read(b[:])
	if n != 0 || err != io.EOF {
		return string(b[:n]), fmt.Errorf("expected client EOF after greeting, got %d bytes and %v", n, err)
	}
	return "", nil
}

func answerObservationRequest(conn *net.TCPConn) (string, error) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return "", err
	}
	reader := bufio.NewReader(io.LimitReader(conn, 256))
	request, err := reader.ReadString('\n')
	if err != nil {
		return request, err
	}
	var reply string
	switch request {
	case "\r\n":
		reply = "0Example\texample.txt\tmenu.invalid\t70\r\n1Directory\tdir\tmenu.invalid\t70\r\n.\r\n"
	case "@RSYNCD: 29\n":
		module, err := reader.ReadString('\n')
		request += module
		if err != nil || module != "\n" {
			return request, fmt.Errorf("expected an empty rsync module line, got %q (read error %v)", module, err)
		}
		reply = "@RSYNCD: 32.0 sha512 md4\nexample        \tfixture comment\n@RSYNCD: EXIT\n"
	case "*2\r\n":
		const tail = "$4\r\nINFO\r\n$6\r\nSERVER\r\n"
		buf := make([]byte, len(tail))
		if _, err := io.ReadFull(reader, buf); err != nil {
			return request, err
		}
		request += string(buf)
		if string(buf) != tail {
			return request, fmt.Errorf("unexpected Redis command %q", request)
		}
		const serverInfo = "# Server\r\nredis_version:7.2.0\r\n"
		reply = fmt.Sprintf("$%d\r\n%s\r\n", len(serverInfo), serverInfo)
	case "ver\n":
		reply = "up.time agent 6.0.0  linux\n"
	case "t3 12.1.2\n":
		const tail = "AS:2048\nHL:19\n\n"
		buf := make([]byte, len(tail))
		if _, err := io.ReadFull(reader, buf); err != nil {
			return request, err
		}
		request += string(buf)
		if string(buf) != tail {
			return request, fmt.Errorf("unexpected WebLogic T3 handshake %q", request)
		}
		reply = "HELO:12.2.1.3.0.false\n"
	default:
		return request, fmt.Errorf("unexpected TCP request %q", request)
	}
	if _, err := io.WriteString(conn, reply); err != nil {
		return request, err
	}
	if err := conn.CloseWrite(); err != nil {
		return request, err
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		return request, fmt.Errorf("expected EOF after %q, got trailing data or read error %v", request, err)
	}
	return request, nil
}

func runObservationProfile(t *testing.T, manager *ScanManager, logger *observationFixtureLogger, ids []string, addr net.Addr) {
	t.Helper()
	profile := Template{}
	for _, id := range ids {
		profile.EnabledScripts = append(profile.EnabledScripts, "scribe:"+id)
	}
	plan := admit(t, profile, manager.scribeResolver())
	if !slices.Equal(plan.scribeSelection, ids) || len(plan.droppedScribe) != 0 || len(plan.scriptSelection) != 0 {
		t.Fatalf("admission: selected=%v dropped=%v NSE=%v", plan.scribeSelection, plan.droppedScribe, plan.scriptSelection)
	}
	manager.scribeSelection = plan.scribeSelection
	logger.result = nil
	ip, portText, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	var host sirius.Host
	if addr.Network() == "udp" {
		host.IP = ip
		host.Ports = []sirius.Port{{Number: port, Protocol: "udp", State: "open"}}
	}
	manager.runScribePhase(context.Background(), ip, host, nil, []int{port}, nil)
	t.Logf("admitted=%v summary=%v", plan.scribeSelection, logger.result)
	if logger.result["completed"] != len(ids) || logger.result["failed"] != 0 || logger.result["skipped"] != 0 ||
		logger.result["cancelled"] != 0 || logger.result["records"] != 0 {
		t.Fatal("unexpected phase result")
	}
}

func runBinaryWireObservationProfiles(t *testing.T, catalog *scribe.Catalog, manager *ScanManager, logger *observationFixtureLogger) {
	t.Helper()
	defaults := admit(t, Template{EnabledScripts: []string{defaultsSelectionEntry}}, manager.scribeResolver())
	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	readExactBytes := func(conn net.Conn, n int) ([]byte, error) {
		buf := make([]byte, n)
		_, err := io.ReadFull(conn, buf)
		return buf, err
	}
	runBinaryModule := func(t *testing.T, id, protocol string, policyArgs map[string]json.RawMessage, addr net.Addr, useTLS bool, wantType string, wantField string, wantVal any) {
		t.Helper()
		module, ok := catalog.Lookup(id)
		if !ok || (module.TargetScope != "" && module.TargetScope != "endpoint") || module.EnabledByDefault ||
			module.EndpointObservation != wantField || module.EndpointObservationType != wantType {
			t.Fatalf("unexpected manifest entry for %s: found=%v %+v", id, ok, module.ManifestEntry)
		}
		if !defaults.includeDefaultModules || slices.Contains(defaults.scribeSelection, id) {
			t.Fatalf("%s unexpectedly enabled by default", id)
		}
		profile := Template{EnabledScripts: []string{"scribe:" + id}}
		if policyArgs != nil {
			profile.ScribePolicyArgs = scribe.ProfilePolicyArgs{id: policyArgs}
		}
		plan := admit(t, profile, manager.scribeResolver())
		if !slices.Equal(plan.scribeSelection, []string{id}) || len(plan.droppedScribe) != 0 || len(plan.scriptSelection) != 0 {
			t.Fatalf("admission for %s: selected=%v dropped=%v", id, plan.scribeSelection, plan.droppedScribe)
		}
		prevSel, prevArgs := manager.scribeSelection, manager.scribePolicyArgs
		defer func() { manager.scribeSelection, manager.scribePolicyArgs = prevSel, prevArgs }()
		manager.scribeSelection, manager.scribePolicyArgs = plan.scribeSelection, plan.scribePolicyArgs
		logger.result = nil

		ip, portText, err := net.SplitHostPort(addr.String())
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			t.Fatal(err)
		}
		var host sirius.Host
		var details []nmap.PortDetail
		if protocol == "udp" || useTLS {
			host.IP = ip
			svc := ""
			if useTLS {
				svc = "ssl/mqtt"
				details = []nmap.PortDetail{{Protocol: protocol, Port: port, Tunnel: "ssl"}}
			}
			host.Ports = []sirius.Port{{Number: port, Protocol: protocol, State: "open", ServiceName: svc}}
		}
		manager.runScribePhase(context.Background(), ip, host, details, []int{port}, nil)
		if logger.result["completed"] != 1 || logger.result["failed"] != 0 || logger.result["skipped"] != 0 ||
			logger.result["cancelled"] != 0 || logger.result["records"] != 0 {
			t.Fatalf("%s unexpected phase result: %+v", id, logger.result)
		}
		outputs, _ := logger.result["endpoint_observations"].([]scribe.EndpointObservation)
		wantObs := scribe.EndpointObservation{
			ModuleID:     id,
			Port:         port,
			Protocol:     protocol,
			Outcome:      "observed",
			Observations: map[string]any{wantField: wantVal},
		}
		if len(outputs) != 1 || !reflect.DeepEqual(outputs[0], wantObs) {
			t.Fatalf("%s endpoint observations = %+v, want %+v", id, outputs, wantObs)
		}
	}

	nbstatReq := mustHex("1337000000010000000000002041414141414141414141414141414141414141414141414141414141414141410000210001")
	nbstatOwner := mustHex("20414141414141414141414141414141414141414141414141414141414141414100")
	nbstatReply := func(entries [][3]any) []byte {
		var rdata bytes.Buffer
		rdata.WriteByte(byte(len(entries)))
		for _, e := range entries {
			name := e[0].(string)
			padded := fmt.Sprintf("%-15s", name)[:15]
			rdata.WriteString(padded)
			rdata.WriteByte(byte(e[1].(int)))
			var fl [2]byte
			binary.BigEndian.PutUint16(fl[:], uint16(e[2].(int)))
			rdata.Write(fl[:])
		}
		rdata.Write(make([]byte, 8))
		var out bytes.Buffer
		var hdr [12]byte
		binary.BigEndian.PutUint16(hdr[0:2], 0x1337)
		binary.BigEndian.PutUint16(hdr[2:4], 0x8000)
		binary.BigEndian.PutUint16(hdr[6:8], 1)
		out.Write(hdr[:])
		out.Write(nbstatOwner)
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], 0x0021)
		binary.BigEndian.PutUint16(rr[2:4], 1)
		binary.BigEndian.PutUint16(rr[8:10], uint16(rdata.Len()))
		out.Write(rr[:])
		out.Write(rdata.Bytes())
		return out.Bytes()
	}

	// Build nbns-interfaces exchange 2 encoded query for "FILESRV        \x20".
	var nbnsNameEnc bytes.Buffer
	for _, b := range []byte("FILESRV        \x20") {
		nbnsNameEnc.WriteByte('A' + (b >> 4))
		nbnsNameEnc.WriteByte('A' + (b & 0x0f))
	}
	nbnsReq2 := append(mustHex("13370100000100000000000020"), nbnsNameEnc.Bytes()...)
	nbnsReq2 = append(nbnsReq2, 0x00, 0x00, 0x20, 0x00, 0x01)
	nbnsNameWire := append([]byte{32}, append(nbnsNameEnc.Bytes(), 0x00)...)
	nbnsReply2 := func() []byte {
		var out bytes.Buffer
		var hdr [12]byte
		binary.BigEndian.PutUint16(hdr[0:2], 0x1337)
		binary.BigEndian.PutUint16(hdr[2:4], 0x8100)
		binary.BigEndian.PutUint16(hdr[4:6], 1)
		binary.BigEndian.PutUint16(hdr[6:8], 1)
		out.Write(hdr[:])
		out.Write(nbnsNameWire)
		out.Write([]byte{0x00, 0x20, 0x00, 0x01})
		out.Write([]byte{0xc0, 0x0c, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 12})
		out.Write([]byte{0x00, 0x00, 198, 51, 100, 10, 0x00, 0x00, 198, 51, 100, 11})
		return out.Bytes()
	}()

	dnssdReq := mustHex("000101000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001")
	encodeDNSName := func(name string) []byte {
		var out bytes.Buffer
		for _, lbl := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			out.WriteByte(byte(len(lbl)))
			out.WriteString(lbl)
		}
		out.WriteByte(0)
		return out.Bytes()
	}
	dnssdQ := encodeDNSName("_services._dns-sd._udp.local")
	dnssdReply := func() []byte {
		var out bytes.Buffer
		var hdr [12]byte
		binary.BigEndian.PutUint16(hdr[0:2], 1)
		binary.BigEndian.PutUint16(hdr[2:4], 0x8000)
		binary.BigEndian.PutUint16(hdr[4:6], 1)
		binary.BigEndian.PutUint16(hdr[6:8], 2)
		out.Write(hdr[:])
		out.Write(dnssdQ)
		out.Write([]byte{0x00, 0x0c, 0x00, 0x01})
		for _, target := range []string{"_http._tcp.local", "_ssh._tcp.local"} {
			rdata := encodeDNSName(target)
			out.Write(dnssdQ)
			var meta [10]byte
			binary.BigEndian.PutUint16(meta[0:2], 12)
			binary.BigEndian.PutUint16(meta[2:4], 0x8001)
			binary.BigEndian.PutUint16(meta[8:10], uint16(len(rdata)))
			out.Write(meta[:])
			out.Write(rdata)
		}
		return out.Bytes()
	}()

	lexmarkReq := mustHex("00010100000100000000000000000c0001")
	lexmarkReply := func() []byte {
		var rdata bytes.Buffer
		for _, kv := range []string{"IPNAME=printer", "PRINTERVIDPID=1234"} {
			rdata.WriteByte(byte(len(kv)))
			rdata.WriteString(kv)
		}
		var out bytes.Buffer
		var hdr [12]byte
		binary.BigEndian.PutUint16(hdr[0:2], 1)
		binary.BigEndian.PutUint16(hdr[2:4], 0x8000)
		binary.BigEndian.PutUint16(hdr[6:8], 1)
		out.Write(hdr[:])
		out.WriteByte(0)
		var meta [10]byte
		binary.BigEndian.PutUint16(meta[0:2], 16)
		binary.BigEndian.PutUint16(meta[2:4], 1)
		binary.BigEndian.PutUint16(meta[8:10], uint16(rdata.Len()))
		out.Write(meta[:])
		out.Write(rdata.Bytes())
		return out.Bytes()
	}()

	bjnpReq := mustHex("424a4e50013000000001000000000000")
	bjnpReply := func() []byte {
		payload := []byte("MFG:Canon;MDL:MX920;VER:1.0")
		inner := 2 + len(payload)
		var out bytes.Buffer
		out.WriteString("BJNP")
		out.Write([]byte{0x81, 0x30})
		var fields [12]byte
		binary.BigEndian.PutUint32(fields[0:4], 1)
		binary.BigEndian.PutUint16(fields[4:6], 0)
		binary.BigEndian.PutUint32(fields[6:10], uint32(inner))
		binary.BigEndian.PutUint16(fields[10:12], uint16(inner))
		out.Write(fields[:])
		out.Write(payload)
		return out.Bytes()
	}()

	ubiquitiReq := mustHex("01000000")
	ubiquitiReply := func() []byte {
		var tlvs bytes.Buffer
		for _, pair := range []struct {
			t byte
			v string
		}{{0x14, "UAP-AC"}, {0x03, "BZ.qca956x.v4.3.28.11361"}} {
			tlvs.WriteByte(pair.t)
			var l [2]byte
			binary.BigEndian.PutUint16(l[:], uint16(len(pair.v)))
			tlvs.Write(l[:])
			tlvs.WriteString(pair.v)
		}
		var out bytes.Buffer
		out.Write([]byte{0x01, 0x00})
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(tlvs.Len()))
		out.Write(l[:])
		out.Write(tlvs.Bytes())
		return out.Bytes()
	}()

	vuzeReq := mustHex("ff0000000000000000000400000000013200000000003204000000000000000000010000000000000000")
	vuzeReply := mustHex("0000040100000001ff000000000000003201000000000000002a")

	wdbReq := mustHex("53524955000000000000000255555555000000010000000100000000000000000000000000000000ffff55120000003c00000001000000020000000000000000")
	wdbReply := func() []byte {
		var out bytes.Buffer
		out.Write(mustHex("535249550000000100000000000000000000000000000000000000400000000100000000"))
		agent := []byte("2.0")
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(agent)))
		out.Write(l[:])
		out.Write(agent)
		out.WriteByte(0) // pad 3 -> 4
		for _, v := range []uint32{1500, 1, 1} {
			binary.BigEndian.PutUint32(l[:], v)
			out.Write(l[:])
		}
		vx := []byte("6.9")
		binary.BigEndian.PutUint32(l[:], uint32(len(vx)))
		out.Write(l[:])
		out.Write(vx)
		out.WriteByte(0) // pad 3 -> 4
		return out.Bytes()
	}()

	udpCases := []struct {
		id       string
		obsType  string
		obsField string
		wantVal  any
		reqs     [][]byte
		replies  [][]byte
	}{
		{
			id: "coap-resources", obsType: "integer", obsField: "resource_count", wantVal: int64(2),
			reqs:    [][]byte{mustHex("40015300bb2e77656c6c2d6b6e6f776e04636f7265")},
			replies: [][]byte{append(mustHex("60455300c128ff"), []byte("</a>;obs,</b>")...)},
		},
		{
			id: "ubiquiti-discovery", obsType: "boolean", obsField: "discovery_reply_observed", wantVal: true,
			reqs: [][]byte{ubiquitiReq}, replies: [][]byte{ubiquitiReply},
		},
		{
			id: "nbstat", obsType: "integer", obsField: "registered_name_count", wantVal: int64(2),
			reqs: [][]byte{nbstatReq}, replies: [][]byte{nbstatReply([][3]any{{"FILESRV", 0x20, 0x0400}, {"WORKGRP", 0x00, 0x8400}})},
		},
		{
			id: "nbns-interfaces", obsType: "integer", obsField: "advertised_address_count", wantVal: int64(2),
			reqs: [][]byte{nbstatReq, nbnsReq2}, replies: [][]byte{nbstatReply([][3]any{{"FILESRV", 0x20, 0x0400}}), nbnsReply2},
		},
		{
			id: "vuze-dht-info", obsType: "integer", obsField: "protocol_version", wantVal: int64(50),
			reqs: [][]byte{vuzeReq}, replies: [][]byte{vuzeReply},
		},
		{
			id: "dns-service-discovery", obsType: "integer", obsField: "service_type_count", wantVal: int64(2),
			reqs: [][]byte{dnssdReq}, replies: [][]byte{dnssdReply},
		},
		{
			id: "lexmark-config", obsType: "integer", obsField: "txt_record_count", wantVal: int64(2),
			reqs: [][]byte{lexmarkReq}, replies: [][]byte{lexmarkReply},
		},
		{
			id: "broadcast-bjnp-discover", obsType: "integer", obsField: "bjnp_identity_attribute_count", wantVal: int64(3),
			reqs: [][]byte{bjnpReq}, replies: [][]byte{bjnpReply},
		},
		{
			id: "wdb-version", obsType: "boolean", obsField: "wdb_connect_accepted", wantVal: true,
			reqs: [][]byte{wdbReq}, replies: [][]byte{wdbReply},
		},
	}

	for _, tc := range udpCases {
		t.Run("udp_"+tc.id, func(t *testing.T) {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var buf [2048]byte
				for i := range tc.reqs {
					n, peer, err := conn.ReadFromUDP(buf[:])
					if err != nil {
						done <- err
						return
					}
					if !bytes.Equal(buf[:n], tc.reqs[i]) {
						done <- fmt.Errorf("%s req[%d] = %x, want %x", tc.id, i, buf[:n], tc.reqs[i])
						return
					}
					if _, err := conn.WriteToUDP(tc.replies[i], peer); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			t.Cleanup(func() {
				conn.Close()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
			runBinaryModule(t, tc.id, "udp", nil, conn.LocalAddr(), false, tc.obsType, tc.obsField, tc.wantVal)
		})
	}

	// DB2 DAS 5-transaction bytes matching db2-das-info.lua and db2-das-info.nse.
	db2TX := [][]byte{
		mustHex("00000000444232444153202020202020010400000010397a000500000000000000000000020d0000000000000d0000000c0000004a00"),
		mustHex("00000000444232444153202020202020010400000010397a000500000000000000000000052c0000000000002c0000000c0000000859e71f4b79f0907285e08f3e384538e3e512c43be97de2f5f078cc816f875f91"),
		mustHex("00000000444232444153202020202020010400000010397a0005000000000000000000000a5d0000000000000d0000000c0000004a01000000100000000c0000004cffffffff000000200000000c00000004000004b86462326461734b6e6f776e4473637600000000200000000c00000004000004b86462324b6e6f776e4473637653727600"),
		mustHex("00000000444232444153202020202020010400000010397a00050000000000000000000006ca0000000000000d0000000c0000004a01000000200000000c000000080000000000000348000000004afb429000002493000000100000000c0000004cffffffff000000100000000c0000004cffffffff000000200000000c00000004000004b86462324b6e6f776e4473637653727600000000200000000c00000004000004b86462326461734b6e6f776e44736376000000000c0000000c00000004000000100000000c0000004cffffffff000000100000000c0000004cffffffff000000110000000c00000004000004b800"),
		mustHex("00000000444232444153202020202020010400000010397a00050000000000000000000006a4000000000000200000000c00000004000004b86462326461734b6e6f776e4473637600000000200000000c00000004000004b86462324b6e6f776e4473637653727600000000100000000c0000004c00000000000000100000000c0000004c00000001000000100000000c0000004c000000000000000c0000000c00000008000000100000000c0000004c00000001000000180000000c000000080000000c0000000c00000018"),
	}
	db2Hdr := func(data []byte) []byte {
		h := make([]byte, 41)
		copy(h[:24], mustHex("00000000444232444153202020202020010400000010397a"))
		binary.LittleEndian.PutUint32(h[37:41], uint32(len(data)))
		return append(h, data...)
	}
	db2Reply5 := func() []byte {
		profile := "ServerType=DB2LINUX;Platform=18;"
		info := append(make([]byte, 36), profile...)
		data := make([]byte, 159+len(info))
		copy(data[96:], "SQL11050\x00")
		binary.BigEndian.PutUint16(data[157:159], uint16(len(info)+4))
		copy(data[159:], info)
		return db2Hdr(data)
	}()

	tcpCases := []struct {
		id         string
		obsType    string
		obsField   string
		wantVal    any
		policyArgs map[string]json.RawMessage
		serve      func(t *testing.T, conn net.Conn)
	}{
		{
			id: "db2-das-info", obsType: "boolean", obsField: "das_profile_observed", wantVal: true,
			serve: func(t *testing.T, conn net.Conn) {
				for i, req := range db2TX {
					got, err := readExactBytes(conn, len(req))
					if err != nil || !bytes.Equal(got, req) {
						t.Errorf("db2 tx%d mismatch: got=%x err=%v", i+1, got, err)
						return
					}
					switch i {
					case 0, 1, 2:
						_, _ = conn.Write(db2Hdr(nil))
					case 4:
						_, _ = conn.Write(db2Reply5)
					}
				}
			},
		},
		{
			id: "jdwp-version", obsType: "boolean", obsField: "jdwp_detected", wantVal: true,
			serve: func(t *testing.T, conn net.Conn) {
				hs, err := readExactBytes(conn, 14)
				if err != nil || string(hs) != "JDWP-Handshake" {
					t.Errorf("jdwp handshake = %q err=%v", hs, err)
					return
				}
				_, _ = conn.Write(hs)
				cmd, err := readExactBytes(conn, 11)
				if err != nil || !bytes.Equal(cmd, mustHex("0000000b00000001000101")) {
					t.Errorf("jdwp cmd = %x err=%v", cmd, err)
					return
				}
				jstr := func(s string) []byte {
					b := make([]byte, 4+len(s))
					binary.BigEndian.PutUint32(b[:4], uint32(len(s)))
					copy(b[4:], s)
					return b
				}
				var body bytes.Buffer
				body.Write(jstr("JDWP Ref"))
				var mm [8]byte
				binary.BigEndian.PutUint32(mm[0:4], 17)
				binary.BigEndian.PutUint32(mm[4:8], 0)
				body.Write(mm[:])
				body.Write(jstr("17.0.2"))
				body.Write(jstr("OpenJDK"))
				pkt := make([]byte, 11+body.Len())
				binary.BigEndian.PutUint32(pkt[0:4], uint32(len(pkt)))
				binary.BigEndian.PutUint32(pkt[4:8], 1)
				pkt[8] = 0x80
				copy(pkt[11:], body.Bytes())
				_, _ = conn.Write(pkt)
			},
		},
		{
			id: "mqtt-subscribe", obsType: "boolean", obsField: "connection_accepted", wantVal: true,
			serve: func(t *testing.T, conn net.Conn) {
				req1, err := readExactBytes(conn, 14)
				if err != nil || !bytes.Equal(req1, mustHex("100c00044d5154540402001e0000")) {
					t.Errorf("mqtt connect = %x err=%v", req1, err)
					return
				}
				_, _ = conn.Write([]byte{0x20, 0x02, 0x00, 0x00})
				req2, err := readExactBytes(conn, 26)
				if err != nil || !bytes.Equal(req2, mustHex("821800010013245359532f62726f6b65722f76657273696f6e00")) {
					t.Errorf("mqtt sub = %x err=%v", req2, err)
					return
				}
				var pub bytes.Buffer
				topic := "$SYS/broker/version"
				ver := "mosquitto 2.0"
				pub.WriteByte(0x30)
				pub.WriteByte(byte(2 + len(topic) + len(ver)))
				pub.Write([]byte{0, byte(len(topic))})
				pub.WriteString(topic)
				pub.WriteString(ver)
				_, _ = conn.Write(append([]byte{0x90, 0x03, 0x00, 0x01, 0x00}, pub.Bytes()...))
				req3, err := readExactBytes(conn, 2)
				if err != nil || !bytes.Equal(req3, []byte{0xe0, 0x00}) {
					t.Errorf("mqtt disconnect = %x err=%v", req3, err)
				}
			},
		},
		{
			id: "ajp-auth", obsType: "boolean", obsField: "auth_required", wantVal: true,
			serve: func(t *testing.T, conn net.Conn) {
				head, err := readExactBytes(conn, 4)
				if err != nil || head[0] != 0x12 || head[1] != 0x34 {
					t.Errorf("ajp head = %x err=%v", head, err)
					return
				}
				n := int(binary.BigEndian.Uint16(head[2:4]))
				body, err := readExactBytes(conn, n)
				if err != nil || len(body) < 16 || body[0] != 0x02 || body[1] != 0x02 {
					t.Errorf("ajp forward = %x err=%v", body, err)
					return
				}
				ajpStr := func(s string) []byte {
					b := make([]byte, 3+len(s))
					binary.BigEndian.PutUint16(b[:2], uint16(len(s)))
					copy(b[2:], s)
					return b
				}
				var sh bytes.Buffer
				sh.WriteByte(0x04)
				sh.Write([]byte{0x01, 0x91}) // 401
				sh.Write(ajpStr("Unauthorized"))
				sh.Write([]byte{0x00, 0x01})
				sh.Write([]byte{0xA0, 0x0B})
				sh.Write(ajpStr(`Basic realm="ajp"`))
				pkt := make([]byte, 4+sh.Len())
				copy(pkt[:2], "AB")
				binary.BigEndian.PutUint16(pkt[2:4], uint16(sh.Len()))
				copy(pkt[4:], sh.Bytes())
				_, _ = conn.Write(append(pkt, []byte("AB\x00\x02\x05\x01")...))
			},
		},
		{
			id: "smb-security-mode", obsType: "integer", obsField: "smb1_security_mode", wantVal: int64(15),
			serve: func(t *testing.T, conn net.Conn) {
				want := mustHex("00000031ff534d4272000000001845600000000000000000000000000000495300000100000e00024e54204c4d20302e3132000200")
				got, err := readExactBytes(conn, len(want))
				if err != nil || !bytes.Equal(got, want) {
					t.Errorf("smb req = %x err=%v", got, err)
					return
				}
				body := make([]byte, 69)
				copy(body[0:4], "\xffSMB")
				body[4] = 0x72
				body[9] = 0x98
				binary.LittleEndian.PutUint16(body[10:12], 0x6045)
				binary.LittleEndian.PutUint16(body[24:26], 0x5349)
				binary.LittleEndian.PutUint16(body[28:30], 1)
				body[32] = 17
				body[35] = 0x0f
				resp := make([]byte, 4+len(body))
				resp[3] = byte(len(body))
				copy(resp[4:], body)
				_, _ = conn.Write(resp)
			},
		},
		{
			id: "dicom-ping", obsType: "boolean", obsField: "dicom_association_accepted", wantVal: true,
			policyArgs: map[string]json.RawMessage{
				"calling_aet": json.RawMessage(`"ECHOSCU"`),
				"called_aet":  json.RawMessage(`"ANY-SCP"`),
			},
			serve: func(t *testing.T, conn net.Conn) {
				req, err := readExactBytes(conn, 211)
				if err != nil || req[0] != 0x01 || !bytes.Equal(req[10:26], []byte("ANY-SCP         ")) ||
					!bytes.Equal(req[26:42], []byte("ECHOSCU         ")) {
					t.Errorf("dicom req = %x err=%v", req, err)
					return
				}
				ac := make([]byte, 74)
				ac[0] = 0x02
				binary.BigEndian.PutUint32(ac[2:6], 68)
				_, _ = conn.Write(ac)
			},
		},
		{
			id: "modbus-discover", obsType: "integer", obsField: "modbus_device_id_objects", wantVal: int64(2),
			policyArgs: map[string]json.RawMessage{"unit_id": json.RawMessage(`7`)},
			serve: func(t *testing.T, conn net.Conn) {
				req, err := readExactBytes(conn, 11)
				if err != nil || !bytes.Equal(req, mustHex("000000000005072b0e0100")) {
					t.Errorf("modbus req = %x err=%v", req, err)
					return
				}
				objs := []byte{0x00, 4, 'A', 'C', 'M', 'E', 0x01, 5, 'P', 'M', '7', '1', '0'}
				pdu := append([]byte{0x07, 0x2b, 0x0e, 0x01, 0x01, 0x00, 0x00, 0x02}, objs...)
				out := make([]byte, 6+len(pdu))
				binary.BigEndian.PutUint16(out[4:6], uint16(len(pdu)))
				copy(out[6:], pdu)
				_, _ = conn.Write(out)
			},
		},
		{
			id: "hartip-info", obsType: "integer", obsField: "hart_protocol_major_revision", wantVal: int64(7),
			serve: func(t *testing.T, conn net.Conn) {
				r1, err := readExactBytes(conn, 13)
				if err != nil || !bytes.Equal(r1, mustHex("010000000001000d0100004e20")) {
					t.Errorf("hart init = %x err=%v", r1, err)
					return
				}
				_, _ = conn.Write(mustHex("010100000001000d0100004e20"))
				r2, err := readExactBytes(conn, 13)
				if err != nil || !bytes.Equal(r2, mustHex("010003000002000d0280000082")) {
					t.Errorf("hart cmd0 = %x err=%v", r2, err)
					return
				}
				frame := make([]byte, 29)
				frame[0], frame[1], frame[2], frame[3], frame[6] = 0x06, 0x80, 0x00, 24, 0xFE
				binary.BigEndian.PutUint16(frame[7:9], 45075)
				frame[10], frame[11], frame[12] = 7, 1, 2
				binary.BigEndian.PutUint16(frame[23:25], 176)
				var lrc byte
				for _, b := range frame[:28] {
					lrc ^= b
				}
				frame[28] = lrc
				_, _ = conn.Write(append(mustHex("0101030000020025"), frame...))
			},
		},
		{
			id: "mongodb-databases", obsType: "integer", obsField: "mongodb_database_count", wantVal: int64(2),
			serve: func(t *testing.T, conn net.Conn) {
				want := mustHex("3f00000039300000ffffffffd40700000000000061646d696e2e24636d640000000000ffffffff18000000106c697374446174616261736573000100000000")
				got, err := readExactBytes(conn, len(want))
				if err != nil || !bytes.Equal(got, want) {
					t.Errorf("mongo req = %x err=%v", got, err)
					return
				}
				bsonDoc := func(elems []byte) []byte {
					d := make([]byte, 5+len(elems))
					binary.LittleEndian.PutUint32(d[:4], uint32(len(d)))
					copy(d[4:], elems)
					return d
				}
				sub := bsonDoc([]byte{0x10, 's', 0, 0, 0, 0, 0})
				var arrElems bytes.Buffer
				for i := range 2 {
					arrElems.WriteByte(0x03)
					arrElems.WriteString(strconv.Itoa(i))
					arrElems.WriteByte(0)
					arrElems.Write(sub)
				}
				arr := bsonDoc(arrElems.Bytes())
				var docElems bytes.Buffer
				docElems.WriteByte(0x04)
				docElems.WriteString("databases\x00")
				docElems.Write(arr)
				docElems.Write([]byte{0x10, 'o', 'k', 0, 1, 0, 0, 0})
				fullDoc := bsonDoc(docElems.Bytes())
				reply := make([]byte, 36+len(fullDoc))
				binary.LittleEndian.PutUint32(reply[0:4], uint32(len(reply)))
				binary.LittleEndian.PutUint32(reply[8:12], 12345)
				binary.LittleEndian.PutUint32(reply[12:16], 1)
				binary.LittleEndian.PutUint32(reply[32:36], 1)
				copy(reply[36:], fullDoc)
				_, _ = conn.Write(reply)
			},
		},
	}

	for _, tc := range tcpCases {
		t.Run("tcp_"+tc.id, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.AcceptTCP()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				tc.serve(t, conn)
			}()
			t.Cleanup(func() {
				listener.Close()
				<-done
			})
			runBinaryModule(t, tc.id, "tcp", tc.policyArgs, listener.Addr(), false, tc.obsType, tc.obsField, tc.wantVal)
		})
	}

	t.Run("mqtt_TLS", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
		rawListener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listener := tls.NewListener(rawListener, &tls.Config{Certificates: []tls.Certificate{cert}})
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			tcpCases[2].serve(t, conn)
		}()
		t.Cleanup(func() {
			listener.Close()
			<-done
		})
		runBinaryModule(t, "mqtt-subscribe", "tcp", nil, listener.Addr(), true, "boolean", "connection_accepted", true)
	})
}
