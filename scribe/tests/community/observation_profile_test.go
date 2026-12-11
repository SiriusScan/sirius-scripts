package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"maps"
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
