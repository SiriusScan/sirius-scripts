package scan

import (
	"bufio"
	"context"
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
	runHost := func(t *testing.T, xml, ports string, modules, nseScripts []string, prepare func(*ScanManager)) map[string]any {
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
		nmapScanWithConfig = func(c nmap.ScanConfig) (sirius.Host, error) {
			if c.Target != hostIP || c.PortRange != ports ||
				!slices.Equal(c.ScriptList, nseScripts) || c.ServiceDetectionOnly != (len(nseScripts) == 0) {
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
		if err := hostManager.runVulnerabilityPhase(ctx, hostIP, ports, nil, &inventoryReportTally{}); err != nil {
			t.Fatal(err)
		}
		meta := logger.result
		if meta["completed"] != len(modules) || meta["tasks"] != len(modules) || meta["targets"] != 1 || meta["records"] != 0 || meta["skipped"] != 0 || meta["failed"] != 0 || meta["cancelled"] != 0 {
			t.Fatalf("host task summary: %v", meta)
		}
		outputs, _ := meta["host_observations"].(map[string]any)
		return outputs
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
	const redisInfo = "*2\r\n$4\r\nINFO\r\n$6\r\nSERVER\r\n"
	t.Run("plaintext_TCP", func(t *testing.T) {
		runTCPObservationProfile(t, manager, logger, []string{"gopher-ls", "uptime-agent-info", "rsync-list-modules", "redis-info"},
			map[string]int{"\r\n": 1, "ver\n": 1, "@RSYNCD: 29\n\n": 1, redisInfo: 1}, answerObservationRequest)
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
	assessment := map[string]any{"verdict": "unknown", "outcome": "observed", "observations": observations}
	want := map[string]any{"schema_version": int64(1), "assessment": assessment}
	if observations == nil {
		assessment["outcome"] = "inconclusive"
		assessment["observations"] = map[string]any{}
		want["reason"] = map[string]any{"status": "unknown", "code": "missing_measurement"}
	}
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
	previousBase := nse.NSEBasePath
	nse.NSEBasePath = root
	t.Cleanup(func() { nse.NSEBasePath = previousBase })
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")

	start := func(path string) *scribeRuntime {
		t.Setenv("SIRIUS_GEOIP_COUNTRY_DB", path)
		runtime := newScribeRuntime(nil)
		if runtime.runner == nil {
			t.Fatal("Scribe runner unavailable")
		}
		t.Cleanup(runtime.runner.Close)
		return runtime
	}
	unconfigured := start("")
	configured := start(fixturePath)
	defaults := admit(t, Template{EnabledScripts: []string{defaultsSelectionEntry}}, configured)
	if !defaults.includeDefaultModules || slices.Contains(defaults.scribeSelection, id) {
		t.Fatalf("unexpected defaults selection: %v", defaults.scribeSelection)
	}
	ctx := context.Background()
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
			plan := admit(t, Template{EnabledScripts: []string{"scribe:" + id}}, fixture.runtime)
			if !slices.Equal(plan.scribeSelection, []string{id}) || len(plan.scriptSelection) != 0 || len(plan.droppedScribe) != 0 {
				t.Fatalf("unexpected selection: NSE=%v Scribe=%v dropped=%v", plan.scriptSelection, plan.scribeSelection, plan.droppedScribe)
			}
			nmapCalls := 0
			previousScan := nmapScanWithConfig
			nmapScanWithConfig = func(c nmap.ScanConfig) (sirius.Host, error) {
				nmapCalls++
				if c.Target != fixture.ip || len(c.ScriptList) != 0 || !c.ServiceDetectionOnly {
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
				if reported.Host.IP != fixture.ip || reported.Source.Name != "nmap" || len(reported.Host.Vulnerabilities) != 0 {
					t.Errorf("unexpected inventory request: %+v", reported)
				}
				body := fmt.Sprintf(`{"message":"Host added successfully with source attribution","host_ip":%q,"source":"nmap"}`, fixture.ip)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})}
			logger := &observationFixtureLogger{}
			kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
			factory := NewScanToolFactory()
			factory.SetOptions(plan.currentScanOptions)
			manager := &ScanManager{
				ctx: ctx, currentScanID: "a", apiBaseURL: "http://fixture.invalid", apiHTTPClient: api,
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: fixture.runtime, admittedScanPlan: plan, toolFactory: factory,
			}
			if err := manager.runVulnerabilityPhase(ctx, fixture.ip, "443", nil, &inventoryReportTally{}); err != nil {
				t.Fatal(err)
			}
			meta := logger.result
			if nmapCalls != 1 || apiCalls != 1 || logger.scribeCalls != 1 ||
				meta["completed"] != 1 || meta["tasks"] != 1 || meta["targets"] != 1 || meta["records"] != 0 {
				t.Fatalf("Nmap=%d inventory=%d Scribe=%d summary=%v", nmapCalls, apiCalls, logger.scribeCalls, meta)
			}
			observations := map[string]any{}
			assessment := map[string]any{"verdict": "unknown", "outcome": "observed", "observations": observations}
			want := map[string]any{"schema_version": int64(1), "assessment": assessment}
			if fixture.country == "" {
				assessment["outcome"] = "inconclusive"
				want["reason"] = map[string]any{"status": "unknown", "code": "missing_measurement"}
			} else {
				observations["country_iso_code"] = fixture.country
			}
			if got := meta["host_observations"]; !reflect.DeepEqual(got, map[string]any{id: want}) {
				t.Fatalf("host observations = %v, want %v", got, want)
			}
		})
	}
}

func runScanObservationProfile(t *testing.T, root string, runtime *scribeRuntime) {
	t.Helper()
	const firstIP, secondIP = "192.0.2.80", "192.0.2.81"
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
	seedTestTemplate(t, kv, Template{
		ID: "scan-observation-profile", Type: CustomTemplate,
		EnabledScripts: []string{"scribe:reverse-index", "scribe:duplicates"},
		ScanOptions:    TemplateOptions{ScanTypes: []string{"vulnerability"}, PortRange: portRange},
	})
	missing := map[string]any{"coverage_complete": false}
	for _, fixture := range []struct {
		name, firstXML, secondXML string
		index, groups             map[string]any
		outcome                   string
	}{
		{"complete", xml(firstIP, macXML, tcp443+udp53+namedRange), xml(secondIP, macXML, tcp443+udp53),
			index(true, 2), groups(2, true, 1, 2), "observed"},
		{"partial", xml(firstIP, macXML, tcp443+udp53+namedRange), xml(secondIP, "", tcp443+unnamed),
			index(false, 1), groups(1, false, 0, 0), "observed"},
		{"missing", xml(firstIP, "", ""), xml(secondIP, "", ""),
			missing, missing, "inconclusive"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			logger := &observationFixtureLogger{}
			apiCalls := map[string]int{}
			manager := &ScanManager{
				ctx: ctx, kvStore: kv, templateManager: NewTemplateManager(kv),
				logger: logger, scribe: runtime, apiBaseURL: "http://fixture.invalid",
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
			message := ScanMessage{
				ID: fixture.name, StateMode: "keyed", Priority: 1,
				Options: ScanOptions{TemplateID: "scan-observation-profile"},
				Targets: []Target{{Value: firstIP, Type: SingleIP}, {Value: secondIP, Type: SingleIP}},
			}
			raw, err := json.Marshal(message)
			if err != nil {
				t.Fatal(err)
			}
			manager.handleMessage(string(raw))
			before, _ := readKeyedTestScan(t, kv, message.ID)
			network := before.SubScans["network"]
			if network.Status != "running" || network.Progress.Total != 2 || network.Progress.Completed != 0 ||
				strings.Contains(string(network.Metadata), `"scribe_observations":`) ||
				!slices.Equal(logger.starts, []string{message.ID}) {
				t.Fatalf("unexpected network subscan start: %+v, starts=%v", network, logger.starts)
			}
			manager.workerPool.Start(ctx)
			manager.workerPool.Stop()
			after, _ := readKeyedTestScan(t, kv, message.ID)
			network = after.SubScans["network"]
			if after.Status != "completed" || network.Status != "completed" || after.HostsCompleted != 2 ||
				network.Progress.Total != 2 || network.Progress.Completed != 2 || len(after.Vulnerabilities) != 0 ||
				!slices.Equal(logger.completed, []string{message.ID}) {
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
			for _, identifier := range []string{firstIP, secondIP, strings.ToLower(mac)} {
				if strings.Contains(payload, identifier) {
					t.Fatalf("raw identifier %q in observation payload: %s", identifier, payload)
				}
			}
			var observations map[string]any
			if err := json.Unmarshal(metadata.Observations, &observations); err != nil {
				t.Fatalf("invalid scan observation metadata %s: %v", network.Metadata, err)
			}
			want := map[string]any{}
			for id, observations := range map[string]map[string]any{"reverse-index": fixture.index, "duplicates": fixture.groups} {
				data := map[string]any{
					"schema_version": float64(1),
					"assessment":     map[string]any{"verdict": "unknown", "outcome": fixture.outcome, "observations": observations},
				}
				if fixture.outcome == "inconclusive" {
					data["reason"] = map[string]any{"status": "unknown", "code": "missing_measurement"}
				}
				want[id] = data
			}
			if !reflect.DeepEqual(observations, want) {
				t.Fatalf("scan observations = %v, want %v", observations, want)
			}
			t.Logf("network started and completed 2/2 hosts with zero records; scan observations=%s", metadata.Observations)
		})
	}
}

func runTCPObservationProfile(t *testing.T, manager *ScanManager, logger *observationFixtureLogger, ids []string, expected map[string]int, exchange func(*net.TCPConn) (string, error)) {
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
	runObservationProfile(t, manager, logger, ids, listener.Addr())
}

func sendGreeting(conn *net.TCPConn, greeting string) (string, error) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return "", err
	}
	if _, err := io.WriteString(conn, greeting); err != nil {
		return "", err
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
