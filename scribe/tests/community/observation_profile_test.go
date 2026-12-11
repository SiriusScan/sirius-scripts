package scan

import (
	"bufio"
	"context"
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
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
)

type observationFixtureLogger struct {
	memoryScanLogger
	result map[string]any
}

func (l *observationFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.result = result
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

	runHost := func(t *testing.T, xml, ports string, modules, nseScripts []string) map[string]any {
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
			if !slices.Equal(c.ScriptList, nseScripts) || c.ServiceDetectionOnly != (len(nseScripts) == 0) {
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
		logger.result = nil
		if err := hostManager.runVulnerabilityPhase(ctx, "192.0.2.77", ports, nil, &inventoryReportTally{}); err != nil {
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
		outputs := runHost(t, xml, "22-24,26-28,53", []string{"port-states"}, nil)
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
		outputs := runHost(t, xml, "80,443", []string{"port-states", "clock-skew"}, []string{"http-date", "ssl-date"})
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
		outputs := runHost(t, xml, "80", []string{"clock-skew"}, nil)
		assessment := outputs["clock-skew"].(map[string]any)["assessment"].(map[string]any)
		if assessment["outcome"] != "inconclusive" || len(assessment["observations"].(map[string]any)) != 0 {
			t.Fatal(assessment)
		}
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
		host.Ports = []sirius.Port{{Number: port, Protocol: "udp", State: "open"}}
	}
	manager.runScribePhase(context.Background(), ip, host, nil, []int{port}, nil)
	t.Logf("admitted=%v summary=%v", plan.scribeSelection, logger.result)
	if logger.result["completed"] != len(ids) || logger.result["failed"] != 0 || logger.result["skipped"] != 0 ||
		logger.result["cancelled"] != 0 || logger.result["records"] != 0 {
		t.Fatal("unexpected phase result")
	}
}
