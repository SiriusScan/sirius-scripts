package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	"golang.org/x/net/dns/dnsmessage"
)

// Routed mDNS (check "mdns-routed") coverage for scribe:service-exposure.
// TestServiceExposureMDNSRoutedSavedProfile needs a scanner registering
// net.legacy_probe (app-scanner#58); TestServiceExposureFailClosed runs on a
// scanner without it and proves echo/QOTD are unaffected by the new
// capability declaration while mdns-routed never dials.

type svcExpMDNSLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *svcExpMDNSLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *svcExpMDNSLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func startSvcExpMDNSUDP(t *testing.T, handler func(req []byte) []byte) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 8192)
		for {
			n, remote, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			if resp := handler(req); resp != nil {
				_, _ = pc.WriteTo(resp, remote)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, func() {
		_ = pc.Close()
		wg.Wait()
	}
}

func startSvcExpMDNSTCP(t *testing.T, onAccept func()) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			onAccept()
			_ = conn.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func buildSvcExpMDNSReply(raw []byte) []byte {
	var req dnsmessage.Message
	if err := req.Unpack(raw); err != nil || len(req.Questions) != 1 {
		return nil
	}
	if req.Header.RecursionDesired || !strings.EqualFold(req.Questions[0].Name.String(), "_services._dns-sd._udp.local.") {
		return nil
	}
	ptr1, _ := dnsmessage.NewName("_http._tcp.local.")
	ptr2, _ := dnsmessage.NewName("secret-printer._ipp._tcp.local.")
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: req.Header.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeSuccess,
		},
		Questions: req.Questions,
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.PTRResource{PTR: ptr1},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.PTRResource{PTR: ptr2},
			},
		},
	}
	wire, err := resp.Pack()
	if err != nil {
		return nil
	}
	return wire
}

func newSvcExpMDNSRuntime(t *testing.T, ctx context.Context) (*scribe.Catalog, *scribe.Runner) {
	t.Helper()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("SERVICE_EXPOSURE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return catalog, runner
}

// runSvcExpMDNSProfile admits a scribe:service-exposure saved profile with the
// given policy args and runs the Scribe phase for host.
func runSvcExpMDNSProfile(t *testing.T, ctx context.Context, catalog *scribe.Catalog, runner *scribe.Runner,
	scanID, policyArgs string, host sirius.Host) (error, map[string]any, []SourcedHostRequest) {
	t.Helper()
	kv := &fakeKVStore{data: map[string]string{"scan:" + scanID: encodeTestScan(t, activeTestScan(scanID, 1))}}
	submitted := make(chan SourcedHostRequest, 8)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		submitted <- request
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	logger := &svcExpMDNSLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: scanID, apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":%q,"name":"Service exposure mDNS","type":"custom",
		"enabled_scripts":["scribe:service-exposure"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"service-exposure":%s}
	}`, scanID, policyArgs)
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	templates := NewTemplateManager(kv)
	if err := templates.CreateTemplate(ctx, &profile); err != nil {
		t.Fatal(err)
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
	if err != nil {
		return err, nil, nil
	}
	manager.scribeSelection = plan.scribeSelection
	manager.scribePolicyArgs = plan.scribePolicyArgs
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	var out []SourcedHostRequest
	for len(submitted) > 0 {
		out = append(out, <-submitted)
	}
	return nil, logger.lastScribeResult(), out
}

func TestServiceExposureMDNSRoutedSavedProfile(t *testing.T) {
	ctx := context.Background()
	catalog, runner := newSvcExpMDNSRuntime(t, ctx)
	defer runner.Close()

	const wantVID = "SCRIBE-SERVICE-EXPOSURE-MDNS-ROUTED"
	for _, tc := range []struct {
		name       string
		proto      string
		extra      string
		wrongPort  bool
		forged     bool
		handler    func([]byte) []byte
		wantVID    string
		wantDials  int32
		wantVantag string
	}{
		{
			name: "positive routed reply strips RR names", proto: "udp",
			extra: `,"vantage_class":"external","outside_local_segment":true`, handler: buildSvcExpMDNSReply,
			wantVID: wantVID, wantDials: 1, wantVantag: "external",
		},
		{
			name: "positive is not gated by disallow_legacy_small_services", proto: "udp",
			extra:   `,"vantage_class":"internal","outside_local_segment":true,"disallow_legacy_small_services":false`,
			handler: buildSvcExpMDNSReply, wantVID: wantVID, wantDials: 1, wantVantag: "internal",
		},
		{
			name: "pre-dial gate without outside_local_segment makes zero dials", proto: "udp",
			extra: `,"vantage_class":"external"`, handler: buildSvcExpMDNSReply, wantDials: 0,
		},
		{
			name: "pre-dial gate with outside_local_segment=false makes zero dials", proto: "udp",
			extra: `,"vantage_class":"external","outside_local_segment":false`, handler: buildSvcExpMDNSReply, wantDials: 0,
		},
		{
			name: "missing vantage_class makes zero dials", proto: "udp",
			extra: `,"outside_local_segment":true`, handler: buildSvcExpMDNSReply, wantDials: 0,
		},
		{
			name: "negative non-DNS reply", proto: "udp",
			extra:   `,"vantage_class":"internal","outside_local_segment":true`,
			handler: func([]byte) []byte { return []byte("not-a-dns-packet") }, wantDials: 1,
		},
		{
			name: "silent endpoint yields no finding", proto: "udp",
			extra:   `,"vantage_class":"internal","outside_local_segment":true`,
			handler: func([]byte) []byte { return nil }, wantDials: 1,
		},
		{
			name: "TCP target makes zero dials", proto: "tcp",
			extra: `,"vantage_class":"external","outside_local_segment":true`, wantDials: 0,
		},
		{
			name: "wrong endpoint port makes zero dials", proto: "udp", wrongPort: true,
			extra: `,"vantage_class":"external","outside_local_segment":true`, handler: buildSvcExpMDNSReply, wantDials: 0,
		},
		{
			name: "forged evidence arg rejected at admission", proto: "udp", forged: true,
			extra: `,"vantage_class":"external","outside_local_segment":true,"reply_class":"NOERROR"`, handler: buildSvcExpMDNSReply,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dials atomic.Int32
			var port int
			var closeServer func()
			if tc.proto == "tcp" {
				port, closeServer = startSvcExpMDNSTCP(t, func() { dials.Add(1) })
			} else {
				port, closeServer = startSvcExpMDNSUDP(t, func(req []byte) []byte {
					dials.Add(1)
					if tc.handler != nil {
						return tc.handler(req)
					}
					return nil
				})
			}
			defer closeServer()
			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startSvcExpMDNSUDP(t, func(req []byte) []byte {
				decoyHits.Add(1)
				return buildSvcExpMDNSReply(req)
			})
			defer closeDecoy()

			selected := port
			if tc.wrongPort {
				selected = 1
			}
			args := fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":"mdns-routed"%s}`, selected, tc.extra)
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: tc.proto, State: "open", ServiceName: "mdns"},
				{Number: decoyPort, Protocol: "udp", State: "open", ServiceName: "mdns"},
			}}
			admitErr, summary, submissions := runSvcExpMDNSProfile(t, ctx, catalog, runner, "svc-exp-mdns", args, host)
			if tc.forged {
				if admitErr == nil || !strings.Contains(admitErr.Error(), "undeclared policy argument") {
					t.Fatalf("forged evidence escaped admission: %v", admitErr)
				}
				if dials.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("rejected profile dialed %d times", dials.Load())
				}
				return
			}
			if admitErr != nil {
				t.Fatal(admitErr)
			}
			if summary == nil {
				t.Fatal("expected scribe summary")
			}
			if failed, _ := summary["failed"].(int); failed != 0 {
				t.Fatalf("scribe reported failures: %#v", summary)
			}
			if unsupported, _ := summary["unsupported_modules"].([]string); len(unsupported) != 0 {
				t.Fatalf("composed runtime reports unsupported modules: %#v", unsupported)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy received %d hits", decoyHits.Load())
			}
			if got := dials.Load(); got != tc.wantDials {
				t.Fatalf("dial count = %d, want %d", got, tc.wantDials)
			}
			if tc.wantVID == "" {
				if len(submissions) != 0 {
					t.Fatalf("unexpected submission: %+v", submissions[0])
				}
				return
			}
			if len(submissions) != 1 || len(submissions[0].Host.Vulnerabilities) != 1 {
				t.Fatalf("want exactly one submission with one record, got %+v", submissions)
			}
			req := submissions[0]
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"secret-printer", "_ipp", "_http"} {
				if strings.Contains(string(encoded), secret) {
					t.Fatalf("submission leaked %q: %s", secret, encoded)
				}
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != tc.wantVID {
				t.Fatalf("VID = %q, want %q", v.VID, tc.wantVID)
			}
			if v.Severity != "low" || v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "udp" || v.Metadata["verdict"] != "vulnerable" {
				t.Fatalf("unexpected record: %+v", v)
			}
			dataBytes, err := json.Marshal(v.Metadata["data"])
			if err != nil {
				t.Fatal(err)
			}
			if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
				t.Fatalf("data size=%d validUTF8=%v", len(dataBytes), utf8.Valid(dataBytes))
			}
			fm, _ := v.Metadata["finding_metadata"].(map[string]any)
			if fm["condition_id"] != tc.wantVID || fm["protocol"] != "mdns" || fm["reply_class"] != "NOERROR" ||
				fm["outside_local_segment"] != true || fm["answer_count"] != float64(2) || fm["authoritative"] != true ||
				fm["vantage_class"] != tc.wantVantag || fm["observation_complete"] != true {
				t.Fatalf("finding metadata mismatch: %#v", fm)
			}
		})
	}
}

func TestServiceExposureFailClosed(t *testing.T) {
	ctx := context.Background()
	catalog, runner := newSvcExpMDNSRuntime(t, ctx)
	defer runner.Close()

	t.Run("mdns-routed confirmed fails closed without dialing", func(t *testing.T) {
		var dials atomic.Int32
		port, closeServer := startSvcExpMDNSUDP(t, func(req []byte) []byte { dials.Add(1); return buildSvcExpMDNSReply(req) })
		defer closeServer()
		host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "udp", State: "open", ServiceName: "mdns"}}}
		args := fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":"mdns-routed","vantage_class":"external","outside_local_segment":true}`, port)
		admitErr, summary, submissions := runSvcExpMDNSProfile(t, ctx, catalog, runner, "svc-exp-fc", args, host)
		if admitErr != nil {
			t.Fatal(admitErr)
		}
		if summary == nil {
			t.Fatal("expected scribe summary")
		}
		unsupported, _ := summary["unsupported_modules"].([]string)
		failures, _ := summary["failures"].([]string)
		if !slices.Contains(unsupported, "service-exposure") {
			t.Fatalf("expected service-exposure in unsupported_modules: %#v", summary)
		}
		if failed, _ := summary["failed"].(int); failed != 1 || len(failures) != 1 ||
			!strings.Contains(failures[0], `capability "net.legacy_probe" denied`) {
			t.Fatalf("unexpected fail-closed summary: %#v", summary)
		}
		if records, _ := summary["records"].(int); records != 0 || len(submissions) != 0 {
			t.Fatalf("fail-closed run produced records: %#v", summary)
		}
		if dials.Load() != 0 {
			t.Fatalf("fail-closed run dialed %d times", dials.Load())
		}
	})

	t.Run("mdns-routed unconfirmed completes at pre-dial gate", func(t *testing.T) {
		var dials atomic.Int32
		port, closeServer := startSvcExpMDNSUDP(t, func(req []byte) []byte { dials.Add(1); return buildSvcExpMDNSReply(req) })
		defer closeServer()
		host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "udp", State: "open", ServiceName: "mdns"}}}
		args := fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":"mdns-routed","vantage_class":"external"}`, port)
		admitErr, summary, submissions := runSvcExpMDNSProfile(t, ctx, catalog, runner, "svc-exp-fc", args, host)
		if admitErr != nil {
			t.Fatal(admitErr)
		}
		if summary == nil {
			t.Fatal("expected scribe summary")
		}
		if failed, _ := summary["failed"].(int); failed != 0 {
			t.Fatalf("pre-dial gate should not invoke net.legacy_probe: %#v", summary)
		}
		if completed, _ := summary["completed"].(int); completed != 1 {
			t.Fatalf("completed = %v, want 1: %#v", summary["completed"], summary)
		}
		if len(submissions) != 0 || dials.Load() != 0 {
			t.Fatalf("pre-dial gate dialed %d times / submitted %d", dials.Load(), len(submissions))
		}
	})

	t.Run("udp echo still reports on a scanner without net.legacy_probe", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		port := conn.LocalAddr().(*net.UDPAddr).Port
		served := make(chan error, 1)
		go func() { served <- serveUDPEchoFixture(conn, "exact") }()
		host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "udp", State: "open", ServiceName: "echo"}}}
		args := fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":"echo","vantage_class":"internal"}`, port)
		admitErr, summary, submissions := runSvcExpMDNSProfile(t, ctx, catalog, runner, "svc-exp-fc", args, host)
		if admitErr != nil {
			t.Fatal(admitErr)
		}
		if err := <-served; err != nil {
			t.Fatal(err)
		}
		assertUDPIdle(t, conn)
		if summary == nil {
			t.Fatal("expected scribe summary")
		}
		if failed, _ := summary["failed"].(int); failed != 0 {
			t.Fatalf("echo failed on scanner without net.legacy_probe: %#v", summary)
		}
		if len(submissions) != 1 || len(submissions[0].Host.Vulnerabilities) != 1 ||
			submissions[0].Host.Vulnerabilities[0].VID != "SCRIBE-SERVICE-EXPOSURE-ECHO" {
			t.Fatalf("echo regression on scanner without net.legacy_probe: %+v", submissions)
		}
	})
}
