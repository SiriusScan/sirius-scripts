package scan

import (
	"bytes"
	"context"
	"encoding/binary"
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
)

type ntpControlFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *ntpControlFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *ntpControlFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func startNTPControlMockUDP(t *testing.T, handler func(req []byte) []byte) (int, func()) {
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
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return port, func() {
		_ = pc.Close()
		wg.Wait()
	}
}

func startNTPControlMockTCP(t *testing.T, handler func(net.Conn)) (int, func()) {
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
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				handler(c)
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func buildNTPControlMode6Reply(b0, b1 byte, seq, status uint16, payload string) []byte {
	out := make([]byte, 12+len(payload))
	out[0] = b0
	out[1] = b1
	binary.BigEndian.PutUint16(out[2:4], seq)
	binary.BigEndian.PutUint16(out[4:6], status)
	binary.BigEndian.PutUint16(out[10:12], uint16(len(payload)))
	copy(out[12:], payload)
	return out
}

// runNTPControlProfile admits a saved profile selecting scribe:ntp-control and
// runs the Scribe phase against the supplied host. It returns the admission
// error (if any), the scribe summary and every sourced submission.
func runNTPControlProfile(t *testing.T, ctx context.Context, catalog *scribe.Catalog, runner *scribe.Runner,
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

	logger := &ntpControlFixtureLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: scanID, apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":%q,"name":"NTP control exposure","type":"custom",
		"enabled_scripts":["scribe:ntp-control"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ntp-control":%s}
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

func newNTPControlRuntime(t *testing.T, ctx context.Context) (*scribe.Catalog, *scribe.Runner) {
	t.Helper()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("NTP_CONTROL_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := catalog.Lookup("ntp-control"); !ok {
		t.Fatal("ntp-control missing from catalog")
	}
	if _, ok := catalog.Lookup("ntp-mdns-exposure"); ok {
		t.Fatal("dissolved ntp-mdns-exposure module is still published")
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return catalog, runner
}

func TestNTPControlSavedProfile(t *testing.T) {
	ctx := context.Background()
	catalog, runner := newNTPControlRuntime(t, ctx)
	defer runner.Close()

	wantNTPReq := []byte{0x16, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}

	for _, tc := range []struct {
		name            string
		targetProto     string
		serviceName     string
		vantageClass    string
		wrongPort       bool
		forged          bool
		legacySelector  bool
		spoofedPortFact bool
		udpHandler      func([]byte) []byte
		wantVID         string
		wantVantage     string
		wantDials       int32
		forbiddenLeak   []string
	}{
		{
			name:         "positive mode 6 READVAR response strips control variable data",
			targetProto:  "udp",
			serviceName:  "ntp",
			vantageClass: "external",
			udpHandler: func(req []byte) []byte {
				if !bytes.Equal(req, wantNTPReq) {
					return nil
				}
				return buildNTPControlMode6Reply(0x16, 0x82, 1, 0x0615, `version="ntpd 4.2.8p15",system="Linux/secret-ntp-host.corp"`)
			},
			wantVID:       "SCRIBE-NTP-CONTROL-MODE6",
			wantVantage:   "external",
			wantDials:     1,
			forbiddenLeak: []string{"ntpd", "4.2.8p15", "secret-ntp-host.corp", "Linux"},
		},
		{
			name:        "positive mode 6 without optional vantage_class",
			targetProto: "udp",
			serviceName: "ntp",
			udpHandler: func(req []byte) []byte {
				if !bytes.Equal(req, wantNTPReq) {
					return nil
				}
				return buildNTPControlMode6Reply(0x16, 0x82, 1, 0x0615, `processor="secret-cpu"`)
			},
			wantVID:       "SCRIBE-NTP-CONTROL-MODE6",
			wantVantage:   "unspecified",
			wantDials:     1,
			forbiddenLeak: []string{"secret-cpu"},
		},
		{
			name:         "negative mode 6 error bit set (noquery) is not vulnerable",
			targetProto:  "udp",
			serviceName:  "ntp",
			vantageClass: "external",
			udpHandler: func([]byte) []byte {
				return buildNTPControlMode6Reply(0x16, 0xc2, 1, 0x0004, "")
			},
			wantDials: 1,
		},
		{
			name:            "negative spoofed PortFact ignored when mode 6 returns error",
			targetProto:     "udp",
			serviceName:     "ntp",
			vantageClass:    "internal",
			spoofedPortFact: true,
			udpHandler: func([]byte) []byte {
				return buildNTPControlMode6Reply(0x16, 0xc2, 1, 0x0004, "")
			},
			wantDials: 1,
		},
		{
			name:        "negative mode 6 wrong sequence ID is unrecognized",
			targetProto: "udp",
			serviceName: "ntp",
			udpHandler: func([]byte) []byte {
				return buildNTPControlMode6Reply(0x16, 0x82, 2, 0x0615, "")
			},
			wantDials: 1,
		},
		{
			name:        "inconclusive mode 6 silent drop yields no finding",
			targetProto: "udp",
			serviceName: "ntp",
			udpHandler:  func([]byte) []byte { return nil },
			wantDials:   1,
		},
		{
			name:        "TCP target skipped with zero dials",
			targetProto: "tcp",
			serviceName: "ntp",
			wantDials:   0,
		},
		{
			name:        "TLS-tunnelled target skipped with zero dials",
			targetProto: "udp",
			serviceName: "ssl/ntp",
			udpHandler: func([]byte) []byte {
				return buildNTPControlMode6Reply(0x16, 0x82, 1, 0x0615, "")
			},
			wantDials: 0,
		},
		{
			name:        "wrong endpoint port skipped with zero dials",
			targetProto: "udp",
			serviceName: "ntp",
			wrongPort:   true,
			udpHandler: func([]byte) []byte {
				return buildNTPControlMode6Reply(0x16, 0x82, 1, 0x0615, "")
			},
			wantDials: 0,
		},
		{
			name:        "forged undeclared policy arg rejected at admission",
			targetProto: "udp",
			serviceName: "ntp",
			forged:      true,
		},
		{
			name:           "dissolved ntp-mdns-exposure service selector rejected at admission",
			targetProto:    "udp",
			serviceName:    "ntp",
			legacySelector: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			var port int
			var closeServer func()
			if tc.targetProto == "tcp" {
				port, closeServer = startNTPControlMockTCP(t, func(net.Conn) { dialCount.Add(1) })
			} else {
				port, closeServer = startNTPControlMockUDP(t, func(req []byte) []byte {
					dialCount.Add(1)
					if tc.udpHandler != nil {
						return tc.udpHandler(req)
					}
					return nil
				})
			}
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startNTPControlMockUDP(t, func([]byte) []byte {
				decoyHits.Add(1)
				return buildNTPControlMode6Reply(0x16, 0x82, 1, 0x0615, "")
			})
			defer closeDecoy()

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			args := fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d`, selectedPort)
			if tc.vantageClass != "" {
				args += fmt.Sprintf(`,"vantage_class":%q`, tc.vantageClass)
			}
			if tc.forged {
				args += `,"control_visible":true`
			}
			if tc.legacySelector {
				args += `,"service":"ntp_mode6"`
			}
			args += "}"

			targetPort := sirius.Port{Number: port, Protocol: tc.targetProto, State: "open", ServiceName: tc.serviceName}
			if tc.spoofedPortFact {
				targetPort.ServiceProduct = "ntpd 4.2.8 mode6 exposed"
				targetPort.ServiceVersion = "4.2.8"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				targetPort,
				{Number: decoyPort, Protocol: "udp", State: "open", ServiceName: "ntp"},
			}}

			admitErr, summary, submissions := runNTPControlProfile(t, ctx, catalog, runner, "ntp-control", args, host)
			if tc.forged || tc.legacySelector {
				if admitErr == nil || !strings.Contains(admitErr.Error(), "undeclared policy argument") {
					t.Fatalf("undeclared policy arg escaped admission: %v", admitErr)
				}
				if dialCount.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("rejected profile dialed target %d times", dialCount.Load())
				}
				return
			}
			if admitErr != nil {
				t.Fatal(admitErr)
			}
			if summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
				if unsupported, _ := summary["unsupported_modules"].([]string); len(unsupported) != 0 {
					t.Fatalf("composed runtime reports unsupported modules: %#v", unsupported)
				}
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if got := dialCount.Load(); got != tc.wantDials {
				t.Fatalf("dial count = %d, want %d", got, tc.wantDials)
			}

			if tc.wantVID == "" {
				if len(submissions) != 0 {
					t.Fatalf("unexpected submission: %+v", submissions[0])
				}
				return
			}
			if len(submissions) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submissions))
			}
			req := submissions[0]
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			if !utf8.Valid(encoded) {
				t.Fatalf("serialized submission is not valid UTF-8")
			}
			for _, secret := range tc.forbiddenLeak {
				if strings.Contains(string(encoded), secret) {
					t.Fatalf("serialized submission leaked forbidden value %q: %s", secret, string(encoded))
				}
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			if len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("got %d vulnerabilities, want 1: %+v", len(req.Host.Vulnerabilities), req.Host.Vulnerabilities)
			}

			v := req.Host.Vulnerabilities[0]
			if v.VID != tc.wantVID {
				t.Errorf("VID = %q, want %q", v.VID, tc.wantVID)
			}
			if v.Severity != "medium" {
				t.Errorf("Severity = %q, want medium", v.Severity)
			}
			if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "udp" || v.Metadata["verdict"] != "vulnerable" {
				t.Errorf("%s unexpected endpoint/verdict metadata: %#v", v.VID, v.Metadata)
			}
			dataBytes, err := json.Marshal(v.Metadata["data"])
			if err != nil {
				t.Fatal(err)
			}
			if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
				t.Errorf("%s data size=%d validUTF8=%v (want < 4096 and valid UTF-8)", v.VID, len(dataBytes), utf8.Valid(dataBytes))
			}
			fm, _ := v.Metadata["finding_metadata"].(map[string]any)
			if fm["condition_id"] != tc.wantVID {
				t.Errorf("condition_id = %#v, want %q (must equal mapped VID)", fm["condition_id"], tc.wantVID)
			}
			if fm["observation_complete"] != true || fm["vantage_class"] != tc.wantVantage {
				t.Errorf("typed evidence fields mismatch: %#v", fm)
			}
			if fm["response_mode"] != float64(6) || fm["control_visible"] != true || fm["is_error"] != false {
				t.Errorf("mode6 metadata mismatch: %#v", fm)
			}
		})
	}
}

// TestNTPControlFailClosed runs on a scanner without net.legacy_probe: the
// SDK turns the denied capability into a task failure, so no verdict or
// record is produced and the endpoint is never dialed.
func TestNTPControlFailClosed(t *testing.T) {
	ctx := context.Background()
	catalog, runner := newNTPControlRuntime(t, ctx)
	defer runner.Close()

	var dialCount atomic.Int32
	port, closeServer := startNTPControlMockUDP(t, func([]byte) []byte {
		dialCount.Add(1)
		return buildNTPControlMode6Reply(0x16, 0x82, 1, 0x0615, `version="ntpd"`)
	})
	defer closeServer()

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "udp", State: "open", ServiceName: "ntp"}}}
	args := fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d,"vantage_class":"external"}`, port)
	admitErr, summary, submissions := runNTPControlProfile(t, ctx, catalog, runner, "ntp-control-fc", args, host)
	if admitErr != nil {
		t.Fatal(admitErr)
	}
	if summary == nil {
		t.Fatal("expected scribe summary log")
	}
	unsupported, _ := summary["unsupported_modules"].([]string)
	if !slices.Contains(unsupported, "ntp-control") {
		t.Fatalf("expected ntp-control in unsupported_modules, got %#v", unsupported)
	}
	if records, _ := summary["records"].(int); records != 0 {
		t.Fatalf("fail-closed run produced %d records: %#v", records, summary)
	}
	failed, _ := summary["failed"].(int)
	failures, _ := summary["failures"].([]string)
	if failed != 1 || len(failures) != 1 || !strings.Contains(failures[0], `capability "net.legacy_probe" denied`) {
		t.Fatalf("unexpected fail-closed summary: %#v", summary)
	}
	if dialCount.Load() != 0 {
		t.Fatalf("fail-closed run made %d network dials, want 0", dialCount.Load())
	}
	if len(submissions) != 0 {
		t.Fatalf("fail-closed run submitted unexpected finding: %+v", submissions[0])
	}
}
