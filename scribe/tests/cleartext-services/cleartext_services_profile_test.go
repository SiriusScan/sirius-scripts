package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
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

type cleartextFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *cleartextFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *cleartextFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func startCleartextMockTCP(t *testing.T, handler func(conn net.Conn)) (int, func()) {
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

func startCleartextMockUDP(t *testing.T, handler func(req []byte) []byte) (int, func()) {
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

func buildMockXDMCPReply(version, opcode uint16, fields ...string) []byte {
	var body []byte
	for _, f := range fields {
		body = binary.BigEndian.AppendUint16(body, uint16(len(f)))
		body = append(body, f...)
	}
	out := make([]byte, 6+len(body))
	binary.BigEndian.PutUint16(out[0:2], version)
	binary.BigEndian.PutUint16(out[2:4], opcode)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(body)))
	copy(out[6:], body)
	return out
}

func TestCleartextServicesSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("CLEARTEXT_SERVICES_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	xdmcpWilling := buildMockXDMCPReply(1, 3, "", "secret-xdm-host.corp", "Willing to manage")
	xdmcpUnwilling := buildMockXDMCPReply(1, 4, "secret-xdm-host.corp", "Too many sessions")
	xdmcpBadVersion := buildMockXDMCPReply(2, 3, "", "secret-xdm-host.corp", "Willing to manage")

	for _, tc := range []struct {
		name            string
		service         string
		targetProto     string
		serviceName     string
		wrongPort       bool
		forged          bool
		invalidService  bool
		spoofedPortFact bool
		tcpHandler      func(net.Conn)
		udpHandler      func([]byte) []byte
		wantVID         string
		wantConditionID string
		wantSeverity    string
		wantBasis       string
		wantWilling     *bool
		wantMinDials    int32
		wantMaxDials    int32
		forbiddenLeak   []string
	}{
		{
			name:        "positive telnet IAC negotiation over cleartext TCP",
			service:     "telnet",
			targetProto: "tcp",
			serviceName: "telnet",
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write([]byte("\xff\xfd\x18\xff\xfd\x20\xff\xfb\x01Welcome to secret-telnet-host.corp\r\nlogin: alice\r\n"))
			},
			wantVID:         "SCRIBE-CLEARTEXT-SERVICES-TELNET",
			wantConditionID: "SCRIBE-CLEARTEXT-SERVICES-TELNET",
			wantSeverity:    "medium",
			wantBasis:       "telnet_iac_negotiation",
			wantMinDials:    1,
			wantMaxDials:    1,
			forbiddenLeak:   []string{"Welcome", "secret-telnet-host.corp", "login", "alice"},
		},
		{
			name:        "negative plain ASCII banner without Telnet IAC",
			service:     "telnet",
			targetProto: "tcp",
			serviceName: "telnet",
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write([]byte("220 mail.example.test ESMTP\r\n"))
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:        "negative HTTP response rejected by Telnet parser",
			service:     "telnet",
			targetProto: "tcp",
			serviceName: "telnet",
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n\xff\xfd\x01"))
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:            "negative spoofed PortFact ignored on non-Telnet endpoint",
			service:         "telnet",
			targetProto:     "tcp",
			serviceName:     "telnet",
			spoofedPortFact: true,
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:        "telnet over TLS skipped with zero dials",
			service:     "telnet",
			targetProto: "tcp",
			serviceName: "ssl/telnet",
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write([]byte("\xff\xfd\x18\xff\xfb\x01"))
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:        "telnet on UDP target skipped with zero dials",
			service:     "telnet",
			targetProto: "udp",
			serviceName: "telnet",
			udpHandler: func([]byte) []byte {
				return []byte("\xff\xfd\x18\xff\xfb\x01")
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:        "positive rexec error byte reply over cleartext TCP",
			service:     "rexec",
			targetProto: "tcp",
			serviceName: "exec",
			tcpHandler: func(c net.Conn) {
				buf := make([]byte, 5)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				if !bytes.Equal(buf, []byte("0\x00\x00\x00\x00")) {
					return
				}
				_, _ = c.Write([]byte("\x01Login incorrect for bob@secret-rexec.corp\n"))
			},
			wantVID:         "SCRIBE-CLEARTEXT-SERVICES-REXEC",
			wantConditionID: "SCRIBE-CLEARTEXT-SERVICES-REXEC",
			wantSeverity:    "high",
			wantBasis:       "rexec_protocol_error_reply",
			wantMinDials:    1,
			wantMaxDials:    1,
			forbiddenLeak:   []string{"Login incorrect", "bob", "secret-rexec.corp"},
		},
		{
			name:        "negative rexec non-printable binary reply rejected",
			service:     "rexec",
			targetProto: "tcp",
			serviceName: "exec",
			tcpHandler: func(c net.Conn) {
				buf := make([]byte, 5)
				_, _ = io.ReadFull(c, buf)
				_, _ = c.Write([]byte{0x01, 0xff, 0xfe, 0x00, 0x80})
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:        "rexec over TLS skipped with zero dials",
			service:     "rexec",
			targetProto: "tcp",
			serviceName: "ssl/exec",
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write([]byte("\x01Login incorrect\n"))
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:        "positive XDMCP Willing reply over cleartext UDP",
			service:     "xdmcp",
			targetProto: "udp",
			serviceName: "xdmcp",
			udpHandler: func(req []byte) []byte {
				if !bytes.Equal(req, []byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00}) {
					return nil
				}
				return xdmcpWilling
			},
			wantVID:         "SCRIBE-CLEARTEXT-SERVICES-XDMCP",
			wantConditionID: "SCRIBE-CLEARTEXT-SERVICES-XDMCP",
			wantSeverity:    "medium",
			wantBasis:       "xdmcp_willing_reply",
			wantWilling:     func() *bool { b := true; return &b }(),
			wantMinDials:    1,
			wantMaxDials:    1,
			forbiddenLeak:   []string{"secret-xdm-host.corp", "Willing to manage"},
		},
		{
			name:        "positive XDMCP Unwilling reply over cleartext UDP",
			service:     "xdmcp",
			targetProto: "udp",
			serviceName: "xdmcp",
			udpHandler: func(req []byte) []byte {
				if !bytes.Equal(req, []byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00}) {
					return nil
				}
				return xdmcpUnwilling
			},
			wantVID:         "SCRIBE-CLEARTEXT-SERVICES-XDMCP",
			wantConditionID: "SCRIBE-CLEARTEXT-SERVICES-XDMCP",
			wantSeverity:    "medium",
			wantBasis:       "xdmcp_unwilling_reply",
			wantWilling:     func() *bool { b := false; return &b }(),
			wantMinDials:    1,
			wantMaxDials:    1,
			forbiddenLeak:   []string{"secret-xdm-host.corp", "Too many sessions"},
		},
		{
			name:        "negative XDMCP wrong version reply",
			service:     "xdmcp",
			targetProto: "udp",
			serviceName: "xdmcp",
			udpHandler: func([]byte) []byte {
				return xdmcpBadVersion
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:        "inconclusive XDMCP silent drop yields unknown",
			service:     "xdmcp",
			targetProto: "udp",
			serviceName: "xdmcp",
			udpHandler: func([]byte) []byte {
				return nil
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:        "xdmcp on TCP target skipped with zero dials",
			service:     "xdmcp",
			targetProto: "tcp",
			serviceName: "xdmcp",
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write(xdmcpWilling)
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:        "xdmcp over TLS skipped with zero dials",
			service:     "xdmcp",
			targetProto: "udp",
			serviceName: "ssl/xdmcp",
			udpHandler: func([]byte) []byte {
				return xdmcpWilling
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:        "wrong endpoint port skipped with zero dials",
			service:     "telnet",
			targetProto: "tcp",
			serviceName: "telnet",
			wrongPort:   true,
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write([]byte("\xff\xfd\x18\xff\xfb\x01"))
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:        "forged undeclared policy arg rejected at admission",
			service:     "telnet",
			targetProto: "tcp",
			serviceName: "telnet",
			forged:      true,
			tcpHandler: func(c net.Conn) {
				_, _ = c.Write([]byte("\xff\xfd\x18\xff\xfb\x01"))
			},
		},
		{
			name:           "invalid service enum rejected at admission",
			service:        "rlogin",
			targetProto:    "tcp",
			serviceName:    "login",
			invalidService: true,
			tcpHandler:     func(c net.Conn) {},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			var port int
			var closeServer func()
			if tc.targetProto == "udp" {
				port, closeServer = startCleartextMockUDP(t, func(req []byte) []byte {
					dialCount.Add(1)
					if tc.udpHandler != nil {
						return tc.udpHandler(req)
					}
					return nil
				})
			} else {
				port, closeServer = startCleartextMockTCP(t, func(conn net.Conn) {
					dialCount.Add(1)
					if tc.tcpHandler != nil {
						tc.tcpHandler(conn)
					}
				})
			}
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startCleartextMockTCP(t, func(conn net.Conn) {
				decoyHits.Add(1)
				_, _ = conn.Write([]byte("\xff\xfd\x18\xff\xfb\x01"))
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:cleartext-svc": encodeTestScan(t, activeTestScan("cleartext-svc", 1))}}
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

			logger := &cleartextFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "cleartext-svc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.forged {
				extra += `,"banner":"forged"`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"cleartext-svc","name":"Cleartext services","type":"custom",
				"enabled_scripts":["scribe:cleartext-services"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"cleartext-services":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"service":%q%s}}
			}`, selectedPort, tc.service, extra)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forged {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged policy arg escaped admission: %v", err)
				}
				if dialCount.Load() != 0 {
					t.Fatalf("forged profile dialed target %d times", dialCount.Load())
				}
				return
			}
			if tc.invalidService {
				if err == nil || !strings.Contains(err.Error(), "invalid value") {
					t.Fatalf("invalid service enum escaped admission: %v", err)
				}
				if dialCount.Load() != 0 {
					t.Fatalf("invalid service profile dialed target %d times", dialCount.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			targetPort := sirius.Port{Number: port, Protocol: tc.targetProto, State: "open", ServiceName: tc.serviceName}
			if tc.spoofedPortFact {
				targetPort.ServiceProduct = "Linux telnetd"
				targetPort.ServiceVersion = "IAC"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				targetPort,
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "telnet"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if summary := logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if got := dialCount.Load(); got < tc.wantMinDials || got > tc.wantMaxDials {
				t.Fatalf("dial count = %d, want [%d..%d]", got, tc.wantMinDials, tc.wantMaxDials)
			}

			if tc.wantVID == "" {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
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
			if v.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, want %q", v.Severity, tc.wantSeverity)
			}
			if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != tc.targetProto || v.Metadata["verdict"] != "vulnerable" {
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
			if fm["condition_id"] != tc.wantConditionID {
				t.Errorf("condition_id = %#v, want %q", fm["condition_id"], tc.wantConditionID)
			}
			if fm["protocol"] != tc.service || fm["encrypted"] != false || fm["observation_complete"] != true {
				t.Errorf("typed evidence fields mismatch: %#v", fm)
			}
			if fm["identification_basis"] != tc.wantBasis {
				t.Errorf("identification_basis = %#v, want %q", fm["identification_basis"], tc.wantBasis)
			}
			if tc.wantWilling != nil && fm["willing"] != *tc.wantWilling {
				t.Errorf("willing = %#v, want %v", fm["willing"], *tc.wantWilling)
			}
		})
	}
}

func TestCleartextServicesFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("CLEARTEXT_SERVICES_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		service     string
		targetProto string
		serviceName string
	}{
		{service: "telnet", targetProto: "tcp", serviceName: "telnet"},
		{service: "rexec", targetProto: "tcp", serviceName: "exec"},
		{service: "xdmcp", targetProto: "udp", serviceName: "xdmcp"},
	} {
		t.Run("fail_closed_"+tc.service, func(t *testing.T) {
			var dialCount atomic.Int32
			var port int
			var closeServer func()
			if tc.targetProto == "udp" {
				port, closeServer = startCleartextMockUDP(t, func([]byte) []byte {
					dialCount.Add(1)
					return buildMockXDMCPReply(1, 3, "", "host", "Willing")
				})
			} else {
				port, closeServer = startCleartextMockTCP(t, func(c net.Conn) {
					dialCount.Add(1)
					_, _ = c.Write([]byte("\xff\xfd\x18\xff\xfb\x01"))
				})
			}
			defer closeServer()

			kv := &fakeKVStore{data: map[string]string{"scan:cleartext-fc": encodeTestScan(t, activeTestScan("cleartext-fc", 1))}}
			submitted := make(chan SourcedHostRequest, 4)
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

			logger := &cleartextFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "cleartext-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"cleartext-fc","name":"Cleartext fail-closed","type":"custom",
				"enabled_scripts":["scribe:cleartext-services"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"cleartext-services":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"service":%q}}
			}`, port, tc.service)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: tc.targetProto, State: "open", ServiceName: tc.serviceName},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			summary := logger.lastScribeResult()
			if summary == nil {
				t.Fatalf("expected scribe summary log")
			}
			unsupported, _ := summary["unsupported_modules"].([]string)
			if !slices.Contains(unsupported, "cleartext-services") {
				t.Fatalf("expected cleartext-services in unsupported_modules, got %#v", unsupported)
			}
			if records, _ := summary["records"].(int); records != 0 {
				t.Fatalf("fail-closed run produced %d records, want 0: %#v", records, summary)
			}
			failed, _ := summary["failed"].(int)
			completed, _ := summary["completed"].(int)
			failures, _ := summary["failures"].([]string)
			if failed == 1 {
				if len(failures) != 1 || !strings.Contains(failures[0], `capability "net.legacy_probe" denied`) {
					t.Fatalf("unexpected fail-closed failure: %#v", summary)
				}
			} else if failed != 0 || completed != 1 {
				t.Fatalf("unexpected fail-closed summary: %#v", summary)
			}
			if dialCount.Load() != 0 {
				t.Fatalf("fail-closed run made %d network dials, want 0", dialCount.Load())
			}
			if len(submitted) != 0 {
				t.Fatalf("fail-closed run submitted unexpected finding: %+v", <-submitted)
			}
		})
	}
}
