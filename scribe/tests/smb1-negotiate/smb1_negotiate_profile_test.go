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

type smb1FixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *smb1FixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *smb1FixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func startMockSMB1Server(t *testing.T, handler func(conn net.Conn)) (int, func()) {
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

func smb1MockFrame(payload []byte) []byte {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame
}

func smb1MockReadRequest(conn net.Conn) ([]byte, bool) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, false
	}
	if hdr[0] != 0x00 {
		return nil, false
	}
	length := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if length < 4 || length > 4096 {
		return nil, false
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, false
	}
	return payload, true
}

func smb1MockBuildReply(status uint32, wordCount byte, dialectIndex uint16) []byte {
	paramBytes := int(wordCount) * 2
	smb := make([]byte, 32+1+paramBytes+2)
	copy(smb[0:4], []byte{0xff, 'S', 'M', 'B'})
	smb[4] = 0x72
	binary.LittleEndian.PutUint32(smb[5:9], status)
	smb[9] = 0x98
	binary.LittleEndian.PutUint16(smb[10:12], 0xC801)
	smb[32] = wordCount
	if wordCount >= 1 {
		binary.LittleEndian.PutUint16(smb[33:35], dialectIndex)
	}
	return smb1MockFrame(smb)
}

func smb1MockSMB2Reply() []byte {
	smb2 := make([]byte, 68)
	copy(smb2[0:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(smb2[4:6], 64)
	return smb1MockFrame(smb2)
}

func TestSMB1NegotiateSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")

	repo := os.Getenv("SMB1_NEGOTIATE_REPO")
	if repo == "" {
		t.Fatal("SMB1_NEGOTIATE_REPO must be set")
	}
	catalog := scribe.NewCatalog(repo, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		name           string
		useTLS         bool
		wrongPort      bool
		forged         bool
		handler        func(t *testing.T, conn net.Conn)
		wantVIDs       []string
		wantMinDials   int32
		wantMaxDials   int32
		wantCompleted  int
		wantSkipped    int
	}{
		{
			name: "positive SMBv1 NT LM 0.12 accepted",
			handler: func(t *testing.T, conn net.Conn) {
				req, ok := smb1MockReadRequest(conn)
				if !ok {
					t.Errorf("failed to read SMB1 negotiate request")
					return
				}
				if len(req) < 35 || !bytes.Equal(req[:4], []byte{0xff, 'S', 'M', 'B'}) || req[4] != 0x72 || !bytes.HasSuffix(req, []byte("\x02NT LM 0.12\x00")) {
					t.Errorf("unexpected SMB1 negotiate request: %x", req)
					return
				}
				_, _ = conn.Write(smb1MockBuildReply(0, 17, 0))
			},
			wantVIDs:      []string{"SCRIBE-SMB1-NEGOTIATE-SMB1"},
			wantMinDials:  1,
			wantMaxDials:  1,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name: "clean SMB2-only response is not_vulnerable",
			handler: func(_ *testing.T, conn net.Conn) {
				if _, ok := smb1MockReadRequest(conn); !ok {
					return
				}
				_, _ = conn.Write(smb1MockSMB2Reply())
			},
			wantMinDials:  1,
			wantMaxDials:  1,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name: "clean SMBv1 rejected dialect 0xFFFF is not_vulnerable",
			handler: func(_ *testing.T, conn net.Conn) {
				if _, ok := smb1MockReadRequest(conn); !ok {
					return
				}
				_, _ = conn.Write(smb1MockBuildReply(0, 1, 0xFFFF))
			},
			wantMinDials:  1,
			wantMaxDials:  1,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name: "clean SMBv1 STATUS_NOT_SUPPORTED is not_vulnerable",
			handler: func(_ *testing.T, conn net.Conn) {
				if _, ok := smb1MockReadRequest(conn); !ok {
					return
				}
				_, _ = conn.Write(smb1MockBuildReply(0xC00000BB, 0, 0))
			},
			wantMinDials:  1,
			wantMaxDials:  1,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name: "incomplete non-SMB HTTP banner fails closed as unknown",
			handler: func(_ *testing.T, conn net.Conn) {
				buf := make([]byte, 128)
				_, _ = conn.Read(buf)
				_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
			},
			wantMinDials:  1,
			wantMaxDials:  1,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name: "incomplete immediate EOF fails closed as unknown",
			handler: func(_ *testing.T, _ net.Conn) {
			},
			wantMinDials:  1,
			wantMaxDials:  1,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name:   "TLS-flagged target skipped with zero dials",
			useTLS: true,
			handler: func(_ *testing.T, conn net.Conn) {
				_, _ = conn.Write(smb1MockBuildReply(0, 17, 0))
			},
			wantMinDials:  0,
			wantMaxDials:  0,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name:      "wrong endpoint port skipped with zero dials",
			wrongPort: true,
			handler: func(_ *testing.T, conn net.Conn) {
				_, _ = conn.Write(smb1MockBuildReply(0, 17, 0))
			},
			wantMinDials:  0,
			wantMaxDials:  0,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name:   "forged undeclared policy arg rejected at admission",
			forged: true,
			handler: func(_ *testing.T, conn net.Conn) {
				_, _ = conn.Write(smb1MockBuildReply(0, 17, 0))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			port, closeServer := startMockSMB1Server(t, func(conn net.Conn) {
				dialCount.Add(1)
				tc.handler(t, conn)
			})
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startMockSMB1Server(t, func(conn net.Conn) {
				decoyHits.Add(1)
				_, _ = conn.Write(smb1MockBuildReply(0, 17, 0))
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:smb1-neg": encodeTestScan(t, activeTestScan("smb1-neg", 1))}}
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

			logger := &smb1FixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "smb1-neg", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.forged {
				extra = `,"smb1_accepted":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"smb1-neg","name":"SMB1 negotiate","type":"custom",
				"enabled_scripts":["scribe:smb1-negotiate"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"smb1-negotiate":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d%s}}
			}`, selectedPort, extra)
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
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			serviceName := "microsoft-ds"
			if tc.useTLS {
				serviceName = "ssl/microsoft-ds"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			summary := logger.lastScribeResult()
			if summary == nil {
				t.Fatalf("expected scribe summary log entry")
			}
			if failed, _ := summary["failed"].(int); failed != 0 {
				t.Fatalf("scribe reported %d failures: %#v", failed, summary)
			}
			if completed, _ := summary["completed"].(int); completed != tc.wantCompleted {
				t.Fatalf("completed = %d, want %d (%#v)", completed, tc.wantCompleted, summary)
			}
			if skipped, _ := summary["skipped"].(int); skipped != tc.wantSkipped {
				t.Fatalf("skipped = %d, want %d (%#v)", skipped, tc.wantSkipped, summary)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if got := dialCount.Load(); got < tc.wantMinDials || got > tc.wantMaxDials {
				t.Fatalf("dial count = %d, want [%d..%d]", got, tc.wantMinDials, tc.wantMaxDials)
			}

			if len(tc.wantVIDs) == 0 {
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
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			if len(req.Host.Vulnerabilities) != len(tc.wantVIDs) {
				t.Fatalf("got %d vulnerabilities, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantVIDs), req.Host.Vulnerabilities)
			}

			gotVIDs := make([]string, 0, len(req.Host.Vulnerabilities))
			for _, v := range req.Host.Vulnerabilities {
				gotVIDs = append(gotVIDs, v.VID)
				if v.Severity != "high" {
					t.Errorf("%s severity = %q, want high", v.VID, v.Severity)
				}
				if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" || v.Metadata["verdict"] != "vulnerable" {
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
				if fm["condition_id"] != "SCRIBE-SMB-NEGOTIATE-SMB1" ||
					fm["dialect"] != "NT LM 0.12" ||
					fm["dialect_index"] != float64(0) ||
					fm["observation_complete"] != true {
					t.Errorf("%s unexpected finding_metadata: %#v", v.VID, fm)
				}
			}
			slices.Sort(gotVIDs)
			wantSorted := append([]string(nil), tc.wantVIDs...)
			slices.Sort(wantSorted)
			if !slices.Equal(gotVIDs, wantSorted) {
				t.Fatalf("got VIDs %v, want %v", gotVIDs, wantSorted)
			}
		})
	}
}

func TestSMB1NegotiateFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")

	repo := os.Getenv("SMB1_NEGOTIATE_REPO")
	if repo == "" {
		t.Fatal("SMB1_NEGOTIATE_REPO must be set")
	}
	catalog := scribe.NewCatalog(repo, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	var dialCount atomic.Int32
	port, closeServer := startMockSMB1Server(t, func(conn net.Conn) {
		dialCount.Add(1)
		_, _ = conn.Write(smb1MockBuildReply(0, 17, 0))
	})
	defer closeServer()

	var decoyHits atomic.Int32
	decoyPort, closeDecoy := startMockSMB1Server(t, func(conn net.Conn) {
		decoyHits.Add(1)
		_, _ = conn.Write(smb1MockBuildReply(0, 17, 0))
	})
	defer closeDecoy()

	kv := &fakeKVStore{data: map[string]string{"scan:smb1-fc": encodeTestScan(t, activeTestScan("smb1-fc", 1))}}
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

	logger := &smb1FixtureLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "smb1-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"smb1-fc","name":"SMB1 fail-closed","type":"custom",
		"enabled_scripts":["scribe:smb1-negotiate"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"smb1-negotiate":{"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
	}`, port)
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
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds"},
		{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	summary := logger.lastScribeResult()
	if summary == nil {
		t.Fatalf("expected scribe summary log entry")
	}
	failed, _ := summary["failed"].(int)
	completed, _ := summary["completed"].(int)
	failures, _ := summary["failures"].([]string)
	switch {
	case failed == 0 && completed == 1:
		// Module caught unavailable capability via pcall and returned unknown.
	case failed == 1 && completed == 0 && len(failures) == 1 && strings.Contains(failures[0], `capability "smb.negotiate_v1" denied`):
		// Runtime enforced non-suppressible CapabilityDeniedError with zero findings.
	default:
		t.Fatalf("unexpected fail-closed outcome: %#v", summary)
	}
	if skipped, _ := summary["skipped"].(int); skipped != 1 {
		t.Fatalf("skipped = %d, want 1 (%#v)", skipped, summary)
	}
	if records, _ := summary["records"].(int); records != 0 {
		t.Fatalf("records = %d, want 0 (%#v)", records, summary)
	}
	unsupported, _ := summary["unsupported_modules"].([]string)
	if !slices.Contains(unsupported, "smb1-negotiate") {
		t.Fatalf("expected smb1-negotiate in unsupported_modules, got %#v", summary["unsupported_modules"])
	}
	if dialCount.Load() != 0 {
		t.Fatalf("fail-closed run dialed target %d times, want 0", dialCount.Load())
	}
	if decoyHits.Load() != 0 {
		t.Fatalf("fail-closed run dialed decoy %d times, want 0", decoyHits.Load())
	}
	if len(submitted) != 0 {
		t.Fatalf("unexpected submission on fail-closed run: %+v", <-submitted)
	}
}
