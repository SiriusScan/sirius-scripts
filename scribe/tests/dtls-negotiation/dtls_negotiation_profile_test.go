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

type dtlsNegFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *dtlsNegFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *dtlsNegFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

const (
	dtlsNegRecordAlert     byte   = 21
	dtlsNegRecordHandshake byte   = 22
	dtlsNegVersion10       uint16 = 0xfeff
	dtlsNegVersion12       uint16 = 0xfefd
)

func dtlsNegBuildRecord(contentType byte, version uint16, seq uint64, fragment []byte) []byte {
	rec := make([]byte, 13+len(fragment))
	rec[0] = contentType
	binary.BigEndian.PutUint16(rec[1:3], version)
	binary.BigEndian.PutUint16(rec[3:5], 0)
	rec[5] = byte(seq >> 40)
	rec[6] = byte(seq >> 32)
	rec[7] = byte(seq >> 24)
	rec[8] = byte(seq >> 16)
	rec[9] = byte(seq >> 8)
	rec[10] = byte(seq)
	binary.BigEndian.PutUint16(rec[11:13], uint16(len(fragment)))
	copy(rec[13:], fragment)
	return rec
}

func dtlsNegBuildHandshake(msgType byte, msgSeq uint16, body []byte) []byte {
	hs := make([]byte, 12+len(body))
	hs[0] = msgType
	n := len(body)
	hs[1], hs[2], hs[3] = byte(n>>16), byte(n>>8), byte(n)
	binary.BigEndian.PutUint16(hs[4:6], msgSeq)
	hs[9], hs[10], hs[11] = byte(n>>16), byte(n>>8), byte(n)
	copy(hs[12:], body)
	return hs
}

func dtlsNegBuildServerHello(version uint16, msgSeq uint16, recordSeq uint64) []byte {
	body := make([]byte, 38)
	binary.BigEndian.PutUint16(body[0:2], version)
	for i := 2; i < 34; i++ {
		body[i] = byte(i)
	}
	body[34] = 0
	binary.BigEndian.PutUint16(body[35:37], 0x002f)
	body[37] = 0
	hs := dtlsNegBuildHandshake(2, msgSeq, body)
	return dtlsNegBuildRecord(dtlsNegRecordHandshake, version, recordSeq, hs)
}

func dtlsNegBuildHelloVerifyRequest(version uint16, cookie []byte) []byte {
	body := make([]byte, 3+len(cookie))
	binary.BigEndian.PutUint16(body[0:2], version)
	body[2] = byte(len(cookie))
	copy(body[3:], cookie)
	hs := dtlsNegBuildHandshake(3, 0, body)
	return dtlsNegBuildRecord(dtlsNegRecordHandshake, version, 0, hs)
}

func dtlsNegExtractCookie(pkt []byte) ([]byte, bool) {
	if len(pkt) < 13+12+36 || pkt[0] != dtlsNegRecordHandshake || pkt[13] != 1 {
		return nil, false
	}
	body := pkt[25:]
	sessLen := int(body[34])
	cookieLenOff := 35 + sessLen
	if cookieLenOff >= len(body) {
		return nil, false
	}
	cookieLen := int(body[cookieLenOff])
	if cookieLenOff+1+cookieLen > len(body) {
		return nil, false
	}
	return append([]byte(nil), body[cookieLenOff+1:cookieLenOff+1+cookieLen]...), true
}

func startMockDTLSUDPServer(t *testing.T, handler func(req []byte) []byte) (int, *atomic.Int32, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			if handler != nil {
				if reply := handler(append([]byte(nil), buf[:n]...)); len(reply) > 0 {
					_, _ = pc.WriteTo(reply, peer)
				}
			}
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return port, &hits, func() {
		_ = pc.Close()
		<-done
	}
}

func startMockDTLSTCPControlServer(t *testing.T) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TCP: %v", err)
	}
	var hits atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, &hits, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestDTLSNegotiationSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DTLS_NEGOTIATION_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	cookieVal := []byte("sirius-dtls-cookie-1")
	boolPtr := func(v bool) *bool { return &v }

	cookieHandler := func(replyVersion uint16) func([]byte) []byte {
		return func(req []byte) []byte {
			cookie, ok := dtlsNegExtractCookie(req)
			if !ok {
				return nil
			}
			if len(cookie) == 0 {
				return dtlsNegBuildHelloVerifyRequest(dtlsNegVersion10, cookieVal)
			}
			if !bytes.Equal(cookie, cookieVal) {
				return nil
			}
			return dtlsNegBuildServerHello(replyVersion, 1, 1)
		}
	}

	directHandler := func(replyVersion uint16) func([]byte) []byte {
		return func(req []byte) []byte {
			if _, ok := dtlsNegExtractCookie(req); !ok {
				return nil
			}
			sh := dtlsNegBuildServerHello(replyVersion, 0, 0)
			shd := dtlsNegBuildRecord(dtlsNegRecordHandshake, replyVersion, 1, dtlsNegBuildHandshake(14, 1, nil))
			return append(sh, shd...)
		}
	}

	for _, tc := range []struct {
		name               string
		tcpControl         bool
		serviceName        string
		spoofedPortFact    bool
		wrongPort          bool
		forged             bool
		handler            func([]byte) []byte
		wantVIDs           []string
		wantCookieVerified *bool
		wantMinHits        int32
		wantMaxHits        int32
	}{
		{
			name:               "positive direct DTLS 1.0 ServerHello over UDP",
			handler:            directHandler(dtlsNegVersion10),
			wantVIDs:           []string{"SCRIBE-DTLS-NEGOTIATION-DTLS10"},
			wantCookieVerified: boolPtr(false),
			wantMinHits:        1,
			wantMaxHits:        1,
		},
		{
			name:               "positive DTLS 1.0 ServerHello after HelloVerifyRequest cookie exchange",
			handler:            cookieHandler(dtlsNegVersion10),
			wantVIDs:           []string{"SCRIBE-DTLS-NEGOTIATION-DTLS10"},
			wantCookieVerified: boolPtr(true),
			wantMinHits:        2,
			wantMaxHits:        2,
		},
		{
			name:               "positive DTLS 1.0 over UDP with ssl/dtls service hint",
			serviceName:        "ssl/dtls",
			handler:            directHandler(dtlsNegVersion10),
			wantVIDs:           []string{"SCRIBE-DTLS-NEGOTIATION-DTLS10"},
			wantCookieVerified: boolPtr(false),
			wantMinHits:        1,
			wantMaxHits:        1,
		},
		{
			name:        "negative DTLS 1.2 ServerHello is clean",
			handler:     directHandler(dtlsNegVersion12),
			wantMinHits: 1,
			wantMaxHits: 1,
		},
		{
			name:        "negative DTLS 1.2 ServerHello after HelloVerifyRequest is clean",
			handler:     cookieHandler(dtlsNegVersion12),
			wantMinHits: 2,
			wantMaxHits: 2,
		},
		{
			name: "negative fatal DTLS protocol_version Alert is clean",
			handler: func(_ []byte) []byte {
				return dtlsNegBuildRecord(dtlsNegRecordAlert, dtlsNegVersion12, 0, []byte{2, 70})
			},
			wantMinHits: 1,
			wantMaxHits: 1,
		},
		{
			name:            "negative spoofed PortFact ignored on DTLS 1.2 listener",
			spoofedPortFact: true,
			handler:         directHandler(dtlsNegVersion12),
			wantMinHits:     1,
			wantMaxHits:     1,
		},
		{
			name:        "negative TCP listener control rejected with zero hits",
			tcpControl:  true,
			serviceName: "https",
			wantMinHits: 0,
			wantMaxHits: 0,
		},
		{
			name: "inconclusive non-DTLS datagram fails closed",
			handler: func(_ []byte) []byte {
				return []byte("NOT-DTLS-RESPONSE")
			},
			wantMinHits: 1,
			wantMaxHits: 1,
		},
		{
			name: "inconclusive silent UDP timeout fails closed",
			handler: func(_ []byte) []byte {
				return nil
			},
			wantMinHits: 1,
			wantMaxHits: 1,
		},
		{
			name:        "wrong endpoint port skipped with zero hits",
			wrongPort:   true,
			handler:     directHandler(dtlsNegVersion10),
			wantMinHits: 0,
			wantMaxHits: 0,
		},
		{
			name:    "forged undeclared policy arg rejected at admission",
			forged:  true,
			handler: directHandler(dtlsNegVersion10),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var port int
			var hits *atomic.Int32
			var closeServer func()
			if tc.tcpControl {
				port, hits, closeServer = startMockDTLSTCPControlServer(t)
			} else {
				port, hits, closeServer = startMockDTLSUDPServer(t, tc.handler)
			}
			defer closeServer()

			decoyPort, decoyHits, closeDecoy := startMockDTLSUDPServer(t, directHandler(dtlsNegVersion10))
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:dtls-neg": encodeTestScan(t, activeTestScan("dtls-neg", 1))}}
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

			logger := &dtlsNegFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "dtls-neg", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.forged {
				extra = `,"protocol_version":"DTLS 1.0"`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"dtls-neg","name":"DTLS negotiation","type":"custom",
				"enabled_scripts":["scribe:dtls-negotiation"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"dtls-negotiation":{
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
				if hits.Load() != 0 {
					t.Fatalf("forged profile probed target %d times", hits.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			proto := "udp"
			if tc.tcpControl {
				proto = "tcp"
			}
			svc := tc.serviceName
			if svc == "" {
				svc = "dtls"
			}
			targetPort := sirius.Port{Number: port, Protocol: proto, State: "open", ServiceName: svc}
			if tc.spoofedPortFact {
				targetPort.ServiceProduct = "OpenSSL DTLS 1.0"
				targetPort.ServiceVersion = "DTLS 1.0"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				targetPort,
				{Number: decoyPort, Protocol: "udp", State: "open", ServiceName: "dtls"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if summary := logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy UDP server received %d unexpected packets", decoyHits.Load())
			}
			if got := hits.Load(); got < tc.wantMinHits || got > tc.wantMaxHits {
				t.Fatalf("listener hit count = %d, want [%d..%d]", got, tc.wantMinHits, tc.wantMaxHits)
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
				if v.Severity != "medium" {
					t.Errorf("%s severity = %q, want medium", v.VID, v.Severity)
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
				if fm["condition_id"] != "SCRIBE-DTLS-NEGOTIATION-DTLS10" || fm["evidence_class"] != "observed" {
					t.Errorf("%s unexpected finding_metadata: %#v", v.VID, fm)
				}
				if fm["dtls_version"] != "DTLS 1.0" || fm["protocol_version"] != "DTLS 1.0" || fm["observation_complete"] != true {
					t.Errorf("%s unexpected version metadata: %#v", v.VID, fm)
				}
				if tc.wantCookieVerified != nil && fm["cookie_verified"] != *tc.wantCookieVerified {
					t.Errorf("%s cookie_verified = %#v, want %v", v.VID, fm["cookie_verified"], *tc.wantCookieVerified)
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

func TestDTLSNegotiationFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DTLS_NEGOTIATION_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	port, hits, closeServer := startMockDTLSUDPServer(t, func(_ []byte) []byte {
		return dtlsNegBuildServerHello(dtlsNegVersion10, 0, 0)
	})
	defer closeServer()

	kv := &fakeKVStore{data: map[string]string{"scan:dtls-fc": encodeTestScan(t, activeTestScan("dtls-fc", 1))}}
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

	logger := &dtlsNegFixtureLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "dtls-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"dtls-fc","name":"DTLS fail-closed","type":"custom",
		"enabled_scripts":["scribe:dtls-negotiation"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"dtls-negotiation":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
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
		{Number: port, Protocol: "udp", State: "open", ServiceName: "dtls"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	summary := logger.lastScribeResult()
	if summary == nil {
		t.Fatalf("expected scribe tool execution summary")
	}
	unsupported, _ := summary["unsupported_modules"].([]string)
	if !slices.Contains(unsupported, "dtls-negotiation") {
		t.Fatalf("expected dtls-negotiation in unsupported_modules, got %#v", summary)
	}
	failed, _ := summary["failed"].(int)
	completed, _ := summary["completed"].(int)
	records, _ := summary["records"].(int)
	failures, _ := summary["failures"].([]string)
	if records != 0 {
		t.Fatalf("fail-closed run emitted %d records: %#v", records, summary)
	}
	if failed == 1 && completed == 0 {
		joined := strings.Join(failures, "\n")
		if !strings.Contains(joined, `capability "dtls.wire_probe" denied`) {
			t.Fatalf("expected capability denied failure, got %#v", summary)
		}
	} else if failed != 0 || completed != 1 {
		t.Fatalf("unexpected fail-closed summary: %#v", summary)
	}
	if len(submitted) != 0 {
		t.Fatalf("fail-closed run submitted unexpected findings: %+v", <-submitted)
	}
	if hits.Load() != 0 {
		t.Fatalf("fail-closed run sent %d unexpected UDP packets", hits.Load())
	}
}
