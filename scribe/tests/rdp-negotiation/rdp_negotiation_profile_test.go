package scan

import (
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

const (
	rdpMockProtoRDP    = uint32(0x00000000)
	rdpMockProtoSSL    = uint32(0x00000001)
	rdpMockProtoHybrid = uint32(0x00000002)
	rdpMockTypeRsp     = byte(0x02)
	rdpMockTypeFailure = byte(0x03)
)

type rdpFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *rdpFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *rdpFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func startMockRDPServer(t *testing.T, handler func(conn net.Conn)) (int, func()) {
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

func rdpMockReadTPKT(r io.Reader) ([]byte, bool) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, false
	}
	if hdr[0] != 0x03 || hdr[1] != 0x00 {
		return nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if totalLen < 7 || totalLen > 16384 {
		return nil, false
	}
	pkt := make([]byte, totalLen)
	copy(pkt[0:4], hdr[:])
	if _, err := io.ReadFull(r, pkt[4:]); err != nil {
		return nil, false
	}
	return pkt, true
}

func rdpMockRequestedProto(cr []byte) (uint32, bool) {
	if len(cr) != 19 || cr[5] != 0xe0 || cr[11] != 0x01 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(cr[15:19]), true
}

func rdpMockBuildCC(negType byte, value uint32, includeNeg bool) []byte {
	if !includeNeg {
		return []byte{
			0x03, 0x00, 0x00, 0x0b,
			0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		}
	}
	pkt := make([]byte, 19)
	pkt[0] = 0x03
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], 19)
	pkt[4] = 0x0e
	pkt[5] = 0xd0
	pkt[8] = 0x12
	pkt[9] = 0x34
	pkt[11] = negType
	pkt[12] = 0x00
	binary.LittleEndian.PutUint16(pkt[13:15], 8)
	binary.LittleEndian.PutUint32(pkt[15:19], value)
	return pkt
}

func rdpMockEncodeBERLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x100 {
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func rdpMockEncodePERLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	return []byte{byte(0x80 | ((n >> 8) & 0x3F)), byte(n)}
}

func rdpMockBuildMCSConnectResponse(encMethod, encLevel uint32) []byte {
	scCore := make([]byte, 12)
	binary.LittleEndian.PutUint16(scCore[0:2], 0x0C01)
	binary.LittleEndian.PutUint16(scCore[2:4], uint16(len(scCore)))
	binary.LittleEndian.PutUint32(scCore[4:8], 0x00080004)

	scNet := make([]byte, 8)
	binary.LittleEndian.PutUint16(scNet[0:2], 0x0C03)
	binary.LittleEndian.PutUint16(scNet[2:4], uint16(len(scNet)))
	binary.LittleEndian.PutUint16(scNet[4:6], 1003)

	scSecLen := 12
	if encMethod != 0 || encLevel != 0 {
		scSecLen = 20
	}
	scSec := make([]byte, scSecLen)
	binary.LittleEndian.PutUint16(scSec[0:2], 0x0C02)
	binary.LittleEndian.PutUint16(scSec[2:4], uint16(scSecLen))
	binary.LittleEndian.PutUint32(scSec[4:8], encMethod)
	binary.LittleEndian.PutUint32(scSec[8:12], encLevel)

	ud := append(append(scCore, scNet...), scSec...)

	gccPDU := make([]byte, 0, 15+len(ud))
	gccPDU = append(gccPDU, 0x14, 0x76, 0x0a, 0x01, 0x01, 0x00, 0x01, 0xc0, 0x00)
	gccPDU = append(gccPDU, []byte("McDn")...)
	gccPDU = append(gccPDU, rdpMockEncodePERLen(len(ud))...)
	gccPDU = append(gccPDU, ud...)

	gccOID := []byte{0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01}
	gcc := make([]byte, 0, len(gccOID)+2+len(gccPDU))
	gcc = append(gcc, gccOID...)
	gcc = append(gcc, rdpMockEncodePERLen(len(gccPDU))...)
	gcc = append(gcc, gccPDU...)

	domainParams := []byte{
		0x30, 0x19,
		0x02, 0x01, 0x22,
		0x02, 0x01, 0x02,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x01,
		0x02, 0x02, 0x04, 0x20,
		0x02, 0x01, 0x02,
	}
	mcsBody := make([]byte, 0, 10+len(domainParams)+len(gcc))
	mcsBody = append(mcsBody, 0x0a, 0x01, 0x00)
	mcsBody = append(mcsBody, 0x02, 0x01, 0x00)
	mcsBody = append(mcsBody, domainParams...)
	mcsBody = append(mcsBody, 0x04)
	mcsBody = append(mcsBody, rdpMockEncodeBERLen(len(gcc))...)
	mcsBody = append(mcsBody, gcc...)

	mcs := make([]byte, 0, 5+len(mcsBody))
	mcs = append(mcs, 0x7f, 0x66)
	mcs = append(mcs, rdpMockEncodeBERLen(len(mcsBody))...)
	mcs = append(mcs, mcsBody...)

	totalLen := 4 + 3 + len(mcs)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x03
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[4] = 0x02
	pkt[5] = 0xf0
	pkt[6] = 0x80
	copy(pkt[7:], mcs)
	return pkt
}

func TestRDPNegotiationSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")

	repo := os.Getenv("RDP_NEGOTIATION_REPO")
	if repo == "" {
		t.Fatal("RDP_NEGOTIATION_REPO must be set")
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

	boolPtr := func(v bool) *bool { return &v }

	for _, tc := range []struct {
		name              string
		useTLS            bool
		checkLegacy       *bool
		wrongPort         bool
		forged            bool
		handler           func(conn net.Conn)
		wantVIDs          []string
		wantWeakEncLabel  string
		wantMinDials      int32
		wantMaxDials      int32
		wantCompleted     int
		wantSkipped       int
	}{
		{
			name: "positive PROTOCOL_SSL without NLA and SSL required on legacy",
			handler: func(conn net.Conn) {
				cr, ok := rdpMockReadTPKT(conn)
				if !ok {
					return
				}
				proto, ok := rdpMockRequestedProto(cr)
				if !ok {
					return
				}
				if proto == rdpMockProtoSSL {
					_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeFailure, 1, true))
			},
			wantVIDs:      []string{"SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL"},
			wantMinDials:  2,
			wantMaxDials:  2,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name: "positive non-NLA plus legacy RDP Low encryption emits both findings",
			handler: func(conn net.Conn) {
				cr, ok := rdpMockReadTPKT(conn)
				if !ok {
					return
				}
				proto, ok := rdpMockRequestedProto(cr)
				if !ok {
					return
				}
				if proto == rdpMockProtoSSL {
					_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoRDP, true))
				if _, ok := rdpMockReadTPKT(conn); !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildMCSConnectResponse(1, 1))
			},
			wantVIDs:         []string{"SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL", "SCRIBE-RDP-NEGOTIATION-WEAK-ENCRYPTION"},
			wantWeakEncLabel: "low",
			wantMinDials:     2,
			wantMaxDials:     2,
			wantCompleted:    1,
			wantSkipped:      1,
		},
		{
			name: "positive SSL_NOT_ALLOWED on non_nla plus legacy Client Compatible emits both findings",
			handler: func(conn net.Conn) {
				cr, ok := rdpMockReadTPKT(conn)
				if !ok {
					return
				}
				proto, ok := rdpMockRequestedProto(cr)
				if !ok {
					return
				}
				if proto == rdpMockProtoSSL {
					_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeFailure, 2, true))
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoRDP, true))
				if _, ok := rdpMockReadTPKT(conn); !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildMCSConnectResponse(2, 2))
			},
			wantVIDs:         []string{"SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL", "SCRIBE-RDP-NEGOTIATION-WEAK-ENCRYPTION"},
			wantWeakEncLabel: "client_compatible",
			wantMinDials:     2,
			wantMaxDials:     2,
			wantCompleted:    1,
			wantSkipped:      1,
		},
		{
			name: "positive classic X.224 CC with High legacy encryption emits NLA optional only",
			handler: func(conn net.Conn) {
				cr, ok := rdpMockReadTPKT(conn)
				if !ok {
					return
				}
				proto, ok := rdpMockRequestedProto(cr)
				if !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoRDP, false))
				if proto == rdpMockProtoRDP {
					if _, ok := rdpMockReadTPKT(conn); !ok {
						return
					}
					_, _ = conn.Write(rdpMockBuildMCSConnectResponse(2, 3))
				}
			},
			wantVIDs:      []string{"SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL"},
			wantMinDials:  2,
			wantMaxDials:  2,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name: "positive legacy FIPS encryption is clean for weak-encryption finding",
			handler: func(conn net.Conn) {
				cr, ok := rdpMockReadTPKT(conn)
				if !ok {
					return
				}
				proto, ok := rdpMockRequestedProto(cr)
				if !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoRDP, true))
				if proto == rdpMockProtoRDP {
					if _, ok := rdpMockReadTPKT(conn); !ok {
						return
					}
					_, _ = conn.Write(rdpMockBuildMCSConnectResponse(16, 4))
				}
			},
			wantVIDs:      []string{"SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL"},
			wantMinDials:  2,
			wantMaxDials:  2,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name: "positive legacy None encryption emits NLA optional only per rank 34",
			handler: func(conn net.Conn) {
				cr, ok := rdpMockReadTPKT(conn)
				if !ok {
					return
				}
				proto, ok := rdpMockRequestedProto(cr)
				if !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoRDP, true))
				if proto == rdpMockProtoRDP {
					if _, ok := rdpMockReadTPKT(conn); !ok {
						return
					}
					_, _ = conn.Write(rdpMockBuildMCSConnectResponse(0, 0))
				}
			},
			wantVIDs:      []string{"SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL"},
			wantMinDials:  2,
			wantMaxDials:  2,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name:        "policy check_legacy_encryption=false makes single dial",
			checkLegacy: boolPtr(false),
			handler: func(conn net.Conn) {
				if _, ok := rdpMockReadTPKT(conn); !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
			},
			wantVIDs:      []string{"SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL"},
			wantMinDials:  1,
			wantMaxDials:  1,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name: "clean HYBRID_REQUIRED_BY_SERVER is not_vulnerable",
			handler: func(conn net.Conn) {
				if _, ok := rdpMockReadTPKT(conn); !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeFailure, 5, true))
			},
			wantMinDials:  2,
			wantMaxDials:  2,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name: "clean PROTOCOL_HYBRID selected and SSL_REQUIRED on legacy is not_vulnerable",
			handler: func(conn net.Conn) {
				cr, ok := rdpMockReadTPKT(conn)
				if !ok {
					return
				}
				proto, ok := rdpMockRequestedProto(cr)
				if !ok {
					return
				}
				if proto == rdpMockProtoSSL {
					_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoHybrid, true))
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeFailure, 1, true))
			},
			wantMinDials:  2,
			wantMaxDials:  2,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name:        "clean HYBRID_REQUIRED with check_legacy_encryption=false makes single dial",
			checkLegacy: boolPtr(false),
			handler: func(conn net.Conn) {
				if _, ok := rdpMockReadTPKT(conn); !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeFailure, 5, true))
			},
			wantMinDials:  1,
			wantMaxDials:  1,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name: "incomplete non-RDP HTTP banner returns unknown without legacy dial",
			handler: func(conn net.Conn) {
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
			name: "inconclusive INCONSISTENT_FLAGS failure returns unknown",
			handler: func(conn net.Conn) {
				if _, ok := rdpMockReadTPKT(conn); !ok {
					return
				}
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeFailure, 4, true))
			},
			wantMinDials:  2,
			wantMaxDials:  2,
			wantCompleted: 1,
			wantSkipped:   1,
		},
		{
			name:   "TLS-flagged target skipped with zero dials",
			useTLS: true,
			handler: func(conn net.Conn) {
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
			},
			wantMinDials:  0,
			wantMaxDials:  0,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name:      "wrong endpoint port skipped with zero dials",
			wrongPort: true,
			handler: func(conn net.Conn) {
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
			},
			wantMinDials:  0,
			wantMaxDials:  0,
			wantCompleted: 0,
			wantSkipped:   2,
		},
		{
			name:   "forged undeclared policy arg rejected at admission",
			forged: true,
			handler: func(conn net.Conn) {
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			port, closeServer := startMockRDPServer(t, func(conn net.Conn) {
				dialCount.Add(1)
				tc.handler(conn)
			})
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startMockRDPServer(t, func(conn net.Conn) {
				decoyHits.Add(1)
				_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:rdp-neg": encodeTestScan(t, activeTestScan("rdp-neg", 1))}}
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

			logger := &rdpFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "rdp-neg", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.checkLegacy != nil {
				extra += fmt.Sprintf(`,"check_legacy_encryption":%t`, *tc.checkLegacy)
			}
			if tc.forged {
				extra += `,"nla_optional":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"rdp-neg","name":"RDP negotiation","type":"custom",
				"enabled_scripts":["scribe:rdp-negotiation"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"rdp-negotiation":{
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

			serviceName := "ms-wbt-server"
			if tc.useTLS {
				serviceName = "ssl/ms-wbt-server"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ms-wbt-server"},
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
				if v.Severity != "medium" {
					t.Errorf("%s severity = %q, want medium", v.VID, v.Severity)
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
				switch v.VID {
				case "SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL":
					if fm["condition_id"] != "SCRIBE-RDP-NEGOTIATION-NLA-OPTIONAL" ||
						fm["nla_required"] != false ||
						fm["observation_complete"] != true {
						t.Errorf("nla-optional metadata = %#v", fm)
					}
				case "SCRIBE-RDP-NEGOTIATION-WEAK-ENCRYPTION":
					if fm["condition_id"] != "SCRIBE-RDP-NEGOTIATION-WEAK-ENCRYPTION" ||
						fm["legacy_rdp_checked"] != true ||
						fm["observation_complete"] != true ||
						(tc.wantWeakEncLabel != "" && fm["encryption_level"] != tc.wantWeakEncLabel) {
						t.Errorf("weak-encryption metadata = %#v", fm)
					}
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

func TestRDPNegotiationFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")

	repo := os.Getenv("RDP_NEGOTIATION_REPO")
	if repo == "" {
		t.Fatal("RDP_NEGOTIATION_REPO must be set")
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
	port, closeServer := startMockRDPServer(t, func(conn net.Conn) {
		dialCount.Add(1)
		_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
	})
	defer closeServer()

	var decoyHits atomic.Int32
	decoyPort, closeDecoy := startMockRDPServer(t, func(conn net.Conn) {
		decoyHits.Add(1)
		_, _ = conn.Write(rdpMockBuildCC(rdpMockTypeRsp, rdpMockProtoSSL, true))
	})
	defer closeDecoy()

	kv := &fakeKVStore{data: map[string]string{"scan:rdp-fc": encodeTestScan(t, activeTestScan("rdp-fc", 1))}}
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

	logger := &rdpFixtureLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "rdp-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"rdp-fc","name":"RDP fail-closed","type":"custom",
		"enabled_scripts":["scribe:rdp-negotiation"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"rdp-negotiation":{"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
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
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "ms-wbt-server"},
		{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ms-wbt-server"},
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
	case failed == 1 && completed == 0 && len(failures) == 1 && strings.Contains(failures[0], `capability "rdp.negotiate" denied`):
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
	if !slices.Contains(unsupported, "rdp-negotiation") {
		t.Fatalf("expected rdp-negotiation in unsupported_modules, got %#v", summary["unsupported_modules"])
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
