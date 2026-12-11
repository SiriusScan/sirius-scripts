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
	"golang.org/x/net/dns/dnsmessage"
)

type ntpMDNSFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *ntpMDNSFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *ntpMDNSFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func startNTPMDNSMockUDP(t *testing.T, handler func(req []byte) []byte) (int, func()) {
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

func startNTPMDNSMockTCP(t *testing.T, handler func(net.Conn)) (int, func()) {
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

func buildMockNTPMode6Reply(b0, b1 byte, seq, status uint16, payload string) []byte {
	out := make([]byte, 12+len(payload))
	out[0] = b0
	out[1] = b1
	binary.BigEndian.PutUint16(out[2:4], seq)
	binary.BigEndian.PutUint16(out[4:6], status)
	binary.BigEndian.PutUint16(out[10:12], uint16(len(payload)))
	copy(out[12:], payload)
	return out
}

func buildMockMDNSReply(raw []byte) []byte {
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
			ID:            req.Header.ID,
			Response:      true,
			Authoritative: true,
			RCode:         dnsmessage.RCodeSuccess,
		},
		Questions: req.Questions,
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  req.Questions[0].Name,
					Type:  dnsmessage.TypePTR,
					Class: dnsmessage.ClassINET,
					TTL:   120,
				},
				Body: &dnsmessage.PTRResource{PTR: ptr1},
			},
			{
				Header: dnsmessage.ResourceHeader{
					Name:  req.Questions[0].Name,
					Type:  dnsmessage.TypePTR,
					Class: dnsmessage.ClassINET,
					TTL:   120,
				},
				Body: &dnsmessage.PTRResource{PTR: ptr2},
			},
		},
	}
	wire, err := resp.Pack()
	if err != nil {
		return nil
	}
	return wire
}

func TestNTPMDNSExposureSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("NTP_MDNS_EXPOSURE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	boolPtr := func(v bool) *bool { return &v }
	wantNTPReq := []byte{0x16, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}

	for _, tc := range []struct {
		name                string
		service             string
		targetProto         string
		serviceName         string
		vantageClass        string
		outsideLocalSegment *bool
		wrongPort           bool
		forged              bool
		spoofedPortFact     bool
		udpHandler          func([]byte) []byte
		wantVID             string
		wantConditionID     string
		wantSeverity        string
		wantVantage         string
		wantCompleted       *int
		wantMinDials        int32
		wantMaxDials        int32
		forbiddenLeak       []string
	}{
		{
			name:         "positive NTP mode 6 READVAR response strips control variable data",
			service:      "ntp_mode6",
			targetProto:  "udp",
			serviceName:  "ntp",
			vantageClass: "external",
			udpHandler: func(req []byte) []byte {
				if !bytes.Equal(req, wantNTPReq) {
					return nil
				}
				return buildMockNTPMode6Reply(0x16, 0x82, 1, 0x0615, `version="ntpd 4.2.8p15",system="Linux/secret-ntp-host.corp"`)
			},
			wantVID:         "SCRIBE-NTP-MDNS-EXPOSURE-NTP-MODE6",
			wantConditionID: "SCRIBE-NTP-CONTROL-MODE6",
			wantSeverity:    "medium",
			wantVantage:     "external",
			wantMinDials:    1,
			wantMaxDials:    1,
			forbiddenLeak:   []string{"ntpd", "4.2.8p15", "secret-ntp-host.corp", "Linux"},
		},
		{
			name:        "positive NTP mode 6 without optional vantage_class",
			service:     "ntp_mode6",
			targetProto: "udp",
			serviceName: "ntp",
			udpHandler: func(req []byte) []byte {
				if !bytes.Equal(req, wantNTPReq) {
					return nil
				}
				return buildMockNTPMode6Reply(0x16, 0x82, 1, 0x0615, `processor="secret-cpu"`)
			},
			wantVID:         "SCRIBE-NTP-MDNS-EXPOSURE-NTP-MODE6",
			wantConditionID: "SCRIBE-NTP-CONTROL-MODE6",
			wantSeverity:    "medium",
			wantVantage:     "unspecified",
			wantMinDials:    1,
			wantMaxDials:    1,
			forbiddenLeak:   []string{"secret-cpu"},
		},
		{
			name:         "negative NTP mode 6 error bit set (noquery) is not vulnerable",
			service:      "ntp_mode6",
			targetProto:  "udp",
			serviceName:  "ntp",
			vantageClass: "external",
			udpHandler: func([]byte) []byte {
				return buildMockNTPMode6Reply(0x16, 0xc2, 1, 0x0004, "")
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:            "negative spoofed PortFact ignored when NTP mode 6 returns error",
			service:         "ntp_mode6",
			targetProto:     "udp",
			serviceName:     "ntp",
			vantageClass:    "internal",
			spoofedPortFact: true,
			udpHandler: func([]byte) []byte {
				return buildMockNTPMode6Reply(0x16, 0xc2, 1, 0x0004, "")
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:        "negative NTP mode 6 wrong sequence ID is unrecognized",
			service:     "ntp_mode6",
			targetProto: "udp",
			serviceName: "ntp",
			udpHandler: func([]byte) []byte {
				return buildMockNTPMode6Reply(0x16, 0x82, 2, 0x0615, "")
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:        "inconclusive NTP mode 6 silent drop yields unknown",
			service:     "ntp_mode6",
			targetProto: "udp",
			serviceName: "ntp",
			udpHandler: func([]byte) []byte {
				return nil
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:        "NTP mode 6 on TCP target skipped with zero dials",
			service:     "ntp_mode6",
			targetProto: "tcp",
			serviceName: "ntp",
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:        "NTP mode 6 over TLS skipped with zero dials",
			service:     "ntp_mode6",
			targetProto: "udp",
			serviceName: "ssl/ntp",
			udpHandler: func([]byte) []byte {
				return buildMockNTPMode6Reply(0x16, 0x82, 1, 0x0615, "")
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:          "pre-dial gate mDNS routed without outside_local_segment makes zero dials",
			service:       "mdns_routed",
			targetProto:   "udp",
			serviceName:   "mdns",
			vantageClass:  "external",
			udpHandler:    buildMockMDNSReply,
			wantCompleted: func() *int { n := 1; return &n }(),
			wantMinDials:  0,
			wantMaxDials:  0,
		},
		{
			name:                "pre-dial gate mDNS routed with outside_local_segment=false makes zero dials",
			service:             "mdns_routed",
			targetProto:         "udp",
			serviceName:         "mdns",
			vantageClass:        "external",
			outsideLocalSegment: boolPtr(false),
			udpHandler:          buildMockMDNSReply,
			wantCompleted:       func() *int { n := 1; return &n }(),
			wantMinDials:        0,
			wantMaxDials:        0,
		},
		{
			name:                "pre-dial gate mDNS routed without vantage_class makes zero dials",
			service:             "mdns_routed",
			targetProto:         "udp",
			serviceName:         "mdns",
			outsideLocalSegment: boolPtr(true),
			udpHandler:          buildMockMDNSReply,
			wantCompleted:       func() *int { n := 1; return &n }(),
			wantMinDials:        0,
			wantMaxDials:        0,
		},
		{
			name:                "positive mDNS routed reply strips RR names and hostnames",
			service:             "mdns_routed",
			targetProto:         "udp",
			serviceName:         "mdns",
			vantageClass:        "external",
			outsideLocalSegment: boolPtr(true),
			udpHandler:          buildMockMDNSReply,
			wantVID:             "SCRIBE-NTP-MDNS-EXPOSURE-MDNS-ROUTED",
			wantConditionID:     "SCRIBE-SERVICE-EXPOSURE-MDNS-ROUTED",
			wantSeverity:        "low",
			wantVantage:         "external",
			wantMinDials:        1,
			wantMaxDials:        1,
			forbiddenLeak:       []string{"secret-printer", "_ipp", "_http"},
		},
		{
			name:                "negative mDNS routed non-DNS garbage reply",
			service:             "mdns_routed",
			targetProto:         "udp",
			serviceName:         "mdns",
			vantageClass:        "internal",
			outsideLocalSegment: boolPtr(true),
			udpHandler: func([]byte) []byte {
				return []byte("not-a-dns-packet")
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:                "mDNS routed on TCP target skipped with zero dials",
			service:             "mdns_routed",
			targetProto:         "tcp",
			serviceName:         "mdns",
			vantageClass:        "external",
			outsideLocalSegment: boolPtr(true),
			wantMinDials:        0,
			wantMaxDials:        0,
		},
		{
			name:        "wrong endpoint port skipped with zero dials",
			service:     "ntp_mode6",
			targetProto: "udp",
			serviceName: "ntp",
			wrongPort:   true,
			udpHandler: func([]byte) []byte {
				return buildMockNTPMode6Reply(0x16, 0x82, 1, 0x0615, "")
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:        "forged undeclared policy arg rejected at admission",
			service:     "ntp_mode6",
			targetProto: "udp",
			serviceName: "ntp",
			forged:      true,
			udpHandler: func([]byte) []byte {
				return buildMockNTPMode6Reply(0x16, 0x82, 1, 0x0615, "")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			var port int
			var closeServer func()
			if tc.targetProto == "tcp" {
				port, closeServer = startNTPMDNSMockTCP(t, func(c net.Conn) {
					dialCount.Add(1)
				})
			} else {
				port, closeServer = startNTPMDNSMockUDP(t, func(req []byte) []byte {
					dialCount.Add(1)
					if tc.udpHandler != nil {
						return tc.udpHandler(req)
					}
					return nil
				})
			}
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startNTPMDNSMockUDP(t, func(req []byte) []byte {
				decoyHits.Add(1)
				return buildMockNTPMode6Reply(0x16, 0x82, 1, 0x0615, "")
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:ntp-mdns": encodeTestScan(t, activeTestScan("ntp-mdns", 1))}}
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

			logger := &ntpMDNSFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "ntp-mdns", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.vantageClass != "" {
				extra += fmt.Sprintf(`,"vantage_class":%q`, tc.vantageClass)
			}
			if tc.outsideLocalSegment != nil {
				extra += fmt.Sprintf(`,"outside_local_segment":%t`, *tc.outsideLocalSegment)
			}
			if tc.forged {
				extra += `,"control_visible":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ntp-mdns","name":"NTP and mDNS exposure","type":"custom",
				"enabled_scripts":["scribe:ntp-mdns-exposure"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ntp-mdns-exposure":{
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
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			targetPort := sirius.Port{Number: port, Protocol: tc.targetProto, State: "open", ServiceName: tc.serviceName}
			if tc.spoofedPortFact {
				targetPort.ServiceProduct = "ntpd 4.2.8 mode6 exposed"
				targetPort.ServiceVersion = "4.2.8"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				targetPort,
				{Number: decoyPort, Protocol: "udp", State: "open", ServiceName: "ntp"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if summary := logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
				if tc.wantCompleted != nil {
					if completed, _ := summary["completed"].(int); completed != *tc.wantCompleted {
						t.Fatalf("completed = %v, want %d: %#v", summary["completed"], *tc.wantCompleted, summary)
					}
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
			if fm["condition_id"] != tc.wantConditionID {
				t.Errorf("condition_id = %#v, want %q", fm["condition_id"], tc.wantConditionID)
			}
			if fm["observation_complete"] != true || fm["vantage_class"] != tc.wantVantage {
				t.Errorf("typed evidence fields mismatch: %#v", fm)
			}
			switch tc.service {
			case "ntp_mode6":
				if fm["response_mode"] != float64(6) || fm["control_visible"] != true || fm["is_error"] != false {
					t.Errorf("ntp_mode6 metadata mismatch: %#v", fm)
				}
			case "mdns_routed":
				if fm["protocol"] != "mdns" || fm["reply_class"] != "NOERROR" || fm["outside_local_segment"] != true || fm["answer_count"] != float64(2) {
					t.Errorf("mdns_routed metadata mismatch: %#v", fm)
				}
			}
		})
	}
}

func TestNTPMDNSExposureFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("NTP_MDNS_EXPOSURE_REPO"), nil)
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
		service        string
		extraArgs      string
		expectPreDial  bool
		handler        func([]byte) []byte
	}{
		{
			name:      "fail_closed_ntp_mode6",
			service:   "ntp_mode6",
			extraArgs: `,"vantage_class":"external"`,
			handler: func([]byte) []byte {
				return buildMockNTPMode6Reply(0x16, 0x82, 1, 0x0615, `version="ntpd"`)
			},
		},
		{
			name:      "fail_closed_mdns_routed_confirmed",
			service:   "mdns_routed",
			extraArgs: `,"vantage_class":"external","outside_local_segment":true`,
			handler:   buildMockMDNSReply,
		},
		{
			name:          "fail_closed_mdns_routed_unconfirmed_pre_dial_gate",
			service:       "mdns_routed",
			extraArgs:     `,"vantage_class":"external","outside_local_segment":false`,
			expectPreDial: true,
			handler:       buildMockMDNSReply,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			port, closeServer := startNTPMDNSMockUDP(t, func(req []byte) []byte {
				dialCount.Add(1)
				return tc.handler(req)
			})
			defer closeServer()

			kv := &fakeKVStore{data: map[string]string{"scan:ntp-mdns-fc": encodeTestScan(t, activeTestScan("ntp-mdns-fc", 1))}}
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

			logger := &ntpMDNSFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "ntp-mdns-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ntp-mdns-fc","name":"NTP mDNS fail-closed","type":"custom",
				"enabled_scripts":["scribe:ntp-mdns-exposure"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ntp-mdns-exposure":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"service":%q%s}}
			}`, port, tc.service, tc.extraArgs)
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
				{Number: port, Protocol: "udp", State: "open", ServiceName: "ntp"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			summary := logger.lastScribeResult()
			if summary == nil {
				t.Fatalf("expected scribe summary log")
			}
			unsupported, _ := summary["unsupported_modules"].([]string)
			if !slices.Contains(unsupported, "ntp-mdns-exposure") {
				t.Fatalf("expected ntp-mdns-exposure in unsupported_modules, got %#v", unsupported)
			}
			if records, _ := summary["records"].(int); records != 0 {
				t.Fatalf("fail-closed run produced %d records, want 0: %#v", records, summary)
			}
			failed, _ := summary["failed"].(int)
			completed, _ := summary["completed"].(int)
			failures, _ := summary["failures"].([]string)
			if tc.expectPreDial {
				if failed != 0 || completed != 1 {
					t.Fatalf("pre-dial gate should complete cleanly without invoking net.legacy_probe: %#v", summary)
				}
			} else if failed == 1 {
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
