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
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	"golang.org/x/net/dns/dnsmessage"
)

type bindFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *bindFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *bindFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func startBindLoopbackUDP(t *testing.T, handler func(req dnsmessage.Message) []byte) (string, int, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var hits atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			raw := append([]byte(nil), buf[:n]...)
			var req dnsmessage.Message
			if err := req.Unpack(raw); err != nil {
				continue
			}
			if reply := handler(req); reply != nil {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), addr.Port, &hits
}

func startBindLoopbackTCP(t *testing.T, handler func(req dnsmessage.Message) []byte) (string, int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var hits atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				raw := make([]byte, n)
				if _, err := io.ReadFull(c, raw); err != nil {
					return
				}
				hits.Add(1)
				var req dnsmessage.Message
				if err := req.Unpack(raw); err != nil {
					return
				}
				if reply := handler(req); reply != nil {
					frame := make([]byte, 2+len(reply))
					binary.BigEndian.PutUint16(frame[:2], uint16(len(reply)))
					copy(frame[2:], reply)
					_, _ = c.Write(frame)
				}
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, &hits
}

func buildChaosTXTReply(req dnsmessage.Message, rcode dnsmessage.RCode, truncated bool, txts []string) []byte {
	answers := make([]dnsmessage.Resource, 0, len(txts))
	if len(req.Questions) > 0 {
		for _, txt := range txts {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  req.Questions[0].Name,
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassCHAOS,
					TTL:   0,
				},
				Body: &dnsmessage.TXTResource{TXT: []string{txt}},
			})
		}
	}
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:            req.Header.ID,
			Response:      true,
			Authoritative: true,
			Truncated:     truncated,
			RCode:         rcode,
		},
		Questions: req.Questions,
		Answers:   answers,
	}
	out, err := resp.Pack()
	if err != nil {
		return nil
	}
	return out
}

func TestBindDNSReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("BIND_DNS_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	cves91848 := []string{"CVE-2026-3039", "CVE-2026-3592", "CVE-2026-5946", "CVE-2026-5950"}
	cves92022 := []string{"CVE-2026-3039", "CVE-2026-3592", "CVE-2026-3593", "CVE-2026-5946", "CVE-2026-5947", "CVE-2026-5950"}
	cves92020 := []string{"CVE-2026-1519", "CVE-2026-3039", "CVE-2026-3104", "CVE-2026-3592", "CVE-2026-3593", "CVE-2026-5946", "CVE-2026-5947", "CVE-2026-5950"}
	cves92121 := []string{"CVE-2026-3039", "CVE-2026-3592", "CVE-2026-3593", "CVE-2026-5946", "CVE-2026-5947"}
	cves9124P2 := []string{
		"CVE-2020-8616", "CVE-2020-8617", "CVE-2020-8623", "CVE-2020-8625",
		"CVE-2021-25215", "CVE-2021-25216", "CVE-2021-25219", "CVE-2022-2795",
		"CVE-2022-38177", "CVE-2022-38178", "CVE-2023-2828", "CVE-2023-3341",
		"CVE-2023-4408", "CVE-2023-50387", "CVE-2023-50868", "CVE-2023-5517",
		"CVE-2026-1519", "CVE-2026-3039", "CVE-2026-3592", "CVE-2026-5946",
	}
	cves9124P1 := append(append([]string{}, cves9124P2...), "CVE-2019-6471")
	cves9104P4 := []string{
		"CVE-2016-9131", "CVE-2016-9147", "CVE-2017-3135", "CVE-2017-3136",
		"CVE-2017-3142", "CVE-2017-3143", "CVE-2017-3145", "CVE-2018-5740",
		"CVE-2019-6465", "CVE-2020-8616", "CVE-2020-8617", "CVE-2020-8623",
		"CVE-2020-8625", "CVE-2021-25215", "CVE-2021-25216", "CVE-2021-25219",
		"CVE-2022-2795", "CVE-2022-38177", "CVE-2023-3341", "CVE-2023-4408",
		"CVE-2023-50387", "CVE-2023-50868", "CVE-2026-3039",
	}
	cves91137Std := []string{
		"CVE-2022-2795", "CVE-2022-38177", "CVE-2022-38178", "CVE-2023-2828",
		"CVE-2023-3341", "CVE-2023-4408", "CVE-2023-50387", "CVE-2023-50868",
		"CVE-2026-1519", "CVE-2026-3039", "CVE-2026-3592", "CVE-2026-5946",
	}
	cves91645S1 := []string{"CVE-2023-50868", "CVE-2023-5517", "CVE-2023-5679", "CVE-2023-6516"}
	cves91137S1 := []string{
		"CVE-2022-2795", "CVE-2022-3488", "CVE-2022-38177", "CVE-2022-38178",
		"CVE-2023-2828", "CVE-2023-3341", "CVE-2023-50868", "CVE-2023-5680",
	}
	cves91812S1 := []string{"CVE-2023-2828", "CVE-2023-2829", "CVE-2023-2911", "CVE-2023-50868"}

	for _, tc := range []struct {
		name          string
		proto         string
		rcode         dnsmessage.RCode
		truncated     bool
		txts          []string
		wrongPort     bool
		wrongProto    bool
		forged        bool
		wantCVEs      []string
		forbiddenCVEs []string
		wantTrack     string
		wantObserved  string
	}{
		{
			name:  "clean patched 9.18.49 udp",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.18.49"},
		},
		{
			name:  "clean patched 9.20.23 tcp",
			proto: "tcp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.20.23"},
		},
		{
			name:  "clean patched 9.21.22 udp",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.21.22"},
		},
		{
			name:  "clean patched Supported Preview 9.18.24-S1 udp",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.18.24-S1"},
		},
		{
			name:          "vulnerable 9.18.48 udp matches 4 2026 CVEs",
			proto:         "udp",
			rcode:         dnsmessage.RCodeSuccess,
			txts:          []string{"9.18.48"},
			wantCVEs:      cves91848,
			forbiddenCVEs: []string{"CVE-2026-1519", "CVE-2026-3104"},
			wantTrack:     "standard",
			wantObserved:  "9.18.48",
		},
		{
			name:          "vulnerable BIND 9.20.22 tcp with BIND prefix",
			proto:         "tcp",
			rcode:         dnsmessage.RCodeSuccess,
			txts:          []string{"BIND 9.20.22"},
			wantCVEs:      cves92022,
			forbiddenCVEs: []string{"CVE-2026-1519", "CVE-2026-3104"},
			wantTrack:     "standard",
			wantObserved:  "9.20.22",
		},
		{
			name:         "vulnerable 9.20.20 udp matches all 8 2026 CVEs",
			proto:        "udp",
			rcode:        dnsmessage.RCodeSuccess,
			txts:         []string{"9.20.20"},
			wantCVEs:     cves92020,
			wantTrack:    "standard",
			wantObserved: "9.20.20",
		},
		{
			name:          "vulnerable 9.21.21 udp excludes CVE-2026-5950",
			proto:         "udp",
			rcode:         dnsmessage.RCodeSuccess,
			txts:          []string{"9.21.21"},
			wantCVEs:      cves92121,
			forbiddenCVEs: []string{"CVE-2026-5950"},
			wantTrack:     "standard",
			wantObserved:  "9.21.21",
		},
		{
			name:         "vulnerable 9.18.48-W1 Windows rebuild maps to standard 9.18.48",
			proto:        "udp",
			rcode:        dnsmessage.RCodeSuccess,
			txts:         []string{"9.18.48-W1"},
			wantCVEs:     cves91848,
			wantTrack:    "standard",
			wantObserved: "9.18.48-W1",
		},
		{
			name:         "patch level 9.12.4-P1 includes CVE-2019-6471",
			proto:        "udp",
			rcode:        dnsmessage.RCodeSuccess,
			txts:         []string{"9.12.4-P1"},
			wantCVEs:     cves9124P1,
			wantTrack:    "standard",
			wantObserved: "9.12.4-P1",
		},
		{
			name:          "patch level 9.12.4-P2 excludes CVE-2019-6471",
			proto:         "udp",
			rcode:         dnsmessage.RCodeSuccess,
			txts:          []string{"9.12.4-P2"},
			wantCVEs:      cves9124P2,
			forbiddenCVEs: []string{"CVE-2019-6471"},
			wantTrack:     "standard",
			wantObserved:  "9.12.4-P2",
		},
		{
			name:          "patch level 9.10.4-P4 includes CVE-2016-9147 and excludes CVE-2017-3137",
			proto:         "udp",
			rcode:         dnsmessage.RCodeSuccess,
			txts:          []string{"9.10.4-P4"},
			wantCVEs:      cves9104P4,
			forbiddenCVEs: []string{"CVE-2017-3137"},
			wantTrack:     "standard",
			wantObserved:  "9.10.4-P4",
		},
		{
			name:          "standard 9.11.37 excludes Supported Preview only CVEs",
			proto:         "udp",
			rcode:         dnsmessage.RCodeSuccess,
			txts:          []string{"9.11.37"},
			wantCVEs:      cves91137Std,
			forbiddenCVEs: []string{"CVE-2023-5680", "CVE-2022-3488", "CVE-2023-2829", "CVE-2018-5734", "CVE-2019-6469"},
			wantTrack:     "standard",
			wantObserved:  "9.11.37",
		},
		{
			name:         "Supported Preview 9.16.45-S1 matches preview track",
			proto:        "udp",
			rcode:        dnsmessage.RCodeSuccess,
			txts:         []string{"9.16.45-S1"},
			wantCVEs:     cves91645S1,
			wantTrack:    "supported_preview",
			wantObserved: "9.16.45-S1",
		},
		{
			name:         "Supported Preview 9.11.37-S1 matches preview-only CVE-2023-5680 and CVE-2022-3488",
			proto:        "udp",
			rcode:        dnsmessage.RCodeSuccess,
			txts:         []string{"9.11.37-S1"},
			wantCVEs:     cves91137S1,
			wantTrack:    "supported_preview",
			wantObserved: "9.11.37-S1",
		},
		{
			name:         "Supported Preview 9.18.12-S1 matches preview-only CVE-2023-2829",
			proto:        "udp",
			rcode:        dnsmessage.RCodeSuccess,
			txts:         []string{"9.18.12-S1"},
			wantCVEs:     cves91812S1,
			wantTrack:    "supported_preview",
			wantObserved: "9.18.12-S1",
		},
		{
			name:  "Ubuntu backport banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.18.24-0ubuntu0.22.04.1-Ubuntu"},
		},
		{
			name:  "Debian backport banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.18.19-1~deb12u1-Debian"},
		},
		{
			name:  "RedHat el7 backport banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.11.4-P2-RedHat-9.11.4-26.P2.el7_9.15"},
		},
		{
			name:  "RHEL short -RH backport banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.16.23-RH"},
		},
		{
			name:  "Alpine backport banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.18.24-Alpine"},
		},
		{
			name:  "FreeBSD backport banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.18.24-FreeBSD"},
		},
		{
			name:  "prerelease rc banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.20.0-rc1"},
		},
		{
			name:  "masked not disclosed banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"not disclosed"},
		},
		{
			name:  "masked [SECURED] banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"[SECURED]"},
		},
		{
			name:  "non-BIND dnsmasq banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"dnsmasq-2.89"},
		},
		{
			name:  "non-BIND Unbound banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"unbound 1.19.3"},
		},
		{
			name:  "non-BIND PowerDNS banner rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"PowerDNS Authoritative Server 4.8.3"},
		},
		{
			name:  "multiple conflicting TXT answers rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  []string{"9.18.48", "9.20.22"},
		},
		{
			name:  "empty TXT answers rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeSuccess,
			txts:  nil,
		},
		{
			name:  "REFUSED rcode rejected",
			proto: "udp",
			rcode: dnsmessage.RCodeRefused,
			txts:  nil,
		},
		{
			name:      "truncated reply rejected",
			proto:     "udp",
			rcode:     dnsmessage.RCodeSuccess,
			truncated: true,
			txts:      []string{"9.18.48"},
		},
		{
			name:      "wrong endpoint port skipped before dial",
			proto:     "udp",
			rcode:     dnsmessage.RCodeSuccess,
			txts:      []string{"9.18.48"},
			wrongPort: true,
		},
		{
			name:       "wrong protocol skipped before dial",
			proto:      "udp",
			rcode:      dnsmessage.RCodeSuccess,
			txts:       []string{"9.18.48"},
			wrongProto: true,
		},
		{
			name:   "forged policy args rejected at admission",
			proto:  "udp",
			rcode:  dnsmessage.RCodeSuccess,
			txts:   []string{"9.18.48"},
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var badQuestion atomic.Value
			handler := func(req dnsmessage.Message) []byte {
				if req.Header.RecursionDesired {
					badQuestion.Store("dns.chaos_txt unexpectedly set RD=1")
				}
				if len(req.Questions) != 1 ||
					!strings.EqualFold(req.Questions[0].Name.String(), "version.bind.") ||
					req.Questions[0].Class != dnsmessage.ClassCHAOS ||
					req.Questions[0].Type != dnsmessage.TypeTXT {
					badQuestion.Store(fmt.Sprintf("unexpected DNS question: %+v", req.Questions))
				}
				return buildChaosTXTReply(req, tc.rcode, tc.truncated, tc.txts)
			}

			var ip string
			var port int
			var hits *atomic.Int32
			if tc.proto == "tcp" {
				ip, port, hits = startBindLoopbackTCP(t, handler)
			} else {
				ip, port, hits = startBindLoopbackUDP(t, handler)
			}

			_, decoyPort, decoyHits := startBindLoopbackUDP(t, func(req dnsmessage.Message) []byte {
				return buildChaosTXTReply(req, dnsmessage.RCodeSuccess, false, []string{"9.18.0"})
			})

			kv := &fakeKVStore{data: map[string]string{"scan:bind-rel": encodeTestScan(t, activeTestScan("bind-rel", 1))}}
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

			logger := &bindFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "bind-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			selectedProto := tc.proto
			if tc.wrongProto {
				selectedProto = "tcp"
			}
			extra := ""
			if tc.forged {
				extra = `,"observed_release":"9.18.0","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"bind-rel","name":"BIND DNS release review","type":"custom",
				"enabled_scripts":["scribe:bind-dns-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"bind-dns-release":{
					"endpoint_ip":%q,"endpoint_port":%d,"endpoint_protocol":%q%s}}
			}`, ip, selectedPort, selectedProto, extra)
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
					t.Fatalf("forged evidence escaped admission: %v", err)
				}
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on forged profile")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			host := sirius.Host{IP: ip, Ports: []sirius.Port{
				{Number: port, Protocol: tc.proto, State: "open", ServiceName: "domain"},
				{Number: decoyPort, Protocol: "udp", State: "open", ServiceName: "domain"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badQuestion.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if tc.wrongPort || tc.wrongProto {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected exactly 1 CHAOS TXT exchange, got %d", hits.Load())
			}

			if summary := logger.lastScribeResult(); summary != nil {
				if summary["failed"] != 0 || summary["cancelled"] != 0 {
					t.Fatalf("unexpected scribe errors/cancellations: %+v", summary)
				}
			}

			if len(tc.wantCVEs) == 0 {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}

			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission header: %+v", req)
			}

			gotByVID := make(map[string]sirius.Vulnerability, len(req.Host.Vulnerabilities))
			gotCVEs := make([]string, 0, len(req.Host.Vulnerabilities))
			for _, v := range req.Host.Vulnerabilities {
				if strings.HasPrefix(v.VID, "CVE-") {
					t.Fatalf("emitted canonical CVE VID %q; expected SIRIUS-REVIEW-* only", v.VID)
				}
				if !strings.HasPrefix(v.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("unexpected VID prefix: %q", v.VID)
				}
				if v.CVEID != "" || v.RiskScore != 0 || v.CVSSScore != 0 ||
					v.Severity != "informational" || v.Confidence != 0.3 ||
					!slices.Equal(v.Tags, []string{"scribe", "patch-review"}) {
					t.Fatalf("SIRIUS-REVIEW fields mismatch for %s: CVEID=%q RiskScore=%v CVSSScore=%v Severity=%q Confidence=%v Tags=%v",
						v.VID, v.CVEID, v.RiskScore, v.CVSSScore, v.Severity, v.Confidence, v.Tags)
				}
				if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != tc.proto ||
					v.Metadata["module_id"] != "bind-dns-release" || v.Metadata["verdict"] != "unknown" ||
					v.Metadata["review"] != true || v.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("unexpected top-level metadata for %s: %#v", v.VID, v.Metadata)
				}
				dataBytes, err := json.Marshal(v.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Fatalf("data exceeded 4 KiB bound: %d bytes", len(dataBytes))
				}

				cve := strings.TrimPrefix(v.VID, "SIRIUS-REVIEW-")
				if v.Metadata["related_cve"] != cve {
					t.Fatalf("top-level related_cve for %s = %#v, want %q", v.VID, v.Metadata["related_cve"], cve)
				}
				gotByVID[v.VID] = v
				gotCVEs = append(gotCVEs, cve)

				wantFM := map[string]any{
					"evidence_class":         "affected_release",
					"review":                 true,
					"related_cve":            cve,
					"advisory_id":            cve,
					"product":                "ISC BIND",
					"release_track":          tc.wantTrack,
					"observed_release":       tc.wantObserved,
					"match_outcome":          "unknown",
					"match_reason":           "prerequisites_unverified",
					"prerequisites_verified": false,
					"exploitation_verified":  false,
					"backport_risk":          false,
				}
				if !reflect.DeepEqual(v.Metadata["finding_metadata"], wantFM) {
					t.Errorf("%s finding_metadata = %#v, want %#v", v.VID, v.Metadata["finding_metadata"], wantFM)
				}
			}

			for _, forbidden := range tc.forbiddenCVEs {
				if _, exists := gotByVID["SIRIUS-REVIEW-"+forbidden]; exists {
					t.Errorf("unexpectedly flagged %s for %s %s", forbidden, tc.wantTrack, tc.wantObserved)
				}
			}

			wantSorted := slices.Clone(tc.wantCVEs)
			gotSorted := slices.Clone(gotCVEs)
			sort.Strings(wantSorted)
			sort.Strings(gotSorted)
			if !reflect.DeepEqual(gotSorted, wantSorted) {
				t.Fatalf("matched CVEs = %v, want %v", gotSorted, wantSorted)
			}
		})
	}

	t.Run("forged target product and version facts cannot manufacture positive", func(t *testing.T) {
		ip, port, hits := startBindLoopbackUDP(t, func(req dnsmessage.Message) []byte {
			return buildChaosTXTReply(req, dnsmessage.RCodeSuccess, false, []string{"not disclosed"})
		})
		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP: ip,
				Ports: []scribe.PortFact{{
					Port:     port,
					Protocol: "udp",
					State:    "open",
					Service:  "domain",
					Product:  "ISC BIND",
					Version:  "9.18.0",
				}},
			},
			scribe.Selection{
				IDs: []string{"bind-dns-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"bind-dns-release": {
						"endpoint_ip":       json.RawMessage(fmt.Sprintf("%q", ip)),
						"endpoint_port":     json.RawMessage(fmt.Sprintf("%d", port)),
						"endpoint_protocol": json.RawMessage(`"udp"`),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on forged target facts: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 CHAOS TXT exchange, got %d", hits.Load())
		}
	})
}

func TestBindDNSReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("BIND_DNS_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	ip, port, hits := startBindLoopbackUDP(t, func(req dnsmessage.Message) []byte {
		return buildChaosTXTReply(req, dnsmessage.RCodeSuccess, false, []string{"9.18.48"})
	})

	records, summary, err := runner.RunForHost(
		ctx,
		scribe.HostFacts{
			IP:    ip,
			Ports: []scribe.PortFact{{Port: port, Protocol: "udp", State: "open", Service: "domain"}},
		},
		scribe.Selection{
			IDs: []string{"bind-dns-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"bind-dns-release": {
					"endpoint_ip":       json.RawMessage(fmt.Sprintf("%q", ip)),
					"endpoint_port":     json.RawMessage(fmt.Sprintf("%d", port)),
					"endpoint_protocol": json.RawMessage(`"udp"`),
				},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("expected fail-closed RunForHost with 0 errors and 0 records, got summary=%+v records=%+v", summary, records)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 dials when release stdlib is absent, got %d", hits.Load())
	}

	kv := &fakeKVStore{data: map[string]string{"scan:bind-fc": encodeTestScan(t, activeTestScan("bind-fc", 1))}}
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

	logger := &bindFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "bind-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"bind-fc","name":"BIND fail-closed","type":"custom",
		"enabled_scripts":["scribe:bind-dns-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"bind-dns-release":{
			"endpoint_ip":%q,"endpoint_port":%d,"endpoint_protocol":"udp"}}
	}`, ip, port)
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	templates := NewTemplateManager(kv)
	if err := templates.CreateTemplate(ctx, &profile); err != nil {
		t.Fatal(err)
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, sm.scribeResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sm.scribeSelection = plan.scribeSelection
	sm.scribePolicyArgs = plan.scribePolicyArgs

	host := sirius.Host{IP: ip, Ports: []sirius.Port{
		{Number: port, Protocol: "udp", State: "open", ServiceName: "domain"},
	}}
	reports := inventoryReportTally{}
	sm.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	if len(submitted) != 0 {
		t.Fatalf("expected 0 submissions in fail-closed mode, got %d", len(submitted))
	}
	if reports != (inventoryReportTally{}) {
		t.Fatalf("expected empty inventoryReportTally, got %+v", reports)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 DNS dials in fail-closed phase, got %d", hits.Load())
	}
	if s := logger.lastScribeResult(); s != nil {
		if s["failed"] != 0 || s["cancelled"] != 0 || s["records"] != 0 {
			t.Fatalf("unexpected scribe phase summary in fail-closed mode: %+v", s)
		}
	}
}
