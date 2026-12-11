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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	"golang.org/x/net/dns/dnsmessage"
)

type dnsPolicyFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *dnsPolicyFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *dnsPolicyFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func startPolicyLoopbackUDP(t *testing.T, handler func(req dnsmessage.Message) []byte) (string, int, *atomic.Int32) {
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

func startPolicyLoopbackTCP(t *testing.T, handler func(req dnsmessage.Message) []byte) (string, int, *atomic.Int32) {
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

func TestDNSPolicyExposureSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DNS_POLICY_EXPOSURE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const canaryTXT = "CANARY_INTERNAL_RECURSION_SECRET_9911"

	for _, tc := range []struct {
		name         string
		proto        string
		check        string
		vantage      string
		probeDomain  string
		probeQType   string
		recRCode     dnsmessage.RCode
		recRA        bool
		recAA        bool
		recTrunc     bool
		recAddAnswer bool
		verRCode     dnsmessage.RCode
		verAA        bool
		verTrunc     bool
		verTXTs      []string
		wrongPort    bool
		wrongProto   bool
		forged       bool
		wantHits     int32
		wantVIDs     []string
		wantImpl     string
		wantRelease  string
	}{
		{
			name:         "open recursion external udp positive",
			proto:        "udp",
			check:        "open_recursion",
			vantage:      "external",
			probeDomain:  "probe.example.test",
			probeQType:   "A",
			recRCode:     dnsmessage.RCodeSuccess,
			recRA:        true,
			recAA:        false,
			recAddAnswer: true,
			wantHits:     1,
			wantVIDs:     []string{"SCRIBE-DNS-POLICY-EXPOSURE-OPEN-RECURSION"},
		},
		{
			name:         "open recursion external tcp TXT positive without leaking answer payload",
			proto:        "tcp",
			check:        "open_recursion",
			vantage:      "external",
			probeDomain:  "probe.example.test",
			probeQType:   "TXT",
			recRCode:     dnsmessage.RCodeSuccess,
			recRA:        true,
			recAA:        false,
			recAddAnswer: true,
			wantHits:     1,
			wantVIDs:     []string{"SCRIBE-DNS-POLICY-EXPOSURE-OPEN-RECURSION"},
		},
		{
			name:        "dns version external udp BIND distro banner positive",
			proto:       "udp",
			check:       "dns_version",
			vantage:     "external",
			verRCode:    dnsmessage.RCodeSuccess,
			verAA:       true,
			verTXTs:     []string{"9.18.24-0ubuntu0.22.04.1-Ubuntu"},
			wantHits:    1,
			wantVIDs:    []string{"SCRIBE-DNS-POLICY-EXPOSURE-DNS-VERSION"},
			wantImpl:    "bind",
			wantRelease: "9.18.24-0ubuntu0.22.04.1-Ubuntu",
		},
		{
			name:        "dns version external tcp PowerDNS banner positive",
			proto:       "tcp",
			check:       "dns_version",
			vantage:     "external",
			verRCode:    dnsmessage.RCodeSuccess,
			verAA:       true,
			verTXTs:     []string{"PowerDNS Authoritative Server 4.8.3"},
			wantHits:    1,
			wantVIDs:    []string{"SCRIBE-DNS-POLICY-EXPOSURE-DNS-VERSION"},
			wantImpl:    "powerdns",
			wantRelease: "4.8.3",
		},
		{
			name:        "dns version external udp Unbound banner positive",
			proto:       "udp",
			check:       "dns_version",
			vantage:     "external",
			verRCode:    dnsmessage.RCodeSuccess,
			verAA:       true,
			verTXTs:     []string{"unbound 1.19.3"},
			wantHits:    1,
			wantVIDs:    []string{"SCRIBE-DNS-POLICY-EXPOSURE-DNS-VERSION"},
			wantImpl:    "unbound",
			wantRelease: "1.19.3",
		},
		{
			name:         "both checks external udp emit both findings",
			proto:        "udp",
			check:        "both",
			vantage:      "external",
			recRCode:     dnsmessage.RCodeSuccess,
			recRA:        true,
			recAA:        false,
			recAddAnswer: true,
			verRCode:     dnsmessage.RCodeSuccess,
			verAA:        true,
			verTXTs:      []string{"9.20.22"},
			wantHits:     2,
			wantVIDs: []string{
				"SCRIBE-DNS-POLICY-EXPOSURE-DNS-VERSION",
				"SCRIBE-DNS-POLICY-EXPOSURE-OPEN-RECURSION",
			},
			wantImpl:    "bind",
			wantRelease: "9.20.22",
		},
		{
			name:         "open recursion internal vantage negative",
			proto:        "udp",
			check:        "open_recursion",
			vantage:      "internal",
			recRCode:     dnsmessage.RCodeSuccess,
			recRA:        true,
			recAA:        false,
			recAddAnswer: true,
			wantHits:     1,
		},
		{
			name:     "dns version loopback vantage negative",
			proto:    "udp",
			check:    "dns_version",
			vantage:  "loopback",
			verRCode: dnsmessage.RCodeSuccess,
			verAA:    true,
			verTXTs:  []string{"9.18.24"},
			wantHits: 1,
		},
		{
			name:         "open recursion REFUSED negative",
			proto:        "udp",
			check:        "open_recursion",
			vantage:      "external",
			recRCode:     dnsmessage.RCodeRefused,
			recRA:        false,
			recAA:        false,
			recAddAnswer: false,
			wantHits:     1,
		},
		{
			name:         "open recursion authoritative-only AA=1 negative",
			proto:        "udp",
			check:        "open_recursion",
			vantage:      "external",
			recRCode:     dnsmessage.RCodeSuccess,
			recRA:        true,
			recAA:        true,
			recAddAnswer: true,
			wantHits:     1,
		},
		{
			name:         "open recursion RA=0 negative",
			proto:        "udp",
			check:        "open_recursion",
			vantage:      "external",
			recRCode:     dnsmessage.RCodeSuccess,
			recRA:        false,
			recAA:        false,
			recAddAnswer: true,
			wantHits:     1,
		},
		{
			name:         "open recursion zero answers negative",
			proto:        "udp",
			check:        "open_recursion",
			vantage:      "external",
			recRCode:     dnsmessage.RCodeSuccess,
			recRA:        true,
			recAA:        false,
			recAddAnswer: false,
			wantHits:     1,
		},
		{
			name:         "open recursion truncated inconclusive",
			proto:        "udp",
			check:        "open_recursion",
			vantage:      "external",
			recRCode:     dnsmessage.RCodeSuccess,
			recRA:        true,
			recAA:        false,
			recTrunc:     true,
			recAddAnswer: true,
			wantHits:     1,
		},
		{
			name:         "open recursion SERVFAIL inconclusive",
			proto:        "udp",
			check:        "open_recursion",
			vantage:      "external",
			recRCode:     dnsmessage.RCodeServerFailure,
			recRA:        true,
			recAA:        false,
			recAddAnswer: false,
			wantHits:     1,
		},
		{
			name:     "dns version masked not disclosed negative",
			proto:    "udp",
			check:    "dns_version",
			vantage:  "external",
			verRCode: dnsmessage.RCodeSuccess,
			verAA:    true,
			verTXTs:  []string{"not disclosed"},
			wantHits: 1,
		},
		{
			name:     "dns version masked [SECURED] negative",
			proto:    "udp",
			check:    "dns_version",
			vantage:  "external",
			verRCode: dnsmessage.RCodeSuccess,
			verAA:    true,
			verTXTs:  []string{"[SECURED]"},
			wantHits: 1,
		},
		{
			name:     "dns version REFUSED negative",
			proto:    "udp",
			check:    "dns_version",
			vantage:  "external",
			verRCode: dnsmessage.RCodeRefused,
			wantHits: 1,
		},
		{
			name:     "dns version truncated inconclusive",
			proto:    "udp",
			check:    "dns_version",
			vantage:  "external",
			verRCode: dnsmessage.RCodeSuccess,
			verAA:    true,
			verTrunc: true,
			verTXTs:  []string{"9.18.24"},
			wantHits: 1,
		},
		{
			name:      "wrong endpoint port skipped before dial",
			proto:     "udp",
			check:     "both",
			vantage:   "external",
			wrongPort: true,
			wantHits:  0,
		},
		{
			name:       "wrong protocol skipped before dial",
			proto:      "udp",
			check:      "both",
			vantage:    "external",
			wrongProto: true,
			wantHits:   0,
		},
		{
			name:    "forged policy args rejected at admission",
			proto:   "udp",
			check:   "open_recursion",
			vantage: "external",
			forged:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := func(req dnsmessage.Message) []byte {
				if len(req.Questions) != 1 {
					return nil
				}
				q := req.Questions[0]
				if q.Class == dnsmessage.ClassCHAOS {
					answers := make([]dnsmessage.Resource, 0, len(tc.verTXTs))
					for _, txt := range tc.verTXTs {
						answers = append(answers, dnsmessage.Resource{
							Header: dnsmessage.ResourceHeader{
								Name:  q.Name,
								Type:  dnsmessage.TypeTXT,
								Class: dnsmessage.ClassCHAOS,
							},
							Body: &dnsmessage.TXTResource{TXT: []string{txt}},
						})
					}
					resp := dnsmessage.Message{
						Header: dnsmessage.Header{
							ID:            req.Header.ID,
							Response:      true,
							Authoritative: tc.verAA,
							Truncated:     tc.verTrunc,
							RCode:         tc.verRCode,
						},
						Questions: req.Questions,
						Answers:   answers,
					}
					out, _ := resp.Pack()
					return out
				}
				var answers []dnsmessage.Resource
				if tc.recAddAnswer {
					switch q.Type {
					case dnsmessage.TypeTXT:
						answers = append(answers, dnsmessage.Resource{
							Header: dnsmessage.ResourceHeader{
								Name:  q.Name,
								Type:  dnsmessage.TypeTXT,
								Class: dnsmessage.ClassINET,
								TTL:   60,
							},
							Body: &dnsmessage.TXTResource{TXT: []string{canaryTXT}},
						})
					default:
						answers = append(answers, dnsmessage.Resource{
							Header: dnsmessage.ResourceHeader{
								Name:  q.Name,
								Type:  dnsmessage.TypeA,
								Class: dnsmessage.ClassINET,
								TTL:   60,
							},
							Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 77}},
						})
					}
				}
				resp := dnsmessage.Message{
					Header: dnsmessage.Header{
						ID:                 req.Header.ID,
						Response:           true,
						Authoritative:      tc.recAA,
						RecursionAvailable: tc.recRA,
						Truncated:          tc.recTrunc,
						RCode:              tc.recRCode,
					},
					Questions: req.Questions,
					Answers:   answers,
				}
				out, _ := resp.Pack()
				return out
			}

			var ip string
			var port int
			var hits *atomic.Int32
			if tc.proto == "tcp" {
				ip, port, hits = startPolicyLoopbackTCP(t, handler)
			} else {
				ip, port, hits = startPolicyLoopbackUDP(t, handler)
			}

			_, decoyPort, decoyHits := startPolicyLoopbackUDP(t, handler)

			kv := &fakeKVStore{data: map[string]string{"scan:dns-pol": encodeTestScan(t, activeTestScan("dns-pol", 1))}}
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

			logger := &dnsPolicyFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "dns-pol", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
			if tc.probeDomain != "" {
				extra += fmt.Sprintf(`,"probe_domain":%q`, tc.probeDomain)
			}
			if tc.probeQType != "" {
				extra += fmt.Sprintf(`,"probe_qtype":%q`, tc.probeQType)
			}
			if tc.forged {
				extra += `,"recursion_available":true,"answer_count":3`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"dns-pol","name":"DNS policy exposure","type":"custom",
				"enabled_scripts":["scribe:dns-policy-exposure"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"dns-policy-exposure":{
					"endpoint_ip":%q,"endpoint_port":%d,"endpoint_protocol":%q,
					"policy_id":"dns-boundary-policy","vantage_class":%q,"check":%q%s}}
			}`, ip, selectedPort, selectedProto, tc.vantage, tc.check, extra)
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

			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if hits.Load() != tc.wantHits {
				t.Fatalf("got %d DNS exchanges, want %d", hits.Load(), tc.wantHits)
			}
			if summary := logger.lastScribeResult(); summary != nil {
				if summary["failed"] != 0 || summary["cancelled"] != 0 {
					t.Fatalf("unexpected scribe errors/cancellations: %+v", summary)
				}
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
			for _, canary := range []string{canaryTXT, "198.51.100.77"} {
				if strings.Contains(string(encoded), canary) {
					t.Fatalf("serialized submission leaked recursion answer canary %q: %s", canary, encoded)
				}
			}

			gotVIDs := make([]string, 0, len(req.Host.Vulnerabilities))
			for _, v := range req.Host.Vulnerabilities {
				if strings.HasPrefix(v.VID, "SIRIUS-REVIEW-") {
					t.Fatalf("unexpected review VID %q for affirmative policy finding", v.VID)
				}
				if v.Metadata["review"] != false || v.Metadata["verdict"] != "vulnerable" ||
					v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != tc.proto ||
					v.Confidence != 0.9 || !slices.Equal(v.Tags, []string{"scribe"}) {
					t.Fatalf("unexpected affirmative record envelope for %s: %+v", v.VID, v)
				}
				dataBytes, err := json.Marshal(v.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Fatalf("data exceeded 4 KiB bound: %d bytes", len(dataBytes))
				}
				gotVIDs = append(gotVIDs, v.VID)

				switch v.VID {
				case "SCRIBE-DNS-POLICY-EXPOSURE-OPEN-RECURSION":
					wantDomain := tc.probeDomain
					if wantDomain == "" {
						wantDomain = "example.com"
					}
					wantQType := tc.probeQType
					if wantQType == "" {
						wantQType = "A"
					}
					if v.Severity != "medium" || v.RiskScore != 5.0 {
						t.Fatalf("unexpected severity/risk for open-recursion: %q %v", v.Severity, v.RiskScore)
					}
					wantFM := map[string]any{
						"condition_id":         "SCRIBE-DNS-POLICY-OPEN-RECURSION",
						"evidence_class":       "observed",
						"policy_id":            "dns-boundary-policy",
						"vantage_class":        "external",
						"policy_match":         true,
						"probe_domain":         wantDomain,
						"rrtype":               wantQType,
						"rcode":                "NOERROR",
						"authoritative":        false,
						"recursion_available":  true,
						"validation_state":     "not_requested",
						"rrset_complete":       true,
						"record_count":         float64(1),
						"observation_complete": true,
						"transport":            tc.proto,
					}
					if !reflect.DeepEqual(v.Metadata["finding_metadata"], wantFM) {
						t.Errorf("open-recursion finding_metadata = %#v, want %#v", v.Metadata["finding_metadata"], wantFM)
					}
				case "SCRIBE-DNS-POLICY-EXPOSURE-DNS-VERSION":
					if v.Severity != "low" || v.RiskScore != 2.0 {
						t.Fatalf("unexpected severity/risk for dns-version: %q %v", v.Severity, v.RiskScore)
					}
					wantFM := map[string]any{
						"condition_id":            "SCRIBE-DNS-POLICY-DNS-VERSION",
						"evidence_class":          "policy",
						"policy_id":               "dns-boundary-policy",
						"vantage_class":           "external",
						"policy_match":            true,
						"qname":                   "version.bind",
						"rrclass":                 "CH",
						"rrtype":                  "TXT",
						"rcode":                   "NOERROR",
						"authoritative":           true,
						"validation_state":        "not_applicable",
						"rrset_complete":          true,
						"record_count":            float64(1),
						"observation_complete":    true,
						"detected_implementation": tc.wantImpl,
						"observed_release":        tc.wantRelease,
						"self_reported":           true,
						"transport":               tc.proto,
					}
					if !reflect.DeepEqual(v.Metadata["finding_metadata"], wantFM) {
						t.Errorf("dns-version finding_metadata = %#v, want %#v", v.Metadata["finding_metadata"], wantFM)
					}
				}
			}

			slices.Sort(gotVIDs)
			wantSorted := slices.Clone(tc.wantVIDs)
			slices.Sort(wantSorted)
			if !reflect.DeepEqual(gotVIDs, wantSorted) {
				t.Fatalf("VIDs = %v, want %v", gotVIDs, wantSorted)
			}
		})
	}

	t.Run("forged target product and version facts cannot manufacture dns_version positive", func(t *testing.T) {
		ip, port, hits := startPolicyLoopbackUDP(t, func(req dnsmessage.Message) []byte {
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:            req.Header.ID,
					Response:      true,
					Authoritative: true,
					RCode:         dnsmessage.RCodeSuccess,
				},
				Questions: req.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeTXT,
						Class: dnsmessage.ClassCHAOS,
					},
					Body: &dnsmessage.TXTResource{TXT: []string{"not disclosed"}},
				}},
			}
			out, _ := resp.Pack()
			return out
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
					Version:  "9.18.24",
				}},
			},
			scribe.Selection{
				IDs: []string{"dns-policy-exposure"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"dns-policy-exposure": {
						"endpoint_ip":       json.RawMessage(fmt.Sprintf("%q", ip)),
						"endpoint_port":     json.RawMessage(fmt.Sprintf("%d", port)),
						"endpoint_protocol": json.RawMessage(`"udp"`),
						"policy_id":         json.RawMessage(`"dns-boundary-policy"`),
						"vantage_class":     json.RawMessage(`"external"`),
						"check":             json.RawMessage(`"dns_version"`),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || (summary.Completed+summary.Skipped) != 1 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on forged target facts: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 CHAOS TXT exchange, got %d", hits.Load())
		}
	})
}

func TestDNSPolicyExposureFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DNS_POLICY_EXPOSURE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	ip, port, hits := startPolicyLoopbackUDP(t, func(req dnsmessage.Message) []byte {
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:                 req.Header.ID,
				Response:           true,
				RecursionAvailable: true,
				RCode:              dnsmessage.RCodeSuccess,
			},
			Questions: req.Questions,
		}
		out, _ := resp.Pack()
		return out
	})

	records, summary, err := runner.RunForHost(
		ctx,
		scribe.HostFacts{
			IP:    ip,
			Ports: []scribe.PortFact{{Port: port, Protocol: "udp", State: "open", Service: "domain"}},
		},
		scribe.Selection{
			IDs: []string{"dns-policy-exposure"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"dns-policy-exposure": {
					"endpoint_ip":       json.RawMessage(fmt.Sprintf("%q", ip)),
					"endpoint_port":     json.RawMessage(fmt.Sprintf("%d", port)),
					"endpoint_protocol": json.RawMessage(`"udp"`),
					"policy_id":         json.RawMessage(`"dns-boundary-policy"`),
					"vantage_class":     json.RawMessage(`"external"`),
					"check":             json.RawMessage(`"both"`),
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
		t.Fatalf("expected 0 dials on checkout lacking DNS capabilities, got %d", hits.Load())
	}

	kv := &fakeKVStore{data: map[string]string{"scan:dns-pol-fc": encodeTestScan(t, activeTestScan("dns-pol-fc", 1))}}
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

	logger := &dnsPolicyFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "dns-pol-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"dns-pol-fc","name":"DNS policy fail-closed","type":"custom",
		"enabled_scripts":["scribe:dns-policy-exposure"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"dns-policy-exposure":{
			"endpoint_ip":%q,"endpoint_port":%d,"endpoint_protocol":"udp",
			"policy_id":"dns-boundary-policy","vantage_class":"external","check":"both"}}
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
