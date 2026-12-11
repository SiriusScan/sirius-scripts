package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type mysqlReleaseFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *mysqlReleaseFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *mysqlReleaseFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func buildMySQLv10Greeting(version, plugin string, authLength int) []byte {
	if plugin == "" {
		plugin = "caching_sha2_password"
	}
	if authLength == 0 {
		authLength = 21
	}
	payload := append([]byte{10}, []byte(version+"\x00")...)
	fixed := make([]byte, 31)
	copy(fixed[4:], "abcdefgh")
	fixed[14] = 0x82
	fixed[15] = 0x21
	fixed[16] = 0x02
	fixed[18] = 0x08
	fixed[20] = byte(authLength)
	payload = append(payload, fixed...)
	challenge := bytes.Repeat([]byte{'z'}, authLength-8)
	if authLength >= 21 {
		challenge[len(challenge)-1] = 0
	}
	payload = append(payload, challenge...)
	payload = append(payload, []byte(plugin+"\x00")...)
	return append([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), 0}, payload...)
}

type mysqlGreetingServer struct {
	port           int
	hits           atomic.Int32
	clientBytesErr atomic.Value
	listener       *net.TCPListener
	wg             sync.WaitGroup
}

func startMySQLGreetingServer(t *testing.T, wire []byte, verifyZeroClientBytes bool) *mysqlGreetingServer {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &mysqlGreetingServer{
		port:     listener.Addr().(*net.TCPAddr).Port,
		listener: listener,
	}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				if errors.Is(acceptErr, net.ErrClosed) {
					return
				}
				return
			}
			srv.hits.Add(1)
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = c.Write(wire)
				if verifyZeroClientBytes {
					var buf [1]byte
					n, readErr := c.Read(buf[:])
					if n != 0 || (readErr != nil && !errors.Is(readErr, io.EOF)) {
						srv.clientBytesErr.Store(fmt.Sprintf("expected EOF with zero client bytes, got %d bytes and err=%v", n, readErr))
					}
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		srv.wg.Wait()
	})
	return srv
}

func TestMySQLServerReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("MYSQL_SERVER_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	mod, ok := catalog.Lookup("mysql-server-release")
	if !ok {
		t.Fatal("mysql-server-release module not found in catalog")
	}
	if mod.EnabledByDefault {
		t.Fatal("mysql-server-release must not be enabled_by_default")
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	cves2670 := []string{
		"CVE-2026-101720",
		"CVE-2026-101761",
		"CVE-2026-101774",
		"CVE-2026-101788",
	}
	cves845 := []string{
		"CVE-2026-101761",
		"CVE-2026-101774",
		"CVE-2026-101788",
		"CVE-2026-46863",
		"CVE-2026-60315",
	}
	cves970 := []string{
		"CVE-2026-101761",
		"CVE-2026-101774",
		"CVE-2026-101788",
		"CVE-2026-46863",
		"CVE-2026-60315",
	}
	cves972 := []string{
		"CVE-2026-101761",
		"CVE-2026-101774",
		"CVE-2026-101788",
	}
	cves8025 := []string{
		"CVE-2025-21521",
		"CVE-2023-21912",
		"CVE-2022-21457",
		"CVE-2021-2389",
		"CVE-2021-2390",
		"CVE-2021-2429",
		"CVE-2021-35583",
	}
	cves5710 := []string{
		"CVE-2023-21912",
		"CVE-2021-2389",
		"CVE-2021-2390",
		"CVE-2020-2804",
		"CVE-2018-3123",
		"CVE-2019-2632",
		"CVE-2018-2696",
		"CVE-2018-3144",
		"CVE-2019-2910",
		"CVE-2019-2922",
		"CVE-2019-2923",
		"CVE-2019-2924",
		"CVE-2017-10155",
		"CVE-2017-3329",
		"CVE-2017-3450",
		"CVE-2017-3599",
		"CVE-2017-3633",
		"CVE-2016-0639",
		"CVE-2016-3452",
		"CVE-2016-5444",
	}
	cves5618 := []string{
		"CVE-2020-2804",
		"CVE-2018-3123",
		"CVE-2018-2696",
		"CVE-2019-2910",
		"CVE-2019-2922",
		"CVE-2019-2923",
		"CVE-2019-2924",
		"CVE-2017-3329",
		"CVE-2017-3450",
		"CVE-2017-3599",
		"CVE-2017-3633",
		"CVE-2016-0639",
		"CVE-2016-3452",
		"CVE-2016-5444",
	}
	cves5629 := append(append([]string{}, cves5618...), "CVE-2017-10155")
	cves5548 := []string{
		"CVE-2017-3329",
		"CVE-2016-3452",
		"CVE-2016-5444",
	}

	for _, tc := range []struct {
		name          string
		version       string
		authLength    int
		rawWire       []byte
		tlsTunnel     bool
		wrongPort     bool
		forged        bool
		wantCVEs      []string
		forbiddenCVEs []string
		wantEdition   string
		wantBranch    string
		wantObserved  string
	}{
		{
			name:         "multi-CVE 8.4.5",
			version:      "8.4.5",
			wantCVEs:     cves845,
			wantEdition:  "unspecified",
			wantBranch:   "8.4",
			wantObserved: "8.4.5",
		},
		{
			name:         "multi-CVE 8.4.5-log",
			version:      "8.4.5-log",
			wantCVEs:     cves845,
			wantEdition:  "unspecified",
			wantBranch:   "8.4",
			wantObserved: "8.4.5",
		},
		{
			name:         "multi-CVE 8.4.5-commercial",
			version:      "8.4.5-commercial",
			wantCVEs:     cves845,
			wantEdition:  "commercial",
			wantBranch:   "8.4",
			wantObserved: "8.4.5",
		},
		{
			name:         "multi-CVE 8.4.5-enterprise-commercial-advanced",
			version:      "8.4.5-enterprise-commercial-advanced",
			wantCVEs:     cves845,
			wantEdition:  "enterprise",
			wantBranch:   "8.4",
			wantObserved: "8.4.5",
		},
		{
			name:         "multi-CVE CalVer 26.7.0",
			version:      "26.7.0",
			wantCVEs:     cves2670,
			wantEdition:  "unspecified",
			wantBranch:   "26.7",
			wantObserved: "26.7.0",
		},
		{
			name:         "multi-CVE CalVer 26.7.1-community",
			version:      "26.7.1-community",
			wantCVEs:     cves2670,
			wantEdition:  "community",
			wantBranch:   "26.7",
			wantObserved: "26.7.1",
		},
		{
			name:         "multi-CVE 9.7.0 includes exact CVE-2026-60315",
			version:      "9.7.0",
			wantCVEs:     cves970,
			wantEdition:  "unspecified",
			wantBranch:   "9.7",
			wantObserved: "9.7.0",
		},
		{
			name:          "multi-CVE 9.7.2 excludes CVE-2026-46863 and CVE-2026-60315",
			version:       "9.7.2",
			wantCVEs:      cves972,
			forbiddenCVEs: []string{"CVE-2026-46863", "CVE-2026-60315"},
			wantEdition:   "unspecified",
			wantBranch:    "9.7",
			wantObserved:  "9.7.2",
		},
		{
			name:         "multi-CVE 8.0.25",
			version:      "8.0.25",
			wantCVEs:     cves8025,
			wantEdition:  "unspecified",
			wantBranch:   "8.0",
			wantObserved: "8.0.25",
		},
		{
			name:         "multi-CVE 5.7.10",
			version:      "5.7.10",
			wantCVEs:     cves5710,
			wantEdition:  "unspecified",
			wantBranch:   "5.7",
			wantObserved: "5.7.10",
		},
		{
			name:          "5.6.18 excludes CVE-2017-10155 gap version",
			version:       "5.6.18",
			wantCVEs:      cves5618,
			forbiddenCVEs: []string{"CVE-2017-10155"},
			wantEdition:   "unspecified",
			wantBranch:    "5.6",
			wantObserved:  "5.6.18",
		},
		{
			name:         "5.6.29 includes CVE-2017-10155",
			version:      "5.6.29",
			wantCVEs:     cves5629,
			wantEdition:  "unspecified",
			wantBranch:   "5.6",
			wantObserved: "5.6.29",
		},
		{
			name:         "5.5.48 legacy branch",
			version:      "5.5.48",
			wantCVEs:     cves5548,
			wantEdition:  "unspecified",
			wantBranch:   "5.5",
			wantObserved: "5.5.48",
		},
		{
			name:    "patched clean 8.4.13",
			version: "8.4.13",
		},
		{
			name:    "patched clean 9.8.0",
			version: "9.8.0",
		},
		{
			name:    "patched clean 26.7.2",
			version: "26.7.2",
		},
		{
			name:       "MariaDB compatibility train rejected",
			version:    "5.5.5-10.6.28-MariaDB",
			authLength: 20,
		},
		{
			name:       "MariaDB direct banner rejected",
			version:    "10.11.6-MariaDB-log",
			authLength: 20,
		},
		{
			name:    "Percona fork rejected",
			version: "8.0.36-28-Percona",
		},
		{
			name:    "TiDB fork rejected",
			version: "8.0.11-TiDB-v7.5.1",
		},
		{
			name:    "Aurora suffix rejected",
			version: "8.0.mysql_aurora.3.04.0",
		},
		{
			name:    "Azure suffix rejected",
			version: "8.0.32-azure",
		},
		{
			name:    "Amazon RDS suffix rejected",
			version: "8.0.35-rds",
		},
		{
			name:    "Ubuntu backport rejected",
			version: "8.0.36-0ubuntu0.22.04.1",
		},
		{
			name:    "Debian +deb backport rejected",
			version: "8.0.36-1+deb12u1",
		},
		{
			name:    "Debian ~deb backport rejected",
			version: "8.0.36-1~deb11u1",
		},
		{
			name:    "RHEL el9 backport rejected",
			version: "8.0.36-1.el9",
		},
		{
			name:    "prerelease -rc1 rejected",
			version: "8.4.5-rc1",
		},
		{
			name:    "prerelease -dmr rejected",
			version: "8.0.4-dmr",
		},
		{
			name:    "prerelease -m15 rejected",
			version: "5.7.5-m15",
		},
		{
			name:    "prerelease -alpha rejected",
			version: "8.4.5-alpha",
		},
		{
			name:    "2-part version rejected",
			version: "8.4",
		},
		{
			name:    "unknown custom suffix rejected",
			version: "8.4.5-customvendor",
		},
		{
			name:    "non-MySQL HTTP listener returns inconclusive",
			rawWire: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"),
		},
		{
			name:      "TLS-wrapped endpoint skipped with 0 dials",
			version:   "8.4.5",
			tlsTunnel: true,
		},
		{
			name:      "wrong endpoint port skipped before dial",
			version:   "8.4.5",
			wrongPort: true,
		},
		{
			name:    "forged profile args rejected before dial",
			version: "8.4.5",
			forged:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := tc.rawWire
			verifyZeroBytes := false
			if len(wire) == 0 {
				wire = buildMySQLv10Greeting(tc.version, "caching_sha2_password", tc.authLength)
				verifyZeroBytes = true
			}
			srv := startMySQLGreetingServer(t, wire, verifyZeroBytes)
			decoy := startMySQLGreetingServer(t, buildMySQLv10Greeting("8.4.5", "caching_sha2_password", 21), true)

			kv := &fakeKVStore{data: map[string]string{"scan:mysql-rel": encodeTestScan(t, activeTestScan("mysql-rel", 1))}}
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

			logger := &mysqlReleaseFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "mysql-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := srv.port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.forged {
				extra = `,"server_version":"5.7.10","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"mysql-rel","name":"MySQL Server release review","type":"custom",
				"enabled_scripts":["scribe:mysql-server-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"mysql-server-release":{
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
					t.Fatalf("forged args escaped admission: %v", err)
				}
				if srv.hits.Load() != 0 || decoy.hits.Load() != 0 {
					t.Fatalf("unexpected dial on forged profile: srv=%d decoy=%d", srv.hits.Load(), decoy.hits.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: srv.port, Protocol: "tcp", State: "open", ServiceName: "mysql"},
				{Number: decoy.port, Protocol: "tcp", State: "open", ServiceName: "mysql"},
			}}
			var details []nmap.PortDetail
			if tc.tlsTunnel {
				details = []nmap.PortDetail{{Port: srv.port, Protocol: "tcp", Tunnel: "ssl"}}
			}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, details, nil, &reports)

			if msg := srv.clientBytesErr.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoy.hits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoy.hits.Load())
			}
			if tc.wrongPort || tc.tlsTunnel {
				if srv.hits.Load() != 0 {
					t.Fatalf("expected 0 dials, got %d", srv.hits.Load())
				}
			} else if srv.hits.Load() != 1 {
				t.Fatalf("expected exactly 1 TCP greeting dial, got %d", srv.hits.Load())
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
				if v.Metadata["port"] != float64(srv.port) || v.Metadata["protocol"] != "tcp" ||
					v.Metadata["module_id"] != "mysql-server-release" || v.Metadata["verdict"] != "unknown" ||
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
					"evidence_class":        "affected_release",
					"review":                true,
					"related_cve":           cve,
					"advisory_id":           cve,
					"product":               "MySQL Server",
					"edition":               tc.wantEdition,
					"release_branch":        tc.wantBranch,
					"observed_release":      tc.wantObserved,
					"source_kind":           "mysql_protocol_v10_greeting",
					"match_outcome":         "unknown",
					"match_reason":          "prerequisites_unverified",
					"exploitation_verified": false,
					"backport_risk":         false,
				}
				if !reflect.DeepEqual(v.Metadata["finding_metadata"], wantFM) {
					t.Errorf("%s finding_metadata = %#v, want %#v", v.VID, v.Metadata["finding_metadata"], wantFM)
				}
			}

			for _, forbidden := range tc.forbiddenCVEs {
				if _, exists := gotByVID["SIRIUS-REVIEW-"+forbidden]; exists {
					t.Errorf("unexpectedly flagged %s for %s", forbidden, tc.version)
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

	t.Run("spoofed PortFact ignored returns not_vulnerable skipped", func(t *testing.T) {
		srv := startMySQLGreetingServer(t, buildMySQLv10Greeting("8.4.13", "caching_sha2_password", 21), true)
		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{{
					Port:     srv.port,
					Protocol: "tcp",
					State:    "open",
					Service:  "mysql",
					Product:  "MySQL",
					Version:  "5.7.10",
					CPE:      []string{"cpe:2.3:a:oracle:mysql:5.7.10:*:*:*:*:*:*:*"},
				}},
			},
			scribe.Selection{
				IDs: []string{"mysql-server-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"mysql-server-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", srv.port)),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Skipped != 1 || summary.Completed != 0 || len(records) != 0 {
			t.Fatalf("expected not_vulnerable -> Skipped == 1 with 0 records, got summary=%+v records=%+v", summary, records)
		}
		if srv.hits.Load() != 1 {
			t.Fatalf("expected 1 TCP dial, got %d", srv.hits.Load())
		}
		if msg := srv.clientBytesErr.Load(); msg != nil {
			t.Fatal(msg)
		}
	})

	t.Run("direct RunForHost rejects forged policy args pre-dial", func(t *testing.T) {
		srv := startMySQLGreetingServer(t, buildMySQLv10Greeting("8.4.5", "caching_sha2_password", 21), true)
		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP:    "127.0.0.1",
				Ports: []scribe.PortFact{{Port: srv.port, Protocol: "tcp", State: "open", Service: "mysql"}},
			},
			scribe.Selection{
				IDs: []string{"mysql-server-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"mysql-server-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", srv.port)),
						"forged_arg":    json.RawMessage(`"5.7.10"`),
					},
				},
			},
		)
		if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
			t.Fatalf("expected undeclared policy argument error, got err=%v summary=%+v records=%+v", err, summary, records)
		}
		if srv.hits.Load() != 0 {
			t.Fatalf("expected 0 dials on forged args, got %d", srv.hits.Load())
		}
	})

	t.Run("direct lua54 contract verifies backport_risk, prerelease, fork, and clean data", func(t *testing.T) {
		for _, tc := range []struct {
			name             string
			version          string
			wantVerdict      sdk.Verdict
			wantOutcome      string
			wantReason       string
			wantBackportRisk bool
		}{
			{"ubuntu backport", "8.0.36-0ubuntu0.22.04.1", sdk.Unknown, "inconclusive", "backport_risk", true},
			{"debian +deb backport", "8.0.36-1+deb12u1", sdk.Unknown, "inconclusive", "backport_risk", true},
			{"debian ~deb backport", "8.0.36-1~deb11u1", sdk.Unknown, "inconclusive", "backport_risk", true},
			{"rhel el9 backport", "8.0.36-1.el9", sdk.Unknown, "inconclusive", "backport_risk", true},
			{"prerelease rc1", "8.4.5-rc1", sdk.Unknown, "inconclusive", "prerelease_version", false},
			{"prerelease dmr", "8.0.4-dmr", sdk.Unknown, "inconclusive", "prerelease_version", false},
			{"prerelease beta", "8.4.5-beta", sdk.Unknown, "inconclusive", "prerelease_version", false},
			{"prerelease dev", "8.4.5-dev", sdk.Unknown, "inconclusive", "prerelease_version", false},
			{"mariadb fork", "5.5.5-10.6.28-MariaDB", sdk.Unknown, "inconclusive", "non_oracle_mysql_fork", false},
			{"percona fork", "8.0.36-28-Percona", sdk.Unknown, "inconclusive", "non_oracle_mysql_fork", false},
			{"tidb fork", "8.0.11-TiDB-v7.5.1", sdk.Unknown, "inconclusive", "non_oracle_mysql_fork", false},
			{"patched 8.4.13", "8.4.13", sdk.NotVulnerable, "not_matched", "", false},
			{"patched 9.8.0", "9.8.0", sdk.NotVulnerable, "not_matched", "", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				calls := 0
				rt, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{
					"tcp.exchange": func(_ context.Context, _ sdk.Target, args []any) (any, error) {
						calls++
						if len(args) != 2 || args[0] != "" || args[1].(map[string]any)["frame"] != "mysql_greeting" {
							t.Fatalf("unexpected tcp.exchange args: %#v", args)
						}
						return map[string]any{"server_version": tc.version, "observed_at": "2026-12-11T00:00:00Z"}, nil
					},
				}})
				if err != nil {
					t.Fatal(err)
				}
				out, err := rt.Execute(ctx, sdk.Task{
					Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Protocol: "tcp", Port: 3306, State: "open"},
					Script: sdk.Script{
						ID:      mod.ID,
						Dialect: sdk.Sirius,
						Source:  mod.Source,
						Args:    map[string]any{"endpoint_ip": "127.0.0.1", "endpoint_port": 3306},
					},
				})
				if err != nil {
					t.Fatalf("Execute error: %v", err)
				}
				if calls != 1 || out.Skipped || out.Verdict != tc.wantVerdict || len(out.Findings) != 0 {
					t.Fatalf("calls=%d output=%+v", calls, out)
				}
				data, ok := out.Data.(map[string]any)
				if !ok {
					t.Fatalf("expected map data, got %#v", out.Data)
				}
				if data["outcome"] != tc.wantOutcome {
					t.Fatalf("outcome=%#v want=%q data=%#v", data["outcome"], tc.wantOutcome, data)
				}
				if tc.wantReason != "" && data["reason"] != tc.wantReason {
					t.Fatalf("reason=%#v want=%q data=%#v", data["reason"], tc.wantReason, data)
				}
				if tc.wantBackportRisk && data["backport_risk"] != true {
					t.Fatalf("expected data.backport_risk=true, got %#v", data)
				}
				rawData, err := json.Marshal(data)
				if err != nil || len(rawData) >= 4096 {
					t.Fatalf("data marshal err=%v len=%d", err, len(rawData))
				}
			})
		}

		t.Run("rule skips undeclared args with 0 dials even if ValidatePolicyArgs bypassed", func(t *testing.T) {
			calls := 0
			rt, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{
				"tcp.exchange": func(_ context.Context, _ sdk.Target, _ []any) (any, error) {
					calls++
					return map[string]any{"server_version": "8.4.5", "observed_at": "2026-12-11T00:00:00Z"}, nil
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			out, err := rt.Execute(ctx, sdk.Task{
				Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Protocol: "tcp", Port: 3306, State: "open"},
				Script: sdk.Script{
					ID:      mod.ID,
					Dialect: sdk.Sirius,
					Source:  mod.Source,
					Args:    map[string]any{"endpoint_ip": "127.0.0.1", "endpoint_port": 3306, "forged": true},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !out.Skipped || calls != 0 || len(out.Findings) != 0 {
				t.Fatalf("expected rule skip with 0 calls, got calls=%d out=%+v", calls, out)
			}
		})
	})
}

func TestMySQLServerReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("MYSQL_SERVER_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	srv := startMySQLGreetingServer(t, buildMySQLv10Greeting("8.4.5", "caching_sha2_password", 21), true)

	records, summary, err := runner.RunForHost(
		ctx,
		scribe.HostFacts{
			IP:    "127.0.0.1",
			Ports: []scribe.PortFact{{Port: srv.port, Protocol: "tcp", State: "open", Service: "mysql"}},
		},
		scribe.Selection{
			IDs: []string{"mysql-server-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"mysql-server-release": {
					"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
					"endpoint_port": json.RawMessage(fmt.Sprintf("%d", srv.port)),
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
	if srv.hits.Load() != 0 {
		t.Fatalf("expected 0 dials when release stdlib is absent, got %d", srv.hits.Load())
	}

	kv := &fakeKVStore{data: map[string]string{"scan:mysql-fc": encodeTestScan(t, activeTestScan("mysql-fc", 1))}}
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

	logger := &mysqlReleaseFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "mysql-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"mysql-fc","name":"MySQL fail-closed","type":"custom",
		"enabled_scripts":["scribe:mysql-server-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"mysql-server-release":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
	}`, srv.port)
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

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
		{Number: srv.port, Protocol: "tcp", State: "open", ServiceName: "mysql"},
	}}
	reports := inventoryReportTally{}
	sm.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	if len(submitted) != 0 {
		t.Fatalf("expected 0 submissions in fail-closed mode, got %d", len(submitted))
	}
	if reports != (inventoryReportTally{}) {
		t.Fatalf("expected empty inventoryReportTally, got %+v", reports)
	}
	if srv.hits.Load() != 0 {
		t.Fatalf("expected 0 TCP dials in fail-closed phase, got %d", srv.hits.Load())
	}
	if s := logger.lastScribeResult(); s != nil {
		if s["failed"] != 0 || s["cancelled"] != 0 || s["records"] != 0 {
			t.Fatalf("unexpected scribe phase summary in fail-closed mode: %+v", s)
		}
	}
}
