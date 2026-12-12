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

const mysqlReviewModuleID = "mysql-greeting"

type mysqlReviewFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *mysqlReviewFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *mysqlReviewFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func mysqlReviewGreeting(version, plugin string, authLength int) []byte {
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

type mysqlReviewServer struct {
	port           int
	hits           atomic.Int32
	clientBytesErr atomic.Value
	listener       *net.TCPListener
	wg             sync.WaitGroup
}

func startMySQLReviewServer(t *testing.T, wire []byte, verifyZeroClientBytes bool) *mysqlReviewServer {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &mysqlReviewServer{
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

func mysqlReviewCatalog(t *testing.T) (*scribe.Catalog, scribe.Module) {
	t.Helper()
	root := os.Getenv("MYSQL_GREETING_SCRIPTS")
	if root == "" {
		t.Fatal("MYSQL_GREETING_SCRIPTS must point to the sirius-scripts checkout")
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	mod, ok := catalog.Lookup(mysqlReviewModuleID)
	if !ok {
		t.Fatal("mysql-greeting module not found in catalog")
	}
	if mod.EnabledByDefault {
		t.Fatal("mysql-greeting must not be enabled_by_default")
	}
	return catalog, mod
}

// lifecycleCalendarFixed reports whether the live UTC clock lies in the window
// where the fixture's lifecycle expectations are fixed (after the 26.7
// rollover and inside the module's documented calendar).
func lifecycleCalendarFixed() bool {
	today := time.Now().UTC().Format("2006-01-02")
	return today >= "2026-10-20" && today < "2027-01-01"
}

func mysqlReviewProfile(t *testing.T, kv *fakeKVStore, manager *ScanManager, id, args string) admittedScanPlan {
	t.Helper()
	ctx := context.Background()
	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":%q,"name":"MySQL greeting lifecycle and affected-release review","type":"custom",
		"enabled_scripts":["scribe:mysql-greeting"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"mysql-greeting":{%s}}
	}`, id, args)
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
	return plan
}

func mysqlReviewManager(t *testing.T, catalog *scribe.Catalog, runner *scribe.Runner, scanID string) (*ScanManager, *fakeKVStore, *mysqlReviewFixtureLogger, chan SourcedHostRequest) {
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
	t.Cleanup(api.Close)
	logger := &mysqlReviewFixtureLogger{}
	manager := &ScanManager{
		ctx: context.Background(), currentScanID: scanID, apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	return manager, kv, logger, submitted
}

func TestMySQLGreetingAffectedReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog, mod := mysqlReviewCatalog(t)
	for _, arg := range []string{"review_affected_releases", "endpoint_ip", "endpoint_port"} {
		if !mod.AdmitsPolicyArg(arg) {
			t.Fatalf("mysql-greeting does not admit policy argument %q", arg)
		}
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	calendarFixed := lifecycleCalendarFixed()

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

	// Every one of the 30 audited catalog CVEs must be reachable through the
	// folded module's review path.
	covered := map[string]bool{}
	for _, list := range [][]string{cves2670, cves845, cves970, cves972, cves8025, cves5710, cves5618, cves5629, cves5548} {
		for _, cve := range list {
			covered[cve] = true
		}
	}
	if len(covered) != 30 {
		t.Fatalf("fixture covers %d of the 30 audited Oracle MySQL Server review CVEs", len(covered))
	}

	for _, tc := range []struct {
		name          string
		version       string
		authLength    int
		rawWire       []byte
		tlsTunnel     bool
		wrongPort     bool
		forged        bool
		reviewOff     bool
		wantCVEs      []string
		forbiddenCVEs []string
		wantLifecycle string
		wantEdition   string
		wantBranch    string
		wantObserved  string
	}{
		{name: "multi-CVE 8.4.5", version: "8.4.5", wantCVEs: cves845, wantEdition: "unspecified", wantBranch: "8.4", wantObserved: "8.4.5"},
		{name: "multi-CVE 8.4.5-log", version: "8.4.5-log", wantCVEs: cves845, wantEdition: "unspecified", wantBranch: "8.4", wantObserved: "8.4.5"},
		{name: "multi-CVE 8.4.5-commercial", version: "8.4.5-commercial", wantCVEs: cves845, wantEdition: "commercial", wantBranch: "8.4", wantObserved: "8.4.5"},
		{name: "multi-CVE 8.4.5-enterprise-commercial-advanced", version: "8.4.5-enterprise-commercial-advanced", wantCVEs: cves845, wantEdition: "enterprise", wantBranch: "8.4", wantObserved: "8.4.5"},
		{name: "multi-CVE CalVer 26.7.0", version: "26.7.0", wantCVEs: cves2670, wantEdition: "unspecified", wantBranch: "26.7", wantObserved: "26.7.0"},
		{name: "multi-CVE CalVer 26.7.1-community with lifecycle", version: "26.7.1-community", wantCVEs: cves2670, wantLifecycle: "MYSQL-SERVER-EOL", wantEdition: "community", wantBranch: "26.7", wantObserved: "26.7.1"},
		{name: "multi-CVE 9.7.0 includes exact CVE-2026-60315", version: "9.7.0", wantCVEs: cves970, wantEdition: "unspecified", wantBranch: "9.7", wantObserved: "9.7.0"},
		{name: "multi-CVE 9.7.2 excludes CVE-2026-46863 and CVE-2026-60315", version: "9.7.2", wantCVEs: cves972, forbiddenCVEs: []string{"CVE-2026-46863", "CVE-2026-60315"}, wantEdition: "unspecified", wantBranch: "9.7", wantObserved: "9.7.2"},
		{name: "multi-CVE 8.0.25", version: "8.0.25", wantCVEs: cves8025, wantEdition: "unspecified", wantBranch: "8.0", wantObserved: "8.0.25"},
		{name: "multi-CVE 8.0.25-community with lifecycle", version: "8.0.25-community", wantCVEs: cves8025, wantLifecycle: "MYSQL-SERVER-EOL", wantEdition: "community", wantBranch: "8.0", wantObserved: "8.0.25"},
		{name: "5.7.41-commercial with lifecycle", version: "5.7.41-commercial", wantCVEs: []string{"CVE-2023-21912"}, wantLifecycle: "MYSQL-SERVER-EOL", wantEdition: "commercial", wantBranch: "5.7", wantObserved: "5.7.41"},
		{name: "multi-CVE 5.7.10", version: "5.7.10", wantCVEs: cves5710, wantEdition: "unspecified", wantBranch: "5.7", wantObserved: "5.7.10"},
		{name: "5.6.18 excludes CVE-2017-10155 gap version", version: "5.6.18", wantCVEs: cves5618, forbiddenCVEs: []string{"CVE-2017-10155"}, wantEdition: "unspecified", wantBranch: "5.6", wantObserved: "5.6.18"},
		{name: "5.6.29 includes CVE-2017-10155", version: "5.6.29", wantCVEs: cves5629, wantEdition: "unspecified", wantBranch: "5.6", wantObserved: "5.6.29"},
		{name: "5.5.48 legacy branch", version: "5.5.48", wantCVEs: cves5548, wantEdition: "unspecified", wantBranch: "5.5", wantObserved: "5.5.48"},
		{name: "patched clean 8.4.13", version: "8.4.13"},
		{name: "patched clean 9.8.0", version: "9.8.0"},
		{name: "patched clean 26.7.2", version: "26.7.2"},
		{name: "MariaDB compatibility train rejected for review, lifecycle kept", version: "5.5.5-10.6.28-MariaDB", authLength: 20, wantLifecycle: "MARIADB-SERVER-EOL"},
		{name: "MariaDB direct banner rejected", version: "10.11.6-MariaDB-log", authLength: 20},
		{name: "Percona fork rejected", version: "8.0.36-28-Percona"},
		{name: "TiDB fork rejected", version: "8.0.11-TiDB-v7.5.1"},
		{name: "Aurora suffix rejected", version: "8.0.mysql_aurora.3.04.0"},
		{name: "Azure suffix rejected", version: "8.0.32-azure"},
		{name: "Amazon RDS suffix rejected", version: "8.0.35-rds"},
		{name: "Ubuntu backport rejected", version: "8.0.36-0ubuntu0.22.04.1"},
		{name: "Debian +deb backport rejected", version: "8.0.36-1+deb12u1"},
		{name: "Debian ~deb backport rejected", version: "8.0.36-1~deb11u1"},
		{name: "RHEL el9 backport rejected", version: "8.0.36-1.el9"},
		{name: "prerelease -rc1 rejected", version: "8.4.5-rc1"},
		{name: "prerelease -dmr rejected", version: "8.0.4-dmr"},
		{name: "prerelease -m15 rejected", version: "5.7.5-m15"},
		{name: "prerelease -alpha rejected", version: "8.4.5-alpha"},
		{name: "2-part version rejected", version: "8.4"},
		{name: "unknown custom suffix rejected", version: "8.4.5-customvendor"},
		{name: "non-MySQL HTTP listener returns inconclusive", rawWire: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")},
		{name: "TLS-wrapped endpoint skipped with 0 dials", version: "8.4.5", tlsTunnel: true},
		{name: "wrong endpoint port skipped before dial", version: "8.4.5", wrongPort: true},
		{name: "forged profile args rejected before dial", version: "8.4.5", forged: true},
		{name: "review not selected keeps lifecycle only", version: "8.0.25-community", reviewOff: true, wantLifecycle: "MYSQL-SERVER-EOL"},
		{name: "review not selected emits nothing for a review-only release", version: "8.4.5", reviewOff: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := tc.rawWire
			verifyZeroBytes := false
			if len(wire) == 0 {
				wire = mysqlReviewGreeting(tc.version, "caching_sha2_password", tc.authLength)
				verifyZeroBytes = true
			}
			srv := startMySQLReviewServer(t, wire, verifyZeroBytes)
			decoy := startMySQLReviewServer(t, mysqlReviewGreeting("8.4.5", "caching_sha2_password", 21), true)
			manager, kv, logger, submitted := mysqlReviewManager(t, catalog, runner, "mysql-rel")

			selectedPort := srv.port
			if tc.wrongPort {
				selectedPort = 1
			}
			review := `"review_affected_releases":true,`
			if tc.reviewOff {
				review = ""
			}
			extra := ""
			if tc.forged {
				extra = `,"server_version":"5.7.10","review":true`
			}
			args := fmt.Sprintf(`%s"endpoint_ip":"127.0.0.1","endpoint_port":%d%s`, review, selectedPort, extra)
			if tc.forged {
				var profile Template
				raw := fmt.Appendf(nil, `{"id":"mysql-rel","name":"forged","type":"custom",
					"enabled_scripts":["scribe:mysql-greeting"],"scan_options":{"scan_types":["vulnerability"]},
					"scribe_policy_args":{"mysql-greeting":{%s}}}`, args)
				if err := json.Unmarshal(raw, &profile); err != nil {
					t.Fatal(err)
				}
				templates := NewTemplateManager(kv)
				if err := templates.CreateTemplate(ctx, &profile); err != nil {
					t.Fatal(err)
				}
				_, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged args escaped admission: %v", err)
				}
				if srv.hits.Load() != 0 || decoy.hits.Load() != 0 {
					t.Fatalf("unexpected dial on forged profile: srv=%d decoy=%d", srv.hits.Load(), decoy.hits.Load())
				}
				return
			}
			plan := mysqlReviewProfile(t, kv, manager, "mysql-rel", args)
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
				t.Fatalf("expected exactly 1 TCP greeting dial for lifecycle and review, got %d", srv.hits.Load())
			}
			if summary := logger.lastScribeResult(); summary != nil {
				if summary["failed"] != 0 || summary["cancelled"] != 0 {
					t.Fatalf("unexpected scribe errors/cancellations: %+v", summary)
				}
			}

			var vulns []sirius.Vulnerability
			switch len(submitted) {
			case 0:
			case 1:
				req := <-submitted
				if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
					t.Fatalf("unexpected sourced submission header: %+v", req)
				}
				vulns = req.Host.Vulnerabilities
			default:
				t.Fatalf("got %d submissions, want at most 1", len(submitted))
			}

			gotByVID := make(map[string]sirius.Vulnerability, len(vulns))
			gotCVEs := []string{}
			gotLifecycle := []string{}
			for _, v := range vulns {
				if strings.HasPrefix(v.VID, "CVE-") {
					t.Fatalf("emitted canonical CVE VID %q; expected SIRIUS-REVIEW-* only", v.VID)
				}
				if v.Metadata["port"] != float64(srv.port) || v.Metadata["protocol"] != "tcp" ||
					v.Metadata["module_id"] != mysqlReviewModuleID || v.Metadata["verdict"] != "unknown" {
					t.Fatalf("unexpected top-level metadata for %s: %#v", v.VID, v.Metadata)
				}
				dataBytes, err := json.Marshal(v.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Fatalf("data exceeded 4 KiB bound: %d bytes", len(dataBytes))
				}
				if data, ok := v.Metadata["data"].(map[string]any); !ok || data["omitted"] == true {
					t.Fatalf("run data omitted for %s: %#v", v.VID, v.Metadata["data"])
				}
				if lifecycle, ok := strings.CutPrefix(v.VID, "SCRIBE-MYSQL-GREETING-"); ok {
					meta := v.Metadata["finding_metadata"].(map[string]any)
					if v.CVEID != "" || meta["catalog_condition_id"] != v.VID || meta["evidence_class"] != "lifecycle" ||
						meta["end_of_support_reached"] != true || v.Metadata["review"] != false ||
						(lifecycle != "MYSQL-SERVER-EOL" && lifecycle != "MARIADB-SERVER-EOL") {
						t.Fatalf("unexpected lifecycle record: %+v", v)
					}
					gotLifecycle = append(gotLifecycle, lifecycle)
					continue
				}
				if !strings.HasPrefix(v.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("unexpected VID: %q", v.VID)
				}
				if v.CVEID != "" || v.RiskScore != 0 || v.CVSSScore != 0 ||
					v.Severity != "informational" || v.Confidence != 0.3 ||
					!slices.Equal(v.Tags, []string{"scribe", "patch-review"}) {
					t.Fatalf("SIRIUS-REVIEW fields mismatch for %s: CVEID=%q RiskScore=%v CVSSScore=%v Severity=%q Confidence=%v Tags=%v",
						v.VID, v.CVEID, v.RiskScore, v.CVSSScore, v.Severity, v.Confidence, v.Tags)
				}
				if v.Metadata["review"] != true || v.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("unexpected review metadata for %s: %#v", v.VID, v.Metadata)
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
			if tc.reviewOff {
				wantSorted = nil
			}
			if len(wantSorted) != 0 || len(gotSorted) != 0 {
				if !reflect.DeepEqual(gotSorted, wantSorted) {
					t.Fatalf("matched CVEs = %v, want %v", gotSorted, wantSorted)
				}
			}
			if calendarFixed {
				var wantLifecycle []string
				if tc.wantLifecycle != "" {
					wantLifecycle = []string{tc.wantLifecycle}
				}
				if !slices.Equal(gotLifecycle, wantLifecycle) {
					t.Fatalf("lifecycle VIDs = %v, want %v", gotLifecycle, wantLifecycle)
				}
			} else if len(gotLifecycle) > 1 {
				t.Fatalf("at most one lifecycle record expected, got %v", gotLifecycle)
			}
		})
	}

	t.Run("review without endpoint binding evaluates each selected endpoint with one dial", func(t *testing.T) {
		first := startMySQLReviewServer(t, mysqlReviewGreeting("8.4.5", "caching_sha2_password", 21), true)
		second := startMySQLReviewServer(t, mysqlReviewGreeting("5.5.48", "caching_sha2_password", 21), true)
		manager, kv, _, submitted := mysqlReviewManager(t, catalog, runner, "mysql-unbound")
		plan := mysqlReviewProfile(t, kv, manager, "mysql-unbound", `"review_affected_releases":true`)
		manager.scribeSelection = plan.scribeSelection
		manager.scribePolicyArgs = plan.scribePolicyArgs
		host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
			{Number: first.port, Protocol: "tcp", State: "open", ServiceName: "mysql"},
			{Number: second.port, Protocol: "tcp", State: "open", ServiceName: "mysql"},
		}}
		reports := inventoryReportTally{}
		manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
		for _, srv := range []*mysqlReviewServer{first, second} {
			if msg := srv.clientBytesErr.Load(); msg != nil {
				t.Fatal(msg)
			}
			if srv.hits.Load() != 1 {
				t.Fatalf("expected exactly 1 dial per endpoint, got %d", srv.hits.Load())
			}
		}
		if len(submitted) != 1 {
			t.Fatalf("got %d submissions, want 1", len(submitted))
		}
		req := <-submitted
		byPort := map[float64]int{}
		for _, v := range req.Host.Vulnerabilities {
			if !strings.HasPrefix(v.VID, "SIRIUS-REVIEW-CVE-") {
				t.Fatalf("unexpected VID %q", v.VID)
			}
			byPort[v.Metadata["port"].(float64)]++
		}
		if byPort[float64(first.port)] != len(cves845) || byPort[float64(second.port)] != len(cves5548) {
			t.Fatalf("records by port = %v", byPort)
		}
	})

	t.Run("spoofed PortFact ignored", func(t *testing.T) {
		srv := startMySQLReviewServer(t, mysqlReviewGreeting("8.4.13", "caching_sha2_password", 21), true)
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
				IDs: []string{mysqlReviewModuleID},
				PolicyArgs: scribe.ProfilePolicyArgs{
					mysqlReviewModuleID: {
						"review_affected_releases": json.RawMessage(`true`),
						"endpoint_ip":              json.RawMessage(`"127.0.0.1"`),
						"endpoint_port":            json.RawMessage(fmt.Sprintf("%d", srv.port)),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || len(records) != 0 {
			t.Fatalf("expected 0 records, got summary=%+v records=%+v", summary, records)
		}
		if srv.hits.Load() != 1 {
			t.Fatalf("expected 1 TCP dial, got %d", srv.hits.Load())
		}
		if msg := srv.clientBytesErr.Load(); msg != nil {
			t.Fatal(msg)
		}
	})

	t.Run("direct RunForHost rejects forged policy args pre-dial", func(t *testing.T) {
		srv := startMySQLReviewServer(t, mysqlReviewGreeting("8.4.5", "caching_sha2_password", 21), true)
		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP:    "127.0.0.1",
				Ports: []scribe.PortFact{{Port: srv.port, Protocol: "tcp", State: "open", Service: "mysql"}},
			},
			scribe.Selection{
				IDs: []string{mysqlReviewModuleID},
				PolicyArgs: scribe.ProfilePolicyArgs{
					mysqlReviewModuleID: {
						"review_affected_releases": json.RawMessage(`true`),
						"forged_arg":               json.RawMessage(`"5.7.10"`),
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

	t.Run("direct lua54 contract", func(t *testing.T) {
		executeSource := func(t *testing.T, source []byte, version string, args map[string]any, port uint16) (sdk.Output, int) {
			t.Helper()
			calls := 0
			rt, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{
				"tcp.exchange": func(_ context.Context, _ sdk.Target, callArgs []any) (any, error) {
					calls++
					if len(callArgs) != 2 || callArgs[0] != "" || callArgs[1].(map[string]any)["frame"] != "mysql_greeting" {
						t.Fatalf("unexpected tcp.exchange args: %#v", callArgs)
					}
					return map[string]any{"server_version": version, "observed_at": "2026-12-11T00:00:00Z"}, nil
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			out, err := rt.Execute(ctx, sdk.Task{
				Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Protocol: "tcp", Port: port, State: "open", Service: "mysql"},
				Script: sdk.Script{ID: mod.ID, Dialect: sdk.Sirius, Source: source, Args: args},
			})
			if err != nil {
				t.Fatalf("Execute error: %v", err)
			}
			return out, calls
		}
		execute := func(t *testing.T, version string, args map[string]any, port uint16) (sdk.Output, int) {
			t.Helper()
			return executeSource(t, mod.Source, version, args, port)
		}
		reviewArgs := map[string]any{"review_affected_releases": true}

		for _, tc := range []struct {
			name             string
			version          string
			wantOutcome      string
			wantReason       string
			wantBackportRisk bool
			wantLifecycle    int
		}{
			{"ubuntu backport", "8.0.36-0ubuntu0.22.04.1", "inconclusive", "backport_risk", true, 0},
			{"debian +deb backport", "8.0.36-1+deb12u1", "inconclusive", "backport_risk", true, 0},
			{"debian ~deb backport", "8.0.36-1~deb11u1", "inconclusive", "backport_risk", true, 0},
			{"rhel el9 backport", "8.0.36-1.el9", "inconclusive", "backport_risk", true, 0},
			{"prerelease rc1", "8.4.5-rc1", "inconclusive", "prerelease_version", false, 0},
			{"prerelease dmr", "8.0.4-dmr", "inconclusive", "prerelease_version", false, 0},
			{"prerelease beta", "8.4.5-beta", "inconclusive", "prerelease_version", false, 0},
			{"prerelease dev", "8.4.5-dev", "inconclusive", "prerelease_version", false, 0},
			{"mariadb fork", "5.5.5-10.6.28-MariaDB", "inconclusive", "non_oracle_mysql_fork", false, 1},
			{"percona fork", "8.0.36-28-Percona", "inconclusive", "non_oracle_mysql_fork", false, 0},
			{"tidb fork", "8.0.11-TiDB-v7.5.1", "inconclusive", "non_oracle_mysql_fork", false, 0},
			{"patched 8.4.13", "8.4.13", "not_matched", "", false, 0},
			{"patched 9.8.0", "9.8.0", "not_matched", "", false, 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out, calls := execute(t, tc.version, reviewArgs, 3306)
				if calls != 1 || out.Skipped || out.Verdict != sdk.Unknown || len(out.Findings) != tc.wantLifecycle {
					t.Fatalf("calls=%d output=%+v", calls, out)
				}
				for _, finding := range out.Findings {
					if finding.Metadata["evidence_class"] != "lifecycle" {
						t.Fatalf("unexpected review finding: %+v", finding)
					}
				}
				data, ok := out.Data.(map[string]any)
				if !ok {
					t.Fatalf("expected map data, got %#v", out.Data)
				}
				review, ok := data["affected_release"].(map[string]any)
				if !ok {
					t.Fatalf("missing affected_release data: %#v", data)
				}
				if review["outcome"] != tc.wantOutcome {
					t.Fatalf("outcome=%#v want=%q data=%#v", review["outcome"], tc.wantOutcome, review)
				}
				if tc.wantReason != "" && review["reason"] != tc.wantReason {
					t.Fatalf("reason=%#v want=%q data=%#v", review["reason"], tc.wantReason, review)
				}
				if tc.wantBackportRisk && review["backport_risk"] != true {
					t.Fatalf("expected backport_risk=true, got %#v", review)
				}
				rawData, err := json.Marshal(data)
				if err != nil || len(rawData) >= 4096 {
					t.Fatalf("data marshal err=%v len=%d", err, len(rawData))
				}
			})
		}

		t.Run("one greeting read serves lifecycle and review", func(t *testing.T) {
			out, calls := execute(t, "8.0.25-community", reviewArgs, 3306)
			if calls != 1 || out.Verdict != sdk.Unknown || len(out.Findings) != 1+len(cves8025) {
				t.Fatalf("calls=%d output=%+v", calls, out)
			}
			if out.Findings[0].ID != "mysql-server-eol" || out.Findings[0].Metadata["evidence_class"] != "lifecycle" {
				t.Fatalf("lifecycle finding must come first: %+v", out.Findings[0])
			}
			for _, finding := range out.Findings[1:] {
				if !strings.HasPrefix(finding.ID, "review-cve-") || finding.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("unexpected review finding: %+v", finding)
				}
			}
			data := out.Data.(map[string]any)
			if data["outcome"] != "matched" || data["affected_release"].(map[string]any)["outcome"] != "review" {
				t.Fatalf("data=%#v", data)
			}
		})

		for _, args := range []map[string]any{nil, {}, {"review_affected_releases": false}} {
			t.Run(fmt.Sprintf("review not selected %v", args), func(t *testing.T) {
				out, calls := execute(t, "8.0.25-community", args, 3306)
				if calls != 1 || out.Verdict != sdk.Unknown || len(out.Findings) != 1 || out.Findings[0].ID != "mysql-server-eol" {
					t.Fatalf("calls=%d output=%+v", calls, out)
				}
				if _, present := out.Data.(map[string]any)["affected_release"]; present {
					t.Fatalf("affected_release data present without selection: %#v", out.Data)
				}
			})
		}

		// Emulate an engine without the release helper (no require("release")
		// and no release global) on a runtime that does provide the greeting
		// frame, so the guard itself, not a missing selector, keeps dials at zero.
		withoutRelease := append([]byte("require = function() error(\"module 'release' not found\") end\nrelease = nil\n"), mod.Source...)
		t.Run("review without release helper fails closed before any dial", func(t *testing.T) {
			out, calls := executeSource(t, withoutRelease, "8.0.25-community", reviewArgs, 3306)
			if calls != 0 || out.Verdict != sdk.Unknown || len(out.Findings) != 0 {
				t.Fatalf("calls=%d output=%+v", calls, out)
			}
			review, _ := out.Data.(map[string]any)["affected_release"].(map[string]any)
			if review["outcome"] != "unavailable" || review["reason"] != "release_module_unavailable" {
				t.Fatalf("data=%#v", out.Data)
			}
		})
		t.Run("lifecycle without release helper keeps its single read", func(t *testing.T) {
			out, calls := executeSource(t, withoutRelease, "8.0.25-community", nil, 3306)
			data := out.Data.(map[string]any)
			if calls != 1 || len(out.Findings) != 0 || data["reason"] != "product_or_release_unavailable" {
				t.Fatalf("calls=%d output=%+v", calls, out)
			}
		})

		t.Run("endpoint binding mismatch skips with 0 dials", func(t *testing.T) {
			out, calls := execute(t, "8.4.5", map[string]any{"review_affected_releases": true, "endpoint_ip": "127.0.0.1", "endpoint_port": int64(3307)}, 3306)
			if !out.Skipped || calls != 0 || len(out.Findings) != 0 {
				t.Fatalf("expected rule skip with 0 calls, got calls=%d out=%+v", calls, out)
			}
			out, calls = execute(t, "8.4.5", map[string]any{"review_affected_releases": true, "endpoint_port": int64(3306)}, 3306)
			if !out.Skipped || calls != 0 {
				t.Fatalf("partial binding must skip with 0 calls, got calls=%d out=%+v", calls, out)
			}
		})
	})
}

// engineProvidesRelease reports whether this scanner's Scribe engine exposes
// require("release").
func engineProvidesRelease(t *testing.T) bool {
	t.Helper()
	rt, err := lua54.NewNative(lua54.Options{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := rt.Execute(context.Background(), sdk.Task{
		Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Protocol: "tcp", Port: 3306},
		Script: sdk.Script{ID: "release-probe", Dialect: sdk.Sirius, Source: []byte(`return { api_version = 1, action = function()
  local ok, lib = pcall(require, "release")
  return { verdict = "unknown", data = { available = ok and type(lib) == "table" } }
end }`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := out.Data.(map[string]any)
	return data["available"] == true
}

func TestMySQLGreetingAffectedReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog, _ := mysqlReviewCatalog(t)
	if engineProvidesRelease(t) {
		// The composed suite covers the guard by hiding the helper; see
		// "review without release helper fails closed before any dial".
		t.Skip("engine provides require(\"release\"); run against a scanner without the release helper")
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	srv := startMySQLReviewServer(t, mysqlReviewGreeting("8.4.5", "caching_sha2_password", 21), true)

	records, summary, err := runner.RunForHost(
		ctx,
		scribe.HostFacts{
			IP:    "127.0.0.1",
			Ports: []scribe.PortFact{{Port: srv.port, Protocol: "tcp", State: "open", Service: "mysql"}},
		},
		scribe.Selection{
			IDs: []string{mysqlReviewModuleID},
			PolicyArgs: scribe.ProfilePolicyArgs{
				mysqlReviewModuleID: {
					"review_affected_releases": json.RawMessage(`true`),
					"endpoint_ip":              json.RawMessage(`"127.0.0.1"`),
					"endpoint_port":            json.RawMessage(fmt.Sprintf("%d", srv.port)),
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

	sm, kv, logger, submitted := mysqlReviewManager(t, catalog, runner, "mysql-fc")
	plan := mysqlReviewProfile(t, kv, sm, "mysql-fc",
		fmt.Sprintf(`"review_affected_releases":true,"endpoint_ip":"127.0.0.1","endpoint_port":%d`, srv.port))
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
