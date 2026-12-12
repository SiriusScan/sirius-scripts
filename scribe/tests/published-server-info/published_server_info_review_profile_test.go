package scan

import (
	"context"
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
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

// Saved-profile loopback suite for the affected-release review folded into
// published-server-info (ported from redis-mongo-release). The module selects
// TCP 6379 (redis) and, with review selected, TCP 27017 (mongodb), so these
// fixtures bind those loopback ports and require them to be free.

const (
	pubInfoModule   = "published-server-info"
	pubInfoHello    = "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n"
	pubInfoInfo     = "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n"
	pubInfoQuit     = "*1\r\n$4\r\nQUIT\r\n"
	pubInfoEOLVID   = "SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL"
	pubInfoCanary   = "/etc/redis/canary-secret.conf"
	pubInfoUnknown  = "-ERR unknown command 'HELLO', with args beginning with: '3' \r\n"
	pubInfoNoAuth   = "-NOAUTH Authentication required.\r\n"
	pubInfoPolicyAt = "2026-08-18T03:15:58Z"
	pubInfoRefresh  = "2027-01-01T00:00:00Z"
)

type pubInfoPhaseLogger struct {
	memoryScanLogger
	mu     sync.Mutex
	result map[string]any
}

func (l *pubInfoPhaseLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.result = result
}

func (l *pubInfoPhaseLogger) snapshot() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.result
}

func pubInfoHelloReply(product, version string) string {
	return fmt.Sprintf("%%7\r\n$6\r\nserver\r\n$%d\r\n%s\r\n$7\r\nversion\r\n$%d\r\n%s\r\n",
		len(product), product, len(version), version) +
		"$5\r\nproto\r\n:3\r\n$2\r\nid\r\n:1\r\n$4\r\nmode\r\n$10\r\nstandalone\r\n" +
		"$4\r\nrole\r\n$6\r\nmaster\r\n$7\r\nmodules\r\n*0\r\n"
}

func pubInfoInfoReply(version string) string {
	body := fmt.Sprintf(
		"# Server\r\nredis_version:%s\r\nredis_mode:standalone\r\nos:Linux 6.8.0\r\ntcp_port:6379\r\nuptime_in_seconds:420\r\nconfig_file:%s\r\n",
		version, pubInfoCanary)
	return fmt.Sprintf("$%d\r\n%s\r\n", len(body), body)
}

// serve answers one HELLO connection and, when info is non-empty, one
// INFO server + QUIT connection. Any other request fails the fixture.
func pubInfoServe(listener *net.TCPListener, helloReply, infoReply string) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return fmt.Errorf("HELLO connection: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	got := make([]byte, len(pubInfoHello))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != pubInfoHello {
		conn.Close()
		return fmt.Errorf("first request=%q err=%v, want HELLO 3", got, err)
	}
	if _, err := io.WriteString(conn, helloReply); err != nil {
		conn.Close()
		return err
	}
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || (err != io.EOF && !strings.Contains(fmt.Sprint(err), "reset")) {
		conn.Close()
		return fmt.Errorf("expected client close after HELLO, got %d bytes and %v", n, err)
	}
	conn.Close()
	if infoReply == "" {
		return nil
	}

	conn, err = listener.AcceptTCP()
	if err != nil {
		return fmt.Errorf("INFO connection: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	got = make([]byte, len(pubInfoInfo))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != pubInfoInfo {
		return fmt.Errorf("second request=%q err=%v, want INFO server", got, err)
	}
	if _, err := io.WriteString(conn, infoReply); err != nil {
		return err
	}
	got = make([]byte, len(pubInfoQuit))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != pubInfoQuit {
		return fmt.Errorf("third request=%q err=%v, want QUIT", got, err)
	}
	if strings.HasPrefix(infoReply, "$") {
		_, _ = io.WriteString(conn, "+OK\r\n")
	}
	return conn.CloseWrite()
}

func pubInfoAssertIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	_ = listener.SetDeadline(time.Now().Add(20 * time.Millisecond))
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected TCP connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}

func pubInfoRuntime(t *testing.T) (*scribe.Catalog, *scribe.Runner) {
	t.Helper()
	root := os.Getenv("PUBLISHED_SERVER_INFO_REPO")
	if root == "" {
		t.Skip("set PUBLISHED_SERVER_INFO_REPO to the registered scripts checkout")
	}
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	return catalog, runner
}

func pubInfoListen(t *testing.T, port int) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("loopback TCP %d must be free for this fixture: %v", port, err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func TestPublishedServerInfoReviewSavedProfile(t *testing.T) {
	ctx := context.Background()
	catalog, runner := pubInfoRuntime(t)
	redis := pubInfoListen(t, 6379)
	mongo := pubInfoListen(t, 27017)
	decoy := pubInfoListen(t, 0)
	decoyPort := decoy.Addr().(*net.TCPAddr).Port

	now := time.Now().UTC().Format(time.RFC3339)
	lifecycleWindow := now >= pubInfoPolicyAt && now < pubInfoRefresh

	for _, tc := range []struct {
		name        string
		args        string // policy args JSON object; empty selects defaults
		helloReply  string // empty: no Redis dial expected
		infoReply   string // empty: no INFO fallback expected
		mongoTarget bool
		decoyOnly   bool
		forged      bool
		lifecycle   bool
		wantVersion string
		wantSource  string
		wantCVEs    []string
	}{
		// Source-module coverage: pre-6.0 Redis does not answer HELLO 3, so the
		// review sends its one bounded INFO server exchange.
		{name: "redis 4.0.2 multi-CVE match 11218 and 15047", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("4.0.2"), wantVersion: "4.0.2",
			wantSource: "redis_info_server", wantCVEs: []string{"CVE-2018-11218", "CVE-2017-15047"}},
		{name: "redis 3.2.2 multi-CVE match 11218 and 8339", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("3.2.2"), wantVersion: "3.2.2",
			wantSource: "redis_info_server", wantCVEs: []string{"CVE-2018-11218", "CVE-2016-8339"}},
		{name: "redis 3.2.11 boundary < 3.2.12", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("3.2.11"), wantVersion: "3.2.11",
			wantSource: "redis_info_server", wantCVEs: []string{"CVE-2018-11218"}},
		{name: "redis 3.2.12 patched boundary", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("3.2.12")},
		{name: "redis 4.0.9 boundary < 4.0.10", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("4.0.9"), wantVersion: "4.0.9",
			wantSource: "redis_info_server", wantCVEs: []string{"CVE-2018-11218"}},
		{name: "redis 4.0.10 patched boundary", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("4.0.10")},
		{name: "redis 5.0.7 boundary < 5.0.8", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("5.0.7"), wantVersion: "5.0.7",
			wantSource: "redis_info_server", wantCVEs: []string{"CVE-2015-8080"}},
		{name: "redis 5.0.8 patched boundary", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("5.0.8")},
		{name: "redis 2.8.23 boundary < 2.8.24", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("2.8.23"), wantVersion: "2.8.23",
			wantSource: "redis_info_server", wantCVEs: []string{"CVE-2018-11218", "CVE-2015-8080"}},
		{name: "redis 7.2.4 clean modern release via INFO", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("7.2.4")},
		{name: "redis 5.0-rc1 prerelease ambiguous rejected", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("5.0-rc1")},
		{name: "redis 5.0.0-rc1 prerelease ambiguous rejected", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("5.0.0-rc1")},
		{name: "redis backport suffix rejected", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("4.0.2-1ubuntu1")},
		{name: "redis major.minor-only incomplete rejected", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: pubInfoInfoReply("4.0")},
		{name: "redis noauth refused inconclusive", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoNoAuth, infoReply: pubInfoNoAuth},
		{name: "redis truncated bulk string inconclusive", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoUnknown, infoReply: "$200\r\n# Server\r\nredis_version:4.0.2\r\n"},

		// HELLO reuse: a server that answers HELLO 3 supplies both decisions
		// from one request.
		{name: "HELLO 7.0.15 lifecycle and clean review from one request", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoHelloReply("redis", "7.0.15"), lifecycle: true},
		{name: "HELLO 4.0.2 review without INFO", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoHelloReply("redis", "4.0.2"), wantVersion: "4.0.2",
			wantSource: "redis_hello_resp3", wantCVEs: []string{"CVE-2018-11218", "CVE-2017-15047"}},
		{name: "HELLO Valkey compatibility declaration", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoHelloReply("valkey", "7.2.4")},
		{name: "HELLO backport-suffixed declaration rejected", args: `{"review_affected_releases":true}`,
			helloReply: pubInfoHelloReply("redis", "4.0.2-1ubuntu1")},

		// Default behavior is the lifecycle module: one HELLO, no review, no INFO.
		{name: "default lifecycle", helloReply: pubInfoHelloReply("redis", "7.0.15"), lifecycle: true},
		{name: "explicit false lifecycle", args: `{"review_affected_releases":false}`,
			helloReply: pubInfoHelloReply("redis", "7.0.15"), lifecycle: true},
		{name: "default does not fall back to INFO", helloReply: pubInfoUnknown},
		{name: "default does not review HELLO 4.0.2", helloReply: pubInfoHelloReply("redis", "4.0.2")},

		// MongoDB Server stays evidence-limited and is never dialed.
		{name: "mongodb evidence-limited sends zero wire probes", args: `{"review_affected_releases":true}`,
			mongoTarget: true},
		{name: "mongodb ignored by default", mongoTarget: true},
		{name: "redis on unselected port", args: `{"review_affected_releases":true}`, decoyOnly: true},
		{name: "forged args rejected pre-dial", forged: true,
			args: `{"review_affected_releases":true,"observed_release":"4.0.2","review":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kv := &fakeKVStore{data: map[string]string{"scan:pub-info": encodeTestScan(t, activeTestScan("pub-info", 1))}}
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

			logger := &pubInfoPhaseLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "pub-info", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}
			policy := ""
			if tc.args != "" {
				policy = fmt.Sprintf(`,"scribe_policy_args":{%q:%s}`, pubInfoModule, tc.args)
			}
			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"pub-info","name":"Redis lifecycle and release review","type":"custom",
				"enabled_scripts":["scribe:%s"],
				"scan_options":{"scan_types":["vulnerability"]}%s
			}`, pubInfoModule, policy)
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
				pubInfoAssertIdle(t, redis)
				pubInfoAssertIdle(t, mongo)
				pubInfoAssertIdle(t, decoy)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			served := make(chan error, 1)
			if tc.helloReply != "" {
				_ = redis.SetDeadline(time.Now().Add(4 * time.Second))
				go func() { served <- pubInfoServe(redis, tc.helloReply, tc.infoReply) }()
			}

			var ports []sirius.Port
			switch {
			case tc.mongoTarget:
				ports = []sirius.Port{{Number: 27017, Protocol: "tcp", State: "open", ServiceName: "mongodb"}}
			case !tc.decoyOnly:
				ports = []sirius.Port{{Number: 6379, Protocol: "tcp", State: "open", ServiceName: "redis"}}
			}
			ports = append(ports, sirius.Port{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "redis"})
			host := sirius.Host{IP: "127.0.0.1", Ports: ports}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if tc.helloReply != "" {
				if err := <-served; err != nil {
					t.Fatal(err)
				}
			}
			pubInfoAssertIdle(t, redis)
			pubInfoAssertIdle(t, mongo)
			pubInfoAssertIdle(t, decoy)

			if res := logger.snapshot(); res != nil && res["failed"] != 0 {
				t.Fatalf("unexpected failed count in scribe phase: %#v", res)
			}

			wantLifecycle := tc.lifecycle && lifecycleWindow
			if len(tc.wantCVEs) == 0 && !wantLifecycle {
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
			if strings.Contains(string(encoded), pubInfoCanary) || strings.Contains(string(encoded), "config_file") {
				t.Fatalf("submission leaked Redis INFO config_file: %s", encoded)
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission header: %+v", req)
			}
			var wantVIDs []string
			if wantLifecycle {
				wantVIDs = append(wantVIDs, pubInfoEOLVID)
			}
			for _, cve := range tc.wantCVEs {
				wantVIDs = append(wantVIDs, "SIRIUS-REVIEW-"+cve)
			}
			var gotVIDs []string
			for i, rec := range req.Host.Vulnerabilities {
				gotVIDs = append(gotVIDs, rec.VID)
				if rec.Metadata["port"] != float64(6379) || rec.Metadata["protocol"] != "tcp" || rec.Metadata["verdict"] != "unknown" {
					t.Fatalf("finding[%d] endpoint metadata mismatch: %#v", i, rec.Metadata)
				}
				dataBytes, err := json.Marshal(rec.Metadata["data"])
				if err != nil || len(dataBytes) >= 4096 {
					t.Fatalf("finding[%d] data bytes invalid or >=4KiB (%d): %v", i, len(dataBytes), err)
				}
				fm, ok := rec.Metadata["finding_metadata"].(map[string]any)
				if !ok {
					t.Fatalf("finding[%d] missing finding_metadata: %#v", i, rec.Metadata)
				}
				if rec.VID == pubInfoEOLVID {
					if rec.CVEID != "" || fm["evidence_class"] != "lifecycle" || fm["catalog_condition_id"] != pubInfoEOLVID ||
						fm["release"] != "7.0.15" || fm["running_product_verified"] != false {
						t.Fatalf("lifecycle record mismatch: %+v", rec)
					}
					continue
				}
				if strings.HasPrefix(rec.VID, "CVE-") || !strings.HasPrefix(rec.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("finding[%d] VID = %q, want SIRIUS-REVIEW-CVE-*", i, rec.VID)
				}
				if rec.RiskScore != 0 || rec.CVSSScore != 0 || rec.CVEID != "" || rec.Severity != "informational" || rec.Confidence != 0.3 {
					t.Fatalf("finding[%d] review fields mismatch: risk=%v cvss=%v cve=%q sev=%q conf=%v", i, rec.RiskScore, rec.CVSSScore, rec.CVEID, rec.Severity, rec.Confidence)
				}
				if !slices.Equal(rec.Tags, []string{"scribe", "patch-review"}) {
					t.Fatalf("finding[%d] tags = %#v, want [scribe patch-review]", i, rec.Tags)
				}
				if rec.Metadata["review"] != true || rec.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("finding[%d] top-level metadata mismatch: %#v", i, rec.Metadata)
				}
				cve := strings.TrimPrefix(rec.VID, "SIRIUS-REVIEW-")
				if fm["evidence_class"] != "affected_release" || fm["review"] != true ||
					fm["related_cve"] != cve || fm["advisory_id"] != cve ||
					fm["product"] != "redis" || fm["observed_release"] != tc.wantVersion ||
					fm["source_kind"] != tc.wantSource ||
					fm["match_outcome"] != "unknown" || fm["match_reason"] != "prerequisites_unverified" ||
					fm["exploitation_verified"] != false || fm["backport_risk"] != false {
					t.Fatalf("finding[%d] finding_metadata mismatch = %#v", i, fm)
				}
			}
			slices.Sort(gotVIDs)
			slices.Sort(wantVIDs)
			if !slices.Equal(gotVIDs, wantVIDs) {
				t.Fatalf("got VIDs = %v, want %v", gotVIDs, wantVIDs)
			}
		})
	}
}

// Without require("release") (Community main), selecting review must make zero
// dials and produce zero records and zero task failures.
func TestPublishedServerInfoReviewFailClosed(t *testing.T) {
	ctx := context.Background()
	catalog, runner := pubInfoRuntime(t)
	redis := pubInfoListen(t, 6379)
	mongo := pubInfoListen(t, 27017)
	decoy := pubInfoListen(t, 0)
	decoyPort := decoy.Addr().(*net.TCPAddr).Port

	kv := &fakeKVStore{data: map[string]string{"scan:pub-info-fc": encodeTestScan(t, activeTestScan("pub-info-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			submitted <- request
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	manager := &ScanManager{
		ctx: ctx, currentScanID: "pub-info-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &pubInfoPhaseLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"pub-info-fc","name":"Redis review fail-closed","type":"custom",
		"enabled_scripts":["scribe:%s"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{%q:{"review_affected_releases":true}}
	}`, pubInfoModule, pubInfoModule)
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

	records, summary, err := runner.RunForHost(ctx,
		scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{
			{Port: 6379, Protocol: "tcp", State: "open", Service: "redis"},
			{Port: 27017, Protocol: "tcp", State: "open", Service: "mongodb"},
		}},
		scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs},
	)
	if err != nil {
		t.Fatalf("RunForHost error: %v", err)
	}
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 2 || len(records) != 0 {
		t.Fatalf("expected fail-closed unknown with 0 errors/records, got summary=%+v records=%+v", summary, records)
	}

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
		{Number: 6379, Protocol: "tcp", State: "open", ServiceName: "redis"},
		{Number: 27017, Protocol: "tcp", State: "open", ServiceName: "mongodb"},
		{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "redis"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	if len(submitted) != 0 {
		t.Fatalf("unexpected submission in fail-closed mode: %+v", <-submitted)
	}
	if reports != (inventoryReportTally{}) {
		t.Fatalf("expected zero inventoryReportTally in fail-closed mode, got %v", reports)
	}
	pubInfoAssertIdle(t, redis)
	pubInfoAssertIdle(t, mongo)
	pubInfoAssertIdle(t, decoy)
}
