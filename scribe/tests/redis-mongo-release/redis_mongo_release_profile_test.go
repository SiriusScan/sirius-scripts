package scan

import (
	"bytes"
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

type redisMongoPhaseLogger struct {
	memoryScanLogger
	mu     sync.Mutex
	result map[string]any
}

func (l *redisMongoPhaseLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.result = result
}

func (l *redisMongoPhaseLogger) snapshot() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.result
}

func buildRedisServerReply(version string, canaryPath string) []byte {
	body := fmt.Sprintf(
		"# Server\r\nredis_version:%s\r\nredis_mode:standalone\r\nos:Linux 6.8.0\r\ntcp_port:6379\r\nuptime_in_seconds:420\r\nconfig_file:%s\r\n",
		version,
		canaryPath,
	)
	return fmt.Appendf(nil, "$%d\r\n%s\r\n", len(body), body)
}

func TestRedisMongoReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("REDIS_MONGO_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const canaryPath = "/etc/redis/canary-secret.conf"

	for _, tc := range []struct {
		name        string
		productArg  string
		wireReply   []byte
		serviceHint string
		wrongPort   bool
		forged      bool
		expectDial  bool
		wantVersion string
		wantCVEs    []string
	}{
		{
			name:        "redis 4.0.2 multi-CVE match 11218 and 15047",
			productArg:  "redis",
			wireReply:   buildRedisServerReply("4.0.2", canaryPath),
			expectDial:  true,
			wantVersion: "4.0.2",
			wantCVEs:    []string{"CVE-2018-11218", "CVE-2017-15047"},
		},
		{
			name:        "redis 3.2.2 multi-CVE match 11218 and 8339",
			productArg:  "redis",
			wireReply:   buildRedisServerReply("3.2.2", canaryPath),
			expectDial:  true,
			wantVersion: "3.2.2",
			wantCVEs:    []string{"CVE-2018-11218", "CVE-2016-8339"},
		},
		{
			name:        "redis 3.2.11 boundary < 3.2.12",
			productArg:  "redis",
			wireReply:   buildRedisServerReply("3.2.11", canaryPath),
			expectDial:  true,
			wantVersion: "3.2.11",
			wantCVEs:    []string{"CVE-2018-11218"},
		},
		{
			name:       "redis 3.2.12 patched boundary",
			productArg: "redis",
			wireReply:  buildRedisServerReply("3.2.12", canaryPath),
			expectDial: true,
		},
		{
			name:        "redis 4.0.9 boundary < 4.0.10",
			productArg:  "redis",
			wireReply:   buildRedisServerReply("4.0.9", canaryPath),
			expectDial:  true,
			wantVersion: "4.0.9",
			wantCVEs:    []string{"CVE-2018-11218"},
		},
		{
			name:       "redis 4.0.10 patched boundary",
			productArg: "redis",
			wireReply:  buildRedisServerReply("4.0.10", canaryPath),
			expectDial: true,
		},
		{
			name:        "redis 5.0.7 boundary < 5.0.8",
			productArg:  "redis",
			wireReply:   buildRedisServerReply("5.0.7", canaryPath),
			expectDial:  true,
			wantVersion: "5.0.7",
			wantCVEs:    []string{"CVE-2015-8080"},
		},
		{
			name:       "redis 5.0.8 patched boundary",
			productArg: "redis",
			wireReply:  buildRedisServerReply("5.0.8", canaryPath),
			expectDial: true,
		},
		{
			name:       "redis 7.2.4 clean modern release",
			productArg: "redis",
			wireReply:  buildRedisServerReply("7.2.4", canaryPath),
			expectDial: true,
		},
		{
			name:       "redis 5.0-rc1 prerelease ambiguous rejected",
			productArg: "redis",
			wireReply:  buildRedisServerReply("5.0-rc1", canaryPath),
			expectDial: true,
		},
		{
			name:       "redis 5.0.0-rc1 prerelease ambiguous rejected",
			productArg: "redis",
			wireReply:  buildRedisServerReply("5.0.0-rc1", canaryPath),
			expectDial: true,
		},
		{
			name:       "redis backport suffix rejected",
			productArg: "redis",
			wireReply:  buildRedisServerReply("6.0.16-1ubuntu1", canaryPath),
			expectDial: true,
		},
		{
			name:       "redis major.minor-only incomplete rejected",
			productArg: "redis",
			wireReply:  buildRedisServerReply("7.2", canaryPath),
			expectDial: true,
		},
		{
			name:        "redis noauth refused inconclusive",
			productArg:  "redis",
			wireReply:   []byte("-NOAUTH Authentication required.\r\n"),
			serviceHint: "redis",
			expectDial:  true,
		},
		{
			name:       "redis truncated bulk string inconclusive",
			productArg: "redis",
			wireReply:  []byte("$200\r\n# Server\r\nredis_version:4.0.2\r\n"),
			expectDial: true,
		},
		{
			name:       "mongodb product evidence-limited sends zero wire probes",
			productArg: "mongodb",
			expectDial: false,
		},
		{
			name:       "wrong endpoint",
			productArg: "redis",
			wrongPort:  true,
			expectDial: false,
		},
		{
			name:       "forged args rejected pre-dial",
			productArg: "redis",
			forged:     true,
			expectDial: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcpL, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer tcpL.Close()
			port := tcpL.Addr().(*net.TCPAddr).Port

			tcpD, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer tcpD.Close()
			decoyPort := tcpD.Addr().(*net.TCPAddr).Port

			kv := &fakeKVStore{data: map[string]string{"scan:redis-rel": encodeTestScan(t, activeTestScan("redis-rel", 1))}}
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

			logger := &redisMongoPhaseLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "redis-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.forged {
				extra += `,"observed_release":"4.0.2","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"redis-rel","name":"Redis and MongoDB release review","type":"custom",
				"enabled_scripts":["scribe:redis-mongo-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"redis-mongo-release":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":%q%s}}
			}`, selectedPort, tc.productArg, extra)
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
				assertRedisTCPIdle(t, tcpL)
				assertRedisTCPIdle(t, tcpD)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			served := make(chan error, 1)
			if tc.expectDial {
				_ = tcpL.SetDeadline(time.Now().Add(4 * time.Second))
				go func() { served <- serveRedisReleaseFixture(tcpL, tc.wireReply) }()
			}

			svcName := tc.productArg
			if tc.serviceHint != "" {
				svcName = tc.serviceHint
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: svcName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: svcName},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if tc.expectDial {
				if err := <-served; err != nil {
					t.Fatal(err)
				}
			}
			assertRedisTCPIdle(t, tcpL)
			assertRedisTCPIdle(t, tcpD)

			if res := logger.snapshot(); res != nil {
				if res["failed"] != 0 {
					t.Fatalf("unexpected failed count in scribe phase: %#v", res)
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
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), canaryPath) {
				t.Fatalf("submission leaked Redis config_file canary: %s", encoded)
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission header: %+v", req)
			}
			if len(req.Host.Vulnerabilities) != len(tc.wantCVEs) {
				t.Fatalf("got %d vulnerabilities, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantCVEs), req.Host.Vulnerabilities)
			}

			var wantVIDs []string
			for _, cve := range tc.wantCVEs {
				wantVIDs = append(wantVIDs, "SIRIUS-REVIEW-"+cve)
			}
			var gotVIDs []string
			for i, rec := range req.Host.Vulnerabilities {
				if strings.HasPrefix(rec.VID, "CVE-") {
					t.Fatalf("canonical CVE VID emitted: %+v", rec)
				}
				if !strings.HasPrefix(rec.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("finding[%d] VID = %q, want SIRIUS-REVIEW-CVE-*", i, rec.VID)
				}
				if rec.RiskScore != 0 || rec.CVSSScore != 0 || rec.CVEID != "" || rec.Severity != "informational" || rec.Confidence != 0.3 {
					t.Fatalf("finding[%d] review fields mismatch: risk=%v cvss=%v cve=%q sev=%q conf=%v", i, rec.RiskScore, rec.CVSSScore, rec.CVEID, rec.Severity, rec.Confidence)
				}
				if !slices.Equal(rec.Tags, []string{"scribe", "patch-review"}) {
					t.Fatalf("finding[%d] tags = %#v, want [scribe patch-review]", i, rec.Tags)
				}
				if rec.Metadata["port"] != float64(port) || rec.Metadata["protocol"] != "tcp" ||
					rec.Metadata["verdict"] != "unknown" || rec.Metadata["review"] != true ||
					rec.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("finding[%d] top-level metadata mismatch: %#v", i, rec.Metadata)
				}
				dataBytes, err := json.Marshal(rec.Metadata["data"])
				if err != nil || len(dataBytes) >= 4096 {
					t.Fatalf("finding[%d] data bytes invalid or >=4KiB (%d): %v", i, len(dataBytes), err)
				}
				fm, ok := rec.Metadata["finding_metadata"].(map[string]any)
				if !ok {
					t.Fatalf("finding[%d] missing finding_metadata: %#v", i, rec.Metadata)
				}
				cve := strings.TrimPrefix(rec.VID, "SIRIUS-REVIEW-")
				if fm["evidence_class"] != "affected_release" || fm["review"] != true ||
					fm["related_cve"] != cve || fm["advisory_id"] != cve ||
					fm["product"] != "redis" || fm["observed_release"] != tc.wantVersion ||
					fm["match_outcome"] != "unknown" || fm["match_reason"] != "prerequisites_unverified" ||
					fm["exploitation_verified"] != false || fm["backport_risk"] != false {
					t.Fatalf("finding[%d] finding_metadata mismatch = %#v", i, fm)
				}
				gotVIDs = append(gotVIDs, rec.VID)
			}
			slices.Sort(gotVIDs)
			slices.Sort(wantVIDs)
			if !slices.Equal(gotVIDs, wantVIDs) {
				t.Fatalf("got VIDs = %v, want %v", gotVIDs, wantVIDs)
			}
		})
	}
}

func TestRedisMongoReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("REDIS_MONGO_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	tcpL, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpL.Close()
	port := tcpL.Addr().(*net.TCPAddr).Port

	tcpD, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpD.Close()
	decoyPort := tcpD.Addr().(*net.TCPAddr).Port

	kv := &fakeKVStore{data: map[string]string{"scan:redis-fc": encodeTestScan(t, activeTestScan("redis-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			submitted <- request
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	logger := &redisMongoPhaseLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "redis-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"redis-fc","name":"Redis fail-closed","type":"custom",
		"enabled_scripts":["scribe:redis-mongo-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"redis-mongo-release":{"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":"redis"}}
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

	records, summary, err := runner.RunForHost(
		ctx,
		scribe.HostFacts{
			IP: "127.0.0.1",
			Ports: []scribe.PortFact{
				{Port: port, Protocol: "tcp", State: "open", Service: "redis"},
			},
		},
		scribe.Selection{
			IDs:        plan.scribeSelection,
			PolicyArgs: plan.scribePolicyArgs,
		},
	)
	if err != nil {
		t.Fatalf("RunForHost error: %v", err)
	}
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("expected fail-closed unknown with 0 errors/records, got summary=%+v records=%+v", summary, records)
	}

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "redis"},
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
	assertRedisTCPIdle(t, tcpL)
	assertRedisTCPIdle(t, tcpD)
}

func serveRedisReleaseFixture(listener *net.TCPListener, reply []byte) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	wantInfo := "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n"
	req := make([]byte, len(wantInfo))
	if _, err := io.ReadFull(conn, req); err != nil {
		return err
	}
	if string(req) != wantInfo {
		return fmt.Errorf("unexpected Redis command %q", req)
	}
	if _, err := conn.Write(reply); err != nil {
		return err
	}
	wantQuit := "*1\r\n$4\r\nQUIT\r\n"
	quitBuf := make([]byte, len(wantQuit))
	if _, err := io.ReadFull(conn, quitBuf); err != nil {
		return err
	}
	if string(quitBuf) != wantQuit {
		return fmt.Errorf("unexpected Redis QUIT %q", quitBuf)
	}
	if bytes.HasPrefix(reply, []byte("$")) {
		_, _ = io.WriteString(conn, "+OK\r\n")
	}
	return conn.CloseWrite()
}

func assertRedisTCPIdle(t *testing.T, listener *net.TCPListener) {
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
