package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

type phpReleasePhaseLogger struct {
	memoryScanLogger
	mu     sync.Mutex
	result map[string]any
}

func (l *phpReleasePhaseLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.result = result
}

func (l *phpReleasePhaseLogger) snapshot() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.result
}

func TestPHPReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("PHP_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const canaryBody = "CANARY_PHP_APP_SESSION_SECRET"

	for _, tc := range []struct {
		name        string
		xPoweredBy  string
		serverHdr   string
		pathArg     string
		wantURI     string
		serviceHint string
		wrongPort   bool
		forged      bool
		wantVersion string
		wantCVEs    []string
		wantMatched map[string]bool
	}{
		{
			name:        "php 8.5.0 multi-CVE with exact 8.5.0 and core matched",
			xPoweredBy:  "PHP/8.5.0",
			serverHdr:   "nginx/1.28.0",
			wantURI:     "/",
			wantVersion: "8.5.0",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-17544",
				"CVE-2026-6104", "CVE-2026-6722", "CVE-2026-7261", "CVE-2026-7263",
				"CVE-2026-7568", "CVE-2025-14177", "CVE-2025-14178", "CVE-2025-14180",
			},
			wantMatched: map[string]bool{
				"CVE-2025-14178": true,
			},
		},
		{
			name:        "php 8.5.1 boundary excludes 8.5.0 exact and <8.5.1",
			xPoweredBy:  "PHP/8.5.1",
			serverHdr:   "nginx/1.28.0",
			pathArg:     "/index.php",
			wantURI:     "/index.php",
			wantVersion: "8.5.1",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-17544",
				"CVE-2026-6104", "CVE-2026-6722", "CVE-2026-7261", "CVE-2026-7263",
				"CVE-2026-7568",
			},
		},
		{
			name:        "php 8.5.10 on Windows matches windows-only CVE-2026-17545",
			xPoweredBy:  "PHP/8.5.10",
			serverHdr:   "Microsoft-IIS/10.0",
			wantURI:     "/",
			wantVersion: "8.5.10",
			wantCVEs:    []string{"CVE-2026-17545"},
		},
		{
			name:       "php 8.5.10 on Unix excludes windows-only CVE-2026-17545",
			xPoweredBy: "PHP/8.5.10",
			serverHdr:  "Apache/2.4.62 (Unix)",
			wantURI:    "/",
		},
		{
			name:       "php 8.5.11 on Windows patched boundary",
			xPoweredBy: "PHP/8.5.11",
			serverHdr:  "Microsoft-IIS/10.0",
			wantURI:    "/",
		},
		{
			name:        "php 8.3.30 in Server header on NetBSD matches CVE-2026-7258",
			serverHdr:   "Apache/2.4.62 (NetBSD) PHP/8.3.30",
			wantURI:     "/",
			wantVersion: "8.3.30",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-6722",
				"CVE-2026-7258", "CVE-2026-7261", "CVE-2026-7568",
			},
		},
		{
			name:        "php 8.4.4 multi-CVE with core matched CVE-2024-11235 and CVE-2025-14178",
			xPoweredBy:  "PHP/8.4.4",
			wantURI:     "/",
			wantVersion: "8.4.4",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-17544",
				"CVE-2026-6104", "CVE-2026-6722", "CVE-2026-7261", "CVE-2026-7263",
				"CVE-2026-7568", "CVE-2024-11235", "CVE-2025-1217", "CVE-2025-1219",
				"CVE-2025-1220", "CVE-2025-14177", "CVE-2025-14178", "CVE-2025-14180",
				"CVE-2025-1734", "CVE-2025-1735", "CVE-2025-1736", "CVE-2025-1861",
				"CVE-2025-6491",
			},
			wantMatched: map[string]bool{
				"CVE-2024-11235": true,
				"CVE-2025-14178": true,
			},
		},
		{
			name:        "php 8.2.2 multi-CVE boundary excludes <8.2.2 and keeps CVE-2023-0662",
			xPoweredBy:  "PHP/8.2.2",
			wantURI:     "/",
			wantVersion: "8.2.2",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-6722",
				"CVE-2026-7261", "CVE-2026-7568", "CVE-2025-1217", "CVE-2025-1219",
				"CVE-2025-1220", "CVE-2025-14177", "CVE-2025-14178", "CVE-2025-14180",
				"CVE-2025-1734", "CVE-2025-1735", "CVE-2025-1736", "CVE-2025-1861",
				"CVE-2025-6491", "CVE-2024-11233", "CVE-2024-11234", "CVE-2024-11236",
				"CVE-2024-1874", "CVE-2024-4577", "CVE-2024-5458", "CVE-2024-8927",
				"CVE-2024-8932", "CVE-2023-0662", "CVE-2023-3823", "CVE-2023-3824",
			},
			wantMatched: map[string]bool{
				"CVE-2025-14178": true,
				"CVE-2023-0662":  true,
			},
		},
		{
			name:       "php 8.4.26 patched boundary",
			xPoweredBy: "PHP/8.4.26",
			wantURI:    "/",
		},
		{
			name:       "backport rejection ubuntu suffix",
			xPoweredBy: "PHP/8.1.2-1ubuntu2.14",
			wantURI:    "/",
		},
		{
			name:       "backport rejection deb12 suffix",
			xPoweredBy: "PHP/8.2.12+deb12u1",
			wantURI:    "/",
		},
		{
			name:       "backport rejection remi el8 suffix",
			xPoweredBy: "PHP/8.3.10-1.el8.remi",
			wantURI:    "/",
		},
		{
			name:       "backport rejection debian comment",
			xPoweredBy: "PHP/8.3.10 (Debian)",
			wantURI:    "/",
		},
		{
			name:       "backport rejection ubuntu comment in Server header",
			xPoweredBy: "PHP/8.3.10",
			serverHdr:  "Apache/2.4.58 (Ubuntu)",
			wantURI:    "/",
		},
		{
			name:       "major.minor-only PHP/8.1 rejected",
			xPoweredBy: "PHP/8.1",
			wantURI:    "/",
		},
		{
			name:       "prerelease PHP/8.3.0RC1 rejected",
			xPoweredBy: "PHP/8.3.0RC1",
			wantURI:    "/",
		},
		{
			name:       "conflicting X-Powered-By and Server versions rejected",
			xPoweredBy: "PHP/8.3.10",
			serverHdr:  "Apache/2.4.58 (Unix) PHP/8.2.15",
			wantURI:    "/",
		},
		{
			name:        "hidden PHP header ignores service hint",
			xPoweredBy:  "Express",
			serviceHint: "php",
			wantURI:     "/",
		},
		{
			name:      "wrong endpoint",
			wrongPort: true,
		},
		{
			name:   "forged args rejected pre-dial",
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var badReq atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != http.MethodGet {
					badReq.Store(fmt.Sprintf("got method %s, want GET", r.Method))
				}
				if tc.wantURI != "" && r.URL.RequestURI() != tc.wantURI {
					badReq.Store(fmt.Sprintf("got URI %q, want %q", r.URL.RequestURI(), tc.wantURI))
				}
				if tc.xPoweredBy != "" {
					w.Header().Set("X-Powered-By", tc.xPoweredBy)
				}
				if tc.serverHdr != "" {
					w.Header().Set("Server", tc.serverHdr)
				}
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html><body>" + canaryBody + "</body></html>"))
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			var decoyHits atomic.Int32
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.Header().Set("X-Powered-By", "PHP/8.5.0")
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:php-rel": encodeTestScan(t, activeTestScan("php-rel", 1))}}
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

			logger := &phpReleasePhaseLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "php-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.pathArg != "" {
				extra += fmt.Sprintf(`,"path":%q`, tc.pathArg)
			}
			if tc.forged {
				extra += `,"version":"8.4.4","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"php-rel","name":"PHP runtime release review","type":"custom",
				"enabled_scripts":["scribe:php-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"php-release":{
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
					t.Fatalf("forged evidence escaped admission: %v", err)
				}
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits on forged profile, got %d", hits.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			svcName := "http"
			if tc.serviceHint != "" {
				svcName = tc.serviceHint
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: svcName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badReq.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server hit %d times", decoyHits.Load())
			}
			if tc.wrongPort {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits on wrong port, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected 1 hit, got %d", hits.Load())
			}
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
			if strings.Contains(string(encoded), canaryBody) {
				t.Fatalf("submission leaked canary body: %s", encoded)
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
				wantOutcome := "unknown"
				wantReason := "prerequisites_unverified"
				if tc.wantMatched[cve] {
					wantOutcome = "matched"
					wantReason = "release_in_range"
				}
				if fm["evidence_class"] != "affected_release" || fm["review"] != true ||
					fm["related_cve"] != cve || fm["advisory_id"] != cve ||
					fm["product"] != "php" || fm["observed_release"] != tc.wantVersion ||
					fm["match_outcome"] != wantOutcome || fm["match_reason"] != wantReason ||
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

func TestPHPReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("PHP_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("X-Powered-By", "PHP/8.4.4")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	var decoyHits atomic.Int32
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyHits.Add(1)
		w.Header().Set("X-Powered-By", "PHP/8.5.0")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoy.Close()
	du, _ := url.Parse(decoy.URL)
	decoyPort, _ := strconv.Atoi(du.Port())

	kv := &fakeKVStore{data: map[string]string{"scan:php-fc": encodeTestScan(t, activeTestScan("php-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			submitted <- request
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	logger := &phpReleasePhaseLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "php-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"php-fc","name":"PHP fail-closed","type":"custom",
		"enabled_scripts":["scribe:php-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"php-release":{"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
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
				{Port: port, Protocol: "tcp", State: "open", Service: "http"},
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
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
		{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	if len(submitted) != 0 {
		t.Fatalf("unexpected submission in fail-closed mode: %+v", <-submitted)
	}
	if reports != (inventoryReportTally{}) {
		t.Fatalf("expected zero inventoryReportTally in fail-closed mode, got %v", reports)
	}
	if hits.Load() != 0 || decoyHits.Load() != 0 {
		t.Fatalf("expected 0 dials when release helper absent, got hits=%d decoy=%d", hits.Load(), decoyHits.Load())
	}
}
