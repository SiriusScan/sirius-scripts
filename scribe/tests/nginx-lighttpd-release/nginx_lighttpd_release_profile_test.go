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

type nginxLighttpdPhaseLogger struct {
	memoryScanLogger
	mu     sync.Mutex
	result map[string]any
}

func (l *nginxLighttpdPhaseLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.result = result
}

func (l *nginxLighttpdPhaseLogger) snapshot() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.result
}

func TestNginxLighttpdReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("NGINX_LIGHTTPD_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const canaryHeader = "canary-internal-nginx-build-token"

	for _, tc := range []struct {
		name         string
		serverHeader string
		productArg   string
		pathArg      string
		wantURI      string
		serviceHint  string
		wrongPort    bool
		forged       bool
		wantProduct  string
		wantVersion  string
		wantCVEs     []string
		wantMatched  map[string]bool
	}{
		{
			name:         "nginx 1.25.3 mainline multi-CVE match including exact 24989",
			serverHeader: "nginx/1.25.3",
			wantURI:      "/",
			wantProduct:  "nginx",
			wantVersion:  "1.25.3",
			wantCVEs: []string{
				"CVE-2026-113425", "CVE-2026-15176", "CVE-2026-42055", "CVE-2026-42533",
				"CVE-2026-42945", "CVE-2026-48142", "CVE-2026-56434", "CVE-2026-60005",
				"CVE-2025-53859", "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634",
				"CVE-2026-1642", "CVE-2026-121810", "CVE-2026-27651", "CVE-2026-27654",
				"CVE-2026-28753", "CVE-2024-24989", "CVE-2024-24990",
			},
			wantMatched: map[string]bool{
				"CVE-2026-15176": true,
				"CVE-2026-1642":  true,
			},
		},
		{
			name:         "nginx 1.30.6 stable boundary",
			serverHeader: "nginx/1.30.6",
			productArg:   "nginx",
			pathArg:      "/healthz",
			wantURI:      "/healthz",
			wantProduct:  "nginx",
			wantVersion:  "1.30.6",
			wantCVEs: []string{
				"CVE-2026-113425", "CVE-2026-123007", "CVE-2026-123633",
				"CVE-2026-123634", "CVE-2026-121810",
			},
		},
		{
			name:         "nginx 1.30.7 patched stable boundary",
			serverHeader: "nginx/1.30.7",
			wantURI:      "/",
		},
		{
			name:         "nginx 1.31.1 mainline inclusive boundary",
			serverHeader: "nginx/1.31.1",
			wantURI:      "/",
			wantProduct:  "nginx",
			wantVersion:  "1.31.1",
			wantCVEs: []string{
				"CVE-2026-113425", "CVE-2026-15176", "CVE-2026-42055", "CVE-2026-42530",
				"CVE-2026-42533", "CVE-2026-48142", "CVE-2026-56434", "CVE-2026-60005",
				"CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634", "CVE-2026-121810",
			},
			wantMatched: map[string]bool{
				"CVE-2026-15176": true,
			},
		},
		{
			name:         "nginx 1.31.2 mainline boundary excludes 1.31.1 and <1.31.2",
			serverHeader: "nginx/1.31.2",
			wantURI:      "/",
			wantProduct:  "nginx",
			wantVersion:  "1.31.2",
			wantCVEs: []string{
				"CVE-2026-113425", "CVE-2026-15176", "CVE-2026-42533", "CVE-2026-56434",
				"CVE-2026-60005", "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634",
				"CVE-2026-121810",
			},
			wantMatched: map[string]bool{
				"CVE-2026-15176": true,
			},
		},
		{
			name:         "nginx 1.31.9 patched mainline boundary",
			serverHeader: "nginx/1.31.9",
			wantURI:      "/",
		},
		{
			name:         "lighttpd 1.4.33 inclusive boundary matches all 4",
			serverHeader: "lighttpd/1.4.33",
			productArg:   "lighttpd",
			wantURI:      "/",
			wantProduct:  "lighttpd",
			wantVersion:  "1.4.33",
			wantCVEs:     []string{"CVE-2018-19052", "CVE-2015-3200", "CVE-2014-2323", "CVE-2013-4508"},
		},
		{
			name:         "lighttpd 1.4.35 boundary keeps <=1.4.35 and excludes <1.4.35",
			serverHeader: "lighttpd/1.4.35",
			wantURI:      "/",
			wantProduct:  "lighttpd",
			wantVersion:  "1.4.35",
			wantCVEs:     []string{"CVE-2018-19052", "CVE-2015-3200"},
		},
		{
			name:         "lighttpd 1.4.50 patched boundary",
			serverHeader: "lighttpd/1.4.50",
			wantURI:      "/",
		},
		{
			name:         "backport rejection ubuntu",
			serverHeader: "nginx/1.18.0 (Ubuntu)",
			wantURI:      "/",
		},
		{
			name:         "backport rejection debian",
			serverHeader: "nginx/1.24.0 (Debian)",
			wantURI:      "/",
		},
		{
			name:         "backport rejection red hat",
			serverHeader: "nginx/1.20.1 (Red Hat)",
			wantURI:      "/",
		},
		{
			name:         "backport rejection deb suffix",
			serverHeader: "nginx/1.22.1+deb12u1",
			wantURI:      "/",
		},
		{
			name:         "backport rejection el8 suffix",
			serverHeader: "nginx/1.22.1-1.el8",
			wantURI:      "/",
		},
		{
			name:         "non-oss openresty rejected",
			serverHeader: "openresty/1.25.3.1",
			wantURI:      "/",
		},
		{
			name:         "non-oss nginx-plus rejected",
			serverHeader: "nginx-plus-r31",
			wantURI:      "/",
		},
		{
			name:         "bare nginx rejected",
			serverHeader: "nginx",
			wantURI:      "/",
		},
		{
			name:         "two-component nginx rejected",
			serverHeader: "nginx/1.24",
			wantURI:      "/",
		},
		{
			name:         "lighttpd backport rejected",
			serverHeader: "lighttpd/1.4.49 (Debian)",
			wantURI:      "/",
		},
		{
			name:         "bare lighttpd rejected",
			serverHeader: "lighttpd",
			wantURI:      "/",
		},
		{
			name:         "two-component lighttpd rejected",
			serverHeader: "lighttpd/1.4",
			wantURI:      "/",
		},
		{
			name:        "hidden server header ignores service hint",
			serviceHint: "nginx",
			wantURI:     "/",
		},
		{
			name:         "product filter mismatch",
			serverHeader: "lighttpd/1.4.33",
			productArg:   "nginx",
			wantURI:      "/",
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
				if r.Method != http.MethodHead {
					badReq.Store(fmt.Sprintf("got method %s, want HEAD", r.Method))
				}
				if tc.wantURI != "" && r.URL.RequestURI() != tc.wantURI {
					badReq.Store(fmt.Sprintf("got URI %q, want %q", r.URL.RequestURI(), tc.wantURI))
				}
				if tc.serverHeader != "" {
					w.Header().Set("Server", tc.serverHeader)
				}
				w.Header().Set("X-Canary-Build", canaryHeader)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			var decoyHits atomic.Int32
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.Header().Set("Server", "nginx/1.25.3")
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:nginx-rel": encodeTestScan(t, activeTestScan("nginx-rel", 1))}}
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

			logger := &nginxLighttpdPhaseLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "nginx-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.productArg != "" {
				extra += fmt.Sprintf(`,"product":%q`, tc.productArg)
			}
			if tc.pathArg != "" {
				extra += fmt.Sprintf(`,"path":%q`, tc.pathArg)
			}
			if tc.forged {
				extra += `,"observed_release":"1.25.3","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"nginx-rel","name":"NGINX and lighttpd release review","type":"custom",
				"enabled_scripts":["scribe:nginx-lighttpd-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"nginx-lighttpd-release":{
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
			if strings.Contains(string(encoded), canaryHeader) {
				t.Fatalf("submission leaked canary header: %s", encoded)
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
					fm["product"] != tc.wantProduct || fm["observed_release"] != tc.wantVersion ||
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

func TestNginxLighttpdReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("NGINX_LIGHTTPD_RELEASE_REPO"), nil)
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
		w.Header().Set("Server", "nginx/1.25.3")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	var decoyHits atomic.Int32
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyHits.Add(1)
		w.Header().Set("Server", "lighttpd/1.4.33")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoy.Close()
	du, _ := url.Parse(decoy.URL)
	decoyPort, _ := strconv.Atoi(du.Port())

	kv := &fakeKVStore{data: map[string]string{"scan:nginx-fc": encodeTestScan(t, activeTestScan("nginx-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			submitted <- request
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	logger := &nginxLighttpdPhaseLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "nginx-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"nginx-fc","name":"NGINX fail-closed","type":"custom",
		"enabled_scripts":["scribe:nginx-lighttpd-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"nginx-lighttpd-release":{"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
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
