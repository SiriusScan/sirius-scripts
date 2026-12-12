// Run inside a SiriusScan/app-scanner checkout (see verify_profile.py) with
// HTTP_SERVER_RELEASE_REPO pointing to this sirius-scripts checkout. Ported from
// the former standalone nginx-lighttpd-release saved-profile suite: the NGINX
// Open Source and lighttpd affected-release review now runs inside
// http-server-release when a profile selects affected_release_review = "all".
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

const httpServerReleaseNginxEOLVID = "SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL"

type httpServerReleaseReviewLogger struct {
	memoryScanLogger
	mu     sync.Mutex
	result map[string]any
}

func (l *httpServerReleaseReviewLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.result = result
}

func (l *httpServerReleaseReviewLogger) snapshot() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.result
}

func TestHttpServerReleaseAffectedReleaseReviewSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("HTTP_SERVER_RELEASE_REPO"), nil)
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
		name          string
		serverHeader  string
		scope         string // "" omits affected_release_review (module default)
		pathArg       string
		extraArgs     string
		wantURI       string
		serviceHint   string
		wantHits      int
		forged        bool
		wantProduct   string
		wantVersion   string
		wantCVEs      []string
		wantMatched   map[string]bool
		wantLifecycle []string
	}{
		{
			name:         "nginx 1.25.3 mainline multi-CVE match including exact 24989",
			serverHeader: "nginx/1.25.3",
			scope:        "all",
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
			// The same single response still yields the catalog-bound lifecycle fact.
			wantLifecycle: []string{httpServerReleaseNginxEOLVID},
		},
		{
			name:         "nginx 1.30.6 stable boundary",
			serverHeader: "nginx/1.30.6",
			scope:        "all",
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
			scope:        "all",
			wantURI:      "/",
		},
		{
			name:         "nginx 1.31.1 mainline inclusive boundary",
			serverHeader: "nginx/1.31.1",
			scope:        "all",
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
			scope:        "all",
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
			scope:        "all",
			wantURI:      "/",
		},
		{
			name:         "nginx 1.20.0 covers resolver CVE-2021-23017",
			serverHeader: "nginx/1.20.0",
			scope:        "all",
			wantURI:      "/",
			wantProduct:  "nginx",
			wantVersion:  "1.20.0",
			wantCVEs: []string{
				"CVE-2026-113425", "CVE-2026-15176", "CVE-2026-42055", "CVE-2026-42533",
				"CVE-2026-42945", "CVE-2026-48142", "CVE-2026-56434", "CVE-2026-60005",
				"CVE-2025-53859", "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634",
				"CVE-2026-1642", "CVE-2026-27651", "CVE-2026-27654", "CVE-2026-28753",
				"CVE-2021-23017",
			},
			wantMatched: map[string]bool{
				"CVE-2026-15176": true,
				"CVE-2026-1642":  true,
			},
			wantLifecycle: []string{httpServerReleaseNginxEOLVID},
		},
		{
			name:         "lighttpd 1.4.33 inclusive boundary matches all 4",
			serverHeader: "lighttpd/1.4.33",
			scope:        "all",
			wantURI:      "/",
			wantProduct:  "lighttpd",
			wantVersion:  "1.4.33",
			wantCVEs:     []string{"CVE-2018-19052", "CVE-2015-3200", "CVE-2014-2323", "CVE-2013-4508"},
		},
		{
			name:         "lighttpd 1.4.35 boundary keeps <=1.4.35 and excludes <1.4.35",
			serverHeader: "lighttpd/1.4.35",
			scope:        "all",
			wantURI:      "/",
			wantProduct:  "lighttpd",
			wantVersion:  "1.4.35",
			wantCVEs:     []string{"CVE-2018-19052", "CVE-2015-3200"},
		},
		{
			name:         "lighttpd 1.4.50 patched boundary",
			serverHeader: "lighttpd/1.4.50",
			scope:        "all",
			wantURI:      "/",
		},
		{name: "backport rejection ubuntu", serverHeader: "nginx/1.18.0 (Ubuntu)", scope: "all", wantURI: "/"},
		{name: "backport rejection debian", serverHeader: "nginx/1.24.0 (Debian)", scope: "all", wantURI: "/"},
		{name: "backport rejection red hat", serverHeader: "nginx/1.20.1 (Red Hat)", scope: "all", wantURI: "/"},
		{name: "backport rejection deb suffix", serverHeader: "nginx/1.22.1+deb12u1", scope: "all", wantURI: "/"},
		{name: "backport rejection el8 suffix", serverHeader: "nginx/1.22.1-1.el8", scope: "all", wantURI: "/"},
		{name: "non-oss openresty rejected", serverHeader: "openresty/1.25.3.1", scope: "all", wantURI: "/"},
		{name: "non-oss nginx-plus rejected", serverHeader: "nginx-plus-r31", scope: "all", wantURI: "/"},
		{name: "bare nginx rejected", serverHeader: "nginx", scope: "all", wantURI: "/"},
		{name: "two-component nginx rejected", serverHeader: "nginx/1.24", scope: "all", wantURI: "/"},
		{name: "lighttpd backport rejected", serverHeader: "lighttpd/1.4.49 (Debian)", scope: "all", wantURI: "/"},
		{name: "bare lighttpd rejected", serverHeader: "lighttpd", scope: "all", wantURI: "/"},
		{name: "two-component lighttpd rejected", serverHeader: "lighttpd/1.4", scope: "all", wantURI: "/"},
		{name: "hidden server header ignores service hint", serviceHint: "nginx", scope: "all", wantURI: "/"},
		{
			name:          "default scope keeps original lifecycle-only NGINX behaviour",
			serverHeader:  "nginx/1.25.3",
			wantURI:       "/",
			wantLifecycle: []string{httpServerReleaseNginxEOLVID},
		},
		{
			name:         "explicit apache scope emits no lighttpd review",
			serverHeader: "lighttpd/1.4.33",
			scope:        "apache",
			wantURI:      "/",
		},
		{
			name:      "dispatch disabled sends no request",
			scope:     "all",
			extraArgs: `,"dispatch_mode":"disabled"`,
			wantHits:  -1,
		},
		{
			name:   "forged args rejected pre-dial",
			scope:  "all",
			forged: true,
		},
		{
			name:      "undeclared scope value rejected pre-dial",
			extraArgs: `,"affected_release_review":"nginx"`,
			forged:    true,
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

			kv := &fakeKVStore{data: map[string]string{"scan:http-rel-review": encodeTestScan(t, activeTestScan("http-rel-review", 1))}}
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

			logger := &httpServerReleaseReviewLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "http-rel-review", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			var argParts []string
			if tc.scope != "" {
				argParts = append(argParts, fmt.Sprintf(`"affected_release_review":%q`, tc.scope))
			}
			if tc.pathArg != "" {
				argParts = append(argParts, fmt.Sprintf(`"path":%q`, tc.pathArg))
			}
			args := "{" + strings.Join(argParts, ",") + "}"
			extra := tc.extraArgs
			if tc.forged && tc.extraArgs == "" {
				extra = `,"observed_release":"1.25.3","review":true`
			}
			if extra != "" {
				if args == "{}" {
					args = "{" + strings.TrimPrefix(extra, ",") + "}"
				} else {
					args = strings.TrimSuffix(args, "}") + extra + "}"
				}
			}

			// Admission rejects an empty settings object, so the module-default
			// case saves the profile without scribe_policy_args.
			policyArgs := ""
			if args != "{}" {
				policyArgs = fmt.Sprintf(`,"scribe_policy_args":{"http-server-release":%s}`, args)
			}
			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"http-rel-review","name":"HTTP server release review","type":"custom",
				"enabled_scripts":["scribe:http-server-release"],
				"scan_options":{"scan_types":["vulnerability"]}%s
			}`, policyArgs)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forged {
				if err == nil || !(strings.Contains(err.Error(), "undeclared policy argument") || strings.Contains(err.Error(), "invalid value for policy argument")) {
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
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badReq.Load(); msg != nil {
				t.Fatal(msg)
			}
			wantHits := int32(1)
			if tc.wantHits < 0 {
				wantHits = 0
			}
			if hits.Load() != wantHits {
				t.Fatalf("expected %d hit(s) (one shared response), got %d", wantHits, hits.Load())
			}
			if res := logger.snapshot(); res != nil {
				if res["failed"] != 0 {
					t.Fatalf("unexpected failed count in scribe phase: %#v", res)
				}
			}

			if len(tc.wantCVEs) == 0 && len(tc.wantLifecycle) == 0 {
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
			if len(req.Host.Vulnerabilities) != len(tc.wantCVEs)+len(tc.wantLifecycle) {
				t.Fatalf("got %d vulnerabilities, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantCVEs)+len(tc.wantLifecycle), req.Host.Vulnerabilities)
			}

			var wantVIDs []string
			for _, cve := range tc.wantCVEs {
				wantVIDs = append(wantVIDs, "SIRIUS-REVIEW-"+cve)
			}
			var gotVIDs []string
			var gotLifecycle []string
			for i, rec := range req.Host.Vulnerabilities {
				if strings.HasPrefix(rec.VID, "CVE-") {
					t.Fatalf("canonical CVE VID emitted: %+v", rec)
				}
				if slices.Contains(tc.wantLifecycle, rec.VID) {
					if rec.CVEID != "" || rec.RiskScore != 0 || rec.Metadata["review"] != false || rec.Metadata["evidence_class"] != "lifecycle" {
						t.Fatalf("lifecycle record[%d] mismatch: %+v", i, rec)
					}
					gotLifecycle = append(gotLifecycle, rec.VID)
					continue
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
					rec.Metadata["evidence_class"] != "affected_release" ||
					rec.Metadata["module_id"] != "http-server-release" {
					t.Fatalf("finding[%d] top-level metadata mismatch: %#v", i, rec.Metadata)
				}
				dataObj, ok := rec.Metadata["data"].(map[string]any)
				if !ok || dataObj["omitted"] == true {
					t.Fatalf("finding[%d] run data omitted: %#v", i, rec.Metadata["data"])
				}
				dataBytes, err := json.Marshal(dataObj)
				if err != nil || len(dataBytes) >= 8192 {
					t.Fatalf("finding[%d] data bytes invalid or >=8KiB (%d): %v", i, len(dataBytes), err)
				}
				obs := dataObj["assessment"].(map[string]any)["observations"].(map[string]any)
				review, ok := obs["affected_release_review"].(map[string]any)
				if !ok || review["scope"] != "all" || review["product"] != tc.wantProduct {
					t.Fatalf("finding[%d] affected_release_review summary = %#v", i, obs["affected_release_review"])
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
					fm["exploitation_verified"] != false || fm["prerequisites_verified"] != false ||
					fm["backport_risk"] != false {
					t.Fatalf("finding[%d] finding_metadata mismatch = %#v", i, fm)
				}
				gotVIDs = append(gotVIDs, rec.VID)
			}
			slices.Sort(gotVIDs)
			slices.Sort(wantVIDs)
			if !slices.Equal(gotVIDs, wantVIDs) {
				t.Fatalf("got VIDs = %v, want %v", gotVIDs, wantVIDs)
			}
			if !slices.Equal(gotLifecycle, tc.wantLifecycle) {
				t.Fatalf("got lifecycle VIDs = %v, want %v", gotLifecycle, tc.wantLifecycle)
			}
		})
	}
}

// TestHttpServerReleaseAffectedReleaseReviewFailClosed runs against a scanner
// whose Scribe runtime lacks the pure Go `release` library (app-scanner main):
// selecting the review must send zero requests and submit zero records.
func TestHttpServerReleaseAffectedReleaseReviewFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("HTTP_SERVER_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, header := range []string{"nginx/1.25.3", "lighttpd/1.4.33"} {
		t.Run(header, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Server", header)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:http-rel-fc": encodeTestScan(t, activeTestScan("http-rel-fc", 1))}}
			submitted := make(chan SourcedHostRequest, 4)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request SourcedHostRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
					submitted <- request
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer api.Close()

			logger := &httpServerReleaseReviewLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "http-rel-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			var profile Template
			raw := []byte(`{
				"id":"http-rel-fc","name":"HTTP server release review fail-closed","type":"custom",
				"enabled_scripts":["scribe:http-server-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"http-server-release":{"affected_release_review":"all"}}
			}`)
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
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if len(submitted) != 0 {
				t.Fatalf("unexpected submission in fail-closed mode: %+v", <-submitted)
			}
			if reports != (inventoryReportTally{}) {
				t.Fatalf("expected zero inventoryReportTally in fail-closed mode, got %v", reports)
			}
			if hits.Load() != 0 {
				t.Fatalf("expected 0 dials when release helper absent, got %d", hits.Load())
			}
		})
	}
}
