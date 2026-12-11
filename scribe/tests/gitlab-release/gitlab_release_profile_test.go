package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

type gitlabFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *gitlabFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *gitlabFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func TestGitLabReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("GITLAB_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	cves1600 := []string{
		"CVE-2025-11447", "CVE-2025-4225", "CVE-2023-3362", "CVE-2023-2825",
		"CVE-2025-10004", "CVE-2025-1278", "CVE-2025-2256", "CVE-2025-2408",
		"CVE-2025-5982", "CVE-2023-5612", "CVE-2024-2829", "CVE-2024-8233",
		"CVE-2024-8650", "CVE-2023-3102", "CVE-2023-3364", "CVE-2023-3424",
		"CVE-2023-3949", "CVE-2023-3994", "CVE-2023-4008", "CVE-2023-5831",
		"CVE-2023-6680", "CVE-2023-2132",
	}
	cves1601 := make([]string, 0, len(cves1600)-1)
	for _, cve := range cves1600 {
		if cve != "CVE-2023-2825" {
			cves1601 = append(cves1601, cve)
		}
	}

	cves13102 := []string{
		"CVE-2021-22205", "CVE-2025-11447", "CVE-2025-1278", "CVE-2025-2256",
		"CVE-2025-5982", "CVE-2023-5612", "CVE-2024-2829", "CVE-2024-8233",
		"CVE-2023-3364", "CVE-2023-3424", "CVE-2023-3949", "CVE-2023-3994",
		"CVE-2023-6680", "CVE-2022-3482", "CVE-2022-3613", "CVE-2023-0319",
		"CVE-2023-1167", "CVE-2023-1733",
	}
	cves13103 := make([]string, 0, len(cves13102)-1)
	for _, cve := range cves13102 {
		if cve != "CVE-2021-22205" {
			cves13103 = append(cves13103, cve)
		}
	}

	cves1610 := []string{
		"CVE-2025-11447", "CVE-2025-4225", "CVE-2023-3362", "CVE-2025-10004",
		"CVE-2025-1278", "CVE-2025-2256", "CVE-2025-2408", "CVE-2025-5982",
		"CVE-2023-5612", "CVE-2023-7028", "CVE-2024-2829", "CVE-2024-8233",
		"CVE-2024-8650", "CVE-2023-3102", "CVE-2023-3364", "CVE-2023-3424",
		"CVE-2023-3949", "CVE-2023-3994", "CVE-2023-4008", "CVE-2023-5831",
		"CVE-2023-6680",
	}
	cves1616 := []string{
		"CVE-2025-11447", "CVE-2025-4225", "CVE-2025-10004", "CVE-2025-1278",
		"CVE-2025-2256", "CVE-2025-2408", "CVE-2025-5982", "CVE-2023-5612",
		"CVE-2024-2829", "CVE-2024-8233", "CVE-2024-8650", "CVE-2023-3949",
		"CVE-2023-5831", "CVE-2023-6680",
	}

	cves1850 := []string{
		"CVE-2025-10497", "CVE-2025-11447", "CVE-2026-112203", "CVE-2026-6336", "CVE-2026-6713",
	}
	cves1851 := []string{
		"CVE-2026-112203", "CVE-2026-6336", "CVE-2026-6713",
	}

	for _, tc := range []struct {
		name          string
		pathArg       string
		wantURI       string
		status        int
		contentType   string
		headers       map[string]string
		body          string
		wrongPort     bool
		forged        bool
		invalidPath   bool
		wantCVEs      []string
		forbiddenCVEs []string
		wantEdition   string
		wantObserved  string
	}{
		{
			name:        "clean patched /help EE 19.5.6-ee",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        `<html><head><title>Help · GitLab</title></head><body><h1>GitLab Enterprise Edition <span>19.5.6-ee</span></h1></body></html>`,
		},
		{
			name:        "clean patched /api/v4/version CE 19.6.0-ce",
			pathArg:     "/api/v4/version",
			wantURI:     "/api/v4/version",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"version":"19.6.0-ce","revision":"a1b2c3d4e5f","enterprise":false}`,
		},
		{
			name:         "single CVE boundary /help EE 19.5.5-ee with Omnibus branding and nginx Ubuntu proxy",
			wantURI:      "/help",
			status:       http.StatusOK,
			contentType:  "text/html; charset=utf-8",
			headers:      map[string]string{"Server": "nginx/1.24.0 (Ubuntu)"},
			body:         `<html><head><title>Help · GitLab</title></head><body><h1>GitLab Enterprise Edition <span>19.5.5-ee</span> (Omnibus)</h1></body></html>`,
			wantCVEs:     []string{"CVE-2026-112203"},
			wantEdition:  "ee",
			wantObserved: "19.5.5",
		},
		{
			name:         "exact boundary /api/v4/version CE 19.1.0-ce ignores nested kas.version",
			pathArg:      "/api/v4/version",
			wantURI:      "/api/v4/version",
			status:       http.StatusOK,
			contentType:  "application/json; charset=utf-8",
			body:         `{"kas":{"enabled":true,"version":"19.5.6"},"version":"19.1.0-ce","revision":"deadbeef123","enterprise":false}`,
			wantCVEs:     []string{"CVE-2026-112203", "CVE-2026-12053", "CVE-2026-6336"},
			wantEdition:  "ce",
			wantObserved: "19.1.0",
		},
		{
			name:          "post-exact boundary /api/v4/version CE 19.1.1-ce excludes CVE-2026-12053",
			pathArg:       "/api/v4/version",
			wantURI:       "/api/v4/version",
			status:        http.StatusOK,
			contentType:   "application/json",
			body:          `{"version":"19.1.1-ce","revision":"deadbeef124","enterprise":false}`,
			wantCVEs:      []string{"CVE-2026-112203", "CVE-2026-6336"},
			forbiddenCVEs: []string{"CVE-2026-12053"},
			wantEdition:   "ce",
			wantObserved:  "19.1.1",
		},
		{
			name:        "multi-CVE /help CE 16.0.0 matches exact CVE-2023-2825 and ignores GitLab Shell/Workhorse",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body: `<html><head><title>Help · GitLab</title></head><body>
				<h1>GitLab Community Edition
					<a href="/help/update/index.md">16.0.0</a>
				</h1>
				<p>GitLab Shell 14.20.0</p>
				<p>GitLab Workhorse v16.0.0</p>
				<p>GitLab API v4</p>
			</body></html>`,
			wantCVEs:     cves1600,
			wantEdition:  "ce",
			wantObserved: "16.0.0",
		},
		{
			name:          "post-exact /help CE 16.0.1 excludes CVE-2023-2825",
			wantURI:       "/help",
			status:        http.StatusOK,
			contentType:   "text/html",
			body:          `<html><body><h1>GitLab Community Edition 16.0.1</h1></body></html>`,
			wantCVEs:      cves1601,
			forbiddenCVEs: []string{"CVE-2023-2825"},
			wantEdition:   "ce",
			wantObserved:  "16.0.1",
		},
		{
			name:         "KEV CVE-2021-22205 boundary /api/v4/version 13.10.2 without edition suffix",
			pathArg:      "/api/v4/version",
			wantURI:      "/api/v4/version",
			status:       http.StatusOK,
			contentType:  "application/json",
			body:         `{"version":"13.10.2","revision":"4d80923415b"}`,
			wantCVEs:     cves13102,
			wantEdition:  "unknown",
			wantObserved: "13.10.2",
		},
		{
			name:          "KEV CVE-2021-22205 patched /api/v4/version 13.10.3 excludes CVE-2021-22205",
			pathArg:       "/api/v4/version",
			wantURI:       "/api/v4/version",
			status:        http.StatusOK,
			contentType:   "application/json",
			body:          `{"version":"13.10.3","revision":"5e91034526c"}`,
			wantCVEs:      cves13103,
			forbiddenCVEs: []string{"CVE-2021-22205"},
			wantEdition:   "unknown",
			wantObserved:  "13.10.3",
		},
		{
			name:         "KEV CVE-2023-7028 boundary /help branded footer 16.1.0-ee",
			wantURI:      "/help",
			status:       http.StatusOK,
			contentType:  "text/html",
			body:         `<html><head><title>Help · GitLab</title></head><body><footer>GitLab 16.1.0-ee</footer></body></html>`,
			wantCVEs:     cves1610,
			wantEdition:  "ee",
			wantObserved: "16.1.0",
		},
		{
			name:          "KEV CVE-2023-7028 patched /help 16.1.6-ee excludes CVE-2023-7028",
			wantURI:       "/help",
			status:        http.StatusOK,
			contentType:   "text/html",
			body:          `<html><head><title>Help · GitLab</title></head><body><h1>GitLab Enterprise Edition 16.1.6-ee</h1></body></html>`,
			wantCVEs:      cves1616,
			forbiddenCVEs: []string{"CVE-2023-7028"},
			wantEdition:   "ee",
			wantObserved:  "16.1.6",
		},
		{
			name:         "exact 18.5.0-ee via /api/v4/version matches CVE-2025-10497 and CVE-2025-11447",
			pathArg:      "/api/v4/version",
			wantURI:      "/api/v4/version",
			status:       http.StatusOK,
			contentType:  "application/json",
			body:         `{"version":"18.5.0-ee","revision":"abcdef01234","enterprise":true,"package":"omnibus"}`,
			wantCVEs:     cves1850,
			wantEdition:  "ee",
			wantObserved: "18.5.0",
		},
		{
			name:          "patched 18.5.1-ee via /api/v4/version excludes CVE-2025-10497 and CVE-2025-11447",
			pathArg:       "/api/v4/version",
			wantURI:       "/api/v4/version",
			status:        http.StatusOK,
			contentType:   "application/json",
			body:          `{"version":"18.5.1-ee","revision":"abcdef01235","enterprise":true}`,
			wantCVEs:      cves1851,
			forbiddenCVEs: []string{"CVE-2025-10497", "CVE-2025-11447"},
			wantEdition:   "ee",
			wantObserved:  "18.5.1",
		},
		{
			name:        "HTTP 401 unauthorized rejected",
			pathArg:     "/api/v4/version",
			wantURI:     "/api/v4/version",
			status:      http.StatusUnauthorized,
			contentType: "application/json",
			body:        `{"message":"401 Unauthorized"}`,
		},
		{
			name:        "HTTP 403 forbidden rejected",
			wantURI:     "/help",
			status:      http.StatusForbidden,
			contentType: "text/html",
			body:        `<html><head><title>Help · GitLab</title></head><body><h1>GitLab Enterprise Edition 16.0.0-ee</h1></body></html>`,
		},
		{
			name:        "HTTP 302 redirect to sign_in rejected",
			wantURI:     "/help",
			status:      http.StatusFound,
			contentType: "text/html",
			headers:     map[string]string{"Location": "/users/sign_in"},
			body:        `<html><body>Redirecting to /users/sign_in</body></html>`,
		},
		{
			name:        "prerelease -rc rejected before stripping -ee",
			pathArg:     "/api/v4/version",
			wantURI:     "/api/v4/version",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"version":"16.0.0-rc1-ee","revision":"deadbeef123"}`,
		},
		{
			name:        "prerelease -pre rejected on /help",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body><h1>GitLab Enterprise Edition 18.5.0-pre-ee</h1></body></html>`,
		},
		{
			name:        "prerelease -SNAPSHOT rejected",
			pathArg:     "/api/v4/version",
			wantURI:     "/api/v4/version",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"version":"18.5.0-SNAPSHOT","revision":"deadbeef123"}`,
		},
		{
			name:        "backport +deb suffix rejected before stripping -ee",
			pathArg:     "/api/v4/version",
			wantURI:     "/api/v4/version",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"version":"16.0.0-ee+deb12u1","revision":"deadbeef123"}`,
		},
		{
			name:        "backport ~deb suffix rejected",
			pathArg:     "/api/v4/version",
			wantURI:     "/api/v4/version",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"version":"16.0.0~deb11u2-ce","revision":"deadbeef123"}`,
		},
		{
			name:        "backport .el9 suffix rejected",
			pathArg:     "/api/v4/version",
			wantURI:     "/api/v4/version",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"version":"16.0.0-1.el9","revision":"deadbeef123"}`,
		},
		{
			name:        "backport distro marker in /help line rejected",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Help · GitLab</title></head><body><h1>GitLab Community Edition 16.0.0 (Ubuntu)</h1></body></html>`,
		},
		{
			name:        "two-part non-X.Y.Z version rejected",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Help · GitLab</title></head><body><h1>GitLab Community Edition 16.0</h1></body></html>`,
		},
		{
			name:        "missing GitLab attribution in HTML rejected",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Release Notes</title></head><body><p>We upgraded to GitLab 16.0.0 today.</p></body></html>`,
		},
		{
			name:        "uncorroborated JSON version without revision or GitLab field rejected",
			pathArg:     "/api/v4/version",
			wantURI:     "/api/v4/version",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"version":"16.0.0"}`,
		},
		{
			name:        "conflicting edition signals rejected",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body><h1>GitLab Community Edition 16.0.0-ee</h1></body></html>`,
		},
		{
			name:        "conflicting version signals rejected",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Help · GitLab</title></head><body><h1>GitLab Enterprise Edition 16.0.0-ee</h1><footer>GitLab 18.5.0-ee</footer></body></html>`,
		},
		{
			name:        "truncated oversized response body rejected",
			wantURI:     "/help",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Help · GitLab</title></head><body><h1>GitLab Enterprise Edition 16.0.0-ee</h1>` + strings.Repeat("<!-- pad -->\n", 66000) + `</body></html>`,
		},
		{
			name:      "wrong endpoint port skipped before dial",
			wrongPort: true,
		},
		{
			name:        "invalid path rejected before dial",
			pathArg:     "//evil.example/help?x=1",
			invalidPath: true,
		},
		{
			name:   "forged profile args rejected before dial",
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var badURI atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tc.wantURI != "" && r.URL.RequestURI() != tc.wantURI {
					badURI.Store(fmt.Sprintf("got URI %q, want %q", r.URL.RequestURI(), tc.wantURI))
				}
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			var decoyHits atomic.Int32
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body><h1>GitLab Enterprise Edition 16.0.0-ee</h1></body></html>`))
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:gitlab-rel": encodeTestScan(t, activeTestScan("gitlab-rel", 1))}}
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

			logger := &gitlabFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "gitlab-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
				extra += `,"version":"16.0.0","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"gitlab-rel","name":"GitLab release review","type":"custom",
				"enabled_scripts":["scribe:gitlab-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"gitlab-release":{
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
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on forged profile")
				}
				return
			}
			if tc.invalidPath {
				if err == nil {
					t.Fatalf("expected invalid path to be rejected at admission")
				}
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on invalid path")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badURI.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if tc.wrongPort {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits on wrongPort, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected exactly 1 HTTP GET, got %d", hits.Load())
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
				if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" ||
					v.Metadata["module_id"] != "gitlab-release" || v.Metadata["verdict"] != "unknown" ||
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
					"product":                "GitLab",
					"edition":                tc.wantEdition,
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
					t.Errorf("unexpectedly flagged %s for %s %s", forbidden, tc.wantEdition, tc.wantObserved)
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

	t.Run("direct RunForHost rejects forged undeclared policy argument with zero tasks", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><h1>GitLab Enterprise Edition 16.0.0-ee</h1></body></html>`))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP:    "127.0.0.1",
				Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}},
			},
			scribe.Selection{
				IDs: []string{"gitlab-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"gitlab-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"version":       json.RawMessage(`"16.0.0"`),
					},
				},
			},
		)
		if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
			t.Fatalf("expected undeclared policy argument error, got err=%v summary=%+v records=%+v", err, summary, records)
		}
		if summary.Tasks != 0 || len(records) != 0 || hits.Load() != 0 {
			t.Fatalf("expected 0 tasks/records/dials on forged args, got summary=%+v records=%d hits=%d", summary, len(records), hits.Load())
		}
	})

	t.Run("spoofed PortFact ignored against patched GitLab yields not_vulnerable and Skipped == 1", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Help · GitLab</title></head><body><h1>GitLab Enterprise Edition 19.6.0-ee</h1></body></html>`))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{{
					Port:     port,
					Protocol: "tcp",
					State:    "open",
					Service:  "gitlab",
					Product:  "GitLab",
					Version:  "16.0.0",
					CPE:      []string{"cpe:2.3:a:gitlab:gitlab:16.0.0:*:*:*:enterprise:*:*:*"},
				}},
			},
			scribe.Selection{
				IDs: []string{"gitlab-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"gitlab-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Skipped != 1 || len(records) != 0 {
			t.Fatalf("expected not_vulnerable -> Skipped == 1 with 0 errors/records, got summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP GET, got %d", hits.Load())
		}
	})

	t.Run("spoofed PortFact cannot manufacture positive against non-GitLab web app", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Plain Web App</title></head><body>Hello</body></html>`))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{{
					Port:     port,
					Protocol: "tcp",
					State:    "open",
					Service:  "gitlab",
					Product:  "GitLab",
					Version:  "16.0.0",
				}},
			},
			scribe.Selection{
				IDs: []string{"gitlab-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"gitlab-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on spoofed target facts: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP GET, got %d", hits.Load())
		}
	})

	t.Run("direct RunForHost rejects invalid path pre-dial", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><h1>GitLab Enterprise Edition 16.0.0-ee</h1></body></html>`))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP:    "127.0.0.1",
				Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}},
			},
			scribe.Selection{
				IDs: []string{"gitlab-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"gitlab-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"path":          json.RawMessage(`"//evil.example/help?x=1"`),
					},
				},
			},
		)
		if err == nil && (summary.Failed != 0 || len(summary.Failures) != 0 || len(records) != 0) {
			t.Fatalf("unexpected RunForHost result on invalid path: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 HTTP dials on invalid path, got %d", hits.Load())
		}
	})

	t.Run("rule skips decoy port without dialing", func(t *testing.T) {
		var targetHits, decoyHits atomic.Int32
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"version":"19.5.5-ee","revision":"abcdef12345","enterprise":true}`))
		}))
		defer targetSrv.Close()
		tu, _ := url.Parse(targetSrv.URL)
		targetPort, _ := strconv.Atoi(tu.Port())

		decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			decoyHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer decoySrv.Close()
		du, _ := url.Parse(decoySrv.URL)
		decoyPort, _ := strconv.Atoi(du.Port())

		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{
					{Port: targetPort, Protocol: "tcp", State: "open", Service: "http"},
					{Port: decoyPort, Protocol: "tcp", State: "open", Service: "http"},
				},
			},
			scribe.Selection{
				IDs: []string{"gitlab-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"gitlab-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", targetPort)),
						"path":          json.RawMessage(`"/api/v4/version"`),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Tasks != 2 || summary.Completed != 1 || summary.Skipped != 1 || summary.Failed != 0 || len(records) != 1 {
			t.Fatalf("unexpected RunForHost summary with decoy: summary=%+v records=%d", summary, len(records))
		}
		if targetHits.Load() != 1 || decoyHits.Load() != 0 {
			t.Fatalf("unexpected dial counts: target=%d decoy=%d", targetHits.Load(), decoyHits.Load())
		}
	})
}

func TestGitLabReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("GITLAB_RELEASE_REPO"), nil)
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
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Help · GitLab</title></head><body><h1>GitLab Enterprise Edition 16.0.0-ee</h1></body></html>`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	records, summary, err := runner.RunForHost(
		ctx,
		scribe.HostFacts{
			IP:    "127.0.0.1",
			Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}},
		},
		scribe.Selection{
			IDs: []string{"gitlab-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"gitlab-release": {
					"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
					"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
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

	kv := &fakeKVStore{data: map[string]string{"scan:gitlab-fc": encodeTestScan(t, activeTestScan("gitlab-fc", 1))}}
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

	logger := &gitlabFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "gitlab-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"gitlab-fc","name":"GitLab fail-closed","type":"custom",
		"enabled_scripts":["scribe:gitlab-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"gitlab-release":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
	}`, port)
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
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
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
		t.Fatalf("expected 0 HTTP dials in fail-closed phase, got %d", hits.Load())
	}
	if s := logger.lastScribeResult(); s != nil {
		if s["failed"] != 0 || s["cancelled"] != 0 || s["records"] != 0 {
			t.Fatalf("unexpected scribe phase summary in fail-closed mode: %+v", s)
		}
	}
}
