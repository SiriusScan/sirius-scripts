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

type jenkinsFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *jenkinsFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *jenkinsFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func TestJenkinsReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("JENKINS_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	all32CVEs := []string{
		"CVE-2026-117618", "CVE-2025-67635", "CVE-2024-23897", "CVE-2017-1000353",
		"CVE-2025-59474", "CVE-2025-59476", "CVE-2023-27900", "CVE-2023-27901",
		"CVE-2023-27904", "CVE-2022-0538", "CVE-2022-34174", "CVE-2022-34175",
		"CVE-2021-21609", "CVE-2021-21685", "CVE-2021-21687", "CVE-2021-21688",
		"CVE-2021-21689", "CVE-2021-21690", "CVE-2021-21691", "CVE-2021-21692",
		"CVE-2021-21693", "CVE-2021-21694", "CVE-2020-2100", "CVE-2018-1000408",
		"CVE-2017-1000503", "CVE-2018-1000068", "CVE-2018-1000169", "CVE-2018-1000861",
		"CVE-2018-1000863", "CVE-2018-1999002", "CVE-2018-1999042", "CVE-2018-1999043",
	}

	cves24403 := []string{
		"CVE-2026-117618", "CVE-2025-67635", "CVE-2025-59474", "CVE-2025-59476",
	}
	cves2441 := append(append([]string{}, cves24403...), "CVE-2024-23897")
	cves23461 := append(append([]string{}, cves2441...), "CVE-2023-27900", "CVE-2023-27901", "CVE-2023-27904")
	cves2346 := append(append([]string{}, cves23461...), "CVE-2022-34174", "CVE-2022-34175")

	cves2891 := make([]string, 0, 30)
	cves2892 := make([]string, 0, 29)
	cves2461 := make([]string, 0, 30)
	cves285 := make([]string, 0, 30)
	for _, cve := range all32CVEs {
		if cve != "CVE-2022-34175" && cve != "CVE-2017-1000353" {
			cves2891 = append(cves2891, cve)
			if cve != "CVE-2017-1000503" {
				cves2892 = append(cves2892, cve)
			}
		}
		if cve != "CVE-2022-34175" && cve != "CVE-2017-1000503" {
			cves2461 = append(cves2461, cve)
		}
		if cve != "CVE-2017-1000353" && cve != "CVE-2022-34175" {
			cves285 = append(cves285, cve)
		}
	}

	for _, tc := range []struct {
		name           string
		pathArg        string
		wantURI        string
		status         int
		contentType    string
		headers        map[string]string
		body           string
		wrongPort      bool
		forged         bool
		invalidPath    bool
		wantCVEs       []string
		forbiddenCVEs  []string
		wantTrack      string
		wantObserved   string
	}{
		{
			name:        "clean patched LTS 2.580.2",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"X-Jenkins": "2.580.2", "X-Hudson": "1.395", "X-Jenkins-Session": "a1b2c3d4"},
			body:        `<html><head><title>Dashboard [Jenkins]</title></head><body>Jenkins ver. 2.580.2</body></html>`,
		},
		{
			name:        "clean patched Weekly 2.588",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"X-Jenkins": "2.588", "X-Hudson": "1.395", "X-Jenkins-Session": "feedbeef"},
			body:        `<html><head><title>Dashboard [Jenkins]</title></head><body>Jenkins ver. 2.588</body></html>`,
		},
		{
			name:         "single CVE LTS 2.580.1",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			headers:      map[string]string{"X-Jenkins": "2.580.1", "X-Hudson": "1.395"},
			body:         `<a href="https://www.jenkins.io/">Jenkins ver. 2.580.1</a>`,
			wantCVEs:     []string{"CVE-2026-117618"},
			wantTrack:    "lts",
			wantObserved: "2.580.1",
		},
		{
			name:         "single CVE Weekly 2.587",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			headers:      map[string]string{"X-Jenkins": "2.587", "X-Hudson": "1.395"},
			wantCVEs:     []string{"CVE-2026-117618"},
			wantTrack:    "weekly",
			wantObserved: "2.587",
		},
		{
			name:          "patched LTS 2.440.3 does not cross-match Weekly < 2.442",
			wantURI:       "/",
			status:        http.StatusOK,
			contentType:   "text/html",
			headers:       map[string]string{"X-Jenkins": "2.440.3", "X-Hudson": "1.395", "Server": "nginx/1.24.0 (Ubuntu)"},
			body:          `<html><head><title>Dashboard [Jenkins]</title></head><body></body></html>`,
			wantCVEs:      cves24403,
			forbiddenCVEs: []string{"CVE-2024-23897"},
			wantTrack:     "lts",
			wantObserved:  "2.440.3",
		},
		{
			name:         "vulnerable Weekly 2.441 matches < 2.442",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			headers:      map[string]string{"X-Jenkins": "2.441", "X-Hudson": "1.395"},
			wantCVEs:     cves2441,
			wantTrack:    "weekly",
			wantObserved: "2.441",
		},
		{
			name:          "LTS 2.346.1 excludes Weekly-only CVE-2022-34175 and <= 2.332.3",
			wantURI:       "/",
			status:        http.StatusOK,
			contentType:   "text/html",
			headers:       map[string]string{"X-Jenkins": "2.346.1", "X-Jenkins-Session": "99aabbcc"},
			wantCVEs:      cves23461,
			forbiddenCVEs: []string{"CVE-2022-34174", "CVE-2022-34175"},
			wantTrack:     "lts",
			wantObserved:  "2.346.1",
		},
		{
			name:         "Weekly 2.346 includes CVE-2022-34174 and Weekly-only CVE-2022-34175",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			headers:      map[string]string{"X-Jenkins": "2.346", "X-Jenkins-Session": "99aabbcc"},
			wantCVEs:     cves2346,
			wantTrack:    "weekly",
			wantObserved: "2.346",
		},
		{
			name:         "LTS 2.89.1 matches exact CVE-2017-1000503",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			headers:      map[string]string{"X-Jenkins": "2.89.1", "X-Hudson": "1.395"},
			wantCVEs:     cves2891,
			wantTrack:    "lts",
			wantObserved: "2.89.1",
		},
		{
			name:          "LTS 2.89.2 excludes exact 2.89.1 and Weekly 2.81..2.94 CVE-2017-1000503",
			wantURI:       "/",
			status:        http.StatusOK,
			contentType:   "text/html",
			headers:       map[string]string{"X-Jenkins": "2.89.2", "X-Hudson": "1.395"},
			wantCVEs:      cves2892,
			forbiddenCVEs: []string{"CVE-2017-1000503"},
			wantTrack:     "lts",
			wantObserved:  "2.89.2",
		},
		{
			name:         "HTTP 403 custom path corroborated by HTML only (2.426.2 LTS)",
			pathArg:      "/jenkins",
			wantURI:      "/jenkins",
			status:       http.StatusForbidden,
			contentType:  "text/html; charset=utf-8",
			headers:      map[string]string{"X-Jenkins": "2.426.2"},
			body:         `<html><head><title>Sign in [Jenkins]</title></head><body>Authentication required</body></html>`,
			wantCVEs:     cves2441,
			wantTrack:    "lts",
			wantObserved: "2.426.2",
		},
		{
			name:         "legacy LTS 2.46.1 multi-CVE 30 findings",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			headers:      map[string]string{"X-Jenkins": "2.46.1", "X-Hudson": "1.395"},
			wantCVEs:     cves2461,
			wantTrack:    "lts",
			wantObserved: "2.46.1",
		},
		{
			name:         "legacy Weekly 2.85 multi-CVE 30 findings",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			headers:      map[string]string{"X-Jenkins": "2.85", "X-Hudson": "1.395"},
			wantCVEs:     cves285,
			wantTrack:    "weekly",
			wantObserved: "2.85",
		},
		{
			name:        "missing X-Jenkins rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Hudson": "1.395", "X-Jenkins-Session": "deadbeef"},
			body:        `<html><head><title>Dashboard [Jenkins]</title></head></html>`,
		},
		{
			name:        "uncorroborated X-Jenkins on nginx decoy rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.440.1", "Server": "nginx/1.24.0"},
			body:        `<html><head><title>Welcome to nginx!</title></head></html>`,
		},
		{
			name:        "prerelease rc rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.440.1-rc1", "X-Hudson": "1.395"},
		},
		{
			name:        "prerelease SNAPSHOT rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.441-SNAPSHOT", "X-Hudson": "1.395"},
		},
		{
			name:        "downstream dfsg backport indicator in header rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.440.1+dfsg", "X-Hudson": "1.395"},
		},
		{
			name:        "downstream distro indicator in footer rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.440.1", "X-Hudson": "1.395"},
			body:        `<html><head><title>Dashboard [Jenkins]</title></head><body>Jenkins ver. 2.440.1 (Debian)</body></html>`,
		},
		{
			name:        "downstream vendor edition header rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.440.1", "X-Hudson": "1.395", "X-Jenkins-Edition": "CloudBees CI"},
		},
		{
			name:        "conflicting HTML footer version rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.440.1", "X-Hudson": "1.395"},
			body:        `<html><body>Jenkins ver. 2.588</body></html>`,
		},
		{
			name:        "truncated oversized body rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.440.1", "X-Hudson": "1.395"},
			body:        `<html><head><title>Dashboard [Jenkins]</title></head><body>` + strings.Repeat("<!-- pad -->\n", 66000) + `</body></html>`,
		},
		{
			name:        "HTTP 404 unexpected status rejected",
			wantURI:     "/",
			status:      http.StatusNotFound,
			contentType: "text/html",
			headers:     map[string]string{"X-Jenkins": "2.440.1", "X-Hudson": "1.395"},
		},
		{
			name:      "wrong endpoint port skipped before dial",
			wrongPort: true,
		},
		{
			name:        "invalid path rejected before dial",
			pathArg:     "//evil.example/login?x=1",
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
				w.Header().Set("X-Jenkins", "2.440.1")
				w.Header().Set("X-Hudson", "1.395")
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:jenkins-rel": encodeTestScan(t, activeTestScan("jenkins-rel", 1))}}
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

			logger := &jenkinsFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "jenkins-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
				extra += `,"version":"2.400.1","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"jenkins-rel","name":"Jenkins release review","type":"custom",
				"enabled_scripts":["scribe:jenkins-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"jenkins-release":{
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
					v.Metadata["module_id"] != "jenkins-release" || v.Metadata["verdict"] != "unknown" ||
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
					"product":               "Jenkins",
					"release_track":         tc.wantTrack,
					"observed_release":      tc.wantObserved,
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
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Plain Web App</title></head></html>`))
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
					Service:  "jenkins",
					Product:  "Jenkins",
					Version:  "2.400.1",
				}},
			},
			scribe.Selection{
				IDs: []string{"jenkins-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"jenkins-release": {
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
			t.Fatalf("unexpected RunForHost result on forged target facts: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP GET, got %d", hits.Load())
		}
	})

	t.Run("direct RunForHost rejects invalid path pre-dial", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("X-Jenkins", "2.426.2")
			w.Header().Set("X-Hudson", "1.395")
			w.WriteHeader(http.StatusOK)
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
				IDs: []string{"jenkins-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"jenkins-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"path":          json.RawMessage(`"//evil.example/login?x=1"`),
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
}

func TestJenkinsReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("JENKINS_RELEASE_REPO"), nil)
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
		w.Header().Set("X-Jenkins", "2.426.2")
		w.Header().Set("X-Hudson", "1.395")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Dashboard [Jenkins]</title></head></html>`))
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
			IDs: []string{"jenkins-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"jenkins-release": {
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

	kv := &fakeKVStore{data: map[string]string{"scan:jenkins-fc": encodeTestScan(t, activeTestScan("jenkins-fc", 1))}}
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

	logger := &jenkinsFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "jenkins-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"jenkins-fc","name":"Jenkins fail-closed","type":"custom",
		"enabled_scripts":["scribe:jenkins-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"jenkins-release":{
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
