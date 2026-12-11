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

type websphereFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *websphereFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *websphereFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func TestWebSphereReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("WEBSPHERE_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	tradOnlyCVEs := []string{
		"CVE-2026-16184", "CVE-2026-10845", "CVE-2026-14446", "CVE-2026-14512",
		"CVE-2026-14528", "CVE-2026-14974", "CVE-2026-8644", "CVE-2026-9006",
		"CVE-2026-9311", "CVE-2026-9319", "CVE-2025-36038", "CVE-2023-23477",
	}
	libertyOnlyCVEs := []string{
		"CVE-2026-93905", "CVE-2026-11897", "CVE-2026-14525", "CVE-2026-15057",
		"CVE-2026-93909", "CVE-2025-36047", "CVE-2025-36124", "CVE-2024-22353",
		"CVE-2024-27268", "CVE-2023-38737",
	}

	cvesTrad85530 := []string{
		"CVE-2026-16184", "CVE-2026-10842", "CVE-2026-11541", "CVE-2026-14512",
		"CVE-2026-14528", "CVE-2026-14974", "CVE-2026-14981", "CVE-2026-15064",
		"CVE-2026-15325", "CVE-2026-15328", "CVE-2026-9322",
	}
	cvesTrad90528 := []string{
		"CVE-2026-16184", "CVE-2026-10842", "CVE-2026-10845", "CVE-2026-11541",
		"CVE-2026-14512", "CVE-2026-14528", "CVE-2026-14974", "CVE-2026-14981",
		"CVE-2026-15064", "CVE-2026-15325", "CVE-2026-15328", "CVE-2026-8644",
		"CVE-2026-8646", "CVE-2026-9006", "CVE-2026-9071", "CVE-2026-9311",
		"CVE-2026-9319", "CVE-2026-9320", "CVE-2026-9322",
	}
	cvesTrad90524 := append(append([]string{}, cvesTrad90528...), "CVE-2026-14446", "CVE-2025-36038")
	cvesTrad85524 := append(append([]string{}, cvesTrad90524...), "CVE-2024-22354", "CVE-2024-25026")
	cvesTrad8500 := append(append([]string{}, cvesTrad85524...), "CVE-2023-23477")
	cvesTrad90518 := append(append([]string{}, cvesTrad85524...), "CVE-2025-36097")
	cvesTrad9000 := append(append([]string{}, cvesTrad90518...), "CVE-2024-56339", "CVE-2023-23477")

	cvesLib260010 := []string{"CVE-2026-93905", "CVE-2026-93909"}
	cvesLib26008 := append(append([]string{}, cvesLib260010...), "CVE-2026-14525")
	cvesLib26007 := append(append([]string{}, cvesLib26008...),
		"CVE-2026-10842", "CVE-2026-11897", "CVE-2026-14981", "CVE-2026-15057",
		"CVE-2026-15064", "CVE-2026-15325", "CVE-2026-15328", "CVE-2026-9322",
	)
	cvesLib26006 := append(append([]string{}, cvesLib26007...),
		"CVE-2026-11541", "CVE-2026-8646", "CVE-2026-9071", "CVE-2026-9320",
	)
	cvesLib23009 := append(append([]string{}, cvesLib26006...),
		"CVE-2024-56339", "CVE-2025-36047", "CVE-2025-36097", "CVE-2025-36124",
		"CVE-2024-22353", "CVE-2024-22354", "CVE-2024-25026", "CVE-2024-27268",
	)
	cvesLib23007 := append(append([]string{}, cvesLib23009...), "CVE-2023-38737")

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
		wantEdition    string
		wantObserved   string
		wantSourceKind string
	}{
		{
			name:        "clean patched Traditional 8.5.5.31",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Server": "WebSphere Application Server/8.5.5.31"},
			body:        `<html><head><title>IBM WebSphere Application Server</title></head><body>IBM WebSphere Application Server 8.5.5.31</body></html>`,
		},
		{
			name:        "clean patched Traditional 9.0.5.29",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5.29"},
			body:        `<html><head><title>IBM WebSphere Application Server</title></head><body>IBM WebSphere Application Server - ND, 9.0.5.29</body></html>`,
		},
		{
			name:        "clean patched Liberty 26.0.0.11",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Server": "WebSphere Application Server/26.0.0.11"},
			body:        `<html><head><title>WebSphere Application Server Liberty</title></head><body>Welcome to IBM WebSphere Application Server Liberty 26.0.0.11</body></html>`,
		},
		{
			name:        "Traditional 7.0.0.45 cleanly outside 8.5 and 9.0 ranges",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/7.0.0.45"},
		},
		{
			name:        "Liberty 17.0.0.2 below 17.0.0.3 floor cleanly outside ranges",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/17.0.0.2"},
		},
		{
			name:           "Traditional 8.5.5.30 boundary matches 11 CVEs and excludes Liberty-only CVEs",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/8.5.5.30"},
			wantCVEs:       cvesTrad85530,
			forbiddenCVEs:  append([]string{"CVE-2026-10845", "CVE-2026-14446", "CVE-2026-8644"}, libertyOnlyCVEs...),
			wantEdition:    "traditional",
			wantObserved:   "8.5.5.30",
			wantSourceKind: "server_header",
		},
		{
			name:           "Traditional 8.5.5.24 multi-CVE 23 findings excludes 9.0-only and Liberty-only",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/8.5.5.24"},
			wantCVEs:       cvesTrad85524,
			forbiddenCVEs:  append([]string{"CVE-2025-36097", "CVE-2024-56339", "CVE-2023-23477"}, libertyOnlyCVEs...),
			wantEdition:    "traditional",
			wantObserved:   "8.5.5.24",
			wantSourceKind: "server_header",
		},
		{
			name:           "Traditional 8.5.0.0 exact match includes CVE-2023-23477",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/8.5.0.0"},
			wantCVEs:       cvesTrad8500,
			forbiddenCVEs:  libertyOnlyCVEs,
			wantEdition:    "traditional",
			wantObserved:   "8.5.0.0",
			wantSourceKind: "server_header",
		},
		{
			name:           "Traditional 9.0.5.28 boundary excludes CVE-2026-14446 (< 9.0.5.28)",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/9.0.5.28"},
			wantCVEs:       cvesTrad90528,
			forbiddenCVEs:  append([]string{"CVE-2026-14446", "CVE-2025-36038"}, libertyOnlyCVEs...),
			wantEdition:    "traditional",
			wantObserved:   "9.0.5.28",
			wantSourceKind: "server_header",
		},
		{
			name:           "Traditional 9.0.5.24 on HTTP 404 WebContainer default response",
			wantURI:        "/",
			status:         http.StatusNotFound,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/9.0.5.24"},
			body:           `Error 404: SRVE0255E: A WebGroup/Virtual Host to handle / has not been defined.`,
			wantCVEs:       cvesTrad90524,
			forbiddenCVEs:  append([]string{"CVE-2025-36097"}, libertyOnlyCVEs...),
			wantEdition:    "traditional",
			wantObserved:   "9.0.5.24",
			wantSourceKind: "server_header",
		},
		{
			name:           "Traditional 9.0.5.18 via HTML console footer on custom path /ibm/console",
			pathArg:        "/ibm/console",
			wantURI:        "/ibm/console",
			status:         http.StatusOK,
			contentType:    "text/html; charset=utf-8",
			body:           `<html><head><title>Integrated Solutions Console</title></head><body><footer>IBM WebSphere Application Server - ND, 9.0.5.18. Copyright IBM Corp. 1997, 2026.</footer></body></html>`,
			wantCVEs:       cvesTrad90518,
			forbiddenCVEs:  append([]string{"CVE-2024-56339", "CVE-2023-23477"}, libertyOnlyCVEs...),
			wantEdition:    "traditional",
			wantObserved:   "9.0.5.18",
			wantSourceKind: "html_attribution",
		},
		{
			name:           "Traditional 9.0.0.0 multi-CVE 26 findings includes exact CVE-2024-56339 and CVE-2023-23477",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/9.0.0.0"},
			wantCVEs:       cvesTrad9000,
			forbiddenCVEs:  libertyOnlyCVEs,
			wantEdition:    "traditional",
			wantObserved:   "9.0.0.0",
			wantSourceKind: "server_header",
		},
		{
			name:           "Liberty 26.0.0.10 matches 2 CVEs and excludes Traditional-only CVEs",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/26.0.0.10"},
			wantCVEs:       cvesLib260010,
			forbiddenCVEs:  append([]string{"CVE-2026-14525"}, tradOnlyCVEs...),
			wantEdition:    "liberty",
			wantObserved:   "26.0.0.10",
			wantSourceKind: "server_header",
		},
		{
			name:           "Liberty 26.0.0.8 via HTML IBM WebSphere Application Server Liberty attribution (with Open Liberty note)",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html; charset=utf-8",
			body:           `<html><head><title>Welcome</title></head><body><p>IBM WebSphere Application Server Liberty 26.0.0.8 (built on Open Liberty)</p></body></html>`,
			wantCVEs:       cvesLib26008,
			forbiddenCVEs:  append([]string{"CVE-2026-10842", "CVE-2026-11897"}, tradOnlyCVEs...),
			wantEdition:    "liberty",
			wantObserved:   "26.0.0.8",
			wantSourceKind: "html_attribution",
		},
		{
			name:           "Liberty 26.0.0.7 boundary drops <= 26.0.0.6 and < 26.0.0.7 CVEs",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server Liberty/26.0.0.7"},
			wantCVEs:       cvesLib26007,
			forbiddenCVEs:  append([]string{"CVE-2026-11541", "CVE-2026-8646", "CVE-2026-9071", "CVE-2026-9320"}, tradOnlyCVEs...),
			wantEdition:    "liberty",
			wantObserved:   "26.0.0.7",
			wantSourceKind: "server_header",
		},
		{
			name:           "Liberty 26.0.0.6 boundary includes <= 26.0.0.6 CVE-2026-11541",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/26.0.0.6"},
			wantCVEs:       cvesLib26006,
			forbiddenCVEs:  tradOnlyCVEs,
			wantEdition:    "liberty",
			wantObserved:   "26.0.0.6",
			wantSourceKind: "server_header",
		},
		{
			name:           "Liberty 23.0.0.9 multi-CVE 23 findings excludes <= 23.0.0.7 and all Traditional-only CVEs",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/23.0.0.9"},
			wantCVEs:       cvesLib23009,
			forbiddenCVEs:  append([]string{"CVE-2023-38737"}, tradOnlyCVEs...),
			wantEdition:    "liberty",
			wantObserved:   "23.0.0.9",
			wantSourceKind: "server_header",
		},
		{
			name:           "Liberty 23.0.0.7 multi-CVE 24 findings includes CVE-2023-38737 and excludes Traditional-only",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebSphere Application Server/23.0.0.7"},
			wantCVEs:       cvesLib23007,
			forbiddenCVEs:  tradOnlyCVEs,
			wantEdition:    "liberty",
			wantObserved:   "23.0.0.7",
			wantSourceKind: "server_header",
		},
		{
			name:        "bare IBM_HTTP_Server with version rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "IBM_HTTP_Server/9.0.5.18 (Unix)"},
			body:        `<html><head><title>IBM HTTP Server</title></head><body>Welcome</body></html>`,
		},
		{
			name:        "bare IBM_HTTP_Server without version rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "IBM_HTTP_Server"},
			body:        `<html><body>Welcome</body></html>`,
		},
		{
			name:        "generic Open Liberty server header rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Open Liberty/23.0.0.9"},
			body:        `<html><head><title>Open Liberty</title></head><body>Welcome to Open Liberty 23.0.0.9</body></html>`,
		},
		{
			name:        "generic Open Liberty HTML without IBM WebSphere Liberty attribution rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Open Liberty</title></head><body>Open Liberty 23.0.0.9</body></html>`,
		},
		{
			name:        "truncated 2-part version 8.5 rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/8.5"},
		},
		{
			name:        "truncated 3-part version 9.0.5 rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5"},
		},
		{
			name:        "prerelease beta rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5.18-beta1"},
		},
		{
			name:        "prerelease rc rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/23.0.0.9-rc1"},
		},
		{
			name:        "distro suffix Debian rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5.18 (Debian)"},
		},
		{
			name:        "downstream dfsg suffix rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/23.0.0.9+dfsg"},
		},
		{
			name:        "cross-edition label conflict Liberty with 8.5.5.24 rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server Liberty/8.5.5.24"},
		},
		{
			name:        "conflicting Server header and HTML version rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5.18"},
			body:        `<html><body>IBM WebSphere Application Server 9.0.5.29</body></html>`,
		},
		{
			name:        "HTTP 401 unauthorized rejected",
			wantURI:     "/",
			status:      http.StatusUnauthorized,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5.18", "WWW-Authenticate": `Basic realm="WAS"`},
		},
		{
			name:        "HTTP 403 forbidden rejected",
			wantURI:     "/",
			status:      http.StatusForbidden,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5.18"},
		},
		{
			name:        "HTTP 302 redirect rejected",
			wantURI:     "/",
			status:      http.StatusFound,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5.18", "Location": "/ibm/console/login.do"},
		},
		{
			name:        "truncated oversized body rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "WebSphere Application Server/9.0.5.18"},
			body:        `<html><body>` + strings.Repeat("<!-- pad -->\n", 66000) + `</body></html>`,
		},
		{
			name:        "non-WebSphere nginx server rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "nginx/1.24.0"},
			body:        `<html><head><title>Welcome to nginx!</title></head></html>`,
		},
		{
			name:      "wrong endpoint port skipped before dial",
			wrongPort: true,
		},
		{
			name:        "invalid path rejected before dial",
			pathArg:     "//evil.example/console?x=1",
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
				w.Header().Set("Server", "WebSphere Application Server/8.5.5.24")
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:was-rel": encodeTestScan(t, activeTestScan("was-rel", 1))}}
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

			logger := &websphereFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "was-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
				extra += `,"version":"8.5.5.24","edition":"traditional","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"was-rel","name":"WebSphere release review","type":"custom",
				"enabled_scripts":["scribe:websphere-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"websphere-release":{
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
					v.Metadata["module_id"] != "websphere-release" || v.Metadata["verdict"] != "unknown" ||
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
					"product":               "IBM WebSphere Application Server",
					"edition":               tc.wantEdition,
					"observed_release":      tc.wantObserved,
					"source_kind":           tc.wantSourceKind,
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

	t.Run("spoofed PortFact product version service and CPE cannot manufacture positive", func(t *testing.T) {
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
					Service:  "websphere",
					Product:  "IBM WebSphere Application Server",
					Version:  "8.5.5.24",
					CPE:      []string{"cpe:2.3:a:ibm:websphere_application_server:8.5.5.24:*:*:*:*:*:*:*"},
				}},
			},
			scribe.Selection{
				IDs: []string{"websphere-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"websphere-release": {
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
			w.Header().Set("Server", "WebSphere Application Server/9.0.5.18")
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
				IDs: []string{"websphere-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"websphere-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"path":          json.RawMessage(`"//evil.example/console?x=1"`),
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

func TestWebSphereReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("WEBSPHERE_RELEASE_REPO"), nil)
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
		w.Header().Set("Server", "WebSphere Application Server/9.0.5.18")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body>IBM WebSphere Application Server 9.0.5.18</body></html>`))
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
			IDs: []string{"websphere-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"websphere-release": {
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

	kv := &fakeKVStore{data: map[string]string{"scan:was-fc": encodeTestScan(t, activeTestScan("was-fc", 1))}}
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

	logger := &websphereFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "was-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"was-fc","name":"WebSphere fail-closed","type":"custom",
		"enabled_scripts":["scribe:websphere-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"websphere-release":{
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
