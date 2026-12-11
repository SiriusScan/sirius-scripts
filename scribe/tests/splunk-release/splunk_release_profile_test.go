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

type splunkFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *splunkFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *splunkFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func splunkLoginHTML(versionLabel string) string {
	return fmt.Sprintf(`<!doctype html>
<html><head><title>Login - Splunk</title></head>
<body>
<script type="text/javascript">
window.$C = {"LOCALE":"en-US","VERSION_LABEL":"%s","product_type":"enterprise","splunkd_version":"%s"};
</script>
<div class="splunk_app">Splunk Enterprise</div>
</body></html>`, versionLabel, versionLabel)
}

func splunkServerInfoXML(version, productType string) string {
	ptXML := ""
	if productType != "" {
		ptXML = fmt.Sprintf(`<s:key name="product_type">%s</s:key>`, productType)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:s="http://dev.splunk.com/ns/rest">
  <title>server-info</title>
  <entry>
    <content type="text/xml">
      <s:dict>
        <s:key name="version">%s</s:key>
        %s
      </s:dict>
    </content>
  </entry>
</feed>`, version, ptXML)
}

func TestSplunkReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("SPLUNK_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	pre9CVEs := []string{
		"CVE-2022-32157", "CVE-2022-32151", "CVE-2022-32153", "CVE-2022-32156", "CVE-2022-32158",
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
		wantObserved   string
		wantSourceKind string
	}{
		{
			name:        "clean patched 10.4.3 via login HTML",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkLoginHTML("10.4.3"),
		},
		{
			name:        "clean patched 10.2.7 via XML server info",
			pathArg:     "/services/server/info",
			wantURI:     "/services/server/info",
			status:      http.StatusOK,
			contentType: "text/xml; charset=UTF-8",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkServerInfoXML("10.2.7", "enterprise"),
		},
		{
			name:        "clean patched 10.0.7",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkLoginHTML("10.0.7"),
		},
		{
			name:           "affected 10.4.2 matches CVE-2026-76268",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("10.4.2"),
			wantCVEs:       []string{"CVE-2026-76268"},
			wantObserved:   "10.4.2",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "affected 10.2.3 matches CVE-2026-76268 and CVE-2026-20253",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("10.2.3"),
			wantCVEs:       []string{"CVE-2026-76268", "CVE-2026-20253"},
			wantObserved:   "10.2.3",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "affected 10.2.4 excludes CVE-2026-20253 and matches CVE-2026-76268",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("10.2.4"),
			wantCVEs:       []string{"CVE-2026-76268"},
			forbiddenCVEs:  []string{"CVE-2026-20253"},
			wantObserved:   "10.2.4",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "affected 10.0.0 exact matches CVE-2025-20384 and CVE-2026-20253",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           `<html><head><title>Login - Splunk</title></head><body><script>var __splunkd_partials__ = {"version":"10.0.0"};</script></body></html>`,
			wantCVEs:       []string{"CVE-2026-20253", "CVE-2025-20384"},
			wantObserved:   "10.0.0",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "affected 10.0.1 via XML server info matches CVE-2026-20253 only",
			pathArg:        "/services/server/info",
			wantURI:        "/services/server/info",
			status:         http.StatusOK,
			contentType:    "application/xml",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkServerInfoXML("10.0.1", "enterprise"),
			wantCVEs:       []string{"CVE-2026-20253"},
			forbiddenCVEs:  []string{"CVE-2025-20384"},
			wantObserved:   "10.0.1",
			wantSourceKind: "splunkd_server_info_xml",
		},
		{
			name:           "affected 9.2.1 matches 4 advisories",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("9.2.1"),
			wantCVEs:       []string{"CVE-2025-20384", "CVE-2024-36982", "CVE-2024-36996", "CVE-2024-36991"},
			wantObserved:   "9.2.1",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "boundary 9.0.10 inclusive for CVE-2024-36996 only",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("9.0.10"),
			wantCVEs:       []string{"CVE-2024-36996"},
			forbiddenCVEs:  []string{"CVE-2024-36982", "CVE-2024-36991"},
			wantObserved:   "9.0.10",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "exact 9.0.0 matches CVE-2022-37437 and 9.0.x CVEs without < 9.0",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("9.0.0"),
			wantCVEs:       []string{"CVE-2024-36982", "CVE-2024-36996", "CVE-2024-36991", "CVE-2022-37437"},
			forbiddenCVEs:  pre9CVEs,
			wantObserved:   "9.0.0",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "affected 8.2.0 matches exact CVE-2021-31559 and pre-9.0 advisories",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("8.2.0"),
			wantCVEs:       append(slices.Clone(pre9CVEs), "CVE-2021-31559"),
			wantObserved:   "8.2.0",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "affected 8.1.4 matches all 8.1.x and pre-9.0 advisories",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("8.1.4"),
			wantCVEs:       append(slices.Clone(pre9CVEs), "CVE-2021-26253", "CVE-2021-31559", "CVE-2021-33845"),
			wantObserved:   "8.1.4",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "affected 7.0.0 matches CVE-2017-17067 < 7.0.0.1 and pre-9.0",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("7.0.0"),
			wantCVEs:       append(slices.Clone(pre9CVEs), "CVE-2017-17067"),
			wantObserved:   "7.0.0",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "patched 4-part 7.0.0.1 excludes CVE-2017-17067",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("7.0.0.1"),
			wantCVEs:       pre9CVEs,
			forbiddenCVEs:  []string{"CVE-2017-17067"},
			wantObserved:   "7.0.0.1",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "affected 6.4.6 matches Enterprise 6.4.x advisories",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("6.4.6"),
			wantCVEs:       append(slices.Clone(pre9CVEs), "CVE-2018-7429", "CVE-2018-7432", "CVE-2017-17067"),
			wantObserved:   "6.4.6",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:           "Enterprise 6.4.8 excludes Splunk Light ranges on CVE-2018-7429 and CVE-2018-7432",
			wantURI:        "/en-US/account/login",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "Splunkd"},
			body:           splunkLoginHTML("6.4.8"),
			wantCVEs:       append(slices.Clone(pre9CVEs), "CVE-2017-17067"),
			forbiddenCVEs:  []string{"CVE-2018-7429", "CVE-2018-7432"},
			wantObserved:   "6.4.8",
			wantSourceKind: "splunk_web_login",
		},
		{
			name:        "bare Splunk page without version rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        `<html><head><title>Login - Splunk</title></head><body>Splunk Enterprise</body></html>`,
		},
		{
			name:        "uncorroborated JSON version without Splunk attribution rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"Server": "nginx/1.24.0"},
			body:        `{"version":"10.0.1"}`,
		},
		{
			name:        "Splunk Universal Forwarder HTML label rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        `<html><head><title>Splunk Universal Forwarder</title></head><body><script>window.$C={"VERSION_LABEL":"10.0.1"};</script></body></html>`,
		},
		{
			name:        "Splunk Light XML product_type rejected",
			pathArg:     "/services/server/info",
			wantURI:     "/services/server/info",
			status:      http.StatusOK,
			contentType: "text/xml",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkServerInfoXML("6.4.8", "lite"),
		},
		{
			name:        "prerelease version rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkLoginHTML("10.0.1-rc1"),
		},
		{
			name:        "backport distro suffix rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkLoginHTML("10.0.1+dfsg"),
		},
		{
			name:        "truncated 2-part version rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkLoginHTML("9.0"),
		},
		{
			name:        "conflicting VERSION_LABEL and version rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        `<html><head><title>Login - Splunk</title></head><body><script>window.$C={"VERSION_LABEL":"10.0.1","version":"10.4.3"};</script></body></html>`,
		},
		{
			name:        "HTTP 401 rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusUnauthorized,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkLoginHTML("10.0.1"),
		},
		{
			name:        "HTTP 403 rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusForbidden,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkLoginHTML("10.0.1"),
		},
		{
			name:        "HTTP 302 redirect rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusFound,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd", "Location": "/en-US/account/login"},
			body:        splunkLoginHTML("10.0.1"),
		},
		{
			name:        "truncated oversized body rejected",
			wantURI:     "/en-US/account/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "Splunkd"},
			body:        splunkLoginHTML("10.0.1") + strings.Repeat("<!-- pad -->\n", 66000),
		},
		{
			name:      "wrong endpoint port skipped before dial",
			wrongPort: true,
		},
		{
			name:        "invalid path rejected before dial",
			pathArg:     "//evil.example/en-US/account/login?x=1",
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
				w.Header().Set("Server", "Splunkd")
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(splunkLoginHTML("10.0.1")))
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:splunk-rel": encodeTestScan(t, activeTestScan("splunk-rel", 1))}}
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

			logger := &splunkFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "splunk-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
				extra += `,"version":"10.0.1","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"splunk-rel","name":"Splunk release review","type":"custom",
				"enabled_scripts":["scribe:splunk-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"splunk-release":{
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
					v.Metadata["module_id"] != "splunk-release" || v.Metadata["verdict"] != "unknown" ||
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
					"product":                "Splunk Enterprise",
					"observed_release":       tc.wantObserved,
					"source_kind":            tc.wantSourceKind,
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
					t.Errorf("unexpectedly flagged %s for Splunk Enterprise %s", forbidden, tc.wantObserved)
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
				Ports: []scribe.PortFact{
					{Port: port, Protocol: "tcp", State: "open", Service: "splunk", Product: "Splunk Enterprise", Version: "10.0.1"},
					{Port: port + 1, Protocol: "tcp", State: "open", Service: "http"},
				},
			},
			scribe.Selection{
				IDs: []string{"splunk-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"splunk-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || summary.Skipped != 1 || len(records) != 0 {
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
			w.Header().Set("Server", "Splunkd")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(splunkLoginHTML("10.0.1")))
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
				IDs: []string{"splunk-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"splunk-release": {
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

func TestSplunkReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("SPLUNK_RELEASE_REPO"), nil)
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
		w.Header().Set("Server", "Splunkd")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(splunkLoginHTML("10.0.1")))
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
			IDs: []string{"splunk-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"splunk-release": {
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

	kv := &fakeKVStore{data: map[string]string{"scan:splunk-fc": encodeTestScan(t, activeTestScan("splunk-fc", 1))}}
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

	logger := &splunkFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "splunk-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"splunk-fc","name":"Splunk fail-closed","type":"custom",
		"enabled_scripts":["scribe:splunk-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"splunk-release":{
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
