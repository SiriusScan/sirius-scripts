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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

func TestAtlassianReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("ATLASSIAN_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const (
		canaryTitle = "Canary-Internal-Jira-Tracker"
		canaryEmail = "canary-ops@corp.internal"
		canaryToken = "CANARY_ATLASSIAN_COOKIE_SECRET"
	)

	jiraServerInfo := func(version, deploymentType string) string {
		return fmt.Sprintf(
			`{"baseUrl":"https://%s.example.internal","version":%q,"versionNumbers":[8,13,1],"deploymentType":%q,"buildNumber":813001,"serverTitle":%q}`,
			canaryToken, version, deploymentType, canaryTitle,
		)
	}

	jiraHTML := func(version string) string {
		return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
  <title>System Dashboard - %s</title>
  <meta name="ajs-application-name" content="jira">
  <meta content=%q name="ajs-version-number">
  <meta name="ajs-context-path" content="">
</head>
<body id="jira" class="aui-layout atlassian-jira">
  <footer>Contact %s</footer>
</body>
</html>`, canaryTitle, version, canaryEmail)
	}

	jiraHTMLClassOnly := func(version string) string {
		return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><meta name="ajs-version-number" content=%q></head>
<body class="aui-layout atlassian-jira"></body>
</html>`, version)
	}

	confluenceHTML := func(version string) string {
		return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
  <title>Log In - Confluence</title>
  <meta name="ajs-application-name" content="confluence">
  <meta name="ajs-version-number" content=%q>
  <meta name="ajs-context-path" content="">
</head>
<body id="com-atlassian-confluence" class="atlassian-confluence">
  <footer>%s</footer>
</body>
</html>`, version, canaryEmail)
	}

	confluenceHeaderOnlyHTML := func(version string) string {
		return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><meta name="ajs-version-number" content=%q></head>
<body><p>Login</p></body>
</html>`, version)
	}

	confluenceFooterHTML := func(version string) string {
		return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><meta name="ajs-context-path" content=""></head>
<body class="aui-layout">
  <div id="footer">
    Powered by <a href="https://www.atlassian.com/software/confluence">Atlassian Confluence</a> %s
  </div>
</body>
</html>`, version)
	}

	type wantFinding struct {
		cve                  string
		outcome              string
		reason               string
		prerequisitesVerified bool
		observedRelease      string
		product              string
	}

	expectJira8131Server := []wantFinding{
		{cve: "CVE-2022-0540", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2020-29453", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2020-36235", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2020-36289", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2021-39123", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2020-36238", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2020-36286", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2021-26070", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2021-26086", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2021-39119", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		{cve: "CVE-2021-41312", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
	}

	expectJira8131DC := append(append([]wantFinding{}, expectJira8131Server[:6]...),
		append([]wantFinding{
			{cve: "CVE-2020-36239", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.13.1", product: "atlassian_jira"},
		}, expectJira8131Server[6:]...)...,
	)

	for _, tc := range []struct {
		name               string
		product            string
		pathArg            string
		wantURI            string
		status             int
		contentType        string
		headers            map[string]string
		body               string
		wrongPort          bool
		forgedArg          string
		spoofedPortVersion string
		wantFindings       []wantFinding
		mustContainCVEs    []string
		mustExcludeCVEs    []string
	}{
		{
			name:         "jira serverInfo json multi-cve positive without leaking canaries",
			product:      "jira",
			wantURI:      "/rest/api/2/serverInfo",
			status:       http.StatusOK,
			contentType:  "application/json;charset=UTF-8",
			body:         jiraServerInfo("8.13.1", "Server"),
			wantFindings: expectJira8131Server,
		},
		{
			name:         "jira data center serverInfo includes dc-only CVE-2020-36239",
			product:      "jira",
			wantURI:      "/rest/api/2/serverInfo",
			status:       http.StatusOK,
			contentType:  "application/json",
			body:         jiraServerInfo("8.13.1", "Data Center"),
			wantFindings: expectJira8131DC,
		},
		{
			name:        "jira html meta boundary 8.19.0 matches CVE-2021-41312 and CVE-2022-0540",
			product:     "jira",
			pathArg:     "/login.jsp",
			wantURI:     "/login.jsp",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        jiraHTML("8.19.0"),
			wantFindings: []wantFinding{
				{cve: "CVE-2022-0540", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.19.0", product: "atlassian_jira"},
				{cve: "CVE-2021-41312", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.19.0", product: "atlassian_jira"},
			},
		},
		{
			name:        "jira html atlassian-jira marker boundary 8.19.1 excludes CVE-2021-41312",
			product:     "jira",
			pathArg:     "/secure/Dashboard.jspa",
			wantURI:     "/secure/Dashboard.jspa",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        jiraHTMLClassOnly("8.19.1"),
			wantFindings: []wantFinding{
				{cve: "CVE-2022-0540", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.19.1", product: "atlassian_jira"},
			},
		},
		{
			name:            "jira 5.0.7 includes coalesced CVE-2017-5983",
			product:         "jira",
			wantURI:         "/rest/api/2/serverInfo",
			status:          http.StatusOK,
			contentType:     "application/json",
			body:            jiraServerInfo("5.0.7", "Server"),
			mustContainCVEs: []string{"CVE-2017-5983"},
		},
		{
			name:            "jira 5.0.6 gap excludes coalesced CVE-2017-5983",
			product:         "jira",
			wantURI:         "/rest/api/2/serverInfo",
			status:          http.StatusOK,
			contentType:     "application/json",
			body:            jiraServerInfo("5.0.6", "Server"),
			mustContainCVEs: []string{"CVE-2022-0540"},
			mustExcludeCVEs: []string{"CVE-2017-5983"},
		},
		{
			name:               "jira clean patched release 8.22.0 ignores spoofed target port facts",
			product:            "jira",
			wantURI:            "/rest/api/2/serverInfo",
			status:             http.StatusOK,
			contentType:        "application/json",
			body:               jiraServerInfo("8.22.0", "Server"),
			spoofedPortVersion: "8.13.1",
		},
		{
			name:        "jira cloud deployment excluded",
			product:     "jira",
			wantURI:     "/rest/api/2/serverInfo",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        jiraServerInfo("8.13.1", "Cloud"),
		},
		{
			name:        "confluence html meta CVE-2022-26134 affected boundary 7.4.16",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        confluenceHTML("7.4.16"),
			wantFindings: []wantFinding{
				{cve: "CVE-2022-26134", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "7.4.16", product: "atlassian_confluence"},
				{cve: "CVE-2026-21589", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "7.4.16", product: "atlassian_confluence"},
				{cve: "CVE-2023-22512", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "7.4.16", product: "atlassian_confluence"},
				{cve: "CVE-2023-22518", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "7.4.16", product: "atlassian_confluence"},
				{cve: "CVE-2023-22503", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "7.4.16", product: "atlassian_confluence"},
			},
		},
		{
			name:        "confluence html meta CVE-2022-26134 patched boundary 7.4.17",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        confluenceHTML("7.4.17"),
			wantFindings: []wantFinding{
				{cve: "CVE-2026-21589", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "7.4.17", product: "atlassian_confluence"},
				{cve: "CVE-2023-22512", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "7.4.17", product: "atlassian_confluence"},
				{cve: "CVE-2023-22518", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "7.4.17", product: "atlassian_confluence"},
				{cve: "CVE-2023-22503", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "7.4.17", product: "atlassian_confluence"},
			},
		},
		{
			name:        "confluence html meta CVE-2023-22515 affected boundary 8.5.1",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        confluenceHTML("8.5.1"),
			wantFindings: []wantFinding{
				{cve: "CVE-2023-22515", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "8.5.1", product: "atlassian_confluence"},
				{cve: "CVE-2023-22527", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.5.1", product: "atlassian_confluence"},
				{cve: "CVE-2026-21589", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "8.5.1", product: "atlassian_confluence"},
				{cve: "CVE-2024-21674", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.5.1", product: "atlassian_confluence"},
				{cve: "CVE-2023-22518", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.5.1", product: "atlassian_confluence"},
			},
		},
		{
			name:        "confluence html meta CVE-2023-22515 patched boundary 8.5.2",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        confluenceHTML("8.5.2"),
			wantFindings: []wantFinding{
				{cve: "CVE-2023-22527", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.5.2", product: "atlassian_confluence"},
				{cve: "CVE-2026-21589", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "8.5.2", product: "atlassian_confluence"},
				{cve: "CVE-2024-21674", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.5.2", product: "atlassian_confluence"},
				{cve: "CVE-2023-22518", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.5.2", product: "atlassian_confluence"},
			},
		},
		{
			name:        "confluence html header attribution CVE-2023-22518 exact 8.6.0",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Confluence-Request-Time": "1700000000"},
			body:        confluenceHeaderOnlyHTML("8.6.0"),
			wantFindings: []wantFinding{
				{cve: "CVE-2026-21589", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "8.6.0", product: "atlassian_confluence"},
				{cve: "CVE-2023-22518", outcome: "matched", reason: "release_in_range", prerequisitesVerified: true, observedRelease: "8.6.0", product: "atlassian_confluence"},
			},
		},
		{
			name:        "confluence html CVE-2023-22518 patched boundary 8.6.1",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Confluence-Request-Time": "1700000000"},
			body:        confluenceHeaderOnlyHTML("8.6.1"),
			wantFindings: []wantFinding{
				{cve: "CVE-2026-21589", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "8.6.1", product: "atlassian_confluence"},
			},
		},
		{
			name:        "confluence footer extraction CVE-2026-21579 and CVE-2026-21589 on 10.2.13",
			product:     "confluence",
			pathArg:     "/dologin.action",
			wantURI:     "/dologin.action",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        confluenceFooterHTML("10.2.13"),
			wantFindings: []wantFinding{
				{cve: "CVE-2026-21579", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "10.2.13", product: "atlassian_confluence"},
				{cve: "CVE-2026-21589", outcome: "unknown", reason: "prerequisites_unverified", prerequisitesVerified: false, observedRelease: "10.2.13", product: "atlassian_confluence"},
			},
		},
		{
			name:        "confluence clean patched release 10.2.19",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        confluenceHTML("10.2.19"),
		},
		{
			name:        "cross-product rejection jira response when product=confluence",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        jiraHTML("7.4.16"),
		},
		{
			name:        "cross-product rejection confluence response when product=jira",
			product:     "jira",
			wantURI:     "/rest/api/2/serverInfo",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Confluence-Request-Time": "1700000000"},
			body:        confluenceHTML("7.4.16"),
		},
		{
			name:        "prerelease version rejected as unknown",
			product:     "jira",
			wantURI:     "/rest/api/2/serverInfo",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        jiraServerInfo("8.13.1-rc1", "Server"),
		},
		{
			name:        "distro backport suffix rejected as unknown",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        confluenceHTML("7.4.16+deb12u1"),
		},
		{
			name:        "generic html without confluence attribution rejected",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><meta name="ajs-version-number" content="7.4.16"></head><body>hello</body></html>`,
		},
		{
			name:        "truncated oversized html body rejected",
			product:     "confluence",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        confluenceHTML("7.4.16") + strings.Repeat("<!-- pad -->", 90000),
		},
		{
			name:      "wrong endpoint port skipped before dial",
			product:   "jira",
			wrongPort: true,
		},
		{
			name:      "forged policy arg rejected before dial",
			product:   "jira",
			forgedArg: `,"observed_release":"8.13.1"`,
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
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:atl-rel": encodeTestScan(t, activeTestScan("atl-rel", 1))}}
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

			manager := &ScanManager{
				ctx: ctx, currentScanID: "atl-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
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
			if tc.forgedArg != "" {
				extra += tc.forgedArg
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"atl-rel","name":"Atlassian release review","type":"custom",
				"enabled_scripts":["scribe:atlassian-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"atlassian-release":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":%q%s}}
			}`, selectedPort, tc.product, extra)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forgedArg != "" {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged argument escaped admission: %v", err)
				}
				if hits.Load() != 0 {
					t.Fatalf("unexpected hit on forged profile")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			portService := "http"
			if tc.spoofedPortVersion != "" {
				portService = "jira:" + tc.spoofedPortVersion
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: portService},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if msg := badURI.Load(); msg != nil {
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

			if len(tc.wantFindings) == 0 && len(tc.mustContainCVEs) == 0 {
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
			for _, canary := range []string{canaryTitle, canaryEmail, canaryToken} {
				if strings.Contains(string(encoded), canary) {
					t.Fatalf("serialized submission leaked canary %q: %s", canary, encoded)
				}
			}

			seenVIDs := make(map[string]bool, len(req.Host.Vulnerabilities))
			for i, record := range req.Host.Vulnerabilities {
				if !strings.HasPrefix(record.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("finding[%d] VID = %q, want SIRIUS-REVIEW-CVE-*", i, record.VID)
				}
				if strings.HasPrefix(record.VID, "CVE-") {
					t.Fatalf("finding[%d] emitted canonical CVE VID %q", i, record.VID)
				}
				if record.CVEID != "" {
					t.Fatalf("finding[%d] CVEID = %q, want empty", i, record.CVEID)
				}
				if record.RiskScore != 0 || record.CVSSScore != 0 {
					t.Fatalf("finding[%d] scores = (%v, %v), want (0, 0)", i, record.RiskScore, record.CVSSScore)
				}
				if record.Severity != "informational" {
					t.Fatalf("finding[%d] severity = %q, want informational", i, record.Severity)
				}
				if record.Confidence != 0.3 {
					t.Fatalf("finding[%d] confidence = %v, want 0.3", i, record.Confidence)
				}
				if !reflect.DeepEqual(record.Tags, []string{"scribe", "patch-review"}) {
					t.Fatalf("finding[%d] tags = %v, want [scribe patch-review]", i, record.Tags)
				}
				if record.Metadata["review"] != true || record.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("finding[%d] review metadata mismatch: %#v", i, record.Metadata)
				}
				if record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
					t.Fatalf("finding[%d] endpoint metadata mismatch: %#v", i, record.Metadata)
				}
				dataRaw, err := json.Marshal(record.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataRaw) >= 4096 {
					t.Fatalf("finding[%d] metadata.data size = %d bytes, want < 4096", i, len(dataRaw))
				}
				seenVIDs[record.VID] = true
			}

			for _, reqCVE := range tc.mustContainCVEs {
				if !seenVIDs["SIRIUS-REVIEW-"+reqCVE] {
					t.Fatalf("missing expected VID SIRIUS-REVIEW-%s in %v", reqCVE, seenVIDs)
				}
			}
			for _, exCVE := range tc.mustExcludeCVEs {
				if seenVIDs["SIRIUS-REVIEW-"+exCVE] {
					t.Fatalf("unexpected excluded VID SIRIUS-REVIEW-%s in %v", exCVE, seenVIDs)
				}
			}

			if len(tc.wantFindings) > 0 {
				if len(req.Host.Vulnerabilities) != len(tc.wantFindings) {
					t.Fatalf("got %d findings, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantFindings), req.Host.Vulnerabilities)
				}
				for i, wf := range tc.wantFindings {
					record := req.Host.Vulnerabilities[i]
					wantVID := "SIRIUS-REVIEW-" + wf.cve
					if record.VID != wantVID {
						t.Fatalf("finding[%d] VID = %q, want %q", i, record.VID, wantVID)
					}
					if record.Metadata["related_cve"] != wf.cve {
						t.Fatalf("finding[%d] related_cve = %#v, want %q", i, record.Metadata["related_cve"], wf.cve)
					}
					wantFM := map[string]any{
						"evidence_class":         "affected_release",
						"review":                 true,
						"related_cve":            wf.cve,
						"advisory_id":            wf.cve,
						"product":                wf.product,
						"observed_release":       wf.observedRelease,
						"match_outcome":          wf.outcome,
						"match_reason":           wf.reason,
						"exploitation_verified":  false,
						"backport_risk":          false,
						"prerequisites_verified": wf.prerequisitesVerified,
					}
					if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, wantFM) {
						t.Errorf("finding[%d] finding_metadata = %#v, want %#v", i, got, wantFM)
					}
				}
			}
		})
	}
}

func TestAtlassianReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("ATLASSIAN_RELEASE_REPO"), nil)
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
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version":"8.13.1","deploymentType":"Server","serverTitle":"Jira"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	var decoyHits atomic.Int32
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer decoy.Close()
	du, _ := url.Parse(decoy.URL)
	decoyPort, _ := strconv.Atoi(du.Port())

	selection := scribe.Selection{
		IDs: []string{"atlassian-release"},
		PolicyArgs: scribe.ProfilePolicyArgs{
			"atlassian-release": {
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
				"product":       json.RawMessage(`"jira"`),
			},
		},
	}
	facts := scribe.HostFacts{
		IP: "127.0.0.1",
		Ports: []scribe.PortFact{
			{Port: port, Protocol: "tcp", State: "open", Service: "http"},
			{Port: decoyPort, Protocol: "tcp", State: "open", Service: "http"},
		},
	}
	records, summary, err := runner.RunForHost(ctx, facts, selection)
	if err != nil {
		t.Fatalf("RunForHost error: %v", err)
	}
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("unexpected RunForHost fail-closed result: records=%d summary=%+v", len(records), summary)
	}

	kv := &fakeKVStore{data: map[string]string{"scan:atl-fc": encodeTestScan(t, activeTestScan("atl-fc", 1))}}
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

	manager := &ScanManager{
		ctx: ctx, currentScanID: "atl-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"atl-fc","name":"Atlassian release fail-closed","type":"custom",
		"enabled_scripts":["scribe:atlassian-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"atlassian-release":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":"jira"}}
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
		t.Fatalf("unexpected tally in fail-closed mode: %v", reports)
	}
	if decoyHits.Load() != 0 {
		t.Fatalf("decoy server hit %d times", decoyHits.Load())
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 target dials when release capability is unavailable, got %d", hits.Load())
	}
}
