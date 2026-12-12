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
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

// Ported from the tomcat-release saved-profile suite (sirius-scripts #59).
// Every case selects review_affected_releases on http-container-release and
// expects the exact SIRIUS-REVIEW-<CVE> records the standalone module emitted.
// Additional cases cover the shared lifecycle observation.
func TestHTTPContainerReleaseReviewSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("CONTAINER_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	want9085 := []string{
		"CVE-2026-24733", "CVE-2026-24734", "CVE-2026-24880", "CVE-2026-29145",
		"CVE-2026-29146", "CVE-2026-34483", "CVE-2026-34487", "CVE-2026-41284",
		"CVE-2026-41293", "CVE-2026-42498", "CVE-2026-43512", "CVE-2026-43513",
		"CVE-2026-43514", "CVE-2026-43515", "CVE-2026-53404", "CVE-2026-53434",
		"CVE-2026-55276", "CVE-2026-55955", "CVE-2026-55956", "CVE-2026-55957",
		"CVE-2026-59083", "CVE-2026-59084", "CVE-2026-65182", "CVE-2026-65905",
		"CVE-2026-65927", "CVE-2026-68525", "CVE-2026-68763", "CVE-2025-24813",
		"CVE-2025-31650", "CVE-2025-31651", "CVE-2025-46701", "CVE-2025-48988",
		"CVE-2025-48989", "CVE-2025-49125", "CVE-2025-52434", "CVE-2025-52520",
		"CVE-2025-53506", "CVE-2024-24549", "CVE-2024-34750", "CVE-2024-38286",
		"CVE-2024-50379", "CVE-2024-52316", "CVE-2024-54677", "CVE-2024-56337",
	}

	want10118 := []string{
		"CVE-2026-24733", "CVE-2026-24734", "CVE-2026-24880", "CVE-2026-29145",
		"CVE-2026-29146", "CVE-2026-34483", "CVE-2026-34487", "CVE-2026-41284",
		"CVE-2026-41293", "CVE-2026-42498", "CVE-2026-43512", "CVE-2026-43513",
		"CVE-2026-43514", "CVE-2026-43515", "CVE-2026-53404", "CVE-2026-53434",
		"CVE-2026-55276", "CVE-2026-55955", "CVE-2026-55956", "CVE-2026-55957",
		"CVE-2026-59083", "CVE-2026-59084", "CVE-2026-65182", "CVE-2026-65905",
		"CVE-2026-65927", "CVE-2026-68525", "CVE-2026-68763", "CVE-2025-24813",
		"CVE-2025-31650", "CVE-2025-31651", "CVE-2025-46701", "CVE-2025-48988",
		"CVE-2025-48989", "CVE-2025-49125", "CVE-2025-52520", "CVE-2025-53506",
		"CVE-2024-24549", "CVE-2024-34750", "CVE-2024-38286", "CVE-2024-50379",
		"CVE-2024-52316", "CVE-2024-54677", "CVE-2024-56337",
	}

	want11022 := []string{
		"CVE-2026-53404", "CVE-2026-53434", "CVE-2026-55276", "CVE-2026-55955",
		"CVE-2026-55956", "CVE-2026-59083", "CVE-2026-59084", "CVE-2026-65182",
		"CVE-2026-65637", "CVE-2026-65905", "CVE-2026-65927", "CVE-2026-66299",
		"CVE-2026-68525", "CVE-2026-68763",
	}

	want10027 := []string{
		"CVE-2026-29146", "CVE-2026-41284", "CVE-2026-41293", "CVE-2025-48989",
	}

	want85100 := []string{
		"CVE-2026-29146", "CVE-2026-41284", "CVE-2026-41293", "CVE-2026-42498",
		"CVE-2026-43512", "CVE-2026-43513", "CVE-2026-43514", "CVE-2026-43515",
		"CVE-2026-53404", "CVE-2026-55276", "CVE-2026-55955", "CVE-2026-55956",
		"CVE-2026-55957", "CVE-2026-59083", "CVE-2026-59084", "CVE-2026-65182",
		"CVE-2026-65905", "CVE-2026-65927", "CVE-2026-68525", "CVE-2026-68763",
		"CVE-2025-24813",
	}

	welcome := func(release string) string {
		return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><title>Apache Tomcat/%[1]s</title></head>
<body><div id="asf-box"><h1>Apache Tomcat/%[1]s</h1></div>
<h2>If you're seeing this, you've successfully installed Tomcat. Congratulations!</h2>
</body></html>`, release)
	}
	const tomcatEOL = "SCRIBE-HTTP-CONTAINER-RELEASE-APACHE-TOMCAT-EOL"

	for _, tc := range []struct {
		name          string
		pathArg       string
		platformArg   string
		wantURI       string
		status        int
		headers       map[string]string
		body          string
		wrongPort     bool
		forged        bool
		noReview      bool
		wantLifecycle string
		wantCVEs      []string
		wantSource    string
		wantRelease   string
	}{
		{
			name:        "affected 9.0.85 multi-cve error page",
			wantURI:     "/",
			status:      http.StatusNotFound,
			body:        "<html><head><title>Apache Tomcat/9.0.85 - Error report</title></head><body><h1>HTTP Status 404</h1><h3>Apache Tomcat/9.0.85</h3></body></html>",
			wantCVEs:    want9085,
			wantSource:  "http_body",
			wantRelease: "9.0.85",
		},
		{
			name:        "affected 10.1.18 via Server header and custom path",
			pathArg:     "/manager/status",
			wantURI:     "/manager/status",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache Tomcat/10.1.18"},
			body:        "<html><body><h1>Tomcat Application Manager</h1></body></html>",
			wantCVEs:    want10118,
			wantSource:  "http_server_header",
			wantRelease: "10.1.18",
		},
		{
			name:        "affected 11.0.22 upper boundary",
			wantURI:     "/",
			status:      http.StatusOK,
			body:        "<title>Apache Tomcat/11.0.22</title>",
			wantCVEs:    want11022,
			wantSource:  "http_body",
			wantRelease: "11.0.22",
		},
		{
			name:        "affected 10.0.27 eol boundaries",
			wantURI:     "/",
			status:      http.StatusNotFound,
			body:        "<h3>Apache Tomcat/10.0.27</h3>",
			wantCVEs:    want10027,
			wantSource:  "http_body",
			wantRelease: "10.0.27",
		},
		{
			name:        "affected 8.5.100 eol boundaries",
			wantURI:     "/",
			status:      http.StatusNotFound,
			headers:     map[string]string{"Server": "Apache-Coyote/1.1"},
			body:        "<h3>Apache Tomcat/8.5.100</h3>",
			wantCVEs:    want85100,
			wantSource:  "http_body",
			wantRelease: "8.5.100",
		},
		{
			name:    "patched 9.0.121 not_vulnerable",
			wantURI: "/",
			status:  http.StatusOK,
			body:    "<title>Apache Tomcat/9.0.121</title>",
		},
		{
			name:    "patched 10.1.58 not_vulnerable",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string]string{"Server": "Apache Tomcat/10.1.58"},
			body:    "<title>Apache Tomcat/10.1.58</title>",
		},
		{
			name:    "patched 11.0.25 not_vulnerable",
			wantURI: "/",
			status:  http.StatusOK,
			body:    "<title>Apache Tomcat/11.0.25</title>",
		},
		{
			name:    "distro backport ubuntu server header rejected",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string]string{"Server": "Apache Tomcat/9.0.85 (Ubuntu)"},
			body:    "<h3>Apache Tomcat/9.0.85</h3>",
		},
		{
			name:    "distro backport debian package suffix rejected",
			wantURI: "/",
			status:  http.StatusNotFound,
			body:    "<h3>Apache Tomcat/9.0.85+deb12u2</h3>",
		},
		{
			name:    "distro backport rhel el9 tag rejected",
			wantURI: "/",
			status:  http.StatusNotFound,
			headers: map[string]string{"Server": "Apache Tomcat/9.0.85-1.el9"},
			body:    "<html><body>Not Found</body></html>",
		},
		{
			name:    "ambiguous apache-coyote banner only rejected",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string]string{"Server": "Apache-Coyote/1.1"},
			body:    "<html><body>Welcome</body></html>",
		},
		{
			name:    "prerelease milestone token rejected",
			wantURI: "/",
			status:  http.StatusOK,
			body:    "<h3>Apache Tomcat/10.1.0-M1</h3>",
		},
		{
			name:    "prerelease rc token rejected",
			wantURI: "/",
			status:  http.StatusOK,
			body:    "<h3>Apache Tomcat/9.0.85-rc1</h3>",
		},
		{
			name:    "conflicting header and body versions rejected",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string]string{"Server": "Apache Tomcat/9.0.85"},
			body:    "<h3>Apache Tomcat/10.1.18</h3>",
		},
		{
			name:    "truncated oversized body rejected",
			wantURI: "/",
			status:  http.StatusOK,
			body:    "<h3>Apache Tomcat/9.0.85</h3>" + strings.Repeat("x", 1500000),
		},
		{
			name:      "wrong endpoint port skips before dial",
			wrongPort: true,
		},
		{
			name:          "lifecycle and review from one welcome page response",
			wantURI:       "/",
			status:        http.StatusOK,
			body:          welcome("8.5.100"),
			wantLifecycle: tomcatEOL,
			wantCVEs:      want85100,
			wantSource:    "http_body",
			wantRelease:   "8.5.100",
		},
		{
			name:          "review not selected keeps lifecycle-only output",
			wantURI:       "/",
			status:        http.StatusOK,
			body:          welcome("8.5.100"),
			noReview:      true,
			wantLifecycle: tomcatEOL,
		},
		{
			name:     "review not selected ignores affected error page",
			wantURI:  "/",
			status:   http.StatusNotFound,
			body:     "<h3>Apache Tomcat/9.0.85</h3>",
			noReview: true,
		},
		{
			name:   "forged profile arg rejected at admission",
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
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				status := tc.status
				if status == 0 {
					status = http.StatusOK
				}
				w.WriteHeader(status)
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

			kv := &fakeKVStore{data: map[string]string{"scan:tomcat-rel": encodeTestScan(t, activeTestScan("tomcat-rel", 1))}}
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
				ctx: ctx, currentScanID: "tomcat-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
			if tc.platformArg != "" {
				extra += fmt.Sprintf(`,"platform":%q`, tc.platformArg)
			}
			if tc.forged {
				extra += `,"backport_risk":false,"review":true`
			}
			args := fmt.Sprintf(`{"review_affected_releases":true,"endpoint_ip":"127.0.0.1","endpoint_port":%d%s}`, selectedPort, extra)
			if tc.noReview {
				args = `{"path":"/","review_affected_releases":false}`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"tomcat-rel","name":"Tomcat Release Review","type":"custom",
				"enabled_scripts":["scribe:http-container-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"http-container-release":%s}
			}`, args)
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

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			if !tc.noReview {
				// The review pins one endpoint; any other port must see zero requests.
				host.Ports = append(host.Ports, sirius.Port{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"})
			}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if msg := badURI.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy listener hit unexpectedly (%d)", decoyHits.Load())
			}
			if tc.wrongPort {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits on wrong port, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected 1 hit, got %d", hits.Load())
			}

			if len(tc.wantCVEs) == 0 && tc.wantLifecycle == "" {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			vulns := req.Host.Vulnerabilities
			var got []string
			for _, v := range vulns {
				got = append(got, v.VID)
			}
			wantTotal := len(tc.wantCVEs)
			if tc.wantLifecycle != "" {
				wantTotal++
			}
			if len(vulns) != wantTotal {
				t.Fatalf("got %d vulnerabilities %v, want %d (lifecycle %q, review %v)", len(vulns), got, wantTotal, tc.wantLifecycle, tc.wantCVEs)
			}
			if tc.wantLifecycle != "" {
				// The lifecycle record keeps its module-bound VID and is not a review record.
				eol := vulns[0]
				if eol.VID != tc.wantLifecycle || eol.Metadata["review"] != false || eol.CVEID != "" {
					t.Fatalf("lifecycle record = %q review=%v cve=%q", eol.VID, eol.Metadata["review"], eol.CVEID)
				}
				vulns = vulns[1:]
			}

			for i, vuln := range vulns {
				wantCVE := tc.wantCVEs[i]
				wantVID := "SIRIUS-REVIEW-" + wantCVE
				if vuln.VID != wantVID {
					t.Errorf("finding[%d].VID = %q, want %q", i, vuln.VID, wantVID)
				}
				if strings.HasPrefix(vuln.VID, "CVE-") || strings.HasPrefix(vuln.VID, "SIRIUS-CVE-") {
					t.Errorf("canonical CVE VID leaked: %q", vuln.VID)
				}
				if vuln.CVEID != "" {
					t.Errorf("finding[%d].CVEID = %q, want empty", i, vuln.CVEID)
				}
				if vuln.RiskScore != 0 || vuln.CVSSScore != 0 {
					t.Errorf("finding[%d] scores = (%v, %v), want (0, 0)", i, vuln.RiskScore, vuln.CVSSScore)
				}
				if vuln.Severity != "informational" {
					t.Errorf("finding[%d].Severity = %q, want informational", i, vuln.Severity)
				}
				if vuln.Confidence != 0.3 {
					t.Errorf("finding[%d].Confidence = %v, want 0.3", i, vuln.Confidence)
				}
				if !slices.Equal(vuln.Tags, []string{"scribe", "patch-review"}) {
					t.Errorf("finding[%d].Tags = %v, want [scribe patch-review]", i, vuln.Tags)
				}
				if vuln.Metadata["review"] != true || vuln.Metadata["evidence_class"] != "affected_release" {
					t.Errorf("finding[%d] review metadata = (%v, %v)", i, vuln.Metadata["review"], vuln.Metadata["evidence_class"])
				}
				if vuln.Metadata["related_cve"] != wantCVE {
					t.Errorf("finding[%d].Metadata[related_cve] = %v, want %q", i, vuln.Metadata["related_cve"], wantCVE)
				}
				if vuln.Metadata["port"] != float64(port) || vuln.Metadata["protocol"] != "tcp" {
					t.Errorf("finding[%d] endpoint metadata = (%v, %v)", i, vuln.Metadata["port"], vuln.Metadata["protocol"])
				}
				dataBytes, err := json.Marshal(vuln.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Errorf("finding[%d].Metadata[data] size = %d bytes, want < 4096", i, len(dataBytes))
				}
				fm, ok := vuln.Metadata["finding_metadata"].(map[string]any)
				if !ok {
					t.Fatalf("finding[%d].Metadata[finding_metadata] missing", i)
				}
				if fm["observed_release"] != tc.wantRelease || fm["source_kind"] != tc.wantSource || fm["exploitation_verified"] != false || fm["backport_risk"] != false {
					t.Errorf("finding[%d] finding_metadata mismatch: %#v", i, fm)
				}
			}
		})
	}

	t.Run("windows platform gating and prerequisites_verified flag", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<h3>Apache Tomcat/9.0.75</h3>"))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		runWithPlatform := func(plat string) map[string]sirius.Vulnerability {
			pArgs := map[string]json.RawMessage{
				"review_affected_releases": json.RawMessage(`true`),
				"endpoint_ip":              json.RawMessage(`"127.0.0.1"`),
				"endpoint_port":            json.RawMessage(fmt.Sprintf("%d", port)),
			}
			if plat != "" {
				pArgs["platform"] = json.RawMessage(fmt.Sprintf("%q", plat))
			}
			records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{
					{Port: port, Protocol: "tcp", State: "open", Service: "http"},
				},
			}, scribe.Selection{
				IDs:        []string{"http-container-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{"http-container-release": pArgs},
			})
			if err != nil || summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 {
				t.Fatalf("RunForHost(%q) unexpected result: err=%v summary=%+v", plat, err, summary)
			}
			byVID := map[string]sirius.Vulnerability{}
			for _, rec := range records {
				byVID[rec.VID] = rec
			}
			return byVID
		}

		win := runWithPlatform("windows")
		winRec, hasWinCVE := win["SIRIUS-REVIEW-CVE-2023-42794"]
		if !hasWinCVE {
			t.Fatalf("expected SIRIUS-REVIEW-CVE-2023-42794 when platform=windows")
		}
		if fm, ok := winRec.Metadata["finding_metadata"].(map[string]any); !ok || fm["prerequisites_verified"] != false {
			t.Fatalf("expected prerequisites_verified=false on Windows CVE, got %#v", winRec.Metadata["finding_metadata"])
		}
		coreRec, hasCoreCVE := win["SIRIUS-REVIEW-CVE-2023-42795"]
		if !hasCoreCVE {
			t.Fatalf("expected SIRIUS-REVIEW-CVE-2023-42795 on 9.0.75")
		}
		if fm, ok := coreRec.Metadata["finding_metadata"].(map[string]any); !ok || fm["prerequisites_verified"] != true || fm["match_outcome"] != "matched" || fm["match_reason"] != "release_in_range" {
			t.Fatalf("expected prerequisites_verified=true and matched on CVE-2023-42795, got %#v", coreRec.Metadata["finding_metadata"])
		}

		lin := runWithPlatform("linux")
		if _, found := lin["SIRIUS-REVIEW-CVE-2023-42794"]; found {
			t.Fatalf("unexpected Windows-only CVE-2023-42794 when platform=linux")
		}
		if _, found := lin["SIRIUS-REVIEW-CVE-2023-42795"]; !found {
			t.Fatalf("expected SIRIUS-REVIEW-CVE-2023-42795 when platform=linux")
		}

		unk := runWithPlatform("")
		if _, found := unk["SIRIUS-REVIEW-CVE-2023-42794"]; found {
			t.Fatalf("unexpected Windows-only CVE-2023-42794 when platform omitted")
		}
	})

	t.Run("spoofed target facts ignored and pre-dial guard", func(t *testing.T) {
		var body atomic.Value
		body.Store("<title>Apache Tomcat/11.0.25</title>")
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body.Load().(string)))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		// Forged extra arg in direct RunForHost call must fail closed BEFORE dialing.
		records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
			IP: "127.0.0.1",
			Ports: []scribe.PortFact{
				{Port: port, Protocol: "tcp", State: "open", Service: "http", Product: "Apache Tomcat", Version: "9.0.0"},
			},
		}, scribe.Selection{
			IDs: []string{"http-container-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"http-container-release": {
					"review_affected_releases": json.RawMessage(`true`),
					"endpoint_ip":              json.RawMessage(`"127.0.0.1"`),
					"endpoint_port":            json.RawMessage(fmt.Sprintf("%d", port)),
					"review":                   json.RawMessage(`true`),
				},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") || summary.Tasks != 0 || summary.Failed != 0 || len(records) != 0 {
			t.Fatalf("unexpected forged RunForHost result: err=%v summary=%+v records=%d", err, summary, len(records))
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 dials on forged RunForHost arg, got %d", hits.Load())
		}

		// Caller claims vulnerable 9.0.0 + CPE while live HTTP serves patched 11.0.25 -> must emit 0 findings.
		records, summary, err = runner.RunForHost(ctx, scribe.HostFacts{
			IP: "127.0.0.1",
			Ports: []scribe.PortFact{
				{
					Port:     port,
					Protocol: "tcp",
					State:    "open",
					Service:  "http",
					Product:  "Apache Tomcat",
					Version:  "9.0.0",
					CPE:      []string{"cpe:2.3:a:apache:tomcat:9.0.0:*:*:*:*:*:*:*"},
				},
			},
		}, scribe.Selection{
			IDs: []string{"http-container-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"http-container-release": {
					"review_affected_releases": json.RawMessage(`true`),
					"endpoint_ip":              json.RawMessage(`"127.0.0.1"`),
					"endpoint_port":            json.RawMessage(fmt.Sprintf("%d", port)),
				},
			},
		})
		// The standalone module returned not_vulnerable (counted as skipped); the
		// lifecycle module keeps an unknown verdict, so the task completes.
		if err != nil || summary.Failed != 0 || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("spoofed target metadata was trusted or errored: err=%v summary=%+v records=%d", err, summary, len(records))
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 live HTTP probe, got %d", hits.Load())
		}

		// Conversely, caller claims nginx 1.24.0 while live HTTP serves Tomcat 11.0.22 -> emits 14 findings.
		body.Store("<h3>Apache Tomcat/11.0.22</h3>")
		records, summary, err = runner.RunForHost(ctx, scribe.HostFacts{
			IP: "127.0.0.1",
			Ports: []scribe.PortFact{
				{Port: port, Protocol: "tcp", State: "open", Service: "http", Product: "nginx", Version: "1.24.0"},
			},
		}, scribe.Selection{
			IDs: []string{"http-container-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"http-container-release": {
					"review_affected_releases": json.RawMessage(`true`),
					"endpoint_ip":              json.RawMessage(`"127.0.0.1"`),
					"endpoint_port":            json.RawMessage(fmt.Sprintf("%d", port)),
				},
			},
		})
		if err != nil || summary.Failed != 0 || summary.Completed != 1 || len(records) != len(want11022) {
			t.Fatalf("expected %d records on 11.0.22 regardless of target.product, got err=%v summary=%+v len=%d", len(want11022), err, summary, len(records))
		}
	})

	t.Run("review-only arguments without review and review without pins fail before dial", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<h3>Apache Tomcat/9.0.85</h3>"))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())
		for name, args := range map[string]map[string]json.RawMessage{
			"platform without review": {"platform": json.RawMessage(`"windows"`)},
			"pins without review": {
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
			},
			"review without pins":     {"review_affected_releases": json.RawMessage(`true`)},
			"review without port pin": {"review_affected_releases": json.RawMessage(`true`), "endpoint_ip": json.RawMessage(`"127.0.0.1"`)},
		} {
			records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
				IP:    "127.0.0.1",
				Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}},
			}, scribe.Selection{
				IDs:        []string{"http-container-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{"http-container-release": args},
			})
			if err != nil || summary.Completed != 0 || summary.Failed != 1 || len(records) != 0 {
				t.Fatalf("%s: want one failed task and no records, got err=%v summary=%+v records=%d", name, err, summary, len(records))
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("invalid argument combinations dialed %d times", hits.Load())
		}
	})
}

func TestHTTPContainerReleaseReviewFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("CONTAINER_RELEASE_REPO"), nil)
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
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<h3>Apache Tomcat/9.0.85</h3>"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	// Without require("release") the review must stop before its only request.
	defer func() {
		if hits.Load() != 0 {
			t.Errorf("fail-closed review dialed the endpoint %d times, want 0", hits.Load())
		}
	}()

	records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
		IP: "127.0.0.1",
		Ports: []scribe.PortFact{
			{Port: port, Protocol: "tcp", State: "open", Service: "http"},
		},
	}, scribe.Selection{
		IDs: []string{"http-container-release"},
		PolicyArgs: scribe.ProfilePolicyArgs{
			"http-container-release": {
				"review_affected_releases": json.RawMessage(`true`),
				"endpoint_ip":              json.RawMessage(`"127.0.0.1"`),
				"endpoint_port":            json.RawMessage(fmt.Sprintf("%d", port)),
			},
		},
	})
	if err != nil || summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("fail-closed RunForHost mismatch: err=%v summary=%+v records=%d", err, summary, len(records))
	}

	kv := &fakeKVStore{data: map[string]string{"scan:tomcat-fc": encodeTestScan(t, activeTestScan("tomcat-fc", 1))}}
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

	sm := &ScanManager{
		ctx: ctx, currentScanID: "tomcat-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"tomcat-fc","name":"Tomcat Fail-Closed","type":"custom",
		"enabled_scripts":["scribe:http-container-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"http-container-release":{"review_affected_releases":true,"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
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
		t.Fatalf("expected zero report tally in fail-closed mode, got %+v", reports)
	}
}
