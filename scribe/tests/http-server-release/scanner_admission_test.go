// Run inside a SiriusScan/app-scanner checkout with HTTP_SERVER_RELEASE_REPO
// pointing to a SiriusScan/sirius-scripts checkout containing registered
// scribe/http-server-release.lua.
package scan

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/go-api/sirius/store"
)

func TestHttpServerReleaseScannerAdmissionAndMapping(t *testing.T) {
	root := os.Getenv("HTTP_SERVER_RELEASE_REPO")
	if root == "" {
		t.Skip("HTTP_SERVER_RELEASE_REPO not set")
	}

	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	mod, ok := catalog.Lookup("http-server-release")
	if !ok {
		t.Fatal("http-server-release not loaded from catalog manifest")
	}
	if mod.EnabledByDefault {
		t.Fatal("expected enabled_by_default=false")
	}

	defaultRunner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer defaultRunner.Close()

	manager := &ScanManager{logger: &memoryScanLogger{}, scribe: &scribeRuntime{catalog: catalog, runner: defaultRunner}}
	profile := Template{EnabledScripts: []string{"scribe:http-server-release"}}
	plan := admit(t, profile, manager.scribeResolver())
	if !slices.Equal(plan.scribeSelection, []string{"http-server-release"}) || len(plan.droppedScribe) != 0 || len(plan.scriptSelection) != 0 {
		t.Fatalf("admission mismatch: selected=%v dropped=%v nse=%v", plan.scribeSelection, plan.droppedScribe, plan.scriptSelection)
	}

	runPhaseWithClock := func(t *testing.T, serverHeaders []string, portFact sirius.Port, nowFn func() time.Time) (int, []sirius.Vulnerability, []store.VulnerabilitySummary, int) {
		t.Helper()
		t.Setenv("SIRIUS_API_KEY_FILE", "")
		t.Setenv("SIRIUS_API_KEY", "test-key")

		runner := defaultRunner
		if nowFn != nil {
			var err error
			runner, err = scribe.NewRunner(catalog, scribe.Options{Now: nowFn})
			if err != nil {
				t.Fatal(err)
			}
			defer runner.Close()
		}

		var mu sync.Mutex
		reqCount := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			reqCount++
			mu.Unlock()
			// Spoof a stale remote HTTP Date header to verify lifecycle
			// evaluation relies exclusively on the scanner-local UTC clock.
			w.Header().Set("Date", "Mon, 01 Jan 2001 00:00:00 GMT")
			for _, h := range serverHeaders {
				if h != "" {
					w.Header().Add("Server", h)
				}
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var submitted []SourcedHostRequest
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req SourcedHostRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			submitted = append(submitted, req)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer api.Close()

		ip, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}
		portFact.Number = port
		portFact.Protocol = "tcp"
		portFact.State = "open"

		kv := &fakeKVStore{data: map[string]string{"scan:http-release": encodeTestScan(t, activeTestScan("http-release", 1))}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sm := &ScanManager{
			ctx: ctx, cancel: cancel, currentScanID: "http-release",
			apiBaseURL: api.URL, apiHTTPClient: api.Client(),
			scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv,
			logger: &memoryScanLogger{}, scribe: &scribeRuntime{catalog: catalog, runner: runner},
		}
		sm.scribeSelection = []string{"http-server-release"}
		host := sirius.Host{IP: ip, Ports: []sirius.Port{portFact}}
		reports := inventoryReportTally{}
		sm.forHostPorts("").runScribePhase(ctx, ip, host, nil, nil, &reports)

		var persisted store.ScanResult
		if err := sm.scanUpdater.UpdateForScan(context.Background(), "http-release", func(s *store.ScanResult) error {
			persisted = *s
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		mu.Lock()
		defer mu.Unlock()
		var vulns []sirius.Vulnerability
		for _, req := range submitted {
			vulns = append(vulns, req.Host.Vulnerabilities...)
		}
		return reqCount, vulns, persisted.Vulnerabilities, port
	}

	runPhase := func(t *testing.T, serverHeader string, portFact sirius.Port) (int, []sirius.Vulnerability, []store.VulnerabilitySummary, int) {
		var hdrs []string
		if serverHeader != "" {
			hdrs = []string{serverHeader}
		}
		return runPhaseWithClock(t, hdrs, portFact, nil)
	}

	t.Run("upstream Apache 2.4.49 emits distinct zero-risk SIRIUS-REVIEW records and zero canonical CVEs", func(t *testing.T) {
		reqs, vulns, summaries, port := runPhase(t, "Apache/2.4.49 (Unix)", sirius.Port{
			ServiceName: "http", ServiceProduct: "nginx", ServiceVersion: "1.24.0",
		})
		if reqs != 1 {
			t.Fatalf("requests = %d, want 1", reqs)
		}
		wantCVEs := []string{"CVE-2021-41773", "CVE-2021-42013", "CVE-2022-22720", "CVE-2023-38709", "CVE-2024-38476", "CVE-2024-42516"}
		if len(vulns) != len(wantCVEs) || len(summaries) != len(wantCVEs) {
			t.Fatalf("vulns=%d summaries=%d want=%d", len(vulns), len(summaries), len(wantCVEs))
		}
		for i, cve := range wantCVEs {
			wantVID := "SIRIUS-REVIEW-" + cve
			v := vulns[i]
			if v.VID != wantVID || v.CVEID != "" || strings.HasPrefix(v.VID, "CVE-") {
				t.Fatalf("record %d canonical CVE leaked or wrong VID: %+v", i, v)
			}
			if v.RiskScore != 0 || v.CVSSScore != 0 || v.Severity != "informational" || v.Confidence != 0.3 {
				t.Fatalf("record %d non-zero risk or wrong confidence: %+v", i, v)
			}
			if !slices.Equal(v.Tags, []string{"scribe", "patch-review"}) {
				t.Fatalf("record %d tags = %v", i, v.Tags)
			}
			if v.Metadata["review"] != true || v.Metadata["related_cve"] != cve || v.Metadata["evidence_class"] != "affected_release" ||
				v.Metadata["protocol"] != "tcp" || v.Metadata["service"] != "http" || v.Metadata["port"] != float64(port) {
				t.Fatalf("record %d metadata = %#v", i, v.Metadata)
			}
			fm := v.Metadata["finding_metadata"].(map[string]any)
			if fm["evidence_class"] != "affected_release" || fm["exploitation_verified"] != false || fm["impact_verified"] != false || fm["prerequisites_verified"] != false {
				t.Fatalf("record %d finding_metadata = %#v", i, fm)
			}
			dataObj := v.Metadata["data"].(map[string]any)
			if dataObj["omitted"] == true {
				t.Fatalf("record %d run data omitted", i)
			}
			obs := dataObj["assessment"].(map[string]any)["observations"].(map[string]any)
			if obs["matcher_engine"] != "scribe.release" {
				t.Fatalf("expected pure Go scribe.release matcher, got %v", obs["matcher_engine"])
			}
			if summaries[i].ID != wantVID || summaries[i].Port != port {
				t.Fatalf("summary %d = %+v, want VID=%s port=%d", i, summaries[i], wantVID, port)
			}
		}
	})

	t.Run("upstream Apache 2.2.34 EOL keeps catalog non-CVE lifecycle identity", func(t *testing.T) {
		reqs, vulns, summaries, port := runPhase(t, "Apache/2.2.34 (Unix)", sirius.Port{ServiceName: "http"})
		wantVID := "SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL"
		if reqs != 1 || len(vulns) != 1 || vulns[0].VID != wantVID || vulns[0].CVEID != "" || vulns[0].RiskScore != 0 {
			t.Fatalf("reqs=%d vulns=%+v", reqs, vulns)
		}
		if vulns[0].Metadata["review"] != false || vulns[0].Metadata["related_cve"] != "" || vulns[0].Metadata["evidence_class"] != "lifecycle" {
			t.Fatalf("eol metadata = %#v", vulns[0].Metadata)
		}
		if len(summaries) != 1 || summaries[0].ID != wantVID || summaries[0].Port != port {
			t.Fatalf("eol summary = %+v", summaries)
		}
	})

	t.Run("NGINX Open Source EOL date boundaries, missing clock, and precise upstream tier mapping", func(t *testing.T) {
		wantVID := "SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL"

		// 1. Missing clock (zero time.Time omits observed_at) -> zero records.
		reqs, vulns, summaries, _ := runPhaseWithClock(t, []string{"nginx/1.28.3"}, sirius.Port{ServiceName: "http"}, func() time.Time {
			return time.Time{}
		})
		if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
			t.Fatalf("missing clock emitted records: reqs=%d vulns=%+v summaries=%+v", reqs, vulns, summaries)
		}

		// 2. Clock before release publication (1.28.3 published 2026-03-24) -> zero records.
		reqs, vulns, summaries, _ = runPhaseWithClock(t, []string{"nginx/1.28.3"}, sirius.Port{ServiceName: "http"}, func() time.Time {
			return time.Date(2026, 3, 23, 23, 59, 59, 0, time.UTC)
		})
		if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
			t.Fatalf("clock-before-release emitted records: reqs=%d vulns=%+v", reqs, vulns)
		}

		// 3. Before EOL cutoff (1.28 EOL = 2026-04-14, clock = 2026-04-13T23:59:59Z) -> zero records.
		reqs, vulns, summaries, _ = runPhaseWithClock(t, []string{"nginx/1.28.3"}, sirius.Port{ServiceName: "http"}, func() time.Time {
			return time.Date(2026, 4, 13, 23, 59, 59, 0, time.UTC)
		})
		if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
			t.Fatalf("before-EOL emitted records: reqs=%d vulns=%+v", reqs, vulns)
		}

		// 4. Exact EOL boundary day (2026-04-14T12:00:00Z) -> inconclusive, zero records.
		reqs, vulns, summaries, _ = runPhaseWithClock(t, []string{"nginx/1.28.3"}, sirius.Port{ServiceName: "http"}, func() time.Time {
			return time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)
		})
		if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
			t.Fatalf("on-EOL-boundary emitted records: reqs=%d vulns=%+v", reqs, vulns)
		}

		// 5. Strictly after EOL cutoff (2026-04-15T00:00:00Z) -> emits SCRIBE-HTTP-SERVER-RELEASE-NGINX-EOL
		//    with historical_stable_eol tier and unknown deployment_source/edition/patch_state/vendor_entitlement.
		reqs, vulns, summaries, port := runPhaseWithClock(t, []string{"nginx/1.28.3"}, sirius.Port{
			ServiceName: "http", ServiceProduct: "Apache httpd", ServiceVersion: "2.4.49",
		}, func() time.Time {
			return time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC)
		})
		if reqs != 1 || len(vulns) != 1 || len(summaries) != 1 {
			t.Fatalf("post-EOL 1.28.3: reqs=%d vulns=%+v summaries=%+v", reqs, vulns, summaries)
		}
		v := vulns[0]
		if v.VID != wantVID || v.CVEID != "" || v.RiskScore != 0 || v.CVSSScore != 0 {
			t.Fatalf("unexpected nginx EOL vuln: %+v", v)
		}
		if v.Metadata["review"] != false || v.Metadata["related_cve"] != "" || v.Metadata["evidence_class"] != "lifecycle" {
			t.Fatalf("nginx EOL metadata = %#v", v.Metadata)
		}
		fm := v.Metadata["finding_metadata"].(map[string]any)
		if fm["catalog_condition_id"] != wantVID ||
			fm["product"] != "nginx" ||
			fm["release"] != "1.28.3" ||
			fm["branch"] != "1.28" ||
			fm["support_tier"] != "historical_stable_eol" ||
			fm["end_of_support_date"] != "2026-04-14" ||
			fm["evaluated_at"] != "2026-04-15T00:00:00Z" ||
			fm["deployment_source"] != "unknown" ||
			fm["edition"] != "unknown" ||
			fm["patch_state"] != "unknown" ||
			fm["vendor_entitlement"] != "unknown" ||
			fm["deployment_support_state"] != "unknown" {
			t.Fatalf("nginx EOL finding_metadata = %#v", fm)
		}
		if summaries[0].ID != wantVID || summaries[0].Port != port {
			t.Fatalf("nginx EOL summary = %+v", summaries[0])
		}

		// 6. Superseded mainline branch 1.29.8 on boundary (2026-05-13) -> zero records;
		//    day after (2026-05-14) -> historical_mainline_eol.
		reqs, vulns, _, _ = runPhaseWithClock(t, []string{"nginx/1.29.8"}, sirius.Port{ServiceName: "http"}, func() time.Time {
			return time.Date(2026, 5, 13, 23, 59, 59, 0, time.UTC)
		})
		if reqs != 1 || len(vulns) != 0 {
			t.Fatalf("1.29.8 on boundary emitted records: %+v", vulns)
		}
		reqs, vulns, _, _ = runPhaseWithClock(t, []string{"nginx/1.29.8"}, sirius.Port{ServiceName: "http"}, func() time.Time {
			return time.Date(2026, 5, 14, 0, 0, 1, 0, time.UTC)
		})
		if reqs != 1 || len(vulns) != 1 || vulns[0].VID != wantVID {
			t.Fatalf("1.29.8 post-EOL: reqs=%d vulns=%+v", reqs, vulns)
		}
		fmMain := vulns[0].Metadata["finding_metadata"].(map[string]any)
		if fmMain["support_tier"] != "historical_mainline_eol" || fmMain["end_of_support_date"] != "2026-05-13" {
			t.Fatalf("1.29.8 finding_metadata = %#v", fmMain)
		}
	})

	t.Run("NGINX active branches, commercial, distro, forks, mixed/unrelated, and ambiguous declarations emit zero records", func(t *testing.T) {
		post2026 := func() time.Time { return time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC) }
		zeroCases := []struct {
			name    string
			headers []string
		}{
			{"active stable older patch 1.30.0", []string{"nginx/1.30.0"}},
			{"active mainline older patch 1.31.0", []string{"nginx/1.31.0"}},
			{"NGINX Plus prefix", []string{"nginx-plus/1.28.0"}},
			{"NGINX Plus comment", []string{"nginx/1.27.4 (nginx-plus-r34)"}},
			{"distro Ubuntu qualifier", []string{"nginx/1.28.3 (Ubuntu)"}},
			{"distro Debian suffix", []string{"nginx/1.24.0+deb12u1"}},
			{"redacted nginx", []string{"nginx"}},
			{"truncated nginx/1.28", []string{"nginx/1.28"}},
			{"unpublished patch nginx/1.28.99", []string{"nginx/1.28.99"}},
			{"pre-1.0 nginx/0.8.55", []string{"nginx/0.8.55"}},
			{"fork openresty", []string{"openresty/1.25.3.1"}},
			{"unrelated Caddy", []string{"Caddy"}},
			{"mixed inline Apache+nginx", []string{"Apache/2.4.49 (Unix) nginx/1.28.3"}},
			{"mixed dual Server headers", []string{"Apache/2.4.49 (Unix)", "nginx/1.28.3"}},
			{"conflicting dual nginx headers", []string{"nginx/1.28.3", "nginx/1.30.9"}},
		}
		for _, tc := range zeroCases {
			t.Run(tc.name, func(t *testing.T) {
				reqs, vulns, summaries, _ := runPhaseWithClock(t, tc.headers, sirius.Port{
					ServiceName: "http", ServiceProduct: "nginx", ServiceVersion: "1.24.0",
				}, post2026)
				if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
					t.Fatalf("%s emitted records: reqs=%d vulns=%+v summaries=%+v", tc.name, reqs, vulns, summaries)
				}
			})
		}
	})

	t.Run("hidden version with conflicting vulnerable target facts emits zero records", func(t *testing.T) {
		reqs, vulns, summaries, _ := runPhase(t, "", sirius.Port{ServiceName: "http", ServiceProduct: "Apache httpd", ServiceVersion: "2.4.49"})
		if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
			t.Fatalf("hidden version emitted records: reqs=%d vulns=%+v summaries=%+v", reqs, vulns, summaries)
		}
	})

	t.Run("vendor backport Ubuntu Apache 2.4.49 emits zero records", func(t *testing.T) {
		reqs, vulns, summaries, _ := runPhase(t, "Apache/2.4.49 (Ubuntu)", sirius.Port{ServiceName: "http", ServiceProduct: "Apache httpd", ServiceVersion: "2.4.49"})
		if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
			t.Fatalf("ubuntu backport emitted records: reqs=%d vulns=%+v summaries=%+v", reqs, vulns, summaries)
		}
	})
}
