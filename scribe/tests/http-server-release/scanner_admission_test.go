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

	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	manager := &ScanManager{logger: &memoryScanLogger{}, scribe: &scribeRuntime{catalog: catalog, runner: runner}}
	profile := Template{EnabledScripts: []string{"scribe:http-server-release"}}
	plan := admit(t, profile, manager.scribeResolver())
	if !slices.Equal(plan.scribeSelection, []string{"http-server-release"}) || len(plan.droppedScribe) != 0 || len(plan.scriptSelection) != 0 {
		t.Fatalf("admission mismatch: selected=%v dropped=%v nse=%v", plan.scribeSelection, plan.droppedScribe, plan.scriptSelection)
	}

	runPhase := func(t *testing.T, serverHeader string, portFact sirius.Port) (int, []sirius.Vulnerability, []store.VulnerabilitySummary, int) {
		t.Helper()
		t.Setenv("SIRIUS_API_KEY_FILE", "")
		t.Setenv("SIRIUS_API_KEY", "test-key")

		var mu sync.Mutex
		reqCount := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			reqCount++
			mu.Unlock()
			if serverHeader != "" {
				w.Header().Set("Server", serverHeader)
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

		kv := &fakeKVStore{data: map[string]string{"scan:apache": encodeTestScan(t, activeTestScan("apache", 1))}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sm := &ScanManager{
			ctx: ctx, cancel: cancel, currentScanID: "apache",
			apiBaseURL: api.URL, apiHTTPClient: api.Client(),
			scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv,
			logger: &memoryScanLogger{}, scribe: &scribeRuntime{catalog: catalog, runner: runner},
		}
		sm.scribeSelection = []string{"http-server-release"}
		host := sirius.Host{IP: ip, Ports: []sirius.Port{portFact}}
		reports := inventoryReportTally{}
		sm.forHostPorts("").runScribePhase(ctx, ip, host, nil, nil, &reports)

		var persisted store.ScanResult
		if err := sm.scanUpdater.UpdateForScan(context.Background(), "apache", func(s *store.ScanResult) error {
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

	t.Run("upstream 2.4.49 emits distinct zero-risk SIRIUS-REVIEW records and zero canonical CVEs", func(t *testing.T) {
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
			// Verify Valkey scan summary preserves exact SIRIUS-REVIEW order and port (no canonical CVE).
			if summaries[i].ID != wantVID || summaries[i].Port != port {
				t.Fatalf("summary %d = %+v, want VID=%s port=%d", i, summaries[i], wantVID, port)
			}
		}
	})

	t.Run("upstream 2.2.34 EOL keeps catalog non-CVE lifecycle identity", func(t *testing.T) {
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

	t.Run("hidden version with conflicting vulnerable target facts emits zero records", func(t *testing.T) {
		reqs, vulns, summaries, _ := runPhase(t, "", sirius.Port{ServiceName: "http", ServiceProduct: "Apache httpd", ServiceVersion: "2.4.49"})
		if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
			t.Fatalf("hidden version emitted records: reqs=%d vulns=%+v summaries=%+v", reqs, vulns, summaries)
		}
	})

	t.Run("vendor backport Ubuntu 2.4.49 emits zero records", func(t *testing.T) {
		reqs, vulns, summaries, _ := runPhase(t, "Apache/2.4.49 (Ubuntu)", sirius.Port{ServiceName: "http", ServiceProduct: "Apache httpd", ServiceVersion: "2.4.49"})
		if reqs != 1 || len(vulns) != 0 || len(summaries) != 0 {
			t.Fatalf("ubuntu backport emitted records: reqs=%d vulns=%+v summaries=%+v", reqs, vulns, summaries)
		}
	})
}
