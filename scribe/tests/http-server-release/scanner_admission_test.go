// Run inside a SiriusScan/app-scanner checkout with HTTP_SERVER_RELEASE_REPO
// pointing to a SiriusScan/sirius-scripts checkout containing registered
// scribe/http-server-release.lua.
package scan

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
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

	runCase := func(t *testing.T, serverHeader string, portFact scribe.PortFact) (int, []string, map[string]map[string]any, map[string]float64) {
		t.Helper()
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

		ip, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}
		portFact.Port = port
		portFact.Protocol = "tcp"
		portFact.State = "open"

		records, summary, err := runner.RunForHost(context.Background(), scribe.HostFacts{
			IP:    ip,
			Ports: []scribe.PortFact{portFact},
		}, scribe.Selection{IDs: []string{"http-server-release"}})
		if err != nil {
			t.Fatal(err)
		}
		if summary.Completed != 1 || summary.Failed != 0 || summary.Skipped != 0 {
			t.Fatalf("unexpected summary: %+v", summary)
		}

		vids := make([]string, 0, len(records))
		metas := make(map[string]map[string]any, len(records))
		confs := make(map[string]float64, len(records))
		for _, rec := range records {
			vids = append(vids, rec.VID)
			metas[rec.VID] = rec.Metadata
			confs[rec.VID] = rec.Confidence
		}
		mu.Lock()
		defer mu.Unlock()
		return reqCount, vids, metas, confs
	}

	t.Run("upstream 2.4.49 with conflicting nginx target facts", func(t *testing.T) {
		reqs, vids, metas, confs := runCase(t, "Apache/2.4.49 (Unix)", scribe.PortFact{
			Service: "http", Product: "nginx", Version: "1.24.0",
		})
		if reqs != 1 {
			t.Fatalf("requests = %d, want 1", reqs)
		}
		want := []string{"CVE-2021-41773", "CVE-2021-42013", "CVE-2022-22720", "CVE-2023-38709", "CVE-2024-38476", "CVE-2024-42516"}
		if !slices.Equal(vids, want) {
			t.Fatalf("vids = %v, want %v", vids, want)
		}
		for _, vid := range want {
			if confs[vid] != 0.5 {
				t.Fatalf("%s confidence = %v, want 0.5", vid, confs[vid])
			}
			if metas[vid]["related_cve"] != vid {
				t.Fatalf("%s related_cve = %v, want %s", vid, metas[vid]["related_cve"], vid)
			}
			fm := metas[vid]["finding_metadata"].(map[string]any)
			if fm["evidence_class"] != "affected_release" || fm["exploitation_verified"] != false || fm["impact_verified"] != false {
				t.Fatalf("%s finding_metadata = %#v", vid, fm)
			}
			if d, ok := metas[vid]["data"].(map[string]any); !ok || d["omitted"] == true {
				t.Fatalf("%s run data unexpectedly omitted: %#v", vid, metas[vid]["data"])
			}
		}
	})

	t.Run("upstream 2.2.34 EOL maps to catalog non-CVE VID", func(t *testing.T) {
		reqs, vids, metas, confs := runCase(t, "Apache/2.2.34 (Unix)", scribe.PortFact{Service: "http"})
		wantVID := "SCRIBE-HTTP-SERVER-RELEASE-APACHE-HTTP-SERVER-EOL"
		if reqs != 1 || !slices.Equal(vids, []string{wantVID}) {
			t.Fatalf("reqs=%d vids=%v", reqs, vids)
		}
		if confs[wantVID] != 0.5 || metas[wantVID]["related_cve"] != "" {
			t.Fatalf("eol record: conf=%v meta=%#v", confs[wantVID], metas[wantVID])
		}
	})

	t.Run("hidden version with conflicting vulnerable target facts emits zero records", func(t *testing.T) {
		reqs, vids, _, _ := runCase(t, "", scribe.PortFact{Service: "http", Product: "Apache httpd", Version: "2.4.49"})
		if reqs != 1 || len(vids) != 0 {
			t.Fatalf("hidden version emitted records: reqs=%d vids=%v", reqs, vids)
		}
	})

	t.Run("vendor backport Ubuntu 2.4.49 emits zero records", func(t *testing.T) {
		reqs, vids, _, _ := runCase(t, "Apache/2.4.49 (Ubuntu)", scribe.PortFact{Service: "http", Product: "Apache httpd", Version: "2.4.49"})
		if reqs != 1 || len(vids) != 0 {
			t.Fatalf("ubuntu backport emitted records: reqs=%d vids=%v", reqs, vids)
		}
	})
}
