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
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

// Ported from the php-release affected-release suite. Run in app-scanner's
// internal/scan package via verify_profile.py or the overlay in README.md.

const (
	runtimeReviewModule = "http-runtime-release"
	runtimeReviewPath   = "/app/runtime"
	runtimeReviewCanary = "CANARY_PHP_APP_SESSION_SECRET"
)

// endpointPort zero leaves the profile unbound, as in the lifecycle fixture.
func runtimeReviewProfile(role string, review json.RawMessage, endpointPort int) Template {
	args := map[string]json.RawMessage{
		"path":         json.RawMessage(`"` + runtimeReviewPath + `"`),
		"runtime_role": json.RawMessage(`"` + role + `"`),
	}
	if review != nil {
		args["review_affected_releases"] = review
	}
	if endpointPort != 0 {
		args["endpoint_ip"] = json.RawMessage(`"127.0.0.1"`)
		args["endpoint_port"] = json.RawMessage(strconv.Itoa(endpointPort))
	}
	return Template{
		EnabledScripts:   []string{"scribe:" + runtimeReviewModule},
		ScribePolicyArgs: scribe.ProfilePolicyArgs{runtimeReviewModule: args},
	}
}

func runtimeReviewRuntime(t *testing.T) (*scribe.Runner, *scribeRuntime) {
	t.Helper()
	catalog := scribe.NewCatalog(os.Getenv("SIRIUS_RUNTIME_RELEASE_CATALOG"), nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { runner.Close() })
	return runner, &scribeRuntime{catalog: catalog, runner: runner}
}

func TestHTTPRuntimeReleaseAffectedReleaseReview(t *testing.T) {
	const eolVID = "SCRIBE-HTTP-RUNTIME-RELEASE-PHP-RUNTIME-EOL"
	ctx := context.Background()
	runner, resolver := runtimeReviewRuntime(t)

	for _, tc := range []struct {
		name          string
		xPoweredBy    string
		serverHdr     string
		via           string
		noReview      bool
		wrongEndpoint bool
		forgedProduct bool
		wantVersion   string
		wantCVEs      []string
		wantMatched   map[string]bool
		wantEOL       bool
	}{
		{
			name: "php 8.5.0 multi-CVE with exact 8.5.0 and core matched", xPoweredBy: "PHP/8.5.0", serverHdr: "nginx/1.28.0",
			wantVersion: "8.5.0",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-17544",
				"CVE-2026-6104", "CVE-2026-6722", "CVE-2026-7261", "CVE-2026-7263",
				"CVE-2026-7568", "CVE-2025-14177", "CVE-2025-14178", "CVE-2025-14180",
			},
			wantMatched: map[string]bool{"CVE-2025-14178": true},
		},
		{
			name: "php 8.5.1 boundary excludes 8.5.0 exact and <8.5.1", xPoweredBy: "PHP/8.5.1", serverHdr: "nginx/1.28.0",
			wantVersion: "8.5.1",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-17544",
				"CVE-2026-6104", "CVE-2026-6722", "CVE-2026-7261", "CVE-2026-7263",
				"CVE-2026-7568",
			},
		},
		{
			name: "php 8.5.10 on Windows matches windows-only CVE-2026-17545", xPoweredBy: "PHP/8.5.10", serverHdr: "Microsoft-IIS/10.0",
			wantVersion: "8.5.10", wantCVEs: []string{"CVE-2026-17545"},
		},
		{name: "php 8.5.10 on Unix excludes windows-only CVE-2026-17545", xPoweredBy: "PHP/8.5.10", serverHdr: "Apache/2.4.62 (Unix)"},
		{name: "php 8.5.11 on Windows patched boundary", xPoweredBy: "PHP/8.5.11", serverHdr: "Microsoft-IIS/10.0"},
		{
			name: "php 8.3.30 in Server header on NetBSD matches CVE-2026-7258", serverHdr: "Apache/2.4.62 (NetBSD) PHP/8.3.30",
			wantVersion: "8.3.30",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-6722",
				"CVE-2026-7258", "CVE-2026-7261", "CVE-2026-7568",
			},
		},
		{
			name: "php 8.4.4 multi-CVE with core matched CVE-2024-11235 and CVE-2025-14178", xPoweredBy: "PHP/8.4.4",
			wantVersion: "8.4.4",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-17544",
				"CVE-2026-6104", "CVE-2026-6722", "CVE-2026-7261", "CVE-2026-7263",
				"CVE-2026-7568", "CVE-2024-11235", "CVE-2025-1217", "CVE-2025-1219",
				"CVE-2025-1220", "CVE-2025-14177", "CVE-2025-14178", "CVE-2025-14180",
				"CVE-2025-1734", "CVE-2025-1735", "CVE-2025-1736", "CVE-2025-1861",
				"CVE-2025-6491",
			},
			wantMatched: map[string]bool{"CVE-2024-11235": true, "CVE-2025-14178": true},
		},
		{
			name: "php 8.2.2 multi-CVE boundary excludes <8.2.2 and keeps CVE-2023-0662", xPoweredBy: "PHP/8.2.2",
			wantVersion: "8.2.2",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-6722",
				"CVE-2026-7261", "CVE-2026-7568", "CVE-2025-1217", "CVE-2025-1219",
				"CVE-2025-1220", "CVE-2025-14177", "CVE-2025-14178", "CVE-2025-14180",
				"CVE-2025-1734", "CVE-2025-1735", "CVE-2025-1736", "CVE-2025-1861",
				"CVE-2025-6491", "CVE-2024-11233", "CVE-2024-11234", "CVE-2024-11236",
				"CVE-2024-1874", "CVE-2024-4577", "CVE-2024-5458", "CVE-2024-8927",
				"CVE-2024-8932", "CVE-2023-0662", "CVE-2023-3823", "CVE-2023-3824",
			},
			wantMatched: map[string]bool{"CVE-2025-14178": true, "CVE-2023-0662": true},
		},
		{
			name: "php 8.2.0 on Windows is the largest review set", xPoweredBy: "PHP/8.2.0", serverHdr: "Microsoft-IIS/10.0",
			wantVersion: "8.2.0",
			wantCVEs: []string{
				"CVE-2026-7262", "CVE-2026-14355", "CVE-2026-17543", "CVE-2026-17545",
				"CVE-2026-6722", "CVE-2026-7261", "CVE-2026-7568", "CVE-2022-31631",
				"CVE-2025-1217", "CVE-2025-1219", "CVE-2025-1220", "CVE-2025-14177",
				"CVE-2025-14178", "CVE-2025-14180", "CVE-2025-1734", "CVE-2025-1735",
				"CVE-2025-1736", "CVE-2025-1861", "CVE-2025-6491", "CVE-2024-11233",
				"CVE-2024-11234", "CVE-2024-11236", "CVE-2024-1874", "CVE-2024-4577",
				"CVE-2024-5458", "CVE-2024-8927", "CVE-2024-8932", "CVE-2023-0662",
				"CVE-2023-3823", "CVE-2023-3824",
			},
			wantMatched: map[string]bool{"CVE-2025-14178": true, "CVE-2023-0662": true},
		},
		{
			name: "end-of-life php 8.1.20 keeps the lifecycle VID beside its review records", xPoweredBy: "PHP/8.1.20",
			wantVersion: "8.1.20", wantEOL: true,
			wantCVEs: []string{
				"CVE-2025-1217", "CVE-2025-1219", "CVE-2025-1220", "CVE-2025-14177",
				"CVE-2025-14178", "CVE-2025-14180", "CVE-2025-1734", "CVE-2025-1735",
				"CVE-2025-1736", "CVE-2025-1861", "CVE-2025-6491", "CVE-2024-11233",
				"CVE-2024-11234", "CVE-2024-11236", "CVE-2024-1874", "CVE-2024-4577",
				"CVE-2024-5458", "CVE-2024-8927", "CVE-2024-8932", "CVE-2023-3823",
				"CVE-2023-3824",
			},
			wantMatched: map[string]bool{"CVE-2025-14178": true},
		},
		{name: "review not selected keeps the lifecycle finding only", xPoweredBy: "PHP/8.1.20", noReview: true, wantVersion: "8.1.20", wantEOL: true},
		{name: "review not selected emits no review records", xPoweredBy: "PHP/8.5.0", noReview: true},
		{name: "php 8.4.26 patched boundary", xPoweredBy: "PHP/8.4.26"},
		{name: "backport rejection ubuntu suffix", xPoweredBy: "PHP/8.1.2-1ubuntu2.14"},
		{name: "backport rejection deb12 suffix", xPoweredBy: "PHP/8.2.12+deb12u1"},
		{name: "backport rejection remi el8 suffix", xPoweredBy: "PHP/8.3.10-1.el8.remi"},
		{name: "backport rejection debian comment", xPoweredBy: "PHP/8.3.10 (Debian)"},
		{name: "backport rejection ubuntu comment in Server header", xPoweredBy: "PHP/8.3.10", serverHdr: "Apache/2.4.58 (Ubuntu)"},
		{name: "major.minor-only PHP/8.1 rejected", xPoweredBy: "PHP/8.1"},
		{name: "prerelease PHP/8.3.0RC1 rejected", xPoweredBy: "PHP/8.3.0RC1"},
		{name: "conflicting X-Powered-By and Server versions rejected", xPoweredBy: "PHP/8.3.10", serverHdr: "Apache/2.4.58 (Unix) PHP/8.2.15"},
		{name: "hidden PHP header ignores forged product facts", xPoweredBy: "Express", forgedProduct: true},
		{name: "intermediary response yields no review", xPoweredBy: "PHP/8.5.0", via: "1.1 cache"},
		{name: "wrong endpoint binding sends nothing", xPoweredBy: "PHP/8.5.0", wrongEndpoint: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits, decoyHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != http.MethodGet || r.RequestURI != runtimeReviewPath ||
					!strings.HasPrefix(r.Host, "runtime.example:") ||
					r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
					t.Errorf("unexpected request %s %s %s", r.Method, r.Host, r.RequestURI)
				}
				if tc.xPoweredBy != "" {
					w.Header().Set("X-Powered-By", tc.xPoweredBy)
				}
				if tc.serverHdr != "" {
					w.Header().Set("Server", tc.serverHdr)
				}
				if tc.via != "" {
					w.Header().Set("Via", tc.via)
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html><body>" + runtimeReviewCanary + "</body></html>"))
			}))
			defer srv.Close()
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.Header().Set("X-Powered-By", "PHP/8.5.0")
			}))
			defer decoy.Close()
			addr := srv.Listener.Addr().(*net.TCPAddr)
			decoyAddr := decoy.Listener.Addr().(*net.TCPAddr)

			port := scribe.PortFact{Port: addr.Port, Protocol: "tcp", Service: "http", State: "open"}
			if tc.forgedProduct {
				port.Product, port.Version = "PHP", "8.4.4"
			}
			review := json.RawMessage(`true`)
			if tc.noReview {
				review = nil
			}
			bound, wantHits := addr.Port, int32(1)
			if tc.wrongEndpoint {
				bound, wantHits = 1, 0
			}
			plan := admit(t, runtimeReviewProfile("php-application", review, bound), resolver)
			records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
				IP: addr.IP.String(), Hostname: "runtime.example", Ports: []scribe.PortFact{
					port,
					{Port: decoyAddr.Port, Protocol: "tcp", Service: "http", State: "open"},
				},
			}, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
			if err != nil || summary.Failed != 0 || hits.Load() != wantHits || decoyHits.Load() != 0 {
				t.Fatalf("hits=%d decoy=%d summary=%+v err=%v", hits.Load(), decoyHits.Load(), summary, err)
			}

			encoded, err := json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), runtimeReviewCanary) {
				t.Fatalf("records leaked the response body: %s", encoded)
			}

			wantRecords := len(tc.wantCVEs)
			if tc.wantEOL {
				wantRecords++
			}
			if len(records) != wantRecords {
				t.Fatalf("got %d records, want %d: %+v", len(records), wantRecords, records)
			}

			var gotVIDs, wantVIDs []string
			for _, cve := range tc.wantCVEs {
				wantVIDs = append(wantVIDs, "SIRIUS-REVIEW-"+cve)
			}
			sawEOL := false
			for i, rec := range records {
				if rec.VID == eolVID {
					sawEOL = true
					meta, _ := rec.Metadata["finding_metadata"].(map[string]any)
					if rec.CVEID != "" || rec.Confidence != 0.5 || meta["release"] != tc.wantVersion ||
						meta["evidence_class"] != "lifecycle" || meta["upstream_eol"] != true ||
						meta["affected_release_review"] != nil {
						t.Fatalf("lifecycle record changed: %+v", rec)
					}
					continue
				}
				if !strings.HasPrefix(rec.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("record[%d] VID = %q, want SIRIUS-REVIEW-CVE-*", i, rec.VID)
				}
				if rec.RiskScore != 0 || rec.CVSSScore != 0 || rec.CVEID != "" || rec.Severity != "informational" || rec.Confidence != 0.3 {
					t.Fatalf("record[%d] review fields mismatch: %+v", i, rec)
				}
				if !slices.Equal(rec.Tags, []string{"scribe", "patch-review"}) {
					t.Fatalf("record[%d] tags = %#v", i, rec.Tags)
				}
				var meta map[string]any
				raw, _ := json.Marshal(rec.Metadata)
				if err := json.Unmarshal(raw, &meta); err != nil {
					t.Fatal(err)
				}
				if meta["port"] != float64(addr.Port) || meta["protocol"] != "tcp" || meta["verdict"] != "unknown" ||
					meta["review"] != true || meta["evidence_class"] != "affected_release" ||
					meta["module_id"] != runtimeReviewModule {
					t.Fatalf("record[%d] top-level metadata mismatch: %#v", i, meta)
				}
				dataBytes, err := json.Marshal(meta["data"])
				if err != nil || len(dataBytes) >= 4096 {
					t.Fatalf("record[%d] run data invalid or >=4KiB (%d): %v", i, len(dataBytes), err)
				}
				fm, _ := meta["finding_metadata"].(map[string]any)
				cve := strings.TrimPrefix(rec.VID, "SIRIUS-REVIEW-")
				wantOutcome, wantReason := "unknown", "prerequisites_unverified"
				if tc.wantMatched[cve] {
					wantOutcome, wantReason = "matched", "release_in_range"
				}
				if fm["evidence_class"] != "affected_release" || fm["review"] != true ||
					fm["related_cve"] != cve || fm["advisory_id"] != cve ||
					fm["product"] != "php" || fm["observed_release"] != tc.wantVersion ||
					fm["match_outcome"] != wantOutcome || fm["match_reason"] != wantReason ||
					fm["exploitation_verified"] != false || fm["backport_risk"] != false {
					t.Fatalf("record[%d] finding_metadata mismatch = %#v", i, fm)
				}
				gotVIDs = append(gotVIDs, rec.VID)
			}
			if sawEOL != tc.wantEOL {
				t.Fatalf("lifecycle finding present=%t, want %t", sawEOL, tc.wantEOL)
			}
			slices.Sort(gotVIDs)
			slices.Sort(wantVIDs)
			if !slices.Equal(gotVIDs, wantVIDs) {
				t.Fatalf("got VIDs = %v, want %v", gotVIDs, wantVIDs)
			}
		})
	}

	t.Run("review on the Node.js role is rejected before any request", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("X-Powered-By", "PHP/8.5.0")
		}))
		defer srv.Close()
		addr := srv.Listener.Addr().(*net.TCPAddr)
		plan := admit(t, runtimeReviewProfile("nodejs-application", json.RawMessage(`true`), addr.Port), resolver)
		records, _, err := runner.RunForHost(ctx, scribe.HostFacts{
			IP: addr.IP.String(), Hostname: "runtime.example",
			Ports: []scribe.PortFact{{Port: addr.Port, Protocol: "tcp", Service: "http", State: "open"}},
		}, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
		if err != nil || hits.Load() != 0 || len(records) != 0 {
			t.Fatalf("hits=%d records=%+v err=%v", hits.Load(), records, err)
		}
	})

	for _, forged := range []struct{ name, key, value string }{
		{"supplied version", "version", `"8.4.4"`},
		{"supplied review flag", "review", `true`},
		{"non-boolean review selection", "review_affected_releases", `"yes"`},
	} {
		t.Run("profile admission rejects "+forged.name, func(t *testing.T) {
			profile := runtimeReviewProfile("php-application", json.RawMessage(`true`), 8080)
			profile.ID = "profile"
			profile.ScribePolicyArgs[runtimeReviewModule][forged.key] = json.RawMessage(forged.value)
			_, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "profile"},
				func(context.Context, string) (*Template, error) { return &profile, nil }, resolver, nil)
			if err == nil {
				t.Fatalf("forged %s escaped admission", forged.key)
			}
		})
	}
}

// Runs against a scanner without the shared release helper (app-scanner main).
func TestHTTPRuntimeReleaseReviewFailClosed(t *testing.T) {
	ctx := context.Background()
	runner, resolver := runtimeReviewRuntime(t)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("X-Powered-By", "PHP/8.4.4")
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)

	var decoyHits atomic.Int32
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyHits.Add(1)
		w.Header().Set("X-Powered-By", "PHP/8.5.0")
	}))
	defer decoy.Close()
	decoyAddr := decoy.Listener.Addr().(*net.TCPAddr)

	plan := admit(t, runtimeReviewProfile("php-application", json.RawMessage(`true`), addr.Port), resolver)
	records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
		IP: addr.IP.String(), Hostname: "runtime.example",
		Ports: []scribe.PortFact{
			{Port: addr.Port, Protocol: "tcp", Service: "http", State: "open"},
			{Port: decoyAddr.Port, Protocol: "tcp", Service: "http", State: "open"},
		},
	}, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
	if err != nil {
		t.Fatalf("RunForHost error: %v", err)
	}
	// The module guard skips both endpoints before dispatch: the bound one for the
	// missing helper and the other one for the endpoint binding.
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Skipped != 2 || summary.Completed != 0 || len(records) != 0 {
		t.Fatalf("expected fail-closed skips with 0 errors/records, got summary=%+v records=%+v", summary, records)
	}
	if hits.Load() != 0 || decoyHits.Load() != 0 {
		t.Fatalf("expected 0 dials when the release helper is absent, got hits=%d decoy=%d", hits.Load(), decoyHits.Load())
	}
}
