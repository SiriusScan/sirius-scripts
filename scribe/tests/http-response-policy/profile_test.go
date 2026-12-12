package scan

import (
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/SiriusScan/go-api/sirius"
)

func TestPublishedMixedActiveSavedProfile(t *testing.T) {
	const id = "http-response-policy"
	const vid = "SCRIBE-HTTP-RESPONSE-POLICY-MIXED-ACTIVE"
	const path = "/app/selected"
	const secret = "fixture-resource-url-sentinel"
	const document = `<!doctype html><head><base href="http://assets.invalid/fixture-resource-url-sentinel/">
	<script type="module" src="entry.js"></script><link rel="stylesheet" href="site.css">
	</head><body><iframe src="widget"></iframe></body>`
	const policy = `"policy_id":"browser-document","vantage_class":"loopback","path":"/app/selected","require_no_mixed_active":true`

	root := os.Getenv("RESPONSE_POLICY_REPO")
	if root == "" {
		t.Fatal("set RESPONSE_POLICY_REPO to the scripts checkout")
	}
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "fixture-ingest-key")

	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry, ok := catalog.Lookup(id)
	if !ok {
		t.Fatal("module missing from catalog")
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		name, body, csp, args             string
		plaintext, found, deny, shortWire bool
	}{
		{name: "selected HTTPS document", body: document, args: policy, found: true},
		{name: "enforcing upgrade", body: document, csp: "upgrade-insecure-requests", args: policy},
		{name: "secure declarations", body: strings.ReplaceAll(document, "http://", "https://"), args: policy},
		{name: "oversized document", body: document + strings.Repeat(" ", 17<<10), args: policy},
		{name: "incomplete wire response", body: document, args: policy, shortWire: true},
		{name: "plaintext with forged header", body: document, args: policy, plaintext: true},
		{name: "no named policy", body: document, args: `"path":"/app/selected","require_no_mixed_active":true`},
		{name: "forged policy evidence rejected", body: document, args: policy + `,"mixed_active":{"state":"declared"}`, deny: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			manager, kv, _ := testManager(t, activeTestScan("mixed-active-fixture-scan", 1))
			manager.scribe = &scribeRuntime{catalog: catalog, runner: runner}
			manager.subjectID = "fixture-subject"
			profile := fmt.Sprintf(`{"id":"mixed-active","type":"custom","scan_options":{"scan_types":["vulnerability"]},
				"enabled_scripts":["scribe:http-response-policy"],"scribe_policy_args":{"http-response-policy":{%s}}}`, tc.args)
			if err := kv.SetValue(ctx, TemplateKeyPrefix+"mixed-active", profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "mixed-active"},
				templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.deny {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("expected forged argument rejection, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection, manager.scribePolicyArgs = plan.scribeSelection, plan.scribePolicyArgs

			var requests, reports atomic.Int32
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				wantPath := path
				if tc.name == "no named policy" {
					wantPath = "/"
				}
				if r.Method != http.MethodGet || r.URL.RequestURI() != wantPath || !r.Close ||
					r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Errorf("unexpected target request: %s %s close=%t", r.Method, r.URL, r.Close)
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Strict-Transport-Security", "max-age=31536000")
				w.Header().Set("X-Mixed-Active", `{"state":"declared","counts":{"script":6}}`)
				if tc.shortWire {
					w.Header().Set("Content-Length", strconv.Itoa(len(tc.body)+100))
				}
				if tc.csp != "" {
					w.Header().Set("Content-Security-Policy", tc.csp)
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			service := "https"
			if tc.plaintext {
				target.Start()
				service = "http"
			} else {
				target.StartTLS()
			}
			defer target.Close()
			ip, portText, err := net.SplitHostPort(target.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}

			ingest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reports.Add(1)
				body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
				if err != nil || strings.Contains(string(body), secret) || strings.Contains(string(body), "assets.invalid") {
					t.Errorf("report leaked a resource URL or failed: %s %v", body, err)
				}
				var report SourcedHostRequest
				decoder := json.NewDecoder(strings.NewReader(string(body)))
				decoder.UseNumber()
				if err := decoder.Decode(&report); err != nil {
					t.Errorf("decode source report: %v", err)
					return
				}
				if r.Method != http.MethodPost || r.URL.Path != "/scoped" || report.Source.Name != "scribe" ||
					report.Host.IP != ip || len(report.Host.Vulnerabilities) != 1 {
					t.Errorf("unexpected source report: %s %s %+v", r.Method, r.URL, report)
					return
				}
				record := report.Host.Vulnerabilities[0]
				meta, _ := record.Metadata["finding_metadata"].(map[string]any)
				counts, _ := meta["reference_counts"].(map[string]any)
				if record.VID != vid || record.Metadata["module_sha256"] != entry.SHA256 ||
					meta["response_status"] != json.Number("200") || meta["observation_complete"] != true ||
					meta["policy_match"] != true || meta["policy_id"] != "browser-document" ||
					meta["vantage_class"] != "loopback" || meta["origin_class"] != "dns" ||
					meta["header_state"] != "declared" || len(counts) != 3 ||
					counts["script"] != json.Number("1") || counts["stylesheet"] != json.Number("1") ||
					counts["frame"] != json.Number("1") {
					t.Errorf("wrong typed source finding: %+v", record)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer ingest.Close()
			manager.scopedIngestURL, manager.apiHTTPClient = ingest.URL+"/scoped", ingest.Client()

			var tally inventoryReportTally
			manager.runScribePhase(ctx, ip, sirius.Host{IP: ip, Hostname: "origin.fixture.test", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: service},
			}}, nil, nil, &tally)
			wantReports := int32(0)
			if tc.found {
				wantReports = 1
			}
			if requests.Load() != 1 || reports.Load() != wantReports || tally[inventoryReportAccepted] != uint64(wantReports) {
				t.Fatalf("requests=%d reports=%d tally=%v want reports=%d", requests.Load(), reports.Load(), tally, wantReports)
			}
		})
	}
}

// TestPublishedObservedChecksSavedProfile selects the TRACE and private-address
// checks through a saved profile and checks the source-aware report.
func TestPublishedObservedChecksSavedProfile(t *testing.T) {
	const id = "http-response-policy"
	const vidTrace = "SCRIBE-HTTP-RESPONSE-POLICY-TRACE"
	const vidInternal = "SCRIBE-HTTP-RESPONSE-POLICY-INTERNAL-IP"
	const canary = "fixture-redirect-token-sentinel"

	root := os.Getenv("RESPONSE_POLICY_REPO")
	if root == "" {
		t.Fatal("set RESPONSE_POLICY_REPO to the scripts checkout")
	}
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "fixture-ingest-key")

	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry, ok := catalog.Lookup(id)
	if !ok {
		t.Fatal("module missing from catalog")
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		name, args         string
		wantVIDs           []string
		wantGets, wantTrcs int32
		deny               bool
	}{
		{name: "both checks selected", args: `"check_trace":true,"check_internal_ip":true`,
			wantVIDs: []string{vidInternal, vidTrace}, wantGets: 1, wantTrcs: 1},
		{name: "private address only", args: `"check_internal_ip":true`,
			wantVIDs: []string{vidInternal}, wantGets: 1},
		{name: "TRACE only", args: `"check_trace":true`, wantVIDs: []string{vidTrace}, wantGets: 1, wantTrcs: 1},
		{name: "existing profile shape", args: `"policy_id":"edge","vantage_class":"loopback"`, wantGets: 1},
		{name: "non-boolean selection rejected", args: `"check_trace":"yes"`, deny: true},
		{name: "forged evidence rejected", args: `"check_trace":true,"disclosed_ip":"10.0.0.5"`, deny: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			manager, kv, _ := testManager(t, activeTestScan("observed-checks-fixture-scan", 1))
			manager.scribe = &scribeRuntime{catalog: catalog, runner: runner}
			manager.subjectID = "fixture-subject"
			profile := fmt.Sprintf(`{"id":"observed-checks","type":"custom","scan_options":{"scan_types":["vulnerability"]},
				"enabled_scripts":["scribe:http-response-policy"],"scribe_policy_args":{"http-response-policy":{%s}}}`, tc.args)
			if err := kv.SetValue(ctx, TemplateKeyPrefix+"observed-checks", profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "observed-checks"},
				templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.deny {
				if err == nil {
					t.Fatal("expected policy argument rejection")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection, manager.scribePolicyArgs = plan.scribeSelection, plan.scribePolicyArgs

			var gets, traces, reports atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || !r.Close || r.URL.RequestURI() != "/" {
					t.Errorf("unexpected target request: %s %s close=%t", r.Method, r.URL, r.Close)
				}
				if r.Method == http.MethodTrace {
					traces.Add(1)
					body := "TRACE " + r.RequestURI + " " + r.Proto + "\r\nHost: " + r.Host +
						"\r\nX-Sirius-Trace-Check: " + r.Header.Get("X-Sirius-Trace-Check") + "\r\n\r\n"
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
					return
				}
				gets.Add(1)
				w.Header().Set("Location", "http://10.42.8.15:8080/internal/login?token="+canary)
				w.WriteHeader(http.StatusFound)
			}))
			defer target.Close()
			ip, portText, err := net.SplitHostPort(target.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}

			ingest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reports.Add(1)
				body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
				if err != nil || strings.Contains(string(body), canary) || strings.Contains(string(body), "/internal/login") {
					t.Errorf("report leaked a header value or failed: %s %v", body, err)
				}
				var report SourcedHostRequest
				decoder := json.NewDecoder(strings.NewReader(string(body)))
				decoder.UseNumber()
				if err := decoder.Decode(&report); err != nil {
					t.Errorf("decode source report: %v", err)
					return
				}
				var vids []string
				for _, record := range report.Host.Vulnerabilities {
					vids = append(vids, record.VID)
					meta, _ := record.Metadata["finding_metadata"].(map[string]any)
					if record.Metadata["module_sha256"] != entry.SHA256 || meta["observation_complete"] != true ||
						meta["origin_class"] != "dns" || meta["policy_match"] != nil {
						t.Errorf("wrong typed source finding: %+v", record)
					}
					switch record.VID {
					case vidInternal:
						if meta["header_state"] != "disclosed" || meta["directive"] != "location" ||
							meta["disclosed_ip"] != "10.42.8.15" || meta["address_scope"] != "rfc1918" ||
							meta["response_status"] != json.Number("302") {
							t.Errorf("wrong private address finding: %+v", meta)
						}
					case vidTrace:
						if meta["header_state"] != "echoed" || meta["directive"] != "TRACE" ||
							meta["response_status"] != json.Number("200") || meta["probe_header_echoed"] != true {
							t.Errorf("wrong TRACE finding: %+v", meta)
						}
					}
				}
				if r.Method != http.MethodPost || r.URL.Path != "/scoped" || report.Source.Name != "scribe" ||
					report.Host.IP != ip || !slices.Equal(vids, tc.wantVIDs) {
					t.Errorf("unexpected source report: %s %s VIDs=%v", r.Method, r.URL, vids)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer ingest.Close()
			manager.scopedIngestURL, manager.apiHTTPClient = ingest.URL+"/scoped", ingest.Client()

			var tally inventoryReportTally
			manager.runScribePhase(ctx, ip, sirius.Host{IP: ip, Hostname: "origin.fixture.test", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}, nil, nil, &tally)
			wantReports := int32(0)
			if len(tc.wantVIDs) > 0 {
				wantReports = 1
			}
			if gets.Load() != tc.wantGets || traces.Load() != tc.wantTrcs || reports.Load() != wantReports ||
				tally[inventoryReportAccepted] != uint64(wantReports) {
				t.Fatalf("gets=%d traces=%d reports=%d tally=%v", gets.Load(), traces.Load(), reports.Load(), tally)
			}
		})
	}
}
