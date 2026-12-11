package scan

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

// Run in app-scanner's internal/scan package via the overlay in README.md.
func TestRegisteredHTTPRuntimeReleaseProfile(t *testing.T) {
	const id = "http-runtime-release"
	const path = "/app/runtime"
	const phpRole = "php-application"
	const nodeRole = "nodejs-application"
	const phpVID = "SCRIBE-HTTP-RUNTIME-RELEASE-PHP-RUNTIME-EOL"

	ctx := context.Background()
	catalog := scribe.NewCatalog(os.Getenv("SIRIUS_RUNTIME_RELEASE_CATALOG"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	resolver := &scribeRuntime{catalog: catalog, runner: runner}
	profile := func(role string) Template {
		return Template{
			EnabledScripts: []string{"scribe:" + id},
			ScribePolicyArgs: scribe.ProfilePolicyArgs{id: {
				"path":         json.RawMessage(`"` + path + `"`),
				"runtime_role": json.RawMessage(`"` + role + `"`),
			}},
		}
	}

	for _, tc := range []struct {
		name, role, body                string
		headers                         http.Header
		status                          int
		tls, forgedHint                 bool
		vid, version, published, cutoff string
	}{
		{name: "declared PHP over TLS", role: phpRole, tls: true,
			headers: http.Header{"X-Powered-By": {"PHP/8.1.34"}, "Date": {"Sat, 01 Jan 2000 00:00:00 GMT"}},
			vid:     phpVID, version: "8.1.34", published: "2025-12-18", cutoff: "2025-12-31"},
		{name: "literal custom Node header", role: nodeRole,
			headers: http.Header{"X-Nodejs-Runtime": {"Node.js/v25.0.0"}}},
		{name: "Express and client bundle", role: nodeRole,
			headers: http.Header{"X-Powered-By": {"Express"}}, body: `<script src="/node-v25.0.0.js"></script> Node.js/v25.0.0`},
		{name: "hidden PHP", role: phpRole, body: "<html>Application</html>"},
		{name: "forged service hints", role: nodeRole, forgedHint: true, body: "<html>Application</html>"},
		{name: "unqualified Node header", role: nodeRole, headers: http.Header{"X-Nodejs-Runtime": {"v25.0.0"}}},
		{name: "wrong runtime role", role: phpRole, headers: http.Header{"X-Nodejs-Runtime": {"Node.js/v25.0.0"}}},
		{name: "vendor build", role: phpRole, headers: http.Header{"X-Powered-By": {"PHP/8.1.34-ubuntu1"}}},
		{name: "fabricated patch", role: phpRole, headers: http.Header{"X-Powered-By": {"PHP/8.1.999"}}},
		{name: "duplicate declaration", role: phpRole, headers: http.Header{"X-Powered-By": {"PHP/8.1.34", "PHP/8.1.34"}}},
		{name: "intermediary", role: phpRole, headers: http.Header{"X-Powered-By": {"PHP/8.1.34"}, "Via": {"1.1 cache"}}},
		{name: "supported PHP branch", role: phpRole, headers: http.Header{"X-Powered-By": {"PHP/8.6.0"}}},
		{name: "redirect", role: phpRole, headers: http.Header{"X-Powered-By": {"PHP/8.1.34"}, "Location": {"/other"}}, status: http.StatusFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != "GET" || r.RequestURI != path || (r.TLS != nil) != tc.tls ||
					!strings.HasPrefix(r.Host, "runtime.example:") || r.Header.Get("Cookie") != "" ||
					r.Header.Get("Authorization") != "" {
					t.Errorf("unexpected request %s %s %s, TLS=%t", r.Method, r.Host, r.RequestURI, r.TLS != nil)
				}
				for key, values := range tc.headers {
					for _, value := range values {
						w.Header().Add(key, value)
					}
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = w.Write([]byte(tc.body))
			})
			newServer := httptest.NewServer
			if tc.tls {
				newServer = httptest.NewTLSServer
			}
			server := newServer(handler)
			defer server.Close()
			addr := server.Listener.Addr().(*net.TCPAddr)
			port := scribe.PortFact{Port: addr.Port, Protocol: "tcp", Service: "http", State: "open", TLS: tc.tls}
			if tc.forgedHint {
				port.Product, port.Version = "Node.js", "25.0.0"
			}

			plan := admit(t, profile(tc.role), resolver)
			before := time.Now()
			records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
				IP: addr.IP.String(), Hostname: "runtime.example", Ports: []scribe.PortFact{port},
			}, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
			if err != nil || requests.Load() != 1 || summary.Completed != 1 {
				t.Fatalf("requests=%d summary=%+v err=%v", requests.Load(), summary, err)
			}
			if tc.vid == "" {
				if len(records) != 0 {
					t.Fatalf("unexpected findings %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != tc.vid || records[0].CVEID != "" {
				t.Fatalf("expected only %s, got %+v", tc.vid, records)
			}
			if records[0].Title != "Declared PHP release is past its upstream security support cutoff" ||
				records[0].Confidence != 0.5 {
				t.Fatalf("unexpected declaration title or confidence %+v", records[0])
			}
			meta, ok := records[0].Metadata["finding_metadata"].(map[string]any)
			if !ok || meta["release"] != tc.version || meta["release_published_date"] != tc.published ||
				meta["end_of_support_date"] != tc.cutoff ||
				meta["support_tier"] != "upstream_security" || meta["deployment_support_state"] != "unknown" ||
				meta["upstream_eol"] != true || meta["evidence_class"] != "lifecycle" ||
				meta["source_kind"] != "php_version_declaration_header" || meta["release_scope"] != "declared_version" ||
				meta["edition"] != "unknown" || meta["packaging"] != "unknown" ||
				meta["patch_state"] != "unknown" || meta["prerequisites_verified"] != false {
				t.Fatalf("unexpected typed lifecycle metadata %+v", meta)
			}
			evaluated, _ := meta["evaluated_at"].(string)
			stamp, err := time.Parse(time.RFC3339Nano, evaluated)
			if err != nil || stamp.Before(before) || stamp.After(time.Now()) || !strings.HasSuffix(evaluated, "Z") {
				t.Fatalf("invalid trusted observation time %q: %v", evaluated, err)
			}
		})
	}

	t.Run("supplied version rejected at profile admission", func(t *testing.T) {
		forged := profile(nodeRole)
		forged.ID = "profile"
		forged.ScribePolicyArgs[id]["version"] = json.RawMessage(`"25.0.0"`)
		_, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "profile"},
			func(context.Context, string) (*Template, error) { return &forged, nil }, resolver, nil)
		if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
			t.Fatalf("unexpected profile admission error %v", err)
		}
	})
}
