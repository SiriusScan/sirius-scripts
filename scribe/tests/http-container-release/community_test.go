package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

func TestPublishedHTTPContainerRelease(t *testing.T) {
	const id = "http-container-release"
	const prefix = "SCRIBE-HTTP-CONTAINER-RELEASE-"
	const resource = "/public/welcome"
	const sentinel = "PRIVATE-RESPONSE-FIXTURE"
	root := os.Getenv("CONTAINER_RELEASE_REPO")
	if root == "" {
		t.Fatal("set CONTAINER_RELEASE_REPO")
	}
	ctx := t.Context()
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup(id)
	if !ok {
		t.Fatal("module missing from Community catalog")
	}
	manifest, err := os.ReadFile(filepath.Join(root, "scribe", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var entries struct {
		Modules map[string]struct {
			Path string `json:"path"`
			Hash string `json:"sha256"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(manifest, &entries); err != nil {
		t.Fatal(err)
	}
	entry := entries.Modules[id]
	if entry.Path != "scribe/http-container-release.lua" || entry.Hash != fmt.Sprintf("%x", sha256.Sum256(module.Source)) {
		t.Fatalf("path or digest mismatch: %+v", entry)
	}

	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	resolver := &scribeRuntime{catalog: catalog, runner: runner}

	var profile Template
	if err := json.Unmarshal([]byte(`{
		"id":"profile","enabled_scripts":["scribe:http-container-release"],
		"scribe_policy_args":{"http-container-release":{"path":"/public/welcome"}}
	}`), &profile); err != nil {
		t.Fatal(err)
	}
	plan := admit(t, profile, resolver)
	selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}

	welcome := func(release string) string {
		return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><title>Apache Tomcat/%[1]s</title></head>
<body><div id="asf-box"><h1>Apache Tomcat/%[1]s</h1></div>
<h2>If you're seeing this, you've successfully installed Tomcat. Congratulations!</h2>
<p>%[2]s</p></body></html>`, release, sentinel)
	}
	tests := []struct {
		name, product, release, date, precision, source string
		server                                          []string
		body, via, location                             string
		tls                                             bool
		status                                          int
	}{
		{name: "Tomcat root page", product: "APACHE-TOMCAT-EOL", release: "8.5.100", date: "2024-03-31",
			precision: "day", source: "tomcat_welcome_page", body: welcome("8.5.100")},
		{name: "Tomcat 10.0", product: "APACHE-TOMCAT-EOL", release: "10.0.27", date: "2022-10-31",
			precision: "day", source: "tomcat_welcome_page", body: welcome("10.0.27")},
		{name: "Tomcat 8.0", product: "APACHE-TOMCAT-EOL", release: "8.0.53", date: "2018-06-30",
			precision: "day", source: "tomcat_welcome_page", body: welcome("8.0.53")},
		{name: "Tomcat 7.0", product: "APACHE-TOMCAT-EOL", release: "7.0.109", date: "2021-03-31",
			precision: "day", source: "tomcat_welcome_page", body: welcome("7.0.109")},
		{name: "Jetty 11 over TLS", product: "ECLIPSE-JETTY-EOL", release: "11.0.26", date: "2025-01-01",
			precision: "day", source: "jetty_server_header", server: []string{"Jetty(11.0.26)"}, tls: true},
		{name: "Jetty 10", product: "ECLIPSE-JETTY-EOL", release: "10.0.26", date: "2025-01-01",
			precision: "day", source: "jetty_server_header", server: []string{"Jetty(10.0.26)"}},
		{name: "Jetty 9.4 sponsored build", product: "ECLIPSE-JETTY-EOL", release: "9.4.58.v20250814", date: "2025-01",
			precision: "month", source: "jetty_server_header", server: []string{"Jetty(9.4.58.v20250814)"}},
		{name: "Apache proxy", server: []string{"Apache/2.4.62"}, body: welcome("8.5.100")},
		{name: "generic Servlet label", server: []string{"Servlet/4.0"}, body: "<p>Tomcat 8.5</p>"},
		{name: "Tomcat configured header only", server: []string{"Apache Tomcat/8.5.100"}},
		{name: "Jetty proxy", server: []string{"Jetty(11.0.26)"}, via: "1.1 proxy"},
		{name: "generic app title", body: "<title>Apache Tomcat/8.5.100</title>"},
		{name: "unpublished Tomcat", body: welcome("8.5.999")},
		{name: "unpublished Jetty build date", server: []string{"Jetty(9.4.58.v20250101)"}},
		{name: "redacted Jetty", server: []string{"Jetty(11.0)"}},
		{name: "downstream Jetty", server: []string{"Jetty(11.0.26-distro1)"}},
		{name: "downstream Tomcat", body: welcome("8.5.100-custom")},
		{name: "duplicate Jetty banners", server: []string{"Jetty(11.0.26)", "Jetty(10.0.26)"}},
		{name: "conflicting body and header", server: []string{"Jetty(11.0.26)"}, body: welcome("8.5.100")},
		{name: "maintained Jetty track", server: []string{"Jetty(12.0.23)"}},
		{name: "maintained Tomcat track", body: welcome("10.1.40")},
		{name: "truncated Tomcat page", body: welcome("8.5.100") + strings.Repeat("a", 17<<10)},
		{name: "error page", status: 404, server: []string{"Jetty(11.0.26)"}},
		{name: "redirect", status: 302, location: "/should-not-follow", server: []string{"Jetty(11.0.26)"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != resource ||
					r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" ||
					r.Header.Get("Proxy-Authorization") != "" || !r.Close ||
					!strings.HasPrefix(r.Host, "fixture.example:") {
					t.Errorf("unexpected request %s %s for %s", r.Method, r.URL, r.Host)
				}
				for _, value := range tc.server {
					w.Header().Add("Server", value)
				}
				if tc.via != "" {
					w.Header().Set("Via", tc.via)
				}
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.Header().Set("Content-Type", "text/html;charset=UTF-8")
				w.Header().Set("X-Private", sentinel)
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				fmt.Fprint(w, tc.body)
			}))
			if tc.tls {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			ip, rawPort, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(rawPort)
			if err != nil {
				t.Fatal(err)
			}
			facts := scribe.HostFacts{IP: ip, Hostname: "fixture.example", Ports: []scribe.PortFact{
				{Port: port, Protocol: "tcp", State: "open", TLS: tc.tls, Product: "Apache Tomcat", Version: "8.5.100"},
			}}
			records, summary, err := runner.RunForHost(ctx, facts, selection)
			if err != nil || summary.Tasks != 1 || summary.Completed != 1 || requests.Load() != 1 {
				t.Fatalf("summary=%+v wire requests=%d error=%v", summary, requests.Load(), err)
			}
			if tc.product == "" {
				if len(records) != 0 {
					t.Fatalf("expected unknown, got records %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != prefix+tc.product || records[0].CVEID != "" {
				t.Fatalf("unexpected renderer/mapper result: %+v", records)
			}
			record := records[0]
			meta := record.Metadata["finding_metadata"].(map[string]any)
			data := record.Metadata["data"].(map[string]any)
			io := data["io"].(map[string]any)
			identity := data["identity"].(map[string]any)["observed"].(map[string]any)
			if io["requests_attempted"] != int64(1) || io["requests_succeeded"] != int64(1) ||
				identity["version"] != tc.release || record.Metadata["verdict"] != "unknown" {
				t.Fatalf("unexpected invocation or observed identity: io=%#v identity=%#v", io, identity)
			}
			if meta["release"] != tc.release || meta["end_of_support_date"] != tc.date ||
				meta["support_date_precision"] != tc.precision || meta["source_kind"] != tc.source ||
				meta["upstream_eol"] != true || meta["support_tier"] != "upstream" ||
				meta["deployment_support"] != "unknown" || meta["response_status"] != int64(200) {
				t.Fatalf("unexpected typed evidence: %#v", meta)
			}
			encoded, err := json.Marshal(record)
			if err != nil || strings.Contains(string(encoded), sentinel) {
				t.Fatalf("record encoding leaked raw evidence or failed: %s, %v", encoded, err)
			}
		})
	}

	t.Run("profile rejects caller supplied version and alternate authority", func(t *testing.T) {
		for _, input := range []string{`{"path":"/public/welcome","version":"8.5.100"}`, `{"path":"//other.invalid/"}`} {
			var profile Template
			if err := json.Unmarshal([]byte(`{"id":"profile","enabled_scripts":["scribe:http-container-release"],
				"scribe_policy_args":{"http-container-release":`+input+`}}`), &profile); err != nil {
				t.Fatal(err)
			}
			_, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "profile"},
				func(_ context.Context, _ string) (*Template, error) { return &profile, nil }, resolver, nil)
			if err == nil {
				t.Fatalf("admitted unsafe profile input %s", input)
			}
		}
	})
}
