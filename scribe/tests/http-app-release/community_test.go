package scan

import (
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
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

func TestPublishedHTTPAppRelease(t *testing.T) {
	const id = "http-app-release"
	const vid = "SCRIBE-HTTP-APP-RELEASE-ELASTICSEARCH-EOL"
	const sentinel = "PRIVATE_RESPONSE_FIXTURE"
	ctx := t.Context()
	root := os.Getenv("HTTP_APP_RELEASE_REPO")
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
	if entry.Path != "scribe/http-app-release.lua" || entry.Hash != fmt.Sprintf("%x", sha256.Sum256(module.Source)) {
		t.Fatalf("path or digest mismatch: %+v", entry)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	plan := admit(t, Template{EnabledScripts: []string{"scribe:" + id}}, &scribeRuntime{catalog: catalog, runner: runner})
	selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}

	const oldHash = "580aff1a0064ce4c93293aaab6fcc55e22c10d1c"
	const recentHash = "652adcbb4f0ec11fa3948fb0a1a1192149dcc5cf"
	rootInfo := func(version, hash, buildDate, lucene string) string {
		return fmt.Sprintf(`{
  "name": "%s",
  "cluster_name": "elasticsearch",
  "cluster_uuid": "mJt0P152S32PusgZ4SlxUw",
  "version": {
    "number": "%s",
    "build_flavor": "default",
    "build_type": "docker",
    "build_hash": "%s",
    "build_date": "%s",
    "build_snapshot": false,
    "lucene_version": "%s",
    "minimum_wire_compatibility_version": "6.8.0",
    "minimum_index_compatibility_version": "6.0.0"
  },
  "tagline": "You Know, for Search"
}`, sentinel, version, hash, buildDate, lucene)
	}
	old := rootInfo("7.17.29", oldHash, "2025-06-19T01:37:57.847711500Z", "8.11.3")
	recent := rootInfo("9.6.0", recentHash, "2026-12-01T21:35:14.664057884Z", "10.5.2")
	// The no-session Splunk Web shell exposes a distinct static asset ID.
	const splunkLogin = `<!doctype html><html><head>
<meta name="author" content="Splunk Inc." />
<script type="text/json" id="splunkd-partials">
{"/services/session":{"entry":[{"content":{"hasLoggedIn":false,"lang":"en-US"}}]},
 "/services/server/info":{"entry":[{"content":{"product_type":"enterprise","instance_type":"",
   "staticAssetId":"305ee211181f","isFree":false,"isTrial":false,"licenseState":"OK"}}]},
 "/configs/conf-web":{"entry":[{"content":{"login_content":"Splunk Enterprise 9.3.9"}}]}}
</script></head><body>Splunk Web</body></html>`
	const coldFusionPage = `<!doctype html><html><head>
<script src="/cf_scripts/scripts/ajax/messages/cfmessage.js"></script></head>
<body>Adobe ColdFusion Enterprise 2021,0,23,330864</body></html>`
	const maintenanceOnlyHash = "93788a8c2882eb5b606510680fac214cff1c7a22"
	olderMinor := rootInfo("8.18.0", "04e979aa50b657bebd4a0937389308de82c2bdad", "2025-04-10T10:09:16.444104780Z", "9.12.1")
	maintained := rootInfo("8.19.0", maintenanceOnlyHash, "2025-07-23T22:10:18.138212839Z", "9.12.2")
	// Use a current-major fixture once the pinned 8.x maintenance cutoff passes.
	if time.Now().UTC().Format(time.DateOnly) > "2027-01-14" {
		maintained = recent
	}
	var requests atomic.Int64
	tests := []struct {
		name, body, header, value, release, build, cutoff, supportDate, contentType string
		status                                                                      int
		tls, noProduct                                                              bool
	}{
		{name: "expired", body: old, release: "7.17.29", build: oldHash, cutoff: "2025-04-15", supportDate: "2026-01-15", tls: true},
		{name: "expired minor during major support term", body: olderMinor, release: "8.18.0",
			build: "04e979aa50b657bebd4a0937389308de82c2bdad", cutoff: "2025-10-23", supportDate: "2027-07-15"},
		{name: "maintained", body: maintained},
		{name: "masked by authentication", status: 401, body: old, noProduct: true},
		{name: "hidden patch", body: strings.Replace(old, `"7.17.29"`, `"7.17"`, 1)},
		{name: "downstream build", body: strings.Replace(old, oldHash, strings.Repeat("a", 40), 1)},
		{name: "OpenSearch compatibility mode", body: strings.Replace(old, `"number": "7.17.29"`, `"number": "7.10.2", "distribution": "opensearch"`, 1)},
		{name: "compatible API stub", body: `{"version":{"number":"7.17.29"},"tagline":"You Know, for Search"}`},
		{name: "proxy", body: old, header: "Server", value: "nginx"},
		{name: "forwarded response", body: old, header: "Via", value: "1.1 fixture"},
		{name: "Splunk public login and matching asset hash", body: splunkLogin, header: "Server",
			value: "Splunkd", contentType: "text/html; charset=UTF-8", noProduct: true},
		{name: "Splunk Cloud shell", body: strings.Replace(splunkLogin, `"instance_type":""`, `"instance_type":"cloud"`, 1),
			contentType: "text/html; charset=UTF-8", noProduct: true},
		{name: "Adobe ColdFusion page text and browser asset", body: coldFusionPage, header: "X-Powered-By",
			value: "ColdFusion", contentType: "text/html; charset=UTF-8", noProduct: true},
		{name: "wrong service", body: "<html>Elasticsearch 7.17.29</html>", noProduct: true},
		{name: "missing product header", body: old, noProduct: true},
		{name: "duplicate release", body: strings.Replace(old, `"number": "7.17.29"`, `"number": "7.17.29", "number": "9.6.0"`, 1)},
		{name: "incomplete response", body: old + strings.Repeat(" ", 5000)},
		{name: "redirect", status: 302, header: "Location", value: "/should-not-follow", body: old},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := requests.Load()
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/" || !r.Close ||
					!strings.HasPrefix(r.Host, "fixture.example:") || r.Header.Get("Cookie") != "" ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
					t.Errorf("unexpected request: %s %s for %s", r.Method, r.URL, r.Host)
				}
				mediaType := tc.contentType
				if mediaType == "" {
					mediaType = "application/json"
				}
				w.Header().Set("Content-Type", mediaType)
				w.Header().Set("X-Private", sentinel)
				if !tc.noProduct {
					w.Header().Set("X-Elastic-Product", "Elasticsearch")
				}
				if tc.header != "" {
					w.Header().Set(tc.header, tc.value)
				}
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
				{Port: port, Protocol: "tcp", State: "open", TLS: tc.tls},
			}}
			records, summary, err := runner.RunForHost(ctx, facts, selection)
			if err != nil || summary.Tasks != 1 || summary.Completed != 1 || requests.Load() != before+1 {
				t.Fatalf("summary=%+v wire requests=%d error=%v", summary, requests.Load()-before, err)
			}
			if tc.release == "" {
				if len(records) != 0 {
					t.Fatalf("unexpected records: %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != vid || records[0].CVEID != "" {
				t.Fatalf("unexpected mapped result: %+v", records)
			}
			record := records[0]
			meta := record.Metadata["finding_metadata"].(map[string]any)
			data := record.Metadata["data"].(map[string]any)
			io := data["io"].(map[string]any)
			if io["requests_attempted"] != int64(1) || io["requests_succeeded"] != int64(1) ||
				record.Metadata["verdict"] != "unknown" {
				t.Fatalf("unexpected observation: %+v", record.Metadata)
			}
			want := map[string]string{
				"product": "Elasticsearch", "release": tc.release, "edition": "default", "build": tc.build,
				"source_kind": "elasticsearch_root_info", "support_tier": "upstream_security_maintenance",
				"end_of_support_date": tc.cutoff,
			}
			if len(meta) != len(want)+1 {
				t.Fatalf("unexpected metadata keys: %#v", meta)
			}
			for key, value := range want {
				if meta[key] != value {
					t.Errorf("metadata %s = %v, want %s", key, meta[key], value)
				}
			}
			if _, err := time.Parse(time.RFC3339Nano, fmt.Sprint(meta["evaluated_at"])); err != nil {
				t.Fatal(err)
			}
			obs := data["assessment"].(map[string]any)["observations"].(map[string]any)
			if obs["vendor_end_of_support_date"] != tc.supportDate || obs["deployment_support"] != "unknown" {
				t.Fatalf("unexpected support observations: %#v", obs)
			}
			encoded, err := json.Marshal(record)
			if err != nil || strings.Contains(string(encoded), sentinel) {
				t.Fatalf("record encoding leaked raw evidence or failed: %s, %v", encoded, err)
			}
		})
	}
	if requests.Load() != int64(len(tests)) {
		t.Fatalf("total requests = %d, want %d", requests.Load(), len(tests))
	}
}
