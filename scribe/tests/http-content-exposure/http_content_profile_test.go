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

func TestHTTPContentExposureSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("HTTP_CONTENT_EXPOSURE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const (
		canaryFile     = "payroll-secret-2026.csv"
		canaryClientIP = "10.99.88.77"
		canaryVHost    = "internal-canary.corp.local"
		canaryReqPath  = "/admin/canary-token-url"
		canaryPHPSec   = "CANARY_SECRET_DB_PASSWORD_VALUE"
	)

	autoindexHTML := fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html>
 <head><title>Index of /archive</title></head>
 <body>
  <h1>Index of /archive</h1>
  <table>
   <tr><th><a href="?C=N;O=D">Name</a></th><th><a href="?C=M;O=A">Last modified</a></th><th><a href="?C=S;O=A">Size</a></th><th><a href="?C=D;O=A">Description</a></th></tr>
   <tr><td><a href="../">Parent Directory</a></td><td>&nbsp;</td><td>-</td><td></td></tr>
   <tr><td><a href="%s">%s</a></td><td>2026-12-01 10:00</td><td>42K</td><td></td></tr>
   <tr><td><a href="readme.txt">readme.txt</a></td><td>2026-12-01 10:05</td><td>1K</td><td></td></tr>
  </table>
 </body>
</html>`, canaryFile, canaryFile)

	apacheStatusHTML := fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head><title>Apache Status</title></head><body>
<h1>Apache Server Status for 127.0.0.1 (via 127.0.0.1)</h1>
<dl>
<dt>Server Version: Apache/2.4.62 (Unix)</dt>
<dt>Server Uptime: 3 days</dt>
<dt>Total accesses: 412 - Total Traffic: 1.2 MB</dt>
<dt>1 requests currently being processed, 9 idle workers</dt>
</dl>
<pre>____W...........................................................</pre>
<p>Scoreboard Key: "_" Waiting, "W" Sending Reply</p>
<table><tr><th>Client</th><th>VHost</th><th>Request</th></tr>
<tr><td>%s</td><td>%s</td><td>GET %s HTTP/1.1</td></tr></table>
</body></html>`, canaryClientIP, canaryVHost, canaryReqPath)

	apacheStatusPlain := "Total Accesses: 412\nTotal kBytes: 1200\nUptime: 259200\nBusyWorkers: 1\nIdleWorkers: 9\nScoreboard: ____W...........................................................\n"

	phpinfoHTML := fmt.Sprintf(`<!DOCTYPE html>
<html><head><title>PHP 8.3.14 - phpinfo()</title></head><body>
<div class="center">
<table><tr class="h"><td><h1 class="p">PHP Version 8.3.14</h1></td></tr></table>
<table>
<tr><td class="e">System </td><td class="v">Linux host01 6.8.0</td></tr>
<tr><td class="e">Build Date </td><td class="v">Dec 01 2026</td></tr>
<tr><td class="e">Server API </td><td class="v">FPM/FastCGI</td></tr>
<tr><td class="e">Configuration File (php.ini) Path </td><td class="v">/etc/php/8.3/fpm</td></tr>
<tr><td class="e">Loaded Configuration File </td><td class="v">/etc/php/8.3/fpm/php.ini</td></tr>
</table>
<h2>Environment</h2>
<table><tr><td class="e">DB_PASS</td><td class="v">%s</td></tr></table>
<h2>PHP Variables</h2>
<table><tr><td class="e">$_SERVER['DOCUMENT_ROOT']</td><td class="v">/srv/www</td></tr></table>
</div></body></html>`, canaryPHPSec)

	nginxStatusBody := "Active connections: 7\nserver accepts handled requests\n 105 100 320\nReading: 1 Writing: 2 Waiting: 4\n"

	for _, tc := range []struct {
		name            string
		check           string
		pathArg         string
		wantPath        string
		publicByPolicy  *bool
		restrictMetrics *bool
		status          int
		contentType     string
		body            string
		wrongPort       bool
		forged          bool
		wantVID         string
		wantSchema      string
		wantCount       float64
		wantSignals     []any
	}{
		{
			name:        "autoindex positive without leaking filenames",
			check:       "autoindex",
			wantPath:    "/",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        autoindexHTML,
			wantVID:     "SCRIBE-HTTP-CONTENT-EXPOSURE-AUTOINDEX",
			wantSchema:  "http_autoindex",
			wantCount:   2,
			wantSignals: []any{"title_index_of", "heading_index_of", "parent_directory", "listing_columns"},
		},
		{
			name:        "autoindex custom path positive",
			check:       "autoindex",
			pathArg:     "/pub/files/",
			wantPath:    "/pub/files/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        autoindexHTML,
			wantVID:     "SCRIBE-HTTP-CONTENT-EXPOSURE-AUTOINDEX",
			wantSchema:  "http_autoindex",
			wantCount:   2,
			wantSignals: []any{"title_index_of", "heading_index_of", "parent_directory", "listing_columns"},
		},
		{
			name:        "apache status html positive without leaking clients or paths",
			check:       "apache_status",
			wantPath:    "/server-status",
			status:      http.StatusOK,
			contentType: "text/html; charset=ISO-8859-1",
			body:        apacheStatusHTML,
			wantVID:     "SCRIBE-HTTP-CONTENT-EXPOSURE-APACHE-STATUS",
			wantSchema:  "apache_mod_status",
			wantCount:   5,
			wantSignals: []any{"server_version", "server_uptime", "total_accesses", "active_requests", "scoreboard"},
		},
		{
			name:        "apache status plaintext positive",
			check:       "apache_status",
			wantPath:    "/server-status",
			status:      http.StatusOK,
			contentType: "text/plain",
			body:        apacheStatusPlain,
			wantVID:     "SCRIBE-HTTP-CONTENT-EXPOSURE-APACHE-STATUS",
			wantSchema:  "apache_mod_status",
			wantCount:   4,
			wantSignals: []any{"total_accesses", "busy_workers", "idle_workers", "scoreboard"},
		},
		{
			name:        "phpinfo positive without leaking env secrets",
			check:       "phpinfo",
			wantPath:    "/phpinfo.php",
			status:      http.StatusOK,
			contentType: "text/html; charset=UTF-8",
			body:        phpinfoHTML,
			wantVID:     "SCRIBE-HTTP-CONTENT-EXPOSURE-PHPINFO",
			wantSchema:  "phpinfo_html",
			wantCount:   7,
			wantSignals: []any{"system", "build_date", "server_api", "php_ini_path", "loaded_config_file", "environment", "php_variables"},
		},
		{
			name:            "nginx status positive",
			check:           "nginx_status",
			wantPath:        "/nginx_status",
			restrictMetrics: boolPtr(true),
			status:          http.StatusOK,
			contentType:     "text/plain",
			body:            nginxStatusBody,
			wantVID:         "SCRIBE-HTTP-CONTENT-EXPOSURE-NGINX-STATUS",
			wantSchema:      "nginx_stub_status",
			wantCount:       6,
			wantSignals:     []any{"active_connections", "accepts_handled_requests", "reading_writing_waiting"},
		},
		{
			name:           "public by policy suppresses autoindex finding",
			check:          "autoindex",
			publicByPolicy: boolPtr(true),
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           autoindexHTML,
		},
		{
			name:            "nginx status policy off",
			check:           "nginx_status",
			restrictMetrics: boolPtr(false),
			status:          http.StatusOK,
			contentType:     "text/plain",
			body:            nginxStatusBody,
		},
		{
			name:        "negative 403 forbidden",
			check:       "apache_status",
			wantPath:    "/server-status",
			status:      http.StatusForbidden,
			contentType: "text/html",
			body:        "<html><body>Forbidden</body></html>",
		},
		{
			name:        "negative login page with password input",
			check:       "autoindex",
			wantPath:    "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Index of /</title></head><body><h1>Index of /</h1><form><input type="password" name="pw"></form></body></html>`,
		},
		{
			name:        "negative generic html mentioning index of without corroboration",
			check:       "autoindex",
			wantPath:    "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Index of /docs</title></head><body><p>Welcome to documentation.</p></body></html>`,
		},
		{
			name:        "negative nginx stub status fed to apache_status",
			check:       "apache_status",
			wantPath:    "/server-status",
			status:      http.StatusOK,
			contentType: "text/plain",
			body:        nginxStatusBody,
		},
		{
			name:            "negative nginx inconsistent accepts < handled",
			check:           "nginx_status",
			wantPath:        "/nginx_status",
			restrictMetrics: boolPtr(true),
			status:          http.StatusOK,
			contentType:     "text/plain",
			body:            "Active connections: 7\nserver accepts handled requests\n 90 100 320\nReading: 1 Writing: 2 Waiting: 4\n",
		},
		{
			name:            "negative nginx inconsistent connection sum",
			check:           "nginx_status",
			wantPath:        "/nginx_status",
			restrictMetrics: boolPtr(true),
			status:          http.StatusOK,
			contentType:     "text/plain",
			body:            "Active connections: 9\nserver accepts handled requests\n 105 100 320\nReading: 1 Writing: 2 Waiting: 4\n",
		},
		{
			name:            "negative nginx extra trailing line",
			check:           "nginx_status",
			wantPath:        "/nginx_status",
			restrictMetrics: boolPtr(true),
			status:          http.StatusOK,
			contentType:     "text/plain",
			body:            nginxStatusBody + "Extra: 1\n",
		},
		{
			name:        "negative fake phpinfo with fewer than 3 sections",
			check:       "phpinfo",
			wantPath:    "/phpinfo.php",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>phpinfo()</title></head><body><table><tr><td class="e">System</td><td class="v">Linux</td></tr></table></body></html>`,
		},
		{
			name:        "inconclusive truncated oversized body",
			check:       "autoindex",
			wantPath:    "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        autoindexHTML + strings.Repeat("<!-- pad -->\n", 66000),
		},
		{
			name:      "wrong endpoint",
			check:     "autoindex",
			wrongPort: true,
		},
		{
			name:   "forged profile evidence",
			check:  "nginx_status",
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotHits atomic.Int32
			var badPath atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotHits.Add(1)
				if tc.wantPath != "" && r.URL.RequestURI() != tc.wantPath {
					badPath.Store(fmt.Sprintf("got path %q, want %q", r.URL.RequestURI(), tc.wantPath))
				}
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			parsedURL, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(parsedURL.Port())
			if err != nil {
				t.Fatal(err)
			}

			var decoyHits atomic.Int32
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			decoyURL, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(decoyURL.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:http-content": encodeTestScan(t, activeTestScan("http-content", 1))}}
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
				ctx: ctx, currentScanID: "http-content", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
			if tc.publicByPolicy != nil {
				extra += fmt.Sprintf(`,"public_by_policy":%t`, *tc.publicByPolicy)
			}
			if tc.check == "nginx_status" {
				rm := true
				if tc.restrictMetrics != nil {
					rm = *tc.restrictMetrics
				}
				extra += fmt.Sprintf(`,"policy_id":"metrics-boundary-policy","vantage_class":"internal","restrict_metrics":%t`, rm)
			}
			if tc.forged {
				extra += `,"item_count":9,"schema_id":"forged"`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"http-content","name":"HTTP content exposure","type":"custom",
				"enabled_scripts":["scribe:http-content-exposure"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"http-content-exposure":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":%q%s}}
			}`, selectedPort, tc.check, extra)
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
					t.Fatalf("forged evidence escaped admission: %v", err)
				}
				if gotHits.Load() != 0 {
					t.Fatalf("expected 0 requests on forged profile, got %d", gotHits.Load())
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
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badPath.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}

			expectZeroDial := tc.wrongPort || (tc.publicByPolicy != nil && *tc.publicByPolicy) || (tc.check == "nginx_status" && tc.restrictMetrics != nil && !*tc.restrictMetrics)
			if expectZeroDial {
				if gotHits.Load() != 0 {
					t.Fatalf("expected 0 hits, got %d", gotHits.Load())
				}
			} else if gotHits.Load() != 1 {
				t.Fatalf("expected exactly 1 HTTP GET, got %d", gotHits.Load())
			}

			if tc.wantVID == "" {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want one", len(submitted))
			}
			req := <-submitted
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, canary := range []string{canaryFile, canaryClientIP, canaryVHost, canaryReqPath, canaryPHPSec, "readme.txt", "/pub/files/"} {
				if strings.Contains(string(encoded), canary) {
					t.Fatalf("serialized submission leaked sensitive canary %q: %s", canary, encoded)
				}
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
				len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			record := req.Host.Vulnerabilities[0]
			if record.VID != tc.wantVID ||
				record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
				t.Fatalf("unexpected finding or endpoint: %+v", record)
			}

			wantMeta := map[string]any{
				"schema_id":        tc.wantSchema,
				"response_status":  float64(200),
				"public_by_policy": false,
				"signals":          tc.wantSignals,
				"item_count":       tc.wantCount,
			}
			if tc.check == "nginx_status" {
				wantMeta["policy_id"] = "metrics-boundary-policy"
				wantMeta["vantage_class"] = "internal"
				wantMeta["policy_match"] = true
			} else {
				wantMeta["observation_complete"] = true
			}
			if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, wantMeta) {
				t.Errorf("serialized metadata = %#v, want %#v", got, wantMeta)
			}
		})
	}
}

func boolPtr(v bool) *bool { return &v }
