package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/SiriusScan/go-api/sirius"
)

const webReleaseID = "web-published-release"
const mediaWikiVID = "SCRIBE-WEB-PUBLISHED-RELEASE-MEDIAWIKI-EOL"
const siteinfoURI = "/selected/wiki/api.php?action=query&meta=siteinfo&siprop=general&format=json&formatversion=2"

func TestWebPublishedReleaseProfile(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "loopback-fixture-key")
	catalog := scribe.NewCatalog(os.Getenv("WEB_RELEASE_REPO"), nil)
	if err := catalog.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const oldRelease = "1.42.7"
	const sentinel = "PRIVATE_SITEINFO_FIXTURE"
	siteinfo := func(version string) string {
		return fmt.Sprintf(`{"batchcomplete":true,"query":{"general":{
			"mainpage":"Main Page","sitename":"%s","base":"https://fixture.example/wiki/Main_Page",
			"generator":"MediaWiki %s","lang":"en","server":"https://fixture.example","servername":"fixture.example",
			"articlepath":"/wiki/$1","script":"/selected/wiki/index.php","wikiid":"fixture",
			"rtl":false,"timeoffset":0,"fallback":[],"galleryoptions":{"imagesPerRow":0},
			"thumblimits":[120,150],"imagelimits":[{"width":320,"height":240}]
		}}}`, sentinel, version)
	}
	old := siteinfo(oldRelease)
	for _, tc := range []struct {
		name, body, contentType, header string
		status                          int
		finding, tls                    bool
	}{
		{name: "expired", body: old, finding: true, tls: true},
		{name: "supported", body: siteinfo("1.47.0")},
		{name: "unknown patch", body: siteinfo("1.42.999")},
		{name: "unknown branch", body: siteinfo("1.41.0")},
		{name: "downstream suffix", body: siteinfo("1.42.7-distribution")},
		{name: "noncanonical", body: siteinfo("1.42.07")},
		{name: "major minor only", body: siteinfo("1.42")},
		{name: "generic generator", body: `<meta name="generator" content="MediaWiki 1.42.7">`, contentType: "text/html"},
		{name: "asset version", body: `<script src="/load.php?version=1.42.7"></script>`, contentType: "text/html"},
		{name: "forged body field", body: `{"batchcomplete":true,"query":{"general":{"generator":"MediaWiki 1.42.7"}}}`},
		{name: "duplicate runtime declaration", body: strings.Replace(old, `"generator":`, `"generator":"MediaWiki 1.43.0","generator":`, 1)},
		{name: "escaped duplicate declaration", body: strings.Replace(old, `"generator":`, `"\u0067enerator":"MediaWiki 1.43.0","generator":`, 1)},
		{name: "forged nested field", body: strings.Replace(old, `"generator":"MediaWiki 1.42.7"`, `"fake":{"generator":"MediaWiki 1.42.7"}`, 1)},
		{name: "incomplete body", body: old[:len(old)-1]},
		{name: "oversized body", body: old + strings.Repeat(" ", 16384)},
		{name: "malformed numeric field", body: strings.Replace(old, `"timeoffset":0`, `"timeoffset":0 e6`, 1)},
		{name: "proxy", body: old, header: "Via"},
		{name: "cached", body: old, header: "Age"},
		{name: "unauthenticated", body: old, status: 401},
		{name: "redirect", body: old, status: 302, header: "Location"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "supported" && time.Now().UTC().Format("2006-01") >= "2029-11" {
				t.Skip("pinned supported fixture reached its calendar window; the Lua clock fixture still checks this outcome")
			}
			var requests atomic.Int64
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != siteinfoURI ||
					!strings.HasPrefix(r.Host, "fixture.example:") || !r.Close ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" ||
					r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
					t.Errorf("unexpected request %s %s on %s", r.Method, r.URL, r.Host)
				}
				media := tc.contentType
				if media == "" {
					media = "application/json; charset=utf-8"
				}
				w.Header().Set("Content-Type", media)
				if tc.header != "" {
					w.Header().Set(tc.header, "/not-selected")
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				fmt.Fprint(w, tc.body)
			}))
			if tc.tls {
				target.StartTLS()
			} else {
				target.Start()
			}
			defer target.Close()
			ip, rawPort, err := net.SplitHostPort(target.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(rawPort)
			if err != nil {
				t.Fatal(err)
			}

			var profile Template
			err = json.Unmarshal([]byte(`{"enabled_scripts":["scribe:web-published-release"],"scribe_policy_args":{
				"web-published-release":{"siteinfo_path":"/selected/wiki/api.php"}}}`), &profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Run("map", func(t *testing.T) {
				plan := admit(t, profile, &scribeRuntime{catalog: catalog, runner: runner})
				selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}
				facts := scribe.HostFacts{
					IP: ip, Hostname: "fixture.example", Ports: []scribe.PortFact{{
						Port: port, Protocol: "tcp", State: "open", TLS: tc.tls,
						Product: "MediaWiki", Version: oldRelease,
					}},
				}
				records, summary, err := runner.RunForHost(t.Context(), facts, selection)
				if err != nil || summary.Tasks != 1 || summary.Completed != 1 || requests.Load() != 1 {
					t.Fatalf("summary=%+v requests=%d error=%v", summary, requests.Load(), err)
				}
				if !tc.finding {
					if len(records) != 0 {
						t.Fatalf("unexpected typed finding %+v", records)
					}
					return
				}
				if len(records) != 1 || records[0].VID != mediaWikiVID || records[0].CVEID != "" {
					t.Fatalf("unexpected finding %+v", records)
				}
				if records[0].Metadata["verdict"] != "unknown" {
					t.Fatalf("unexpected verdict %+v", records[0].Metadata)
				}
			})
			if !tc.finding || t.Failed() {
				return
			}

			reports := make(chan []byte, 1)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/host/with-source" {
					t.Errorf("unexpected report route %s %s", r.Method, r.URL)
				}
				var report json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
					t.Error(err)
				}
				select {
				case reports <- report:
				default:
					t.Error("duplicate source report")
				}
			}))
			defer api.Close()
			kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
			manager := &ScanManager{
				ctx: context.Background(), currentScanID: "a", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe:          &scribeRuntime{catalog: catalog, runner: runner},
				targetHostnames: map[string]string{ip: "fixture.example"},
			}
			manager.admittedScanPlan = admit(t, profile, manager.scribeResolver())
			host := sirius.Host{IP: ip, Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "https"}}}
			manager.runScribePhase(t.Context(), ip, host, nil, nil, &inventoryReportTally{})
			if requests.Load() != 2 || len(reports) != 1 {
				t.Fatalf("second invocation requests=%d reports=%d", requests.Load(), len(reports))
			}
			payload := <-reports
			var submitted SourcedHostRequest
			if err := json.Unmarshal(payload, &submitted); err != nil {
				t.Fatal(err)
			}
			if submitted.Source.Name != "scribe" || len(submitted.Host.Vulnerabilities) != 1 ||
				strings.Contains(string(payload), sentinel) {
				t.Fatalf("unexpected source report %s", payload)
			}
			record := submitted.Host.Vulnerabilities[0]
			meta, ok := record.Metadata["finding_metadata"].(map[string]any)
			if !ok || record.VID != mediaWikiVID || record.CVEID != "" ||
				meta["product"] != "MediaWiki" || meta["component"] != "core" ||
				meta["release"] != oldRelease || meta["end_of_support"] != "2025-06-30" ||
				meta["source_kind"] != "mediawiki_action_api_siteinfo" ||
				meta["support_tier"] != "upstream_security_support" ||
				meta["response_status"] != float64(200) || meta["credentialless"] != true {
				t.Fatalf("unexpected typed finding %+v", record)
			}
			if _, err := time.Parse(time.RFC3339Nano, fmt.Sprint(meta["evaluated_at"])); err != nil {
				t.Fatal(err)
			}
			if out := os.Getenv("WEB_RELEASE_REPORT_DIR"); out != "" {
				if err := os.WriteFile(filepath.Join(out, "mediawiki.json"), payload, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}

	module, ok := catalog.Lookup(webReleaseID)
	if !ok {
		t.Fatal("missing module")
	}
	for _, args := range []map[string]json.RawMessage{
		{"version": json.RawMessage(`"1.42.7"`)},
		{"evaluated_at": json.RawMessage(`"2030-01-01"`)},
		{"siteinfo_path": json.RawMessage(`"//other.example/api.php"`)},
		{"siteinfo_path": json.RawMessage(`"/api.php?token=fixture"`)},
	} {
		if _, err := module.ValidatePolicyArgs(args); err == nil {
			t.Fatalf("forged profile arguments admitted: %s", args)
		}
	}
}

const drupalVID = "SCRIBE-WEB-PUBLISHED-RELEASE-DRUPAL-CORE-EOL"
const zabbixVID = "SCRIBE-WEB-PUBLISHED-RELEASE-ZABBIX-EOL"
const zabbixVersionQuery = `{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}`

func TestWebPublishedReleaseAdditionalProfiles(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "loopback-fixture-key")
	catalog := scribe.NewCatalog(os.Getenv("WEB_RELEASE_REPO"), nil)
	if err := catalog.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	drupalHeaders := func(major, site string) http.Header {
		return http.Header{"Content-Type": {"text/html; charset=UTF-8"}, "X-Generator": {"Drupal " + major + " (" + site + ")"}}
	}
	zabbixHeaders := func(branch string) http.Header {
		h := http.Header{
			"Content-Type": {"application/json"}, "Access-Control-Allow-Origin": {"*"}, "Access-Control-Max-Age": {"1000"},
			"Access-Control-Allow-Headers": {"Content-Type,Authorization"}, "Access-Control-Allow-Methods": {"POST,OPTIONS"},
		}
		if branch == "6.0" {
			h.Set("Access-Control-Allow-Headers", "Content-Type")
			h.Set("Access-Control-Allow-Methods", "POST")
		}
		return h
	}
	const drupal7 = "http://drupal.org"
	const drupalModern = "https://www.drupal.org"
	const oldRPC = `{"jsonrpc":"2.0","result":"7.2.15","id":1}`
	const currentRPC = `{"jsonrpc":"2.0","result":"6.0.40","id":1}`
	const genericHTML = `<html><head><meta name="Generator" content="Drupal 9 (https://www.drupal.org)"></head></html>`
	type fixture struct {
		name, arg, body, vid string
		headers              http.Header
		status               int
		want                 map[string]any
	}
	drupal9Fields := map[string]any{"release_major": float64(9), "end_of_support": "2023-11-01"}
	zabbix72Fields := map[string]any{"release": "7.2.15", "component": "web_frontend_api", "unsupported_as_of": "2026-12-11"}
	cases := []fixture{
		{name: "Drupal 7", headers: drupalHeaders("7", drupal7), vid: drupalVID, want: map[string]any{"release_major": float64(7), "end_of_support": "2025-01-05"}},
		{name: "Drupal 8", headers: drupalHeaders("8", drupalModern), vid: drupalVID, want: map[string]any{"release_major": float64(8), "end_of_support": "2021-11-17"}},
		{name: "Drupal 9", headers: drupalHeaders("9", drupalModern), vid: drupalVID, want: drupal9Fields},
		{name: "Drupal unknown whole major", headers: drupalHeaders("11", drupalModern)},
		{name: "Drupal generic meta only", headers: http.Header{"Content-Type": {"text/html"}}, body: genericHTML},
		{name: "Drupal exact spoof", headers: drupalHeaders("9.5.11", drupalModern)},
		{name: "Drupal wrong product site", headers: drupalHeaders("9", "https://drupal.org.example.test")},
		{name: "Drupal multiple generators", headers: http.Header{"Content-Type": {"text/html"}, "X-Generator": {"Drupal 9 (https://www.drupal.org)", "Drupal 11 (https://www.drupal.org)"}}},
		{name: "Drupal error template", headers: drupalHeaders("9", drupalModern), status: 404},
		{name: "Zabbix unsupported frontend", arg: "zabbix_api_path", body: oldRPC, headers: zabbixHeaders("7.2"), vid: zabbixVID,
			want: zabbix72Fields},
		{name: "Zabbix supported frontend", arg: "zabbix_api_path", body: currentRPC, headers: zabbixHeaders("6.0")},
		{name: "Zabbix generic JSON-RPC stub", arg: "zabbix_api_path", body: oldRPC, headers: http.Header{"Content-Type": {"application/json"}}},
		{name: "Zabbix wrong version-specific headers", arg: "zabbix_api_path", body: oldRPC, headers: zabbixHeaders("6.0")},
		{name: "Zabbix wrong id", arg: "zabbix_api_path", body: strings.Replace(oldRPC, `"id":1`, `"id":2`, 1), headers: zabbixHeaders("7.2")},
		{name: "Zabbix string id", arg: "zabbix_api_path", body: strings.Replace(oldRPC, `"id":1`, `"id":"1"`, 1), headers: zabbixHeaders("7.2")},
		{name: "Zabbix duplicate result", arg: "zabbix_api_path", body: strings.Replace(oldRPC, `"id":1`, `"result":"6.0.40","id":1`, 1), headers: zabbixHeaders("7.2")},
		{name: "Zabbix authentication error", arg: "zabbix_api_path", body: `{"jsonrpc":"2.0","error":{"code":-32602},"id":1}`, headers: zabbixHeaders("7.2")},
		{name: "Zabbix unofficial patch", arg: "zabbix_api_path", body: strings.Replace(oldRPC, "7.2.15", "7.2.999", 1), headers: zabbixHeaders("7.2")},
		{name: "Zabbix downstream build", arg: "zabbix_api_path", body: strings.Replace(oldRPC, "7.2.15", "7.2.15-custom", 1), headers: zabbixHeaders("7.2")},
		{name: "Zabbix HTTP redirect", arg: "zabbix_api_path", body: oldRPC, headers: zabbixHeaders("7.2"), status: 302},
	}

	assertReport := func(t *testing.T, addr, resource, arg, vid string, want map[string]any, file string) {
		t.Helper()
		ip, rawPort, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(rawPort)
		if err != nil {
			t.Fatal(err)
		}
		profileJSON := fmt.Sprintf(`{"enabled_scripts":["scribe:web-published-release"],"scribe_policy_args":{"web-published-release":{%q:%q}}}`, arg, resource)
		var profile Template
		if err := json.Unmarshal([]byte(profileJSON), &profile); err != nil {
			t.Fatal(err)
		}
		rt := &scribeRuntime{catalog: catalog, runner: runner}
		plan := admit(t, profile, rt)
		selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}
		if file == "" {
			records, summary, err := runner.RunForHost(t.Context(), scribe.HostFacts{
				IP: ip, Hostname: ip, Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open"}},
			}, selection)
			if err != nil || summary.Tasks != 1 || summary.Completed != 1 {
				t.Fatalf("summary=%+v error=%v", summary, err)
			}
			if vid == "" {
				if len(records) != 0 {
					t.Fatalf("unexpected findings: %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != vid || records[0].CVEID != "" {
				t.Fatalf("unexpected findings: %+v", records)
			}
			raw, err := json.Marshal(records[0].Metadata["finding_metadata"])
			if err != nil {
				t.Fatal(err)
			}
			var metadata map[string]any
			if err := json.Unmarshal(raw, &metadata); err != nil {
				t.Fatal(err)
			}
			assertReleaseFields(t, metadata, want)
			return
		}

		report := make(chan []byte, 1)
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/host/with-source" {
				t.Errorf("unexpected report route: %s %s", r.Method, r.URL)
			}
			payload, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case report <- payload:
			default:
				t.Error("duplicate report")
			}
		}))
		defer api.Close()
		kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
		manager := &ScanManager{
			ctx: t.Context(), currentScanID: "a", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
			scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
			scribe: rt, admittedScanPlan: plan, targetHostnames: map[string]string{ip: ip},
		}
		manager.runScribePhase(t.Context(), ip, sirius.Host{IP: ip, Ports: []sirius.Port{
			{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
		}}, nil, nil, &inventoryReportTally{})
		if len(report) != 1 {
			t.Fatalf("sources submitted = %d", len(report))
		}
		payload := <-report
		var submitted SourcedHostRequest
		if err := json.Unmarshal(payload, &submitted); err != nil {
			t.Fatal(err)
		}
		findings := submitted.Host.Vulnerabilities
		if submitted.Source.Name != "scribe" || len(findings) != 1 ||
			findings[0].VID != vid || findings[0].CVEID != "" {
			t.Fatalf("unexpected source report: %s", payload)
		}
		metadata, _ := findings[0].Metadata["finding_metadata"].(map[string]any)
		assertReleaseFields(t, metadata, want)
		if err := os.WriteFile(filepath.Join(os.Getenv("WEB_RELEASE_REPORT_DIR"), file), payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "Zabbix supported frontend" && time.Now().UTC().Format(time.DateOnly) >= "2027-02-28" {
				t.Skip("supported fixture reached its calendar window")
			}
			var requests atomic.Int64
			arg, method := tc.arg, http.MethodPost
			if arg == "" {
				arg, method = "drupal_path", http.MethodGet
			}
			const resource = "/operator/selected"
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != method || r.URL.RequestURI() != resource || !r.Close ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
					r.Header.Get("Proxy-Authorization") != "" {
					t.Errorf("unexpected origin request %s %s close=%t", r.Method, r.URL, r.Close)
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || (method == http.MethodGet && len(body) != 0) ||
					(method == http.MethodPost && (string(body) != zabbixVersionQuery || r.Header.Get("Content-Type") != "application/json")) {
					t.Errorf("unexpected body=%q error=%v", body, err)
				}
				for key, values := range tc.headers {
					for _, value := range values {
						w.Header().Add(key, value)
					}
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/unselected")
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				fmt.Fprint(w, tc.body)
			}))
			defer target.Close()
			assertReport(t, target.Listener.Addr().String(), resource, arg, tc.vid, tc.want, "")
			if requests.Load() != 1 {
				t.Fatalf("requests=%d", requests.Load())
			}
		})
	}

	for _, live := range []struct {
		env, resource, arg, vid, file string
		want                          map[string]any
	}{
		{"WEB_RELEASE_DRUPAL", "/user/login", "drupal_path", drupalVID, "drupal.json", drupal9Fields},
		{"WEB_RELEASE_ZABBIX", "/api_jsonrpc.php", "zabbix_api_path", zabbixVID, "zabbix.json", zabbix72Fields},
		{"WEB_RELEASE_ZABBIX_SUPPORTED", "/api_jsonrpc.php", "zabbix_api_path", "", "", nil},
	} {
		if addr := os.Getenv(live.env); addr != "" {
			t.Run(live.env, func(t *testing.T) {
				if live.vid == "" && time.Now().UTC().Format(time.DateOnly) >= "2027-02-28" {
					t.Skip("pinned supported live fixture reached its calendar window")
				}
				ip, _, err := net.SplitHostPort(addr)
				if err != nil || !net.ParseIP(ip).IsLoopback() {
					t.Fatalf("%s must point at a controlled loopback endpoint", live.env)
				}
				file := live.file
				if os.Getenv("WEB_RELEASE_REPORT_DIR") == "" {
					file = ""
				}
				assertReport(t, addr, live.resource, live.arg, live.vid, live.want, file)
			})
		}
	}
}

func assertReleaseFields(t *testing.T, meta map[string]any, want map[string]any) {
	t.Helper()
	if meta["credentialless"] != true || meta["response_status"] != float64(200) {
		t.Fatalf("unexpected typed evidence: %#v", meta)
	}
	for key, value := range want {
		if meta[key] != value {
			t.Errorf("%s=%#v want %#v", key, meta[key], value)
		}
	}
	if meta["component"] == "web_frontend_api" && meta["server_daemon_release"] != nil {
		t.Errorf("finding inferred a daemon release: %#v", meta)
	}
	if meta["product"] == "Drupal" && meta["release"] != nil {
		t.Errorf("finding inferred a Drupal patch version: %#v", meta)
	}
}
