package scan

import (
	"context"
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
