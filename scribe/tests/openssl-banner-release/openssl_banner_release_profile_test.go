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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type opensslFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *opensslFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *opensslFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func newOpenSSLDirectEngine(t *testing.T) (*sdk.Engine, func()) {
	t.Helper()
	httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := lua54.NewNative(lua54.Options{
		Limits:    lua54.Limits{CPU: 10_000_000, Memory: 32 << 20, Timeout: 10 * time.Second},
		Functions: scribe.Functions(httpClient),
	})
	if err != nil {
		httpClient.Close()
		t.Fatal(err)
	}
	eng, err := sdk.New(sdk.Options{Concurrency: 2, HostConcurrency: 2, ScriptTimeout: 10 * time.Second}, rt)
	if err != nil {
		httpClient.Close()
		t.Fatal(err)
	}
	return eng, httpClient.Close
}

func TestOpenSSLBannerReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("OPENSSL_BANNER_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	module, ok := catalog.Lookup("openssl-banner-release")
	if !ok {
		t.Fatal("openssl-banner-release module not found in catalog")
	}

	eng, closeEng := newOpenSSLDirectEngine(t)
	defer closeEng()

	for _, tc := range []struct {
		name             string
		pathArg          string
		wantURI          string
		status           int
		headers          map[string]string
		multiServer      []string
		body             string
		tlsServer        bool
		wrongPort        bool
		forged           bool
		invalidPath      bool
		wantReview       bool
		wantVerdict      sdk.Verdict
		wantObserved     string
		wantMapped       string
		wantBackportRisk bool
		wantReason       string
	}{
		{
			name:         "vulnerable OpenSSL 1.0.1 lower bound",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1"},
			wantReview:   true,
			wantVerdict:  sdk.Unknown,
			wantObserved: "1.0.1",
			wantMapped:   "1.0.1.0",
		},
		{
			name:         "vulnerable OpenSSL 1.0.1a",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1a"},
			wantReview:   true,
			wantVerdict:  sdk.Unknown,
			wantObserved: "1.0.1a",
			wantMapped:   "1.0.1.1",
		},
		{
			name:         "vulnerable OpenSSL 1.0.1c with Win64 and PHP token",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.7 (Win64) OpenSSL/1.0.1c PHP/5.5.10"},
			wantReview:   true,
			wantVerdict:  sdk.Unknown,
			wantObserved: "1.0.1c",
			wantMapped:   "1.0.1.3",
		},
		{
			name:         "vulnerable OpenSSL 1.0.1e",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1e mod_ssl/2.4.7"},
			wantReview:   true,
			wantVerdict:  sdk.Unknown,
			wantObserved: "1.0.1e",
			wantMapped:   "1.0.1.5",
		},
		{
			name:         "vulnerable OpenSSL 1.0.1f upper bound",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1f"},
			wantReview:   true,
			wantVerdict:  sdk.Unknown,
			wantObserved: "1.0.1f",
			wantMapped:   "1.0.1.6",
		},
		{
			name:         "vulnerable bare OpenSSL/1.0.1f on custom path with HTTP 403",
			pathArg:      "/status",
			wantURI:      "/status",
			status:       http.StatusForbidden,
			headers:      map[string]string{"Server": "OpenSSL/1.0.1f"},
			wantReview:   true,
			wantVerdict:  sdk.Unknown,
			wantObserved: "1.0.1f",
			wantMapped:   "1.0.1.6",
		},
		{
			name:         "patched OpenSSL 1.0.1g is not_vulnerable",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1g"},
			wantVerdict:  sdk.NotVulnerable,
			wantObserved: "1.0.1g",
			wantMapped:   "1.0.1.7",
		},
		{
			name:         "patched OpenSSL 1.1.1k is not_vulnerable",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.46 (Unix) OpenSSL/1.1.1k"},
			wantVerdict:  sdk.NotVulnerable,
			wantObserved: "1.1.1k",
			wantMapped:   "1.1.1.11",
		},
		{
			name:         "patched OpenSSL 3.0.13 is not_vulnerable",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.58 (Unix) OpenSSL/3.0.13"},
			wantVerdict:  sdk.NotVulnerable,
			wantObserved: "3.0.13",
			wantMapped:   "3.0.13.0",
		},
		{
			name:         "unaffected OpenSSL 1.0.0l is not_vulnerable",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.2.27 (Unix) OpenSSL/1.0.0l"},
			wantVerdict:  sdk.NotVulnerable,
			wantObserved: "1.0.0l",
			wantMapped:   "1.0.0.12",
		},
		{
			name:         "unaffected OpenSSL 1.0.2 GA is not_vulnerable",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.4.12 (Unix) OpenSSL/1.0.2"},
			wantVerdict:  sdk.NotVulnerable,
			wantObserved: "1.0.2",
			wantMapped:   "1.0.2.0",
		},
		{
			name:         "unaffected OpenSSL 0.9.8za double-letter suffix is not_vulnerable",
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string]string{"Server": "Apache/2.2.27 (Unix) OpenSSL/0.9.8za"},
			wantVerdict:  sdk.NotVulnerable,
			wantObserved: "0.9.8za",
			wantMapped:   "0.9.8.27",
		},
		{
			name:             "distro Ubuntu rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (Ubuntu) OpenSSL/1.0.1f"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro Debian rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (Debian) OpenSSL/1.0.1f"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro +deb suffix rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1f+deb7u6"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro ~deb suffix rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1f~deb7u1"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro CentOS rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.6 (CentOS) OpenSSL/1.0.1e"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro Red Hat rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.6 (Red Hat Enterprise Linux) OpenSSL/1.0.1e"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro RHEL rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.6 (RHEL) OpenSSL/1.0.1e"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro el6 rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.2.15 (Unix) OpenSSL/1.0.1e-el6"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro el7 rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.6 (Unix) OpenSSL/1.0.1e.el7"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro Fedora rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (Fedora) OpenSSL/1.0.1f"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro Alpine rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (Alpine) OpenSSL/1.0.1f"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro FreeBSD rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (FreeBSD) OpenSSL/1.0.1f"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro amzn rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1f-amzn"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "distro SUSE rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.7 (SUSE) OpenSSL/1.0.1f"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:             "FIPS build rejected with backport_risk",
			wantURI:          "/",
			status:           http.StatusOK,
			headers:          map[string]string{"Server": "Apache/2.4.6 (Unix) OpenSSL/1.0.1e-fips"},
			wantVerdict:      sdk.Unknown,
			wantBackportRisk: true,
			wantReason:       "backport_risk",
		},
		{
			name:        "prerelease 1.0.2-beta1 rejected as unknown",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.2-beta1"},
			wantVerdict: sdk.Unknown,
			wantReason:  "prerelease_version",
		},
		{
			name:        "prerelease 1.0.1f-dev rejected as unknown",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1f-dev"},
			wantVerdict: sdk.Unknown,
			wantReason:  "prerelease_version",
		},
		{
			name:        "missing Server header rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			wantVerdict: sdk.Unknown,
			wantReason:  "missing_server_header",
		},
		{
			name:        "Server header without OpenSSL token rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache/2.4.7 (Unix)"},
			wantVerdict: sdk.Unknown,
			wantReason:  "missing_openssl_server_token",
		},
		{
			name:        "TLS endpoint without OpenSSL banner never fingerprints handshake alone",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "nginx/1.24.0"},
			tlsServer:   true,
			wantVerdict: sdk.Unknown,
			wantReason:  "missing_openssl_server_token",
		},
		{
			name:        "FakeOpenSSL token boundary rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache/2.4.7 (Unix) FakeOpenSSL/1.0.1f"},
			wantVerdict: sdk.Unknown,
			wantReason:  "missing_openssl_server_token",
		},
		{
			name:        "LibreSSL token rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache/2.4.7 (Unix) LibreSSL/2.0.0"},
			wantVerdict: sdk.Unknown,
			wantReason:  "missing_openssl_server_token",
		},
		{
			name:        "conflicting OpenSSL tokens rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			multiServer: []string{"Apache/2.4.7 (Unix) OpenSSL/1.0.1f", "Apache/2.4.7 (Unix) OpenSSL/1.0.1g"},
			wantVerdict: sdk.Unknown,
			wantReason:  "conflicting_openssl_tokens",
		},
		{
			name:        "incomplete OpenSSL/1.0 rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0"},
			wantVerdict: sdk.Unknown,
			wantReason:  "non_upstream_or_malformed_version",
		},
		{
			name:        "invalid OpenSSL 3.x letter suffix rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache/2.4.58 (Unix) OpenSSL/3.0.13a"},
			wantVerdict: sdk.Unknown,
			wantReason:  "non_upstream_or_malformed_version",
		},
		{
			name:        "unexpected HTTP 404 status rejected",
			wantURI:     "/",
			status:      http.StatusNotFound,
			headers:     map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1f"},
			wantVerdict: sdk.Unknown,
			wantReason:  "unexpected_http_status",
		},
		{
			name:        "truncated oversized body rejected",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string]string{"Server": "Apache/2.4.7 (Unix) OpenSSL/1.0.1f"},
			body:        strings.Repeat("<!-- pad -->\n", 90000),
			wantVerdict: sdk.Unknown,
		},
		{
			name:      "wrong endpoint port skipped before dial",
			wrongPort: true,
		},
		{
			name:        "invalid path rejected before dial",
			pathArg:     "//evil.example/status?x=1",
			invalidPath: true,
		},
		{
			name:   "forged profile args rejected before dial",
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var badURI atomic.Value
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tc.wantURI != "" && r.URL.RequestURI() != tc.wantURI {
					badURI.Store(fmt.Sprintf("got URI %q, want %q", r.URL.RequestURI(), tc.wantURI))
				}
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				for _, sv := range tc.multiServer {
					w.Header().Add("Server", sv)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			var srv *httptest.Server
			if tc.tlsServer {
				srv = httptest.NewTLSServer(handler)
			} else {
				srv = httptest.NewServer(handler)
			}
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			var decoyHits atomic.Int32
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.Header().Set("Server", "Apache/2.4.7 (Unix) OpenSSL/1.0.1f")
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:openssl-rel": encodeTestScan(t, activeTestScan("openssl-rel", 1))}}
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

			logger := &opensslFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "openssl-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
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
			if tc.forged {
				extra += `,"version":"1.0.1f","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"openssl-rel","name":"OpenSSL banner release review","type":"custom",
				"enabled_scripts":["scribe:openssl-banner-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"openssl-banner-release":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d%s}}
			}`, selectedPort, extra)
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
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on forged profile")
				}
				return
			}
			if tc.invalidPath {
				if err == nil {
					t.Fatalf("expected invalid path to be rejected at admission")
				}
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on invalid path")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			serviceName := "http"
			if tc.tlsServer {
				serviceName = "https"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badURI.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if tc.wrongPort {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits on wrongPort, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected exactly 1 HTTP GET, got %d", hits.Load())
			}

			if summary := logger.lastScribeResult(); summary != nil {
				if summary["failed"] != 0 || summary["cancelled"] != 0 {
					t.Fatalf("unexpected scribe errors/cancellations: %+v", summary)
				}
			}

			if !tc.wrongPort && tc.wantVerdict != "" {
				directArgs := map[string]any{
					"endpoint_ip":   "127.0.0.1",
					"endpoint_port": int64(port),
				}
				if tc.pathArg != "" {
					directArgs["path"] = tc.pathArg
				}
				var directResults []sdk.Result
				task := sdk.Task{
					Script: sdk.Script{
						ID:      module.ID,
						Dialect: sdk.Sirius,
						Source:  module.Source,
						Args:    directArgs,
					},
					Target: sdk.Target{
						Host:     "127.0.0.1",
						IP:       "127.0.0.1",
						Port:     uint16(port),
						Protocol: "tcp",
						State:    "open",
						Service:  serviceName,
						TLS:      tc.tlsServer,
					},
					Capabilities: []string{"http.get"},
				}
				if err := eng.Run(ctx, []sdk.Task{task}, func(r sdk.Result) error {
					directResults = append(directResults, r)
					return nil
				}); err != nil {
					t.Fatalf("direct engine error: %v", err)
				}
				if len(directResults) != 1 || directResults[0].Status != sdk.Completed {
					t.Fatalf("direct results = %+v", directResults)
				}
				dr := directResults[0]
				if dr.Verdict != tc.wantVerdict {
					t.Fatalf("verdict = %q, want %q (data=%+v)", dr.Verdict, tc.wantVerdict, dr.Output.Data)
				}
				dataBytes, err := json.Marshal(dr.Output.Data)
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Fatalf("output data exceeded 4 KiB bound: %d bytes", len(dataBytes))
				}
				dataMap, _ := dr.Output.Data.(map[string]any)
				if tc.wantBackportRisk && dataMap["backport_risk"] != true {
					t.Fatalf("expected data.backport_risk=true, got %+v", dataMap)
				}
				if tc.wantReason != "" && dataMap["reason"] != tc.wantReason {
					t.Fatalf("data.reason = %v, want %q (data=%+v)", dataMap["reason"], tc.wantReason, dataMap)
				}
				if tc.wantMapped != "" && dataMap["mapped_release"] != tc.wantMapped {
					t.Fatalf("data.mapped_release = %v, want %q", dataMap["mapped_release"], tc.wantMapped)
				}
				if tc.wantReview {
					if len(dr.Output.Findings) != 1 || dr.Output.Findings[0].Severity != "info" {
						t.Fatalf("expected 1 info finding, got %+v", dr.Output.Findings)
					}
				} else if len(dr.Output.Findings) != 0 {
					t.Fatalf("expected 0 findings, got %+v", dr.Output.Findings)
				}
			}

			if !tc.wantReview {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}

			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission header: %+v", req)
			}
			if len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("got %d vulnerabilities, want 1", len(req.Host.Vulnerabilities))
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != "SIRIUS-REVIEW-CVE-2014-0160" {
				t.Fatalf("VID = %q, want SIRIUS-REVIEW-CVE-2014-0160", v.VID)
			}
			if v.CVEID != "" || v.RiskScore != 0 || v.CVSSScore != 0 ||
				v.Severity != "informational" || v.Confidence != 0.3 ||
				!slices.Equal(v.Tags, []string{"scribe", "patch-review"}) {
				t.Fatalf("SIRIUS-REVIEW fields mismatch: CVEID=%q RiskScore=%v CVSSScore=%v Severity=%q Confidence=%v Tags=%v",
					v.CVEID, v.RiskScore, v.CVSSScore, v.Severity, v.Confidence, v.Tags)
			}
			if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" ||
				v.Metadata["module_id"] != "openssl-banner-release" || v.Metadata["verdict"] != "unknown" ||
				v.Metadata["review"] != true || v.Metadata["evidence_class"] != "affected_release" ||
				v.Metadata["related_cve"] != "CVE-2014-0160" {
				t.Fatalf("unexpected top-level metadata: %#v", v.Metadata)
			}
			dataBytes, err := json.Marshal(v.Metadata["data"])
			if err != nil {
				t.Fatal(err)
			}
			if len(dataBytes) >= 4096 {
				t.Fatalf("data exceeded 4 KiB bound: %d bytes", len(dataBytes))
			}

			wantFM := map[string]any{
				"evidence_class":         "affected_release",
				"review":                 true,
				"related_cve":            "CVE-2014-0160",
				"advisory_id":            "CVE-2014-0160",
				"product":                "OpenSSL",
				"observed_release":       tc.wantObserved,
				"mapped_release":         tc.wantMapped,
				"source_kind":            "http_server_header",
				"match_outcome":          "unknown",
				"match_reason":           "prerequisites_unverified",
				"prerequisites_verified": false,
				"exploitation_verified":  false,
				"backport_risk":          false,
			}
			if !reflect.DeepEqual(v.Metadata["finding_metadata"], wantFM) {
				t.Fatalf("finding_metadata = %#v, want %#v", v.Metadata["finding_metadata"], wantFM)
			}
		})
	}

	t.Run("forged target product version service and cpe cannot manufacture positive", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Server", "Apache/2.4.7 (Unix)")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{{
					Port:     port,
					Protocol: "tcp",
					State:    "open",
					Service:  "https",
					Product:  "OpenSSL",
					Version:  "1.0.1f",
					CPE:      []string{"cpe:/a:openssl:openssl:1.0.1f"},
				}},
			},
			scribe.Selection{
				IDs: []string{"openssl-banner-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"openssl-banner-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on forged target facts: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP GET, got %d", hits.Load())
		}
	})

	t.Run("direct engine rule rejects non-integer port undeclared arg and invalid path pre-dial", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Server", "Apache/2.4.7 (Unix) OpenSSL/1.0.1f")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		badArgCases := []struct {
			name string
			args map[string]any
		}{
			{
				name: "float port",
				args: map[string]any{"endpoint_ip": "127.0.0.1", "endpoint_port": float64(port) + 0.5},
			},
			{
				name: "undeclared arg",
				args: map[string]any{"endpoint_ip": "127.0.0.1", "endpoint_port": int64(port), "extra": true},
			},
			{
				name: "invalid path",
				args: map[string]any{"endpoint_ip": "127.0.0.1", "endpoint_port": int64(port), "path": "//evil.example/x"},
			},
		}

		for _, bc := range badArgCases {
			var res []sdk.Result
			task := sdk.Task{
				Script: sdk.Script{
					ID:      module.ID,
					Dialect: sdk.Sirius,
					Source:  module.Source,
					Args:    bc.args,
				},
				Target: sdk.Target{
					Host:     "127.0.0.1",
					IP:       "127.0.0.1",
					Port:     uint16(port),
					Protocol: "tcp",
					State:    "open",
					Service:  "http",
				},
				Capabilities: []string{"http.get"},
			}
			if err := eng.Run(ctx, []sdk.Task{task}, func(r sdk.Result) error {
				res = append(res, r)
				return nil
			}); err != nil {
				t.Fatalf("%s: unexpected engine error: %v", bc.name, err)
			}
			if len(res) != 1 || res[0].Status != sdk.Skipped {
				t.Fatalf("%s: expected Skipped from rule, got %+v", bc.name, res)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 HTTP dials across invalid rule invocations, got %d", hits.Load())
		}
	})
}

func TestOpenSSLBannerReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("OPENSSL_BANNER_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Server", "Apache/2.4.7 (Unix) OpenSSL/1.0.1f")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	records, summary, err := runner.RunForHost(
		ctx,
		scribe.HostFacts{
			IP:    "127.0.0.1",
			Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}},
		},
		scribe.Selection{
			IDs: []string{"openssl-banner-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"openssl-banner-release": {
					"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
					"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
				},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("expected fail-closed RunForHost with 0 errors and 0 records, got summary=%+v records=%+v", summary, records)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 dials when release stdlib is absent, got %d", hits.Load())
	}

	kv := &fakeKVStore{data: map[string]string{"scan:openssl-fc": encodeTestScan(t, activeTestScan("openssl-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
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

	logger := &opensslFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "openssl-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"openssl-fc","name":"OpenSSL fail-closed","type":"custom",
		"enabled_scripts":["scribe:openssl-banner-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"openssl-banner-release":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
	}`, port)
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	templates := NewTemplateManager(kv)
	if err := templates.CreateTemplate(ctx, &profile); err != nil {
		t.Fatal(err)
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, sm.scribeResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sm.scribeSelection = plan.scribeSelection
	sm.scribePolicyArgs = plan.scribePolicyArgs

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
	}}
	reports := inventoryReportTally{}
	sm.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	if len(submitted) != 0 {
		t.Fatalf("expected 0 submissions in fail-closed mode, got %d", len(submitted))
	}
	if reports != (inventoryReportTally{}) {
		t.Fatalf("expected empty inventoryReportTally, got %+v", reports)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP dials in fail-closed phase, got %d", hits.Load())
	}
	if s := logger.lastScribeResult(); s != nil {
		if s["failed"] != 0 || s["cancelled"] != 0 || s["records"] != 0 {
			t.Fatalf("unexpected scribe phase summary in fail-closed mode: %+v", s)
		}
	}
}
