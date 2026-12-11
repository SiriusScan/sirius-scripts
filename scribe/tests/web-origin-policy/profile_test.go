// Run through verify.py in app-scanner's internal/scan package.
package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func webOriginCatalog(t *testing.T) (*scribe.Catalog, scribe.Module) {
	t.Helper()
	catalog := scribe.NewCatalog(os.Getenv("WEB_ORIGIN_REPO"), nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("web-origin-policy")
	if !ok || len(module.PolicyArgs) != 7 || module.EnabledByDefault {
		t.Fatalf("wrong manifest entry for web-origin-policy: %+v", module.ManifestEntry)
	}
	return catalog, module
}

func webOriginEndpoint(t *testing.T, server *httptest.Server) (string, int) {
	t.Helper()
	ip, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return ip, port
}

func webOriginPolicy(host string, port int, scheme string) map[string]any {
	return map[string]any{
		"policy_id": "private-dashboard-v1", "vantage_class": "internal",
		"resource_class": "private", "resource_host": host,
		"resource_port": int64(port), "resource_scheme": scheme, "resource_path": "/dashboard",
	}
}

func assertOrdinaryWebOriginRequest(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Method != http.MethodGet || r.RequestURI != "/dashboard" {
		t.Errorf("unexpected request: %s %s", r.Method, r.RequestURI)
	}
	for _, key := range []string{"Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers", "Authorization", "Proxy-Authorization", "Cookie"} {
		if len(r.Header.Values(key)) > 0 {
			t.Errorf("unexpected %s header", key)
		}
	}
}

func TestWebOriginPolicyLiveDeclarations(t *testing.T) {
	_, module := webOriginCatalog(t)
	client, err := scribe.NewHTTPClient(scribe.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var calls atomic.Int64
	runtime, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{
		"http.get": func(ctx context.Context, target sdk.Target, args []any) (any, error) {
			calls.Add(1)
			if len(args) != 2 || args[0] != "/dashboard" || args[1] != "selected-origin" {
				t.Errorf("unexpected host arguments %#v", args)
			}
			return client.Get(ctx, target, args)
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sdk.New(sdk.Options{}, runtime)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name               string
		origin, credential []string
		status             int
		args               func(map[string]any) map[string]any
		calls              int64
		null, wildcard     string
	}{
		{name: "null with credentials", origin: []string{"null"}, credential: []string{"true"}, calls: 1, null: "matched", wildcard: "not_matched"},
		{name: "wildcard", origin: []string{"*"}, calls: 1, null: "not_matched", wildcard: "matched"},
		{name: "wildcard with credentials", origin: []string{"*"}, credential: []string{"true"}, calls: 1, null: "not_matched", wildcard: "matched"},
		{name: "null without credentials", origin: []string{"null"}, calls: 1, null: "not_matched", wildcard: "not_matched"},
		{name: "specific origin", origin: []string{"https://specific.example.test"}, calls: 1, null: "not_matched", wildcard: "not_matched"},
		{name: "absent declaration", calls: 1, null: "not_matched", wildcard: "not_matched"},
		{name: "duplicate origin lines", origin: []string{"*", "*"}, calls: 1, null: "unknown", wildcard: "unknown"},
		{name: "folded conflicting origins", origin: []string{"null, *"}, credential: []string{"true"}, calls: 1, null: "unknown", wildcard: "unknown"},
		{name: "duplicate credentials", origin: []string{"null"}, credential: []string{"true", "true"}, calls: 1, null: "unknown", wildcard: "unknown"},
		{name: "malformed credential value", origin: []string{"null"}, credential: []string{"True"}, calls: 1, null: "unknown", wildcard: "unknown"},
		{name: "oversized header", origin: []string{strings.Repeat("a", 513)}, calls: 1, null: "unknown", wildcard: "unknown"},
		{name: "redirect", origin: []string{"*"}, status: 302, calls: 1, null: "unknown", wildcard: "unknown"},
		{name: "authentication challenge", origin: []string{"null"}, credential: []string{"true"}, status: 401, calls: 1, null: "unknown", wildcard: "unknown"},
		{name: "incomplete response", origin: []string{"*"}, status: -1, calls: 1, null: "unknown", wildcard: "unknown"},
		{name: "missing policy", origin: []string{"*"}, args: func(map[string]any) map[string]any { return nil }, null: "unknown", wildcard: "unknown"},
		{name: "public resource", origin: []string{"*"}, args: webOriginSetArg("resource_class", "public"), null: "unknown", wildcard: "unknown"},
		{name: "different port", origin: []string{"*"}, args: webOriginSetArg("resource_port", int64(0)), null: "unknown", wildcard: "unknown"},
		{name: "path with query", origin: []string{"*"}, args: webOriginSetArg("resource_path", "/dashboard?user=fixture"), null: "unknown", wildcard: "unknown"},
		{name: "path exceeds evidence bound", origin: []string{"*"}, args: webOriginSetArg("resource_path", "/"+strings.Repeat("a", 256)), null: "unknown", wildcard: "unknown"},
		{name: "different scheme", origin: []string{"*"}, args: webOriginSetArg("resource_scheme", "https"), null: "unknown", wildcard: "unknown"},
		{name: "different host", origin: []string{"*"}, args: webOriginSetArg("resource_host", "different.example.test"), null: "unknown", wildcard: "unknown"},
		{name: "supplied observation", origin: []string{"*"}, args: webOriginSetArg("response", map[string]any{"origin": "null"}), null: "unknown", wildcard: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				wire.Add(1)
				assertOrdinaryWebOriginRequest(t, req)
				if tc.status == -1 {
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n")
					rw.Flush()
					return
				}
				for _, value := range tc.origin {
					w.Header().Add("Access-Control-Allow-Origin", value)
				}
				for _, value := range tc.credential {
					w.Header().Add("Access-Control-Allow-Credentials", value)
				}
				if tc.status > 0 {
					w.Header().Set("Location", "/should-not-be-read")
					w.WriteHeader(tc.status)
				}
				fmt.Fprint(w, "private-synthetic-body")
			}))
			defer server.Close()
			ip, port := webOriginEndpoint(t, server)
			args := webOriginPolicy(ip, port, "http")
			if tc.args != nil {
				args = tc.args(args)
			}
			task := sdk.Task{
				Script:       sdk.Script{ID: module.ID, Source: module.Source, Dialect: sdk.Sirius, Args: args},
				Target:       sdk.Target{Host: ip, IP: ip, Port: uint16(port), Protocol: "tcp", Service: "ssh", Product: "forged", Version: "null"},
				Capabilities: []string{"http.get"},
			}
			calls.Store(0)
			var result sdk.Result
			err := engine.Run(context.Background(), []sdk.Task{task}, func(got sdk.Result) error {
				result = got
				return nil
			})
			if err != nil || result.Status != sdk.Completed || wire.Load() != tc.calls || calls.Load() != tc.calls {
				t.Fatalf("status=%s calls=%d wire=%d result=%+v err=%v", result.Status, calls.Load(), wire.Load(), result, err)
			}
			data := result.Output.Data.(map[string]any)
			assessment := data["assessment"].(map[string]any)
			observations := assessment["observations"].(map[string]any)
			if observations["cors_null"] != tc.null || observations["cors_wildcard"] != tc.wildcard {
				t.Fatalf("condition states: %+v", observations)
			}
			findings := result.Output.Findings
			switch {
			case tc.null == "matched":
				if len(findings) != 1 || findings[0].ID != "cors-null" || findings[0].Metadata["credential_support"] != true ||
					findings[0].Metadata["prerequisite_met"] != true || findings[0].Metadata["impact_demonstrated"] != false || result.Verdict != sdk.Unknown {
					t.Fatalf("prerequisite findings: %+v", findings)
				}
			case tc.wildcard == "matched":
				if len(findings) != 1 || findings[0].ID != "cors-wildcard" || findings[0].Metadata["credential_support"] != (len(tc.credential) > 0) ||
					findings[0].Metadata["credentialless"] != true || findings[0].Metadata["policy_match"] != true || findings[0].Metadata["impact_demonstrated"] != false {
					t.Fatalf("policy findings: %+v", findings)
				}
			default:
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %+v", findings)
				}
			}
			raw, err := json.Marshal(result)
			if err != nil || strings.Contains(string(raw), "private-synthetic-body") || strings.Contains(string(raw), "specific.example.test") {
				t.Fatalf("unexpected retained response data: %v", err)
			}
			stats := data["io"].(map[string]any)
			t.Logf("host calls=%d wire requests=%d body bytes=%v elapsed_ms=%d", calls.Load(), wire.Load(), stats["bytes_received"], result.ElapsedMS)
		})
	}
}

func webOriginSetArg(key string, value any) func(map[string]any) map[string]any {
	return func(args map[string]any) map[string]any {
		args[key] = value
		return args
	}
}

func TestWebOriginPolicyAdmittedProfile(t *testing.T) {
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-key")
	catalog, _ := webOriginCatalog(t)
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		header, id string
	}{
		{"null", "SCRIBE-WEB-ORIGIN-POLICY-CORS-NULL"},
		{"*", "SCRIBE-WEB-ORIGIN-POLICY-CORS-WILDCARD"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			var requests atomic.Int64
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				assertOrdinaryWebOriginRequest(t, r)
				if !strings.HasPrefix(r.Host, "protected.example.test:") {
					t.Errorf("unexpected virtual host %q", r.Host)
				}
				w.Header().Set("Access-Control-Allow-Origin", tc.header)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}))
			defer target.Close()
			ip, port := webOriginEndpoint(t, target)
			settings, err := json.Marshal(webOriginPolicy("protected.example.test", port, "https"))
			if err != nil {
				t.Fatal(err)
			}
			var profile Template
			body := `{"enabled_scripts":["scribe:web-origin-policy"],"scribe_policy_args":{"web-origin-policy":` + string(settings) + "}}"
			if err := json.Unmarshal([]byte(body), &profile); err != nil {
				t.Fatal(err)
			}

			var mu sync.Mutex
			var submitted []SourcedHostRequest
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/host/with-source" {
					t.Errorf("unexpected submission %s %s", r.Method, r.URL.Path)
				}
				var report SourcedHostRequest
				if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				submitted = append(submitted, report)
			}))
			defer api.Close()

			kv := &fakeKVStore{data: map[string]string{"scan:a": encodeTestScan(t, activeTestScan("a", 1))}}
			manager := &ScanManager{
				ctx: context.Background(), currentScanID: "a", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe:          &scribeRuntime{catalog: catalog, runner: runner},
				targetHostnames: map[string]string{ip: "protected.example.test"},
			}
			manager.admittedScanPlan = admit(t, profile, manager.scribeResolver())
			if len(manager.scriptSelection) != 0 || len(manager.scribeSelection) != 1 {
				t.Fatalf("unexpected selection: %+v", manager.admittedScanPlan)
			}
			host := sirius.Host{IP: ip, Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "https"}}}
			manager.runScribePhase(context.Background(), ip, host, nil, nil, &inventoryReportTally{})
			mu.Lock()
			defer mu.Unlock()
			if len(submitted) != 1 || len(submitted[0].Host.Vulnerabilities) != 1 || requests.Load() != 1 {
				t.Fatalf("wire requests=%d submissions=%+v", requests.Load(), submitted)
			}
			record := submitted[0].Host.Vulnerabilities[0]
			meta, ok := record.Metadata["finding_metadata"].(map[string]any)
			if submitted[0].Source.Name != "scribe" || record.VID != tc.id || record.CVEID != "" || !ok ||
				meta["resource_class"] != "private" || meta["policy_id"] != "private-dashboard-v1" || meta["vantage_class"] != "internal" ||
				meta["credential_support"] != true || meta["credentialless"] != true || meta["impact_demonstrated"] != false ||
				meta["response_status"] != float64(200) || meta["response_scheme"] != "https" {
				t.Fatalf("unexpected typed record: %+v", record)
			}
			if path := os.Getenv("WEB_ORIGIN_REPORT_DIR"); path != "" {
				payload, err := json.Marshal(submitted[0])
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path+"/"+tc.id+".json", payload, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
