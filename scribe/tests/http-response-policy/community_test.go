package scribe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestPublishedHTTPResponsePolicy(t *testing.T) {
	root := os.Getenv("RESPONSE_POLICY_REPO")
	if root == "" {
		t.Fatal("set RESPONSE_POLICY_REPO to the scripts checkout")
	}
	const id = "http-response-policy"
	const prefix = "SCRIBE-HTTP-RESPONSE-POLICY-"
	const sentinel = "PRIVATE-FIXTURE-SENTINEL"

	ctx := t.Context()
	catalog := NewCatalog(root, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup(id)
	manifest, err := os.ReadFile(filepath.Join(root, "scribe", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifestEntries struct {
		Modules map[string]struct {
			Path string `json:"path"`
			Hash string `json:"sha256"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(manifest, &manifestEntries); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(module.Source)
	entry := manifestEntries.Modules[id]
	if !ok || entry.Path != "scribe/http-response-policy.lua" || entry.Hash != hex.EncodeToString(digest[:]) {
		t.Fatalf("registration path or hash does not match admitted module: %+v", entry)
	}

	runner, err := NewRunner(catalog, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	policy := map[string]any{
		"policy_id": "browser-root", "vantage_class": "loopback",
		"require_hsts": true, "require_nosniff": true,
		"require_frame_restriction": true, "require_script_enforcement": true,
	}
	type finding struct {
		id, state, directive string
	}
	tests := []struct {
		name     string
		secure   bool
		ipOrigin bool
		set      bool
		status   int
		headers  http.Header
		body     string
		want     []finding
	}{
		{name: "TLS DNS absent", secure: true,
			want: []finding{{"HSTS-ABSENT", "absent", "strict-transport-security"}}},
		{name: "TLS DNS absent on one redirect", secure: true, status: 302,
			headers: http.Header{"Location": {"https://other.invalid/"}, "Allow": {"GET, TRACE"}},
			want:    []finding{{"HSTS-ABSENT", "absent", "strict-transport-security"}}},
		{name: "zero without a policy", secure: true,
			headers: http.Header{"Strict-Transport-Security": {"max-age=0"}}},
		{name: "zero and browser policy findings", secure: true, set: true,
			headers: http.Header{"Strict-Transport-Security": {`extension="a;b"; MaX-AgE="000"; includeSubDomains`},
				"Content-Type": {"text/html; charset=utf-8"}, "Content-Security-Policy-Report-Only": {"script-src 'self'"}},
			body: "<html><p>" + sentinel + "</p></html>",
			want: []finding{{"HSTS-ZERO", "zero", "max-age"}, {"NOSNIFF", "absent", "x-content-type-options"},
				{"FRAME", "absent", "frame-ancestors"}, {"CSP-REPORT-ONLY", "report-only", "content-security-policy-report-only"}}},
		{name: "invalid duplicate HSTS directive", secure: true, set: true, status: 302,
			headers: http.Header{"Strict-Transport-Security": {"max-age=12; max-age=0"}},
			want:    []finding{{"HSTS-INVALID", "invalid", "strict-transport-security"}}},
		{name: "ambiguous repeated HSTS fields", secure: true, set: true, status: 302,
			headers: http.Header{"Strict-Transport-Security": {"max-age=0", "max-age=1200"}}},
		{name: "overlong HSTS field", secure: true, set: true, status: 302,
			headers: http.Header{"Strict-Transport-Security": {"max-age=0;" + strings.Repeat(" ", 550) + "x"}}},
		{name: "secure IP literal", secure: true, ipOrigin: true, status: 302, set: true,
			headers: http.Header{"Strict-Transport-Security": {"max-age=0"}}},
		{name: "plaintext origin cannot supply HSTS evidence", set: true, status: 302,
			headers: http.Header{"Strict-Transport-Security": {"max-age=0"}, "X-Forwarded-Proto": {"https"}}},
		{name: "plaintext document policy", set: true,
			headers: http.Header{"Content-Type": {"text/html"}, "X-Content-Type-Options": {"invalid"}},
			want:    []finding{{"NOSNIFF", "invalid", "x-content-type-options"}, {"FRAME", "absent", "frame-ancestors"}}},
		{name: "enforcing CSP and valid sniff protection", secure: true, set: true,
			headers: http.Header{"Strict-Transport-Security": {"max-age=31536000"},
				"Content-Type": {"text/html"}, "X-Content-Type-Options": {" NoSnIfF "},
				"Content-Security-Policy":             {"default-src 'self'", "frame-ancestors 'none'"},
				"Content-Security-Policy-Report-Only": {"script-src 'none'"}}},
		{name: "CSP meta, valid XFO and ambiguous sniff protection", set: true,
			headers: http.Header{"Content-Type": {"text/html"}, "X-Content-Type-Options": {"INVALID, nosniff"},
				"X-Frame-Options": {"SAMEORIGIN"}, "Content-Security-Policy-Report-Only": {"script-src 'none'"}},
			body: `<MeTa http-equiv="Content-Security-Policy" content="script-src 'none'">`},
		{name: "legacy XFO", set: true,
			headers: http.Header{"Content-Type": {"text/html"}, "X-Content-Type-Options": {"nosniff"},
				"X-Frame-Options": {"ALLOW-FROM https://example.invalid/"}}},
		{name: "truncated document", set: true,
			headers: http.Header{"Content-Type": {"text/html"}, "X-Frame-Options": {"DENY"}, "X-Content-Type-Options": {"nosniff"},
				"Content-Security-Policy-Report-Only": {"script-src 'none'"}},
			body: strings.Repeat("a", 17<<10)},
		{name: "auth challenge is outside document policy", set: true, status: 401, headers: http.Header{"Content-Type": {"text/html"}}},
		{name: "forged evidence on a plaintext origin"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.status
			if status == 0 {
				status = 200
			}
			var requests atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/" || !r.Close ||
					r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" ||
					r.Header.Get("Origin") != "" || r.Header.Get("X-Injected") != "" {
					t.Errorf("unexpected request: %s %s (close=%t)", r.Method, r.URL, r.Close)
				}
				for name, values := range tc.headers {
					for _, value := range values {
						w.Header().Add(name, value)
					}
				}
				w.Header().Set("X-Private-Fixture", sentinel)
				w.Header().Add("Set-Cookie", "session="+sentinel)
				w.WriteHeader(status)
				fmt.Fprint(w, tc.body)
			})
			server := httptest.NewUnstartedServer(handler)
			if tc.secure {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			ip, port := endpoint(t, server)
			host := "fixture.example"
			class := "dns"
			if tc.ipOrigin {
				host, class = ip, "ip"
			}
			facts := HostFacts{IP: ip, Hostname: host, Ports: []PortFact{
				{Port: int(port), Protocol: "tcp", State: "open", TLS: tc.secure,
					Product: "fabricated vendor", Version: "99.0.0"},
			}}
			args := map[string]any{
				"target":    map[string]any{"tls": true, "host": "forged.invalid"},
				"prior":     map[string]any{"status": 200, "scheme": "https"},
				"inventory": map[string]any{"tls": true},
				"response": map[string]any{"status": 200, "tls": true, "origin_class": "dns",
					"headers": map[string]any{"strict-transport-security": []any{"max-age=0"}}},
				"raw_evidence": sentinel,
				"mixed_active": map[string]any{"state": "declared", "counts": map[string]any{"script": 9}},
				"method":       "TRACE", "body": sentinel,
				"headers": map[string]any{"Authorization": sentinel, "X-Injected": sentinel},
			}
			if tc.set {
				for key, value := range policy {
					args[key] = value
				}
			}
			targets := Targets(facts)
			if len(targets) != 1 {
				t.Fatalf("expected one selected endpoint, got %v", targets)
			}
			task := sdk.Task{
				Target:       targets[0],
				Script:       sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: args},
				Capabilities: module.Capabilities,
			}
			var result sdk.Result
			err := runner.engine.Run(ctx, []sdk.Task{task}, func(out sdk.Result) error {
				result = out
				return nil
			})
			if err != nil || result.Status != sdk.Completed || result.Verdict != sdk.Unknown || requests.Load() != 1 {
				t.Fatalf("result=%+v requests=%d err=%v", result, requests.Load(), err)
			}
			records := MapResult(module, result)
			output, err := json.Marshal(result.Output)
			if err != nil || strings.Contains(string(output), sentinel) {
				t.Fatalf("output encoding leaked raw evidence or failed: %s, %v", output, err)
			}
			if tc.name == "TLS DNS absent" {
				phaseRecords, summary, err := runner.RunForHost(ctx, facts, Selection{IDs: []string{id}})
				if err != nil || summary.Completed != 1 || len(phaseRecords) != 1 ||
					phaseRecords[0].VID != prefix+"HSTS-ABSENT" || requests.Load() != 2 {
					t.Fatalf("phase summary=%+v requests=%d records=%v err=%v", summary, requests.Load(), phaseRecords, err)
				}
			}
			if len(records) != len(tc.want) {
				t.Fatalf("wanted %+v, got %+v", tc.want, records)
			}
			for i, want := range tc.want {
				record := records[i]
				if record.VID != prefix+want.id || !slices.Contains(responsePolicyCatalogVIDs, record.VID) {
					t.Fatalf("VID = %s, want %s%s", record.VID, prefix, want.id)
				}
				meta := record.Metadata["finding_metadata"].(map[string]any)
				if meta["response_status"] != int64(status) || meta["observation_complete"] != true ||
					meta["origin_class"] != class || meta["header_state"] != want.state || meta["directive"] != want.directive {
					t.Fatalf("unexpected typed metadata: %#v", meta)
				}
				if want.id == "HSTS-ZERO" && meta["max_age_seconds"] != int64(0) {
					t.Fatalf("expected integer zero: %#v", meta)
				}
				if want.id != "HSTS-ABSENT" && (meta["policy_match"] != true ||
					meta["policy_id"] != "browser-root" || meta["vantage_class"] != "loopback") {
					t.Fatalf("missing typed policy context: %#v", meta)
				}
				encoded, err := json.Marshal(record)
				if err != nil || strings.Contains(string(encoded), sentinel) {
					t.Fatalf("record encoding leaked raw evidence or failed: %s, %v", encoded, err)
				}
			}
		})
	}

	t.Run("wrong selected scheme stays unknown", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("module delivered HTTP to an origin selected as HTTPS")
		}))
		defer server.Close()
		ip, port := endpoint(t, server)
		task := sdk.Task{
			Target: sdk.Target{IP: ip, Host: "fixture.example", Port: port, Protocol: "tcp", TLS: true},
			Script: sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: map[string]any{
				"response": map[string]any{"status": 200, "scheme": "https", "origin_class": "dns"},
			}},
			Capabilities: []string{"http.get"},
		}
		delivered := false
		if err := runner.engine.Run(ctx, []sdk.Task{task}, func(result sdk.Result) error {
			delivered = true
			if result.Status != sdk.Completed || result.Verdict != sdk.Unknown || len(result.Output.Findings) != 0 {
				t.Fatalf("unexpected execution result: %+v", result)
			}
			return nil
		}); err != nil || !delivered {
			t.Fatalf("delivered=%t error=%v", delivered, err)
		}
	})
}

// responsePolicyCatalogVIDs lists every catalog condition this module emits.
var responsePolicyCatalogVIDs = []string{
	"SCRIBE-HTTP-RESPONSE-POLICY-HSTS-ABSENT",
	"SCRIBE-HTTP-RESPONSE-POLICY-HSTS-ZERO",
	"SCRIBE-HTTP-RESPONSE-POLICY-HSTS-INVALID",
	"SCRIBE-HTTP-RESPONSE-POLICY-FRAME",
	"SCRIBE-HTTP-RESPONSE-POLICY-NOSNIFF",
	"SCRIBE-HTTP-RESPONSE-POLICY-CSP-REPORT-ONLY",
	"SCRIBE-HTTP-RESPONSE-POLICY-MIXED-ACTIVE",
	"SCRIBE-HTTP-RESPONSE-POLICY-TRACE",
	"SCRIBE-HTTP-RESPONSE-POLICY-INTERNAL-IP",
}

// TestPublishedHTTPResponsePolicyObservedChecks covers the opt-in TRACE and
// private-address checks folded in from the retired http-response-extras
// module, plus the mixed-active policy condition, through the native engine
// and the Community finding mapper.
func TestPublishedHTTPResponsePolicyObservedChecks(t *testing.T) {
	root := os.Getenv("RESPONSE_POLICY_REPO")
	if root == "" {
		t.Fatal("set RESPONSE_POLICY_REPO to the scripts checkout")
	}
	const id = "http-response-policy"
	const vidTrace = "SCRIBE-HTTP-RESPONSE-POLICY-TRACE"
	const vidInternal = "SCRIBE-HTTP-RESPONSE-POLICY-INTERNAL-IP"
	const vidHSTS = "SCRIBE-HTTP-RESPONSE-POLICY-HSTS-ABSENT"
	const vidMixed = "SCRIBE-HTTP-RESPONSE-POLICY-MIXED-ACTIVE"
	const canary = "CANARY_SECRET_SESSION_TOKEN_98765"

	ctx := t.Context()
	catalog := NewCatalog(root, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup(id)
	if !ok {
		t.Fatal("module missing from catalog")
	}
	if !slices.Contains(module.Capabilities, "tcp.exchange") || !slices.Contains(module.Capabilities, "http.get") {
		t.Fatalf("module capabilities = %v", module.Capabilities)
	}
	if _, retired := catalog.Lookup("http-response-extras"); retired {
		t.Fatal("retired http-response-extras module is still published")
	}
	runner, err := NewRunner(catalog, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	echo := func(version, contentType string, chunked bool) func(string, *http.Request) string {
		return func(line string, r *http.Request) string {
			body := line + "\r\nHost: " + r.Host + "\r\nX-Sirius-Trace-Check: " +
				r.Header.Get("X-Sirius-Trace-Check") + "\r\nConnection: close\r\n\r\n"
			if chunked {
				return fmt.Sprintf("HTTP/%s 200 OK\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n",
					version, contentType, len(body), body)
			}
			return fmt.Sprintf("HTTP/%s 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
				version, contentType, len(body), body)
		}
	}
	reject := func(string, *http.Request) string {
		return "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, TRACE\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	}
	policy := func(extra map[string]any) map[string]any {
		args := map[string]any{"policy_id": "edge", "vantage_class": "loopback"}
		for k, v := range extra {
			args[k] = v
		}
		return args
	}

	type finding struct {
		vid, state, directive string
		status                int
	}
	tests := []struct {
		name        string
		secure      bool
		args        map[string]any
		caps        []string
		status      int
		headers     http.Header
		body        string
		rawGet      string
		trace       func(string, *http.Request) string
		wantPath    string
		wantGets    int32
		wantTraces  int32
		wantTrace   string
		wantIP      string
		wantBudget  int64
		want        []finding
		wantAddress string
		wantDenied  bool
	}{
		{name: "TRACE echo HTTP/1.1", args: map[string]any{"check_trace": true}, trace: echo("1.1", "message/http", false),
			wantGets: 1, wantTraces: 1, wantTrace: "echoed", wantBudget: 2,
			want: []finding{{vidTrace, "echoed", "TRACE", 200}}},
		{name: "TRACE echo HTTP/1.0 on the policy path", args: policy(map[string]any{"path": "/api/health", "check_trace": true}),
			trace: echo("1.0", "message/http; charset=utf-8", false), wantPath: "/api/health",
			wantGets: 1, wantTraces: 1, wantTrace: "echoed", wantBudget: 2,
			want: []finding{{vidTrace, "echoed", "TRACE", 200}}},
		{name: "TRACE chunked echo", args: map[string]any{"check_trace": true}, trace: echo("1.1", "message/http", true),
			wantGets: 1, wantTraces: 1, wantTrace: "echoed", wantBudget: 2,
			want: []finding{{vidTrace, "echoed", "TRACE", 200}}},
		{name: "TRACE echo and private Location over TLS", secure: true, status: 302,
			args:    map[string]any{"check_trace": true, "check_internal_ip": true},
			headers: http.Header{"Location": {"https://10.20.30.40:8443/internal/login?token=" + canary}},
			trace:   echo("1.1", "message/http", false), wantGets: 1, wantTraces: 1, wantTrace: "echoed", wantIP: "disclosed",
			wantBudget: 2, wantAddress: "10.20.30.40",
			want: []finding{{vidHSTS, "absent", "strict-transport-security", 302},
				{vidInternal, "disclosed", "location", 302}, {vidTrace, "echoed", "TRACE", 200}}},
		{name: "TRACE rejected with Allow TRACE", args: map[string]any{"check_trace": true}, trace: reject,
			wantGets: 1, wantTraces: 1, wantTrace: "not-echoed", wantBudget: 2},
		{name: "TRACE 200 text/html is not an echo", args: map[string]any{"check_trace": true},
			trace: echo("1.1", "text/html", false), wantGets: 1, wantTraces: 1, wantTrace: "not-echoed", wantBudget: 2},
		{name: "TRACE echo without probe field", args: map[string]any{"check_trace": true},
			trace: func(line string, _ *http.Request) string {
				body := line + "\r\nHost: fixture.example\r\n\r\n"
				return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			}, wantGets: 1, wantTraces: 1, wantTrace: "not-echoed", wantBudget: 2},
		{name: "TRACE echo of another path", args: map[string]any{"check_trace": true},
			trace: func(_ string, r *http.Request) string {
				body := "TRACE /different HTTP/1.1\r\nX-Sirius-Trace-Check: " + r.Header.Get("X-Sirius-Trace-Check") + "\r\n\r\n"
				return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			}, wantGets: 1, wantTraces: 1, wantTrace: "not-echoed", wantBudget: 2},
		{name: "TRACE garbage reply stays unknown", args: map[string]any{"check_trace": true},
			trace:    func(string, *http.Request) string { return "NOT_HTTP_GARBAGE\r\n\r\n" },
			wantGets: 1, wantTraces: 1, wantTrace: "unknown", wantBudget: 2},
		{name: "TRACE short body stays unknown", args: map[string]any{"check_trace": true},
			trace: func(string, *http.Request) string {
				return "HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nContent-Length: 400\r\n\r\nTRACE / HTTP/1.1\r\n"
			}, wantGets: 1, wantTraces: 1, wantTrace: "unknown", wantBudget: 2},
		{name: "no TRACE after an incomplete GET", args: map[string]any{"check_trace": true, "check_internal_ip": true},
			rawGet: "NOT_HTTP_GARBAGE\r\n\r\n", trace: echo("1.1", "message/http", false),
			wantGets: 1, wantTraces: 0, wantTrace: "unknown", wantIP: "unknown", wantBudget: 2},
		// A host that does not grant tcp.exchange keeps the default checks.
		{name: "default selection without tcp.exchange", secure: true, caps: []string{"http.get"},
			trace: echo("1.1", "message/http", false), wantGets: 1, wantBudget: 1,
			want: []finding{{vidHSTS, "absent", "strict-transport-security", 200}}},
		// Selecting TRACE there sends no TRACE. The SDK's capability denial
		// fails the whole invocation, so it yields no records and no verdict.
		{name: "TRACE without tcp.exchange fails closed", secure: true, caps: []string{"http.get"},
			args: map[string]any{"check_trace": true}, trace: echo("1.1", "message/http", false),
			wantGets: 1, wantTraces: 0, wantDenied: true},
		{name: "default selection sends no TRACE", secure: true, status: 302, trace: echo("1.1", "message/http", false),
			headers:  http.Header{"Location": {"http://10.42.8.15:8080/internal"}},
			wantGets: 1, wantTraces: 0, wantBudget: 1,
			want: []finding{{vidHSTS, "absent", "strict-transport-security", 302}}},
		{name: "private address in Via", args: map[string]any{"check_internal_ip": true},
			headers: http.Header{"Via": {"1.1 192.168.10.25 (proxy)"}}, wantGets: 1, wantIP: "disclosed", wantBudget: 1,
			wantAddress: "192.168.10.25", want: []finding{{vidInternal, "disclosed", "via", 200}}},
		{name: "private address after a public one", args: map[string]any{"check_internal_ip": true},
			headers: http.Header{"Via": {"1.1 203.0.113.9 (edge), 1.1 10.2.3.4 (backend)"}}, wantGets: 1, wantIP: "disclosed", wantBudget: 1,
			wantAddress: "10.2.3.4", want: []finding{{vidInternal, "disclosed", "via", 200}}},
		{name: "private address in X-Backend-Server", args: map[string]any{"check_internal_ip": true},
			headers: http.Header{"X-Backend-Server": {"172.16.4.20"}}, wantGets: 1, wantIP: "disclosed", wantBudget: 1,
			wantAddress: "172.16.4.20", want: []finding{{vidInternal, "disclosed", "x-backend-server", 200}}},
		{name: "public, loopback, versions and unlisted fields", args: map[string]any{"check_internal_ip": true}, status: 302,
			headers: http.Header{
				"Server":           {"Apache/10.1.2 (Unix) Custom/10.1.2.3"},
				"Location":         {"http://203.0.113.10/login"},
				"Content-Location": {"http://169.254.169.254/latest"},
				"Via":              {"1.1 127.0.0.1, 1.1 172.15.0.1, 1.1 172.32.0.1, 1.1 10.1.2.3.4, 1.1 10.0.0.999, 1.1 010.0.0.1"},
				"X-Custom-Debug":   {"10.99.88.77"},
			}, wantGets: 1, wantIP: "absent", wantBudget: 1},
		{name: "client path literal echoed in Location", args: policy(map[string]any{"path": "/redirect/10.5.6.7", "check_internal_ip": true}),
			status: 301, headers: http.Header{"Location": {"/redirect/10.5.6.7/"}}, wantPath: "/redirect/10.5.6.7",
			wantGets: 1, wantIP: "absent", wantBudget: 1},
		{name: "overlong Location stays unknown", args: map[string]any{"check_internal_ip": true}, status: 302,
			headers:  http.Header{"Location": {"http://example.invalid/" + strings.Repeat("a", 600) + "/10.1.1.1"}},
			wantGets: 1, wantIP: "unknown", wantBudget: 1},
		{name: "mixed active declaration", secure: true,
			args:     policy(map[string]any{"require_no_mixed_active": true}),
			headers:  http.Header{"Strict-Transport-Security": {"max-age=31536000"}, "Content-Type": {"text/html"}},
			body:     `<!doctype html><head><script src="http://cdn.invalid/a.js"></script></head>`,
			wantGets: 1, wantBudget: 1, want: []finding{{vidMixed, "declared", "mixed-active", 200}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.status
			if status == 0 {
				status = 200
			}
			wantPath := tc.wantPath
			if wantPath == "" {
				wantPath = "/"
			}
			var gets, traces atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || !r.Close || r.URL.RequestURI() != wantPath {
					t.Errorf("unexpected request: %s %s close=%t", r.Method, r.URL, r.Close)
				}
				switch r.Method {
				case http.MethodGet:
					gets.Add(1)
					if tc.rawGet != "" {
						conn, _, err := http.NewResponseController(w).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						defer conn.Close()
						_, _ = io.WriteString(conn, tc.rawGet)
						return
					}
					for name, values := range tc.headers {
						for _, value := range values {
							w.Header().Add(name, value)
						}
					}
					w.WriteHeader(status)
					_, _ = io.WriteString(w, tc.body)
				case http.MethodTrace:
					traces.Add(1)
					_, localPort, _ := net.SplitHostPort(r.Context().Value(http.LocalAddrContextKey).(net.Addr).String())
					for name := range r.Header {
						if name != "X-Sirius-Trace-Check" && name != "Connection" {
							t.Errorf("unexpected TRACE request field %s", name)
						}
					}
					if r.Host != "fixture.example:"+localPort || r.Header.Get("X-Sirius-Trace-Check") != "sirius-trace-probe" {
						t.Errorf("unexpected TRACE request: host=%s headers=%v", r.Host, r.Header)
					}
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					_, _ = io.WriteString(conn, tc.trace("TRACE "+r.RequestURI+" "+r.Proto, r))
				default:
					t.Errorf("unexpected method %s", r.Method)
				}
			})
			server := httptest.NewUnstartedServer(handler)
			if tc.secure {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			ip, port := endpoint(t, server)
			facts := HostFacts{IP: ip, Hostname: "fixture.example", Ports: []PortFact{
				{Port: int(port), Protocol: "tcp", State: "open", TLS: tc.secure},
			}}
			targets := Targets(facts)
			if len(targets) != 1 {
				t.Fatalf("expected one selected endpoint, got %v", targets)
			}
			caps := tc.caps
			if caps == nil {
				caps = module.Capabilities
			}
			args := map[string]any{"disclosed_ip": "10.9.9.9", "trace": map[string]any{"state": "echoed"}}
			for k, v := range tc.args {
				args[k] = v
			}
			task := sdk.Task{
				Target:       targets[0],
				Script:       sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: args},
				Capabilities: caps,
			}
			var result sdk.Result
			err := runner.engine.Run(ctx, []sdk.Task{task}, func(out sdk.Result) error {
				result = out
				return nil
			})
			if tc.wantDenied {
				if err == nil || result.Status != sdk.Failed || result.Verdict == sdk.Vulnerable ||
					!strings.Contains(result.Error, `capability "tcp.exchange" denied`) ||
					len(MapResult(module, result)) != 0 || gets.Load() != tc.wantGets || traces.Load() != 0 {
					t.Fatalf("result=%+v gets=%d traces=%d err=%v", result, gets.Load(), traces.Load(), err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != sdk.Completed || result.Verdict != sdk.Unknown ||
				gets.Load() != tc.wantGets || traces.Load() != tc.wantTraces {
				t.Fatalf("result=%+v gets=%d traces=%d", result, gets.Load(), traces.Load())
			}
			data, _ := result.Output.Data.(map[string]any)
			attempted := int64(tc.wantGets + tc.wantTraces)
			ioStats, _ := data["io"].(map[string]any)
			if ioStats["max_requests"] != tc.wantBudget || ioStats["requests_attempted"] != attempted {
				t.Fatalf("io accounting = %#v, want budget %d and %d attempts", ioStats, tc.wantBudget, attempted)
			}
			assessment, _ := data["assessment"].(map[string]any)
			observations, _ := assessment["observations"].(map[string]any)
			conditions, _ := observations["conditions"].(map[string]any)
			if got, present := conditions["trace"]; (tc.wantTrace == "" && present) || (tc.wantTrace != "" && got != tc.wantTrace) {
				t.Fatalf("trace condition = %#v, want %q", got, tc.wantTrace)
			}
			if got, present := conditions["internal_ip"]; (tc.wantIP == "" && present) || (tc.wantIP != "" && got != tc.wantIP) {
				t.Fatalf("internal_ip condition = %#v, want %q", got, tc.wantIP)
			}
			encodedOutput, err := json.Marshal(result.Output)
			if err != nil || strings.Contains(string(encodedOutput), canary) || strings.Contains(string(encodedOutput), "/internal/login") ||
				strings.Contains(string(encodedOutput), "10.9.9.9") {
				t.Fatalf("output leaked raw header data or forged input: %s %v", encodedOutput, err)
			}

			records := MapResult(module, result)
			if len(records) != len(tc.want) {
				t.Fatalf("wanted %+v, got %+v", tc.want, records)
			}
			for i, want := range tc.want {
				record := records[i]
				if record.VID != want.vid || !slices.Contains(responsePolicyCatalogVIDs, record.VID) {
					t.Fatalf("VID = %s, want catalog VID %s", record.VID, want.vid)
				}
				meta := record.Metadata["finding_metadata"].(map[string]any)
				if meta["response_status"] != int64(want.status) || meta["observation_complete"] != true ||
					meta["origin_class"] != "dns" || meta["header_state"] != want.state || meta["directive"] != want.directive {
					t.Fatalf("unexpected typed metadata for %s: %#v", record.VID, meta)
				}
				switch record.VID {
				case vidTrace:
					if meta["content_type"] != "message/http" || meta["probe_header_echoed"] != true || meta["policy_match"] != nil {
						t.Fatalf("unexpected TRACE metadata: %#v", meta)
					}
				case vidInternal:
					if meta["address_scope"] != "rfc1918" || meta["disclosed_ip"] != tc.wantAddress || meta["policy_match"] != nil {
						t.Fatalf("unexpected private address metadata: %#v", meta)
					}
				}
				encoded, err := json.Marshal(record)
				if err != nil || strings.Contains(string(encoded), canary) {
					t.Fatalf("record leaked raw header data or failed: %s, %v", encoded, err)
				}
			}
		})
	}

	t.Run("saved policy arguments through RunForHost", func(t *testing.T) {
		var gets, traces atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodTrace {
				traces.Add(1)
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_, _ = io.WriteString(conn, echo("1.1", "message/http", false)("TRACE "+r.RequestURI+" "+r.Proto, r))
				return
			}
			gets.Add(1)
			w.Header().Set("X-Upstream", "10.20.30.40:8443")
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		ip, port := endpoint(t, server)
		facts := HostFacts{IP: ip, Hostname: "fixture.example", Ports: []PortFact{{Port: int(port), Protocol: "tcp", State: "open"}}}
		selection := Selection{IDs: []string{id}, PolicyArgs: ProfilePolicyArgs{id: {
			"check_trace": json.RawMessage("true"), "check_internal_ip": json.RawMessage("true"),
		}}}
		records, summary, err := runner.RunForHost(ctx, facts, selection)
		if err != nil || summary.Completed != 1 || len(summary.Unsupported) != 0 || gets.Load() != 1 || traces.Load() != 1 {
			t.Fatalf("summary=%+v gets=%d traces=%d err=%v", summary, gets.Load(), traces.Load(), err)
		}
		var vids []string
		for _, record := range records {
			vids = append(vids, record.VID)
		}
		if !slices.Equal(vids, []string{vidInternal, vidTrace}) {
			t.Fatalf("VIDs = %v", vids)
		}

		forged := Selection{IDs: []string{id}, PolicyArgs: ProfilePolicyArgs{id: {"disclosed_ip": json.RawMessage(`"10.0.0.5"`)}}}
		if _, _, err := runner.RunForHost(ctx, facts, forged); err == nil || gets.Load() != 1 || traces.Load() != 1 {
			t.Fatalf("forged policy argument was not rejected before dialing: %v", err)
		}
	})
}
