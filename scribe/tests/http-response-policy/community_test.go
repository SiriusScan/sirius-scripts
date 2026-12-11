package scribe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
				if record.VID != prefix+want.id {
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
