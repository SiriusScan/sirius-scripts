package scribe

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

	sdk "github.com/SiriusScan/scribe"
)

func TestPublishedHTTPProxyPolicy(t *testing.T) {
	const moduleID = "http-proxy-policy"
	const vid = "SCRIBE-HTTP-PROXY-POLICY-PROXY-BASIC"
	const basic = `Basic realm="private-fixture-realm"`
	const bearer = `Bearer realm="private-fixture-realm"`

	ctx := context.Background()
	catalog := NewCatalog(os.Getenv("OBSERVATION_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup(moduleID)
	if !ok || module.EnabledByDefault {
		t.Fatalf("expected an opt-in manifest module, got %+v", module.ManifestEntry)
	}
	runner := newTestRunner(t, catalog, Options{})

	for _, tc := range []struct {
		name        string
		status      int
		challenges  []string
		origin      bool
		tls         bool
		partial     bool
		wantVerdict sdk.Verdict
		wantReason  string
	}{
		{"cleartext Basic", 407, []string{basic}, false, false, false, sdk.Vulnerable, "cleartext_proxy_basic"},
		{"mixed case and repeated headers", 407, []string{bearer, `bAsIc realm="one,two", charset="UTF-8"`}, false, false, false, sdk.Vulnerable, "cleartext_proxy_basic"},
		{"combined challenge", 407, []string{bearer + ", " + basic}, false, false, false, sdk.Vulnerable, "cleartext_proxy_basic"},
		{"TLS Basic", 407, []string{basic}, false, true, false, sdk.Unknown, "encrypted_client_hop"},
		{"redirect", 302, []string{basic}, false, false, false, sdk.Unknown, "status_not_proxy_auth_required"},
		{"origin Basic", 401, []string{basic}, true, false, false, sdk.Unknown, "status_not_proxy_auth_required"},
		{"proxy requires another scheme", 407, []string{bearer}, false, false, false, sdk.Unknown, "non_basic_challenge"},
		{"quoted realm mentions Basic", 407, []string{`Bearer realm="foo, Basic realm=bar"`}, false, false, false, sdk.Unknown, "non_basic_challenge"},
		{"missing proxy challenge", 407, nil, false, false, false, sdk.Unknown, "incomplete_proxy_challenge"},
		{"407 with only origin challenge", 407, []string{basic}, true, false, false, sdk.Unknown, "incomplete_proxy_challenge"},
		{"missing Basic realm", 407, []string{"Basic"}, false, false, false, sdk.Unknown, "invalid_basic_challenge"},
		{"unquoted realm", 407, []string{"Basic realm=example"}, false, false, false, sdk.Unknown, "invalid_basic_challenge"},
		{"invalid Basic charset", 407, []string{basic + `, charset="us-ascii"`}, false, false, false, sdk.Unknown, "invalid_basic_challenge"},
		{"unterminated realm", 407, []string{`Basic realm="example`}, false, false, false, sdk.Unknown, "incomplete_proxy_challenge"},
		{"duplicate realm", 407, []string{basic + `, realm="duplicate"`}, false, false, false, sdk.Unknown, "incomplete_proxy_challenge"},
		{"oversized challenge", 407, []string{basic + strings.Repeat(" ", 512) + `, charset="UTF-8"`}, false, false, false, sdk.Unknown, "incomplete_proxy_challenge"},
		{"incomplete HTTP headers", 407, []string{basic}, false, false, true, sdk.Unknown, "request_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests, redirectRequests atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				redirectRequests.Add(1)
				w.WriteHeader(http.StatusProxyAuthRequired)
			}))
			defer other.Close()
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.RequestURI != "/" || r.URL.IsAbs() || (r.TLS != nil) != tc.tls {
					t.Errorf("unexpected request: %s %s, encrypted=%t", r.Method, r.RequestURI, r.TLS != nil)
				}
				for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
					if len(r.Header.Values(name)) > 0 {
						t.Errorf("unexpected %s", name)
					}
				}
				if tc.partial {
					conn, stream, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					if _, err := stream.WriteString("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: " + basic); err != nil {
						t.Error(err)
						return
					}
					if err := stream.Flush(); err != nil {
						t.Error(err)
					}
					return
				}
				if tc.status == http.StatusFound {
					w.Header().Set("Location", other.URL)
				}
				for _, value := range tc.challenges {
					name := "Proxy-Authenticate"
					if tc.origin {
						name = "WWW-Authenticate"
					}
					w.Header().Add(name, value)
				}
				w.WriteHeader(tc.status)
			})
			server := httptest.NewUnstartedServer(handler)
			var connections atomic.Int32
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			if tc.tls {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			ip, port := endpoint(t, server)
			target := sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: tc.tls}
			task := sdk.Task{
				Script: sdk.Script{
					ID: moduleID, Dialect: sdk.Sirius, Source: module.Source,
					Args: map[string]any{
						"scheme": "basic", "status": 407, "client_hop_encrypted": false,
						"observation_complete": true, "path": other.URL, "password": "fixture-unused",
					},
				},
				Target: target, Capabilities: module.Capabilities,
			}
			var result sdk.Result
			if err := runner.engine.Run(ctx, []sdk.Task{task}, func(r sdk.Result) error {
				result = r
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if result.Status != sdk.Completed || result.Verdict != tc.wantVerdict {
				t.Fatalf("status=%s verdict=%s error=%v", result.Status, result.Verdict, result.Error)
			}
			data, _ := result.Output.Data.(map[string]any)
			assessment, _ := data["assessment"].(map[string]any)
			observation, _ := assessment["observations"].(map[string]any)
			wantComplete := tc.wantVerdict == sdk.Vulnerable || tc.wantReason == "encrypted_client_hop" ||
				tc.wantReason == "status_not_proxy_auth_required" || tc.wantReason == "non_basic_challenge"
			if observation["observation_complete"] != wantComplete ||
				(wantComplete && tc.wantVerdict == sdk.Unknown && assessment["outcome"] != "not_matched") {
				t.Fatalf("unexpected assessment: %+v", assessment)
			}
			reason, _ := data["reason"].(map[string]any)
			if reason["code"] != tc.wantReason {
				t.Fatalf("reason=%v, want %q", reason, tc.wantReason)
			}
			if requests.Load() != 1 || connections.Load() != 1 || redirectRequests.Load() != 0 {
				t.Fatalf("requests=%d connections=%d redirect_requests=%d", requests.Load(), connections.Load(), redirectRequests.Load())
			}
			records := MapResult(module, result)
			if tc.wantVerdict != sdk.Vulnerable {
				if len(result.Output.Findings) != 0 || len(records) != 0 {
					t.Fatalf("unexpected findings: %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != vid {
				t.Fatalf("records=%+v, want %s", records, vid)
			}
			meta, _ := records[0].Metadata["finding_metadata"].(map[string]any)
			if meta["status"] != int64(407) || meta["scheme"] != "basic" ||
				meta["client_hop_encrypted"] != false || meta["observation_complete"] != true {
				t.Fatalf("unexpected metadata: %+v", meta)
			}
			wire, err := json.Marshal(records[0])
			if err != nil || strings.Contains(string(wire), "private-fixture-realm") || strings.Contains(string(wire), "fixture-unused") {
				t.Fatalf("record leaked fixture data or failed to encode: %s (%v)", wire, err)
			}
		})
	}
}
