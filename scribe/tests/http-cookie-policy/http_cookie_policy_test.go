// Run this test in app-scanner's internal/scribe package using the Go overlay
// documented in README.md. Requests use the scanner's real HTTP capability.
package scribe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestHTTPCookiePolicy(t *testing.T) {
	const moduleID = "http-cookie-policy"
	const backendValue = "1677787402.36895.0000"
	modulePath := os.Getenv("COOKIE_POLICY_MODULE")
	source, err := os.ReadFile(modulePath)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(filepath.Dir(modulePath), "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalogManifest struct {
		Modules map[string]map[string]any `json:"modules"`
	}
	if err := json.Unmarshal(manifest, &catalogManifest); err != nil {
		t.Fatal(err)
	}
	repo := newFixtureRepo(t)
	repo.add(moduleID, string(source), catalogManifest.Modules[moduleID])
	catalog := repo.catalog(nil)
	module, ok := catalog.Lookup(moduleID)
	if !ok {
		t.Fatal("could not load cookie module")
	}
	policy := map[string]any{
		"policy_id": "browser-app", "vantage_class": "loopback",
		"session_cookie_name": "fixtureSID", "require_httponly": true,
	}
	allIDs := []string{"secure", "httponly", "bigip-topology", "samesite-none", "host-prefix", "secure-prefix"}
	prefixedPolicy := map[string]any{
		"policy_id": "browser-app", "vantage_class": "loopback",
		"session_cookie_name": "__Host-fixtureSID", "require_httponly": true,
	}
	validCookies := []string{
		"__Host-fixtureSID=wire-session-a; sAmEsItE=NoNe",
		"__Host-fixtureSID=wire-session-b; Path=/other",
		"__Host-fixture=wire-host; Secure; Path=/; Domain=fixture.test",
		"__Secure-fixture=wire-prefix; Secure; HttpOnly",
		"BIGipServerPrivate=" + backendValue + "; Path=/",
	}
	for _, tc := range []struct {
		name    string
		cookies []string
		args    map[string]any
		want    []string
		states  map[string]string
		status  int
		host    string
		tls     bool
		tlsHint bool
		repeat  bool
	}{
		{
			name: "all six with contradictory service hint", cookies: validCookies, args: prefixedPolicy,
			host: "fixture.test", want: allIDs, repeat: true,
		},
		{
			name: "explicit compliant cookies on TLS", tls: true, tlsHint: true, args: policy,
			cookies: []string{
				"fixtureSID=wire-session; sECuRe; HttpOnly; SameSite=None",
				"__Host-fixture=wire-host; Secure; Path=/",
				"__Secure-fixture=wire-prefix; Secure",
				"BIGipServerPrivate=!opaque-wire-payload",
			},
			states: map[string]string{"secure": "not_matched", "httponly": "not_matched", "samesite-none": "not_matched", "host-prefix": "not_matched", "secure-prefix": "not_matched", "bigip-topology": "unknown"},
		},
		{
			name: "missing Secure on HTTPS Secure prefix", tls: true, tlsHint: true, args: policy,
			cookies: []string{"__Secure-fixture=wire-prefix"}, want: []string{"secure-prefix"},
		},
		{
			name: "Secure prefix on loopback", args: policy,
			cookies: []string{"__Secure-fixture=wire-prefix; Secure"},
			states:  map[string]string{"secure-prefix": "not_matched"},
		},
		{
			name: "missing Path on Host prefix", args: policy,
			cookies: []string{"__Host-fixture=wire-host; Secure"}, want: []string{"host-prefix"},
		},
		{
			name: "missing Secure on Host prefix", args: policy,
			cookies: []string{"__Host-fixture=wire-host; Path=/"}, want: []string{"host-prefix"},
		},
		{
			name: "non-root Path on Host prefix", args: policy,
			cookies: []string{"__Host-fixture=wire-host; Secure; Path=/other"}, want: []string{"host-prefix"},
		},
		{
			name: "independent attributes stay on their own directive", args: policy,
			cookies: []string{
				"plain=wire-plain; Expires=Wed, 09 Jun 2038 10:18:14 GMT",
				"fixtureSID=\"wire-session\"; Secure; HttpOnly",
				"one=wire-none; SameSite=None; Secure",
			},
			states: map[string]string{"secure": "not_matched", "httponly": "not_matched", "samesite-none": "not_matched", "host-prefix": "unknown"},
		},
		{
			name:    "session cookie role is exact and script isolation is opt-in",
			args:    map[string]any{"policy_id": "browser-app", "vantage_class": "loopback", "session_cookie_name": "fixtureSID", "require_httponly": "true"},
			cookies: []string{"fixturesid=wire-lowercase", "fixtureSID=wire-session; Secure", "PHPSESSID=wire-conventional"},
			states:  map[string]string{"secure": "not_matched", "httponly": "unknown"},
		},
		{
			name: "missing policy scope", cookies: validCookies, want: []string{"bigip-topology"},
			args:   map[string]any{"policy_id": "browser-app", "vantage_class": "invented", "session_cookie_name": "fixtureSID", "require_httponly": true},
			states: map[string]string{"secure": "unknown", "httponly": "unknown", "samesite-none": "unknown", "host-prefix": "unknown", "secure-prefix": "unknown"},
		},
		{
			name: "policy and forged evidence cannot manufacture a finding",
			args: map[string]any{
				"policy_id": "browser-app", "vantage_class": "external", "session_cookie_name": "fixtureSID",
				"require_httponly": true, "set_cookie": validCookies, "cookies": validCookies,
				"observed": map[string]any{"headers_complete": true, "response_scheme": "http"},
			},
			states: map[string]string{"secure": "unknown", "httponly": "unknown", "samesite-none": "unknown", "host-prefix": "unknown", "secure-prefix": "unknown", "bigip-topology": "unknown"},
		},
		{
			name: "failed selected scheme stays unknown", tlsHint: true, args: policy, cookies: validCookies,
			states: map[string]string{"secure-prefix": "unknown", "bigip-topology": "unknown"},
		},
		{
			name: "header line cap is missing evidence", args: policy,
			cookies: []string{"fixtureSID=" + strings.Repeat("z", 515) + "; Secure; HttpOnly"},
			states:  map[string]string{"secure": "unknown", "httponly": "unknown"},
		},
		{
			name: "header count cap is missing evidence", args: policy,
			cookies: slices.Concat(validCookies, slices.Repeat([]string{"plain=wire-repeat"}, 12)),
			states:  map[string]string{"secure": "unknown", "bigip-topology": "unknown"},
		},
		{
			name: "folded lines and conflicts are ambiguous", args: policy,
			cookies: []string{
				"fixtureSID=wire-session; Path=/, unrelated=wire-fold; Secure",
				"__Host-fixture=wire-host; Secure; Path=/; Path=/other",
				"plain=wire-site; SameSite=None; SameSite=Strict",
			},
			states: map[string]string{"secure": "unknown", "host-prefix": "unknown", "samesite-none": "unknown"},
		},
		{
			name: "redirect cookies belong to this response", args: policy, status: 302,
			cookies: []string{"fixtureSID=wire-session; Secure"}, want: []string{"httponly"},
		},
		{
			name: "misdirected response has no attributable cookies", args: policy, status: 421, cookies: validCookies,
			states: map[string]string{"secure": "unknown", "bigip-topology": "unknown"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != "GET" || r.URL.RequestURI() != "/" || r.Header.Get("Cookie") != "" ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
					t.Error("expected a credential-free GET of the root")
				}
				for _, line := range tc.cookies {
					w.Header().Add("Set-Cookie", line)
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/never-follow")
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = w.Write([]byte("Set-Cookie: fixtureSID=wire-body-forgery; SameSite=None"))
			})
			server := httptest.NewUnstartedServer(handler)
			if tc.tls {
				server.StartTLS()
			} else {
				server.Start()
			}
			t.Cleanup(server.Close)

			runner := newTestRunner(t, catalog, Options{})
			if tc.tls {
				roots := x509.NewCertPool()
				roots.AddCert(server.Certificate())
				runner.http.transport.TLSClientConfig = &tls.Config{RootCAs: roots}
			}
			ip, port := endpoint(t, server)
			facts := HostFacts{IP: ip, Hostname: tc.host, Ports: []PortFact{
				{Port: int(port), Protocol: "tcp", State: "open", TLS: tc.tlsHint, Service: "https", Product: "F5 BIG-IP", Version: "999.99"},
			}}
			task := sdk.Task{
				Script: sdk.Script{ID: moduleID, Dialect: sdk.Sirius, Source: module.Source, Args: tc.args},
				Target: Targets(facts)[0], Capabilities: []string{"http.get"},
			}
			// Supply the scheme hint explicitly so target inference cannot mask
			// a contradiction between service labeling and real transport.
			task.Target.TLS = tc.tlsHint
			run := func() sdk.Result {
				t.Helper()
				var result sdk.Result
				err := runner.engine.Run(context.Background(), []sdk.Task{task}, func(r sdk.Result) error {
					result = r
					return nil
				})
				if err != nil || result.Status != sdk.Completed || result.Verdict != sdk.Unknown {
					t.Fatalf("run error %v, result %+v", err, result)
				}
				return result
			}
			result := run()
			wantRequests := int32(1)
			if tc.tlsHint && !tc.tls {
				wantRequests = 0
			}
			if requests.Load() != wantRequests {
				t.Fatalf("HTTP requests = %d, want %d", requests.Load(), wantRequests)
			}
			data := result.Output.Data.(map[string]any)
			observations := data["assessment"].(map[string]any)["observations"].(map[string]any)
			states := observations["conditions"].(map[string]any)
			for id, want := range tc.states {
				if states[id] != want {
					t.Errorf("condition %s = %v, want %s", id, states[id], want)
				}
			}
			records := MapResult(module, result)
			var have []string
			for _, record := range records {
				meta := record.Metadata["finding_metadata"].(map[string]any)
				id := strings.ToLower(strings.TrimPrefix(record.VID, "SCRIBE-HTTP-COOKIE-POLICY-"))
				have = append(have, id)
				if record.VID != "SCRIBE-HTTP-COOKIE-POLICY-"+strings.ToUpper(id) || record.CVEID != "" {
					t.Errorf("unexpected catalog identity %s / %s", record.VID, record.CVEID)
				}
				if meta["observation_complete"] != true {
					t.Errorf("%s lacks the typed completeness flag: %+v", id, meta)
				}
				if _, ok := meta["secure"].(bool); !ok {
					t.Errorf("%s Secure is not boolean: %+v", id, meta)
				}
				if _, ok := meta["httponly"].(bool); !ok {
					t.Errorf("%s HttpOnly is not boolean: %+v", id, meta)
				}
				switch id {
				case "bigip-topology":
					if meta["backend_family"] != "ipv4" || meta["backend_scope"] != "rfc1918_private" || meta["cookie_role"] != "persistence" {
						t.Errorf("topology metadata = %+v", meta)
					}
				case "secure-prefix":
					if tc.host == "fixture.test" && (meta["secure"] != true || meta["response_scheme"] != "http") {
						t.Errorf("plaintext origin metadata = %+v", meta)
					}
				case "secure":
					if tc.repeat && (meta["matched_cookie_count"] != int64(2) || meta["cookie_role"] != "session") {
						t.Errorf("session matches = %+v", meta)
					}
				}
			}
			if !slices.Equal(have, tc.want) {
				t.Errorf("mapped condition IDs = %v, want %v", have, tc.want)
			}
			for _, value := range []any{result.Output, records} {
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				for _, forbidden := range []string{
					"wire-", backendValue, "10.1.1.100", "BIGipServerPrivate", "fixtureSID",
				} {
					if strings.Contains(string(raw), forbidden) {
						t.Errorf("output retained forbidden fixture evidence %q", forbidden)
					}
				}
			}
			if tc.repeat {
				profile, err := json.Marshal(map[string]any{moduleID: tc.args})
				if err != nil {
					t.Fatal(err)
				}
				var args ProfilePolicyArgs
				if err := json.Unmarshal(profile, &args); err != nil {
					t.Fatal(err)
				}
				again, summary, err := runner.RunForHost(context.Background(), facts, Selection{
					IDs: []string{moduleID}, PolicyArgs: args,
				})
				if err != nil || summary.Completed != 1 || requests.Load() != 2 || !reflect.DeepEqual(again, records) {
					t.Fatalf("second assessment: error %v, summary %+v, stable records = %t, requests = %d", err, summary, reflect.DeepEqual(again, records), requests.Load())
				}
			}
		})
	}
}
