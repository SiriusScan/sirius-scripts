// Overlay into app-scanner/internal/scribe to exercise the registered module.
package scribe

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

const authPolicyModule = "http-auth-policy"
const basicVID = "SCRIBE-HTTP-AUTH-POLICY-BASIC-OVER-HTTP"
const formVID = "SCRIBE-HTTP-AUTH-POLICY-PASSWORD-HTTP"
const digestVID = "SCRIBE-HTTP-AUTH-POLICY-DIGEST-MD5"

const basicHeader = `Basic realm="fixture-private-realm"`
const digestHeader = `Digest realm="fixture-private-realm", nonce="fixture-private-nonce", qop="auth,auth-int"`
const passwordInput = `<input type=password name="fixture-private-identifier" value="fixture-private-value">`

var configuredAuthPolicy = map[string]json.RawMessage{
	"path":                json.RawMessage(`"/account"`),
	"policy_id":           json.RawMessage(`"legacy-digest-policy"`),
	"vantage_class":       json.RawMessage(`"loopback"`),
	"disallow_digest_md5": json.RawMessage(`true`),
}

func loadAuthPolicy(tb testing.TB) (*Catalog, Module) {
	tb.Helper()
	if os.Getenv("SCRIBE_CATALOG") == "" {
		tb.Fatal("set SCRIBE_CATALOG to the sirius-scripts checkout")
	}
	ctx := context.Background()
	catalog := NewCatalog(os.Getenv("SCRIBE_CATALOG"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		tb.Fatal(err)
	}
	module, ok := catalog.Lookup(authPolicyModule)
	if !ok || module.EnabledByDefault || !slices.Equal(module.Capabilities, []string{"http.get"}) {
		tb.Fatalf("wrong manifest entry: %+v", module.ManifestEntry)
	}
	return catalog, module
}

func TestHTTPAuthPolicyRegisteredLoopback(t *testing.T) {
	catalog, module := loadAuthPolicy(t)
	ids := func(records []sirius.Vulnerability) []string {
		var vids []string
		for _, record := range records {
			vids = append(vids, record.VID)
		}
		return vids
	}
	for _, tc := range []struct {
		name, challenge, proxy, body, media string
		service                             string
		serverTLS, targetTLS, includePolicy bool
		status, requests                    int
		basic, form, digest                 string
		wantVIDs                            []string
	}{
		{"three-findings", basicHeader + ", " + digestHeader, "", "<form>" + passwordInput + "</form>", "text/html", "https", false, false, true, 401, 1, "matched", "matched", "matched", []string{basicVID, formVID, digestVID}},
		{"explicit-md5-on-tls", basicHeader + ", " + digestHeader + ", algorithm=MD5", "", "<form>" + passwordInput + "</form>", "text/html", "http", true, true, true, 401, 1, "not_matched", "not_matched", "matched", []string{digestVID}},
		{"clear-base-on-tls", "", "", `<base href="http://example.test/"><form action="relative?key=fixture-private-value">` + passwordInput + "</form>", "text/html", "", true, true, true, 200, 1, "not_matched", "matched", "not_matched", []string{formVID}},
		{"complete-negative", digestHeader + ", algorithm=SHA-256", "", `<form action="https://example.test/">` + passwordInput + "</form>", "text/html", "http", false, false, true, 401, 1, "not_matched", "not_matched", "not_matched", nil},
		{"md5-sess", digestHeader + ", algorithm=MD5-sess", "", "<p>ordinary page</p>", "text/html", "", false, false, true, 401, 1, "not_matched", "not_matched", "not_matched", nil},
		{"proxy-scope", basicHeader + ", " + digestHeader, basicHeader, "<form>" + passwordInput + "</form>", "text/html", "http-proxy", false, false, true, 407, 1, "not_matched", "unknown", "not_matched", nil},
		{"missing-headers", "", basicHeader, "", "", "", false, false, true, 401, 1, "unknown", "unknown", "unknown", nil},
		{"invalid-basic-realm", "Basic realm=bare", "", "", "", "", false, false, true, 401, 1, "unknown", "unknown", "not_matched", nil},
		{"malformed-nonce", `Digest realm="fixture", nonce=""`, "", "", "", "", false, false, true, 401, 1, "not_matched", "unknown", "unknown", nil},
		{"invalid-qop", `Digest realm="fixture", nonce="valid", qop="auth,"`, "", "", "", "", false, false, true, 401, 1, "not_matched", "unknown", "unknown", nil},
		{"invalid-utf8-header", "Basic realm=\"fixture" + "\xff" + "\"", "", "", "", "", false, false, true, 401, 1, "unknown", "unknown", "unknown", nil},
		{"quoted-algorithm", digestHeader + `, algorithm="MD5"`, "", "", "", "", false, false, true, 401, 1, "not_matched", "unknown", "unknown", nil},
		{"duplicate-algorithm", digestHeader + ", algorithm=MD5, algorithm=SHA-256", "", "", "", "", false, false, true, 401, 1, "unknown", "unknown", "unknown", nil},
		{"oversized-header", basicHeader + ", " + strings.Repeat("a", 512), "", "", "", "", false, false, true, 401, 1, "unknown", "unknown", "unknown", nil},
		{"oversized-html", basicHeader, "", strings.Repeat(" ", 16<<10) + "<form>" + passwordInput + "</form>", "text/html", "", false, false, true, 401, 1, "unknown", "unknown", "unknown", nil},
		{"missing-policy", digestHeader, "", "<p>ordinary page</p>", "text/html", "", false, false, false, 401, 1, "not_matched", "not_matched", "unknown", nil},
		{"redirect", "", "", "<form>" + passwordInput + "</form>", "text/html", "", false, false, true, 302, 1, "unknown", "unknown", "unknown", nil},
		{"tls-request-to-clear", basicHeader + ", " + digestHeader, "", "<form>" + passwordInput + "</form>", "text/html", "https", false, true, true, 401, 0, "unknown", "unknown", "unknown", nil},
		{"clear-request-to-tls", basicHeader + ", " + digestHeader, "", "<form>" + passwordInput + "</form>", "text/html", "http", true, false, true, 401, 0, "unknown", "unknown", "unknown", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var connections, requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != "GET" || r.URL.Path != "/account" || !r.Close ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" ||
					r.Header.Get("Cookie") != "" || r.ContentLength != 0 {
					t.Errorf("unexpected request metadata")
				}
				if tc.challenge != "" {
					w.Header().Set("WWW-Authenticate", tc.challenge)
				}
				if tc.proxy != "" {
					w.Header().Set("Proxy-Authenticate", tc.proxy)
				}
				if tc.media != "" {
					w.Header().Set("Content-Type", tc.media)
				}
				w.Header().Set("Content-Location", "https://example.test/fake")
				if tc.status == 302 {
					w.Header().Set("Location", "/must-not-follow")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			if tc.serverTLS {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			ip, port := endpoint(t, server)

			args := map[string]json.RawMessage{"path": configuredAuthPolicy["path"]}
			if tc.includePolicy {
				args = configuredAuthPolicy
			}
			policy, err := module.ValidatePolicyArgs(args)
			if err != nil {
				t.Fatal(err)
			}

			var calls atomic.Int32
			client := newTestClient(t)
			records, result := runAuthPolicy(t, module, policy, func(ctx context.Context, target sdk.Target, args []any) (any, error) {
				calls.Add(1)
				if !slices.Equal(args, []any{"/account", "selected-origin-password-form"}) {
					t.Errorf("capability args = %v", args)
				}
				return client.Get(ctx, target, args)
			}, sdk.Target{Host: ip, IP: ip, Port: port, Protocol: "tcp", State: "open",
				Service: tc.service, Product: "forged-id", Version: "0.0.0", TLS: tc.targetTLS})
			if calls.Load() != 1 || connections.Load() != 1 || requests.Load() != int32(tc.requests) {
				t.Fatalf("capability=%d, TCP=%d, HTTP=%d", calls.Load(), connections.Load(), requests.Load())
			}
			if !slices.Equal(ids(records), tc.wantVIDs) {
				t.Fatalf("VIDs = %v, want %v", ids(records), tc.wantVIDs)
			}
			output := result.Output.Data.(map[string]any)
			observed := output["assessment"].(map[string]any)["observations"].(map[string]any)
			conditions := observed["conditions"].(map[string]any)
			if conditions["basic_over_http"] != tc.basic || conditions["password_http"] != tc.form || conditions["digest_md5"] != tc.digest {
				t.Fatalf("condition states = %#v", conditions)
			}
			payload, err := json.Marshal(records)
			if err != nil || strings.Contains(string(payload), "fixture-private") {
				t.Fatalf("record privacy failure: %v", err)
			}
			raw, err := json.Marshal(result.Output)
			if err != nil || strings.Contains(string(raw), "fixture-private") {
				t.Fatalf("output privacy failure: %v", err)
			}
			for _, record := range records {
				meta := record.Metadata["finding_metadata"].(map[string]any)
				if meta["transport_encrypted"] != tc.serverTLS || meta["observation_complete"] != true || meta["scope"] != "origin" {
					t.Fatalf("incorrect typed metadata: %#v", meta)
				}
				if record.VID == digestVID && (meta["algorithm"] != "MD5" || meta["policy_match"] != true ||
					meta["algorithm_defaulted"] != !strings.Contains(tc.challenge, "algorithm=") ||
					meta["policy_id"] != "legacy-digest-policy" || meta["vantage_class"] != "loopback") {
					t.Fatalf("incorrect digest metadata: %#v", meta)
				}
			}
			if tc.name == "three-findings" {
				// Also exercise the production runner's catalog selection and
				// typed profile argument path before mapping the live result.
				runner, err := NewRunner(catalog, Options{})
				if err != nil {
					t.Fatal(err)
				}
				defer runner.Close()
				host := HostFacts{IP: ip, Ports: []PortFact{{Port: int(port), Protocol: "tcp", Service: tc.service}}}
				records, summary, err := runner.RunForHost(t.Context(), host, Selection{
					IDs: []string{authPolicyModule}, PolicyArgs: ProfilePolicyArgs{authPolicyModule: args},
				})
				if err != nil || summary.Tasks != 1 || summary.Completed != 1 ||
					!slices.Equal(ids(records), tc.wantVIDs) || requests.Load() != 2 {
					t.Fatalf("runner result = %+v, %v; VIDs %v, wire requests %d", summary, err, ids(records), requests.Load())
				}
				if dest := os.Getenv("SCRIBE_AUTH_POLICY_RECORD"); dest != "" {
					payload, err := json.Marshal(map[string]any{
						"host":   sirius.Host{IP: ip, Vulnerabilities: records},
						"source": map[string]string{"name": "scribe"},
					})
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(dest, payload, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
	if _, err := module.ValidatePolicyArgs(map[string]json.RawMessage{"observed_digest": json.RawMessage(`"MD5"`)}); err == nil {
		t.Fatal("manifest admitted forged evidence")
	}
}

func runAuthPolicy(t *testing.T, module Module, args map[string]any, get sdk.Function, target sdk.Target) ([]sirius.Vulnerability, sdk.Result) {
	t.Helper()
	rt, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{"http.get": get}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sdk.New(sdk.Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	task := sdk.Task{
		Target: target, Capabilities: []string{"http.get"},
		Script: sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: args},
	}
	var result sdk.Result
	if err := engine.Run(t.Context(), []sdk.Task{task}, func(r sdk.Result) error { result = r; return nil }); err != nil {
		t.Fatal(err)
	}
	if result.Status != sdk.Completed || result.Verdict != sdk.Unknown {
		t.Fatalf("execution status=%s verdict=%s error=%v output=%+v", result.Status, result.Verdict, result.Error, result.Output)
	}
	return MapResult(module, result), result
}

func BenchmarkHTTPAuthPolicyLoopback(b *testing.B) {
	catalog, _ := loadAuthPolicy(b)
	for _, tc := range []struct {
		name, digest, action string
		findings             int
	}{
		{"one", "SHA-256", "https://example.test/login", 1},
		{"three", "MD5", "http://example.test/login", 3},
	} {
		b.Run(tc.name, func(b *testing.B) {
			body := `<form action="` + tc.action + `">` + passwordInput + "</form>"
			var requests atomic.Int64
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("WWW-Authenticate", basicHeader+", "+digestHeader+", algorithm="+tc.digest)
				w.WriteHeader(401)
				_, _ = w.Write([]byte(body))
			}))
			listener := &authBenchListener{Listener: server.Listener}
			server.Listener = listener
			server.Start()
			defer server.Close()
			host, port, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				b.Fatal(err)
			}
			portNumber, err := strconv.Atoi(port)
			if err != nil {
				b.Fatal(err)
			}
			runner, err := NewRunner(catalog, Options{})
			if err != nil {
				b.Fatal(err)
			}
			defer runner.Close()
			facts := HostFacts{IP: host, Ports: []PortFact{{Port: portNumber, Protocol: "tcp"}}}
			selection := Selection{IDs: []string{authPolicyModule}, PolicyArgs: ProfilePolicyArgs{authPolicyModule: configuredAuthPolicy}}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				records, report, err := runner.RunForHost(b.Context(), facts, selection)
				if err != nil || report.Completed != 1 || len(records) != tc.findings {
					b.Fatalf("unexpected result: records=%d report=%+v error=%v", len(records), report, err)
				}
			}
			b.StopTimer()
			if requests.Load() != int64(b.N) {
				b.Fatalf("made %d requests, want %d", requests.Load(), b.N)
			}
			b.ReportMetric(1, "GETs/op")
			b.ReportMetric(float64(len(body)), "body-B/op")
			b.ReportMetric(float64(listener.bytes.Load())/float64(b.N), "wire-B/op")
		})
	}
}

type authBenchListener struct {
	net.Listener
	bytes atomic.Int64
}

func (l *authBenchListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &authBenchConn{Conn: conn, bytes: &l.bytes}, nil
}

type authBenchConn struct {
	net.Conn
	bytes *atomic.Int64
}

func (c *authBenchConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.bytes.Add(int64(n))
	return n, err
}

func (c *authBenchConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.bytes.Add(int64(n))
	return n, err
}
