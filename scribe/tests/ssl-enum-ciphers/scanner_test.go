package scribe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func runCipherInventory(t *testing.T, target sdk.Target, head sdk.Function) []byte {
	t.Helper()
	source, err := os.ReadFile(os.Getenv("CIPHER_INVENTORY_MODULE"))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	rt, err := lua54.NewNative(lua54.Options{
		Functions: map[string]sdk.Function{CapHTTPHead: func(ctx context.Context, actual sdk.Target, args []any) (any, error) {
			calls++
			if !reflect.DeepEqual(actual, target) || !reflect.DeepEqual(args, []any{"/"}) {
				t.Error("expected only http.head('/') on the selected endpoint")
			}
			return head(ctx, actual, args)
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	output, err := rt.Execute(context.Background(), sdk.Task{
		Script:       sdk.Script{ID: "ssl-enum-ciphers", Dialect: sdk.Sirius, Source: source},
		Target:       target,
		Capabilities: []string{CapHTTPHead},
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || output.Skipped || output.Verdict != sdk.Unknown || len(output.Findings) != 0 {
		t.Fatal("expected one host call, an unknown verdict and zero findings")
	}
	encoded, err := json.Marshal(output)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{`"subject":`, `"issuer":`, "CN=", "fixture-target.invalid", "fixture-decoy", "fixture-redirect"} {
		if strings.Contains(string(encoded), marker) {
			t.Fatalf("inventory leaked %q", marker)
		}
	}
	return encoded
}

func assertCipherInventory(t *testing.T, encoded []byte, version, suite string) {
	t.Helper()
	var record struct {
		Data struct {
			Assessment struct {
				Verdict      string
				Outcome      string
				Confidence   string
				Observations map[string]string
			}
			Reason struct{ Code string }
			IO     struct {
				Attempts  int `json:"requests_attempted"`
				Successes int `json:"requests_succeeded"`
				Limit     int `json:"max_requests"`
			}
		}
	}
	if err := json.Unmarshal(encoded, &record); err != nil {
		t.Fatal(err)
	}
	data := record.Data
	if data.IO.Attempts != 1 || data.IO.Successes != 1 || data.IO.Limit != 1 {
		t.Fatalf("unexpected request accounting: %+v", data.IO)
	}
	if data.Assessment.Verdict != "unknown" {
		t.Fatalf("assessment verdict = %q, want unknown", data.Assessment.Verdict)
	}
	if version == "" {
		if data.Assessment.Outcome != "inconclusive" || data.Assessment.Confidence != "none" ||
			data.Reason.Code != "tls_parameters_unavailable" || data.Assessment.Observations != nil {
			t.Fatalf("expected no TLS evidence: %s", encoded)
		}
		return
	}
	want := map[string]string{
		"scope":        "single_negotiated_session",
		"tls_version":  version,
		"cipher_suite": suite,
	}
	if data.Assessment.Outcome != "observed" || data.Assessment.Confidence != "high" ||
		data.Reason.Code != "tls_parameters_observed" || !reflect.DeepEqual(data.Assessment.Observations, want) {
		t.Fatalf("expected one negotiated session with %v: %s", want, encoded)
	}
}

func TestCipherInventoryProductionHead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
	}{
		{"TLS 1.2", tls.VersionTLS12},
		{"TLS 1.3", tls.VersionTLS13},
		{"plaintext with decoy headers", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests, connections atomic.Int32
			firstSession := make(chan tls.ConnectionState, 1)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodHead || r.RequestURI != "/" {
					t.Error("unexpected wire request")
				}
				for name := range r.Header {
					switch name {
					case "User-Agent", "Accept-Encoding", "Connection":
					default:
						t.Errorf("unexpected wire header: %s", name)
					}
				}
				if requests.Add(1) == 1 {
					state := tls.ConnectionState{}
					if r.TLS != nil {
						state = *r.TLS
					}
					firstSession <- state
				}
				w.Header().Set("Location", "/fixture-redirect")
				w.Header().Set("X-TLS-Version", "TLS 1.0")
				w.Header().Set("X-TLS-Cipher-Suite", "TLS_RSA_WITH_AES_128_CBC_SHA")
				w.Header().Set("X-TLS-Subject", "fixture-decoy")
				w.WriteHeader(http.StatusFound)
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			if tc.version == 0 {
				server.Start()
			} else {
				server.TLS = &tls.Config{MinVersion: tc.version, MaxVersion: tc.version}
				server.StartTLS()
			}
			defer server.Close()

			client, err := NewHTTPClient(HTTPOptions{Timeout: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			addr := server.Listener.Addr().(*net.TCPAddr)
			encoded := runCipherInventory(t, sdk.Target{
				Host: "fixture-target.invalid", IP: addr.IP.String(), Port: uint16(addr.Port),
				Protocol: "tcp", Service: "https", State: "open", TLS: tc.version != 0,
			}, client.Head)
			if requests.Load() != 1 || connections.Load() != 1 {
				t.Fatalf("requests=%d connections=%d, want one each", requests.Load(), connections.Load())
			}
			state := <-firstSession
			if state.Version != tc.version {
				t.Fatalf("server version = 0x%04x, want 0x%04x", state.Version, tc.version)
			}
			if state.Version == 0 {
				assertCipherInventory(t, encoded, "", "")
			} else {
				assertCipherInventory(t, encoded, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite))
			}
		})
	}
}

func TestCipherInventoryInjectedHead(t *testing.T) {
	const legacy = "TLS_RSA_WITH_AES_128_CBC_SHA"
	const modern = "TLS_AES_128_GCM_SHA256"
	target := sdk.Target{
		Host: "fixture-target.invalid", Port: 443, Protocol: "tcp", State: "open", TLS: true, Service: "https",
	}

	type cipherCase struct {
		name     string
		metadata any
		version  string
		suite    string
	}
	var cases []cipherCase
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		for version := uint16(tls.VersionTLS10); version <= tls.VersionTLS13; version++ {
			var wantVersion, wantSuite string
			for _, allowed := range suite.SupportedVersions {
				if version == allowed {
					wantVersion, wantSuite = tls.VersionName(version), suite.Name
					break
				}
			}
			cases = append(cases, cipherCase{
				name: fmt.Sprintf("%04x/%s", version, suite.Name),
				metadata: map[string]any{
					"version": int64(version), "cipher_suite": tls.CipherSuiteName(suite.ID),
				},
				version: wantVersion, suite: wantSuite,
			})
		}
	}
	rejections := []struct {
		name     string
		metadata any
	}{
		{"absent metadata", nil},
		{"string metadata", "fixture-decoy"},
		{"missing cipher", map[string]any{"version": int64(tls.VersionTLS13)}},
		{"missing version", map[string]any{"cipher_suite": modern}},
		{"empty cipher", map[string]any{"version": int64(tls.VersionTLS13), "cipher_suite": ""}},
		{"unknown version", map[string]any{"version": int64(0x3030), "cipher_suite": legacy}},
		{"SSL 3", map[string]any{"version": int64(tls.VersionSSL30), "cipher_suite": legacy}},
		{"out-of-range version", map[string]any{"version": int64(65536), "cipher_suite": modern}},
		{"fractional version", map[string]any{"version": 772.5, "cipher_suite": modern}},
		{"version string", map[string]any{"version": "772", "cipher_suite": modern}},
		{"numeric suite", map[string]any{"version": int64(tls.VersionTLS13), "cipher_suite": int64(tls.TLS_AES_128_GCM_SHA256)}},
		{"unknown Go suite", map[string]any{"version": int64(tls.VersionTLS13), "cipher_suite": tls.CipherSuiteName(0xffff)}},
		{"plausible unknown suite", map[string]any{"version": int64(tls.VersionTLS13), "cipher_suite": "TLS_AES_128_CCM_SHA256"}},
		{"lowercase suite", map[string]any{"version": int64(tls.VersionTLS13), "cipher_suite": strings.ToLower(modern)}},
		{"whitespace suffix", map[string]any{"version": int64(tls.VersionTLS13), "cipher_suite": modern + " "}},
		{"oversized suite", map[string]any{"version": int64(tls.VersionTLS13), "cipher_suite": modern + strings.Repeat("x", 128)}},
		{"hostile suite", map[string]any{"version": int64(tls.VersionTLS13), "cipher_suite": modern + "\x00\r\nfixture-decoy"}},
	}
	test := func(t *testing.T, metadata any, version, suite string) {
		encoded := runCipherInventory(t, target, func(context.Context, sdk.Target, []any) (any, error) {
			response := map[string]any{
				"status": int64(http.StatusOK),
				"headers": map[string]any{
					"tls":                []any{modern},
					"x-tls-version":      []any{"772"},
					"x-tls-cipher-suite": []any{modern},
				},
				"body": `{"tls":{"version":772,"cipher_suite":"TLS_AES_128_GCM_SHA256"}}`,
			}
			if metadata != nil {
				response["tls"] = metadata
			}
			return response, nil
		})
		assertCipherInventory(t, encoded, version, suite)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			test(t, tc.metadata, tc.version, tc.suite)
		})
	}
	for _, tc := range rejections {
		t.Run(tc.name, func(t *testing.T) {
			test(t, tc.metadata, "", "")
		})
	}
}
