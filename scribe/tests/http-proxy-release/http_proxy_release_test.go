package scan

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

func TestPublishedHTTPProxyRelease(t *testing.T) {
	const moduleID = "http-proxy-release"
	const field = "X-Listener-Release"
	ctx := context.Background()
	catalog := scribe.NewCatalog(os.Getenv("OBSERVATION_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	_, ok := catalog.Lookup(moduleID)
	if !ok {
		t.Fatal("missing catalog module")
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	resolver := &scribeRuntime{catalog: catalog, runner: runner}

	for _, tc := range []struct {
		name, role, header       string
		values                   []string
		tls, partial, unattested bool
		status                   int
		vid, product, release    string
		cutoff, endDate          string
	}{
		{name: "Squid 4", role: "forward-proxy", header: field, values: []string{"Squid/4.17"}, status: 403,
			vid: "SQUID-EOL", product: "Squid", release: "4.17", cutoff: "2021-10-05", endDate: "2021-10-04"},
		{name: "Squid 5", role: "forward-proxy", header: field, values: []string{"Squid/5.10"}, status: 407,
			vid: "SQUID-EOL", product: "Squid", release: "5.10", cutoff: "2024-10-02"},
		{name: "Squid 6 TLS", role: "reverse-proxy", header: field, values: []string{"squid/6.14"}, tls: true, status: 200,
			vid: "SQUID-EOL", product: "Squid", release: "6.14", cutoff: "2025-07-11", endDate: "2025-07-10"},
		{name: "HAProxy 3.1 redirect", role: "reverse-proxy", header: field, values: []string{"HAProxy/3.1.17"}, status: 302,
			vid: "HAPROXY-EOL", product: "HAProxy", release: "3.1.17", cutoff: "2026-04-01"},
		{name: "HAProxy 2.9", role: "reverse-proxy", header: field, values: []string{"HAProxy/2.9.15"}, status: 503,
			vid: "HAPROXY-EOL", product: "HAProxy", release: "2.9.15", cutoff: "2025-04-01"},
		{name: "HAProxy 2.7", role: "reverse-proxy", header: field, values: []string{"HAProxy/2.7.12"}, status: 200,
			vid: "HAPROXY-EOL", product: "HAProxy", release: "2.7.12", cutoff: "2024-04-06"},
		{name: "role and hardcoded field without attribution", role: "reverse-proxy", header: field, values: []string{"HAProxy/3.1.17"}, status: 200, unattested: true},
		{name: "no policy", values: []string{"Squid/6.14"}, status: 200},
		{name: "origin Server and Via", role: "forward-proxy", header: field, status: 407},
		{name: "Server as configured header", role: "reverse-proxy", header: "Server", status: 200},
		{name: "Via as configured header", role: "forward-proxy", header: "Via", status: 200},
		{name: "unsupported role", role: "forward-proxy", header: field, values: []string{"HAProxy/3.1.17"}, status: 200},
		{name: "duplicate", role: "forward-proxy", header: field, values: []string{"Squid/6.14", "Squid/6.14"}, status: 200},
		{name: "combined", role: "reverse-proxy", header: field, values: []string{"Squid/6.14, HAProxy/3.1.17"}, status: 200},
		{name: "oversized", role: "forward-proxy", header: field, values: []string{"Squid/6.14" + strings.Repeat("x", 513)}, status: 200},
		{name: "unknown product", role: "reverse-proxy", header: field, values: []string{"Nginx/1.2.3"}, status: 200},
		{name: "redacted", role: "reverse-proxy", header: field, values: []string{"HAProxy/3.1"}, status: 200},
		{name: "downstream", role: "forward-proxy", header: field, values: []string{"Squid/6.14-debian"}, status: 200},
		{name: "enterprise", role: "reverse-proxy", header: field, values: []string{"HAProxy-Enterprise/3.1.17"}, status: 200},
		{name: "prerelease", role: "reverse-proxy", header: field, values: []string{"HAProxy/3.1.0-dev1"}, status: 200},
		{name: "leading zero", role: "forward-proxy", header: field, values: []string{"Squid/6.014"}, status: 200},
		{name: "unknown branch", role: "forward-proxy", header: field, values: []string{"Squid/42.1"}, status: 200},
		{name: "unknown patch", role: "reverse-proxy", header: field, values: []string{"HAProxy/3.1.99"}, status: 200},
		{name: "maintained Squid", role: "forward-proxy", header: field, values: []string{"Squid/7.8"}, status: 200},
		{name: "maintained HAProxy", role: "reverse-proxy", header: field, values: []string{"HAProxy/3.2.28"}, status: 200},
		{name: "partial HTTP response", role: "forward-proxy", header: field, partial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests, connections, redirected atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				redirected.Add(1)
			}))
			defer other.Close()

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.RequestURI != "/" || r.URL.IsAbs() || (r.TLS != nil) != tc.tls {
					t.Errorf("unexpected request %s %s, TLS=%t", r.Method, r.RequestURI, r.TLS != nil)
				}
				for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
					if len(r.Header.Values(name)) != 0 {
						t.Errorf("unexpected credential header %s", name)
					}
				}
				if tc.partial {
					conn, stream, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					if _, err := stream.WriteString("HTTP/1.1 403 Forbidden\r\nX-Listener-Release: Squid/5.10"); err != nil {
						t.Error(err)
					}
					if err := stream.Flush(); err != nil {
						t.Error(err)
					}
					return
				}
				w.Header().Set("Location", other.URL)
				w.Header().Set("Server", "Squid/5.10")
				w.Header().Set("Via", "1.1 unknown (Squid/5.10)")
				w.Header().Set("X-Squid-Error", "ERR_ACCESS_DENIED 0")
				w.Header().Set("Date", "Sat, 01 Jan 2000 00:00:00 GMT")
				for _, value := range tc.values {
					w.Header().Add(field, value)
				}
				w.WriteHeader(tc.status)
			}))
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

			ip, portString, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portString)
			if err != nil {
				t.Fatal(err)
			}
			raw := `{"id":"profile","enabled_scripts":["scribe:http-proxy-release"]}`
			if tc.role != "" {
				raw = `{"id":"profile","enabled_scripts":["scribe:http-proxy-release"],"scribe_policy_args":{"http-proxy-release":{"proxy_role":"` +
					tc.role + `","proxy_release_header":"` + tc.header + `"`
				if !tc.unattested {
					raw += `,"attest_proxy_release_header":true`
				}
				raw += `}}}`
			}
			var profile Template
			if err := json.Unmarshal([]byte(raw), &profile); err != nil {
				t.Fatal(err)
			}
			plan := admit(t, profile, resolver)
			selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}
			facts := scribe.HostFacts{IP: ip, Ports: []scribe.PortFact{{
				Port: port, Protocol: "tcp", State: "open", Service: "http", TLS: tc.tls,
				Product: "Squid", Version: "5.10",
			}}}
			before := time.Now()
			records, summary, err := runner.RunForHost(ctx, facts, selection)
			if err != nil || summary.Completed != 1 || requests.Load() != 1 || connections.Load() != 1 || redirected.Load() != 0 {
				t.Fatalf("summary=%+v err=%v requests=%d connections=%d redirects=%d",
					summary, err, requests.Load(), connections.Load(), redirected.Load())
			}
			if tc.vid == "" {
				if len(records) != 0 {
					t.Fatalf("unexpected findings: %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != "SCRIBE-HTTP-PROXY-RELEASE-"+tc.vid || records[0].CVEID != "" ||
				!strings.HasPrefix(records[0].Title, "Declared "+tc.product+" release") {
				t.Fatalf("unexpected records: %+v", records)
			}
			observation, _ := records[0].Metadata["finding_metadata"].(map[string]any)
			if observation["declared_product"] != tc.product || observation["declared_release"] != tc.release ||
				observation["evidence_class"] != "lifecycle" || observation["edition"] != "unknown" ||
				observation["source_kind"] != "operator_attested_listener_release_declaration" ||
				observation["release_provenance"] != "operator_attested" || observation["deployment_source_verified"] != false ||
				observation["evaluated_support_tier"] != "upstream_security" || observation["evaluation_cutoff_date"] != tc.cutoff ||
				observation["patch_state"] != "unknown" || observation["deployment_support_state"] != "unknown" ||
				observation["prerequisites_verified"] != false || observation["observation_complete"] != true ||
				observation["status"] != int64(tc.status) || observation["proxy_role"] != tc.role {
				t.Fatalf("unexpected evidence: %+v", observation)
			}

			endDate, _ := observation["end_of_support_date"].(string)
			if endDate != tc.endDate {
				t.Fatalf("end of support date = %q, want %q", endDate, tc.endDate)
			}
			stamp, _ := observation["evaluated_at"].(string)
			evaluated, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil || evaluated.Location() != time.UTC || evaluated.Before(before) || evaluated.After(time.Now()) {
				t.Fatalf("invalid observed UTC time: %q (%v)", stamp, err)
			}
		})
	}
}
