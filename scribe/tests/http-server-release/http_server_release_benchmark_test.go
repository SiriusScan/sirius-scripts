// Run from a Scribe engine checkout with SCRIBE_MODULE pointing to the
// composed scribe/http-server-release.lua. Measures one observed Apache HTTP
// Server release evaluated locally against the full rule table with a zero-I/O
// stubbed http.head capability (isolating matcher and Lua execution cost from
// TCP/HTTP latency).
package http_server_release_test

import (
	"context"
	"os"
	"testing"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func BenchmarkHttpServerReleaseApache(b *testing.B) {
	source, err := os.ReadFile(os.Getenv("SCRIBE_MODULE"))
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		serverHeader string
		wantFindings int
		args         map[string]any
	}{
		{"apache_2449_unix_6_findings", "Apache/2.4.49 (Unix)", 6, nil},
		{"apache_2472_unix_patched", "Apache/2.4.72 (Unix)", 0, nil},
		{"apache_2449_ubuntu_backport", "Apache/2.4.49 (Ubuntu)", 0, nil},
		{"apache_2234_unix_eol", "Apache/2.2.34 (Unix)", 1, nil},
		{"nginx_1283_eol", "nginx/1.28.3", 1, nil},
		{"nginx_1309_active_stable", "nginx/1.30.9", 0, nil},
		{"nginx_1283_ubuntu_backport", "nginx/1.28.3 (Ubuntu)", 0, nil},
		// Opt-in NGINX/lighttpd affected-release review on the same response.
		{"nginx_1253_review_all_eol_plus_19", "nginx/1.25.3", 20, map[string]any{"affected_release_review": "all"}},
		{"lighttpd_1433_review_all_4", "lighttpd/1.4.33", 4, map[string]any{"affected_release_review": "all"}},
		{"nginx_1283_ubuntu_review_all_backport", "nginx/1.28.3 (Ubuntu)", 0, map[string]any{"affected_release_review": "all"}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			stubHead := func(_ context.Context, _ scribe.Target, _ []any) (any, error) {
				return map[string]any{
					"status":      int64(200),
					"headers":     map[string]any{"server": []any{tc.serverHeader}},
					"body":        "",
					"observed_at": "2026-12-11T12:00:00Z",
				}, nil
			}
			r, err := lua54.NewNative(lua54.Options{
				Functions: map[string]scribe.Function{"http.head": stubHead},
			})
			if err != nil {
				b.Fatal(err)
			}
			task := scribe.Task{
				Script:       scribe.Script{ID: "http-server-release", Dialect: scribe.Sirius, Source: source, Args: tc.args},
				Target:       scribe.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: "tcp", State: "open"},
				Capabilities: []string{"http.head"},
			}
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				out, err := r.Execute(ctx, task)
				if err != nil || len(out.Findings) != tc.wantFindings {
					b.Fatalf("findings=%d want=%d err=%v", len(out.Findings), tc.wantFindings, err)
				}
			}
		})
	}
}

func TestNGINXSupportSnapshot(t *testing.T) {
	source, err := os.ReadFile(os.Getenv("SCRIBE_MODULE"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		header, observedAt, reason, outcome, tier string
		findings                                  int
	}{
		{"nginx/1.30.0", "2026-12-11T23:59:59Z", "active_upstream_branch_supported", "not_matched", "active_stable", 0},
		{"nginx/1.30.0", "2026-12-12T00:00:00Z", "support_calendar_outdated", "inconclusive", "unknown", 0},
		{"nginx/1.31.0", "2027-12-11T12:00:00Z", "support_calendar_outdated", "inconclusive", "unknown", 0},
		{"nginx/1.28.3", "2027-12-11T12:00:00Z", "upstream_eol_observed", "matched", "historical_stable_eol", 1},
	} {
		t.Run(tc.header+"_"+tc.observedAt, func(t *testing.T) {
			head := func(context.Context, scribe.Target, []any) (any, error) {
				return map[string]any{
					"status": int64(200), "headers": map[string]any{"server": []any{tc.header}},
					"observed_at": tc.observedAt,
				}, nil
			}
			r, err := lua54.NewNative(lua54.Options{Functions: map[string]scribe.Function{"http.head": head}})
			if err != nil {
				t.Fatal(err)
			}
			task := scribe.Task{
				Script:       scribe.Script{ID: "http-server-release", Dialect: scribe.Sirius, Source: source},
				Target:       scribe.Target{Host: "localhost", Port: 80, Protocol: "tcp", State: "open"},
				Capabilities: []string{"http.head"},
			}
			out, err := r.Execute(t.Context(), task)
			if err != nil {
				t.Fatal(err)
			}
			data, _ := out.Data.(map[string]any)
			reason, _ := data["reason"].(map[string]any)
			assessment, _ := data["assessment"].(map[string]any)
			obs, _ := assessment["observations"].(map[string]any)
			if reason["code"] != tc.reason || assessment["outcome"] != tc.outcome || obs["support_tier"] != tc.tier || len(out.Findings) != tc.findings {
				t.Fatalf("got reason %v, outcome %v, tier %v, findings %d; want %s, %s, %s, %d",
					reason["code"], assessment["outcome"], obs["support_tier"], len(out.Findings), tc.reason, tc.outcome, tc.tier, tc.findings)
			}
		})
	}
}
