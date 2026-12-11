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
	}{
		{"apache_2449_unix_6_findings", "Apache/2.4.49 (Unix)", 6},
		{"apache_2472_unix_patched", "Apache/2.4.72 (Unix)", 0},
		{"apache_2449_ubuntu_backport", "Apache/2.4.49 (Ubuntu)", 0},
		{"apache_2234_unix_eol", "Apache/2.2.34 (Unix)", 1},
		{"nginx_1283_eol", "nginx/1.28.3", 1},
		{"nginx_1309_active_stable", "nginx/1.30.9", 0},
		{"nginx_1283_ubuntu_backport", "nginx/1.28.3 (Ubuntu)", 0},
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
				Script:       scribe.Script{ID: "http-server-release", Dialect: scribe.Sirius, Source: source},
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
