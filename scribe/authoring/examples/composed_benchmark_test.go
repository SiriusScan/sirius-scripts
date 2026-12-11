// Run from a Scribe engine checkout with SCRIBE_EXAMPLE pointing to the
// composed retention-policy.lua. Each sample executes the real descriptor.
package examples_test

import (
	"os"
	"testing"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func BenchmarkRetentionPolicy(b *testing.B) {
	source, err := os.ReadFile(os.Getenv("SCRIBE_EXAMPLE"))
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		days     int
		findings int
	}{{"meets_policy", 30, 0}, {"below_policy", 7, 1}} {
		b.Run(tc.name, func(b *testing.B) {
			r, err := lua54.NewNative(lua54.Options{})
			if err != nil {
				b.Fatal(err)
			}
			task := scribe.Task{
				Script: scribe.Script{ID: "retention-policy", Dialect: scribe.Sirius, Source: source,
					Args: map[string]any{"retention_days": tc.days}},
				Target: scribe.Target{Host: "127.0.0.1", Protocol: "tcp", Port: 443},
			}
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				out, err := r.Execute(ctx, task)
				if err != nil || len(out.Findings) != tc.findings {
					b.Fatalf("findings=%d err=%v", len(out.Findings), err)
				}
			}
		})
	}
}
