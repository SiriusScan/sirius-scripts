// Run from a Scribe engine checkout with SCRIBE_CONDITION_FAMILY pointing to
// the composed condition-family.lua. Each case executes the real descriptor.
package examples_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

var familyCounts = []int{0, 1, 8, 32, 33, 100, 179}

func conditionFamily(tb testing.TB) (scribe.Runtime, func(map[string]any) scribe.Task) {
	tb.Helper()
	source, err := os.ReadFile(os.Getenv("SCRIBE_CONDITION_FAMILY"))
	if err != nil {
		tb.Skip("set SCRIBE_CONDITION_FAMILY to the composed condition-family.lua")
	}
	r, err := lua54.NewNative(lua54.Options{})
	if err != nil {
		tb.Fatal(err)
	}
	return r, func(args map[string]any) scribe.Task {
		return scribe.Task{
			Script: scribe.Script{ID: "condition-family", Dialect: scribe.Sirius, Source: source, Args: args},
			Target: scribe.Target{Host: "127.0.0.1", Protocol: "tcp", Port: 443},
		}
	}
}

// requireAtomic fails unless the output is either the complete set of want
// unique findings or an error that carries no findings at all.
func requireAtomic(t *testing.T, out scribe.Output, err error, want int) {
	t.Helper()
	if err != nil {
		if len(out.Findings) != 0 || out.Verdict == scribe.NotVulnerable {
			t.Fatalf("failed result leaked %d findings, verdict %q: %v", len(out.Findings), out.Verdict, err)
		}
		return
	}
	if len(out.Findings) != want {
		t.Fatalf("published %d of %d findings", len(out.Findings), want)
	}
	seen := make(map[string]bool, want)
	for _, f := range out.Findings {
		if seen[f.ID] {
			t.Fatalf("duplicate finding %q", f.ID)
		}
		seen[f.ID] = true
	}
}

func TestConditionFamilyPublishesEveryMatch(t *testing.T) {
	r, task := conditionFamily(t)
	for _, n := range familyCounts {
		out, err := r.Execute(t.Context(), task(map[string]any{"matched": n}))
		if err != nil {
			t.Fatalf("matched=%d: %v", n, err)
		}
		requireAtomic(t, out, nil, n)
		want := scribe.Vulnerable
		if n == 0 {
			want = scribe.Unknown
		}
		encoded, _ := json.Marshal(out)
		t.Logf("matched=%d verdict=%s encoded_bytes=%d", n, out.Verdict, len(encoded))
		if out.Verdict != want {
			t.Fatalf("matched=%d verdict %q, want %q", n, out.Verdict, want)
		}
	}
}

func TestConditionFamilyRejectsIncompleteResults(t *testing.T) {
	r, task := conditionFamily(t)
	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"one beyond declared family", map[string]any{"matched": 180}, "findings exceed maximum 179 entries (180 returned); result incomplete"},
		{"far beyond declared family", map[string]any{"matched": 4096}, "result incomplete"},
		{"repeated finding id", map[string]any{"matched": 179, "repeat_last": true}, "duplicate finding id"},
	} {
		out, err := r.Execute(t.Context(), task(tc.args))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err %v, want %q", tc.name, err, tc.want)
		}
		requireAtomic(t, out, err, 0)
	}
}

func TestConditionFamilyBoundsOversizedFields(t *testing.T) {
	r, task := conditionFamily(t)
	for _, n := range []int{1, 179} {
		out, err := r.Execute(t.Context(), task(map[string]any{"matched": n, "field_bytes": 1 << 20}))
		requireAtomic(t, out, err, n)
		encoded, _ := json.Marshal(out)
		t.Logf("matched=%d field_bytes=1MiB err=%v encoded_bytes=%d", n, err, len(encoded))
		for _, f := range out.Findings {
			if len(f.Title) > 256 {
				t.Fatalf("title kept %d bytes", len(f.Title))
			}
		}
	}
}

func TestConditionFamilyCancellationIsAtomic(t *testing.T) {
	r, task := conditionFamily(t)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	out, err := r.Execute(cancelled, task(map[string]any{"matched": 179}))
	if err == nil {
		t.Fatal("cancelled execution completed")
	}
	requireAtomic(t, out, err, 179)
	errorsSeen := 0
	for d := 50 * time.Microsecond; d <= 20*time.Millisecond; d *= 2 {
		ctx, stop := context.WithTimeout(t.Context(), d)
		out, err := r.Execute(ctx, task(map[string]any{"matched": 179}))
		stop()
		requireAtomic(t, out, err, 179)
		if err != nil {
			errorsSeen++
		}
	}
	t.Logf("deadline sweep: %d interrupted executions, all without findings", errorsSeen)
}

func BenchmarkConditionFamily(b *testing.B) {
	r, task := conditionFamily(b)
	for _, n := range familyCounts {
		b.Run(fmt.Sprintf("matched=%d", n), func(b *testing.B) {
			t := task(map[string]any{"matched": n})
			out, err := r.Execute(b.Context(), t)
			if err != nil {
				b.Fatal(err)
			}
			encoded, _ := json.Marshal(out)
			b.ReportAllocs()
			for b.Loop() {
				out, err := r.Execute(b.Context(), t)
				if err != nil || len(out.Findings) != n {
					b.Fatalf("findings=%d err=%v", len(out.Findings), err)
				}
			}
			b.ReportMetric(float64(len(encoded)), "out-B")
		})
	}
}
