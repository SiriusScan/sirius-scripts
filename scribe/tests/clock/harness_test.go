// Package scribeclock runs published modules in the real Scribe runtime with
// canned capability replies, so a test chooses the scanner clock. verify.py
// overlays this file and every scribe/tests/<id>/clock_test.go into one package.
package scribeclock

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

// clockCase is one release observed on one day. An empty finding means that the
// module must report none.
type clockCase struct {
	name, release, at        string
	outcome, reason, finding string
}

// clockResult holds the parts of a module's output that the cases compare.
type clockResult struct {
	outcome, reason string
	observations    map[string]any
	findings        []sdk.Finding
}

// runAt executes a module once against canned capability replies.
func runAt(t *testing.T, id string, target sdk.Target, args map[string]any, replies map[string]any) clockResult {
	t.Helper()
	root := os.Getenv("SCRIBE_CLOCK_REPO")
	if root == "" {
		t.Fatal("set SCRIBE_CLOCK_REPO to the sirius-scripts checkout")
	}
	source, err := os.ReadFile(filepath.Join(root, "scribe", id+".lua"))
	if err != nil {
		t.Fatal(err)
	}
	functions := map[string]sdk.Function{}
	for capability, reply := range replies {
		functions[capability] = func(context.Context, sdk.Target, []any) (any, error) { return reply, nil }
	}
	runtime, err := lua54.NewNative(lua54.Options{Functions: functions})
	if err != nil {
		t.Fatal(err)
	}
	out, err := runtime.Execute(context.Background(), sdk.Task{
		Target: target,
		Script: sdk.Script{ID: id, Dialect: sdk.Sirius, Source: source, Args: args},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != sdk.Unknown {
		t.Fatalf("verdict = %q, want unknown", out.Verdict)
	}
	data, _ := out.Data.(map[string]any)
	result := clockResult{findings: out.Findings}
	if assessment, composed := data["assessment"].(map[string]any); composed {
		reason, _ := data["reason"].(map[string]any)
		result.outcome, _ = assessment["outcome"].(string)
		result.reason, _ = reason["code"].(string)
		result.observations, _ = assessment["observations"].(map[string]any)
	} else {
		result.outcome, _ = data["outcome"].(string)
		result.reason, _ = data["reason"].(string)
		result.observations, _ = data["observations"].(map[string]any)
	}
	return result
}

// check compares one result with its case. An empty reason is not compared.
func (r clockResult) check(t *testing.T, want clockCase) {
	t.Helper()
	if r.outcome != want.outcome || want.reason != "" && r.reason != want.reason {
		t.Fatalf("outcome=%q reason=%q, want %q %q (observations %v)",
			r.outcome, r.reason, want.outcome, want.reason, r.observations)
	}
	if want.finding == "" {
		if len(r.findings) != 0 {
			t.Fatalf("unexpected findings %+v", r.findings)
		}
		return
	}
	if len(r.findings) != 1 || r.findings[0].ID != want.finding {
		t.Fatalf("findings = %+v, want one %q", r.findings, want.finding)
	}
	metadata := r.findings[0].Metadata
	if metadata["policy_reviewed_on"] == nil && metadata["lifecycle_verified_on"] == nil {
		t.Fatalf("finding does not state when its calendar was reviewed: %v", metadata)
	}
}

// httpReply is an http.get or http.head reply received directly from the
// selected origin.
func httpReply(at string, headers map[string]any, body string) map[string]any {
	return map[string]any{
		"status": 200,
		"origin": map[string]any{
			"scheme": "http", "host_class": "ip", "headers_complete": true, "observed_at": at,
		},
		"headers": headers,
		"body":    body,
	}
}
