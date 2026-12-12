package scribe

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

// Controlled-clock native fixtures for the folded published-server-info
// module. They count every tcp.exchange call so the request budget is exact:
// default lifecycle sends one HELLO, review reuses that HELLO, review sends
// one INFO server exchange only when HELLO yields no greeting, and MongoDB
// review never dials.

func publishedServerInfoModule(t *testing.T) Module {
	t.Helper()
	root := os.Getenv("PUBLISHED_SERVER_INFO_REPO")
	if root == "" {
		t.Skip("set PUBLISHED_SERVER_INFO_REPO to the registered scripts checkout")
	}
	catalog := NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("published-server-info")
	if !ok || module.EnabledByDefault {
		t.Fatal("expected an opt-in published-server-info module")
	}
	return module
}

func infoServerReplies(version string) map[string]any {
	body := fmt.Sprintf("# Server\r\nredis_version:%s\r\nredis_mode:standalone\r\nos:Linux 6.8.0\r\n"+
		"tcp_port:6379\r\nuptime_in_seconds:420\r\nconfig_file:/etc/redis/canary-secret.conf\r\n", version)
	return map[string]any{"replies": []any{
		map[string]any{"data": fmt.Sprintf("$%d\r\n", len(body)), "eof": false, "truncated": false},
		map[string]any{"data": body + "\r\n+OK\r\n", "eof": true, "truncated": false},
	}}
}

func TestPublishedServerInfoReviewModule(t *testing.T) {
	module := publishedServerInfoModule(t)
	const asOf = "2026-08-18T03:15:58Z"
	review := map[string]any{"review_affected_releases": true}
	type hello struct {
		product, version string
		standard         bool
	}
	for _, tc := range []struct {
		name      string
		args      map[string]any
		port      uint16
		service   string
		hello     *hello // nil: HELLO fails
		info      string // INFO server redis_version for the fallback exchange
		wantCalls int
		wantSkip  bool
		wantIDs   []string
		wantData  map[string]any // expected affected_release_review fields
	}{
		{name: "default lifecycle unchanged", port: 6379, service: "redis",
			hello: &hello{"redis", "7.0.15", true}, wantCalls: 1, wantIDs: []string{"redis-eol"}},
		{name: "explicit false is default", args: map[string]any{"review_affected_releases": false}, port: 6379, service: "redis",
			hello: &hello{"redis", "7.0.15", true}, wantCalls: 1, wantIDs: []string{"redis-eol"}},
		{name: "default never falls back to INFO", port: 6379, service: "redis", wantCalls: 1},
		{name: "default ignores MongoDB", port: 27017, service: "mongodb", wantSkip: true},
		{name: "review reuses HELLO for lifecycle and review", args: review, port: 6379, service: "redis",
			hello: &hello{"redis", "7.0.15", true}, wantCalls: 1, wantIDs: []string{"redis-eol"},
			wantData: map[string]any{"outcome": "not_matched", "source_kind": "redis_hello_resp3", "verdict": "not_vulnerable"}},
		{name: "review from HELLO declaration", args: review, port: 6379, service: "redis",
			hello: &hello{"redis", "4.0.2", true}, wantCalls: 1,
			wantIDs:  []string{"review-cve-2018-11218", "review-cve-2017-15047"},
			wantData: map[string]any{"outcome": "matched", "source_kind": "redis_hello_resp3", "observed_release": "4.0.2"}},
		{name: "review rejects Valkey HELLO without fallback", args: review, port: 6379, service: "redis",
			hello: &hello{"valkey", "4.0.2", true}, wantCalls: 1,
			wantData: map[string]any{"outcome": "inconclusive", "reason": "different_declared_product"}},
		{name: "review rejects extended HELLO without fallback", args: review, port: 6379, service: "redis",
			hello: &hello{"redis", "4.0.2", false}, wantCalls: 1,
			wantData: map[string]any{"outcome": "inconclusive", "reason": "unrecognized_redis_greeting"}},
		{name: "review rejects backport HELLO", args: review, port: 6379, service: "redis",
			hello: &hello{"redis", "4.0.2-1ubuntu1", true}, wantCalls: 1,
			wantData: map[string]any{"outcome": "inconclusive", "reason": "backport_risk", "backport_risk": true}},
		{name: "review falls back to one INFO exchange", args: review, port: 6379, service: "redis",
			info: "3.2.2", wantCalls: 2, wantIDs: []string{"review-cve-2018-11218", "review-cve-2016-8339"},
			wantData: map[string]any{"outcome": "matched", "source_kind": "redis_info_server", "observed_release": "3.2.2"}},
		{name: "review INFO patched boundary", args: review, port: 6379, service: "redis",
			info: "5.0.8", wantCalls: 2,
			wantData: map[string]any{"outcome": "not_matched", "source_kind": "redis_info_server", "verdict": "not_vulnerable"}},
		{name: "review INFO prerelease", args: review, port: 6379, service: "redis",
			info: "5.0.0-rc1", wantCalls: 2,
			wantData: map[string]any{"outcome": "inconclusive", "reason": "prerelease_ambiguous"}},
		{name: "review MongoDB is evidence-limited without dialing", args: review, port: 27017, service: "mongodb",
			wantCalls: 0},
		{name: "review other endpoint not dialed", args: review, port: 6380, service: "redis", wantSkip: true},
		{name: "invalid policy arg fails before dialing", args: map[string]any{"review_affected_releases": "yes"},
			port: 6379, service: "redis", wantCalls: 0},
		{name: "undeclared policy arg fails before dialing", args: map[string]any{"observed_release": "4.0.2"},
			port: 6379, service: "redis", wantCalls: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var frames []string
			runtime, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{
				CapTCPExchange: func(_ context.Context, target sdk.Target, args []any) (any, error) {
					if target.Port != tc.port || len(args) != 1 {
						t.Fatalf("unexpected exchange target=%#v args=%#v", target, args)
					}
					if options, ok := args[0].(map[string]any); ok {
						if len(frames) != 0 || options["frame"] != "redis_hello" {
							t.Fatalf("unexpected HELLO exchange %#v after %v", options, frames)
						}
						frames = append(frames, "hello")
						if tc.hello == nil {
							return nil, fmt.Errorf("expected a bounded RESP3 HELLO map")
						}
						return map[string]any{"server": tc.hello.product, "version": tc.hello.version,
							"observed_at": asOf, "standard_fields": tc.hello.standard}, nil
					}
					steps, ok := args[0].([]any)
					if !ok || len(steps) != 2 || len(frames) != 1 || frames[0] != "hello" {
						t.Fatalf("unexpected session %#v after %v", args, frames)
					}
					info, _ := steps[0].([]any)
					quit, _ := steps[1].([]any)
					if len(info) != 2 || info[0] != "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n" ||
						len(quit) != 2 || quit[0] != "*1\r\n$4\r\nQUIT\r\n" {
						t.Fatalf("unexpected INFO session %#v", steps)
					}
					frames = append(frames, "info")
					return infoServerReplies(tc.info), nil
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			out, err := runtime.Execute(context.Background(), sdk.Task{
				Target: sdk.Target{Host: "127.0.0.1", Port: tc.port, Protocol: "tcp", State: "open", Service: tc.service},
				Script: sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: tc.args},
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(frames) != tc.wantCalls || out.Skipped != tc.wantSkip {
				t.Fatalf("frames=%v skipped=%v output=%+v", frames, out.Skipped, out)
			}
			if tc.wantSkip {
				return
			}
			var ids []string
			for _, finding := range out.Findings {
				ids = append(ids, finding.ID)
				if finding.ID == "redis-eol" {
					if finding.Metadata["catalog_condition_id"] != "SCRIBE-PUBLISHED-SERVER-INFO-REDIS-EOL" {
						t.Fatalf("unexpected lifecycle evidence %#v", finding.Metadata)
					}
					continue
				}
				meta := finding.Metadata
				if meta["evidence_class"] != "affected_release" || meta["review"] != true ||
					meta["product"] != "redis" || meta["match_reason"] != "prerequisites_unverified" ||
					meta["exploitation_verified"] != false || meta["backport_risk"] != false {
					t.Fatalf("unexpected review metadata %#v", meta)
				}
			}
			if !slices.Equal(ids, tc.wantIDs) {
				t.Fatalf("finding IDs=%v want %v (output %+v)", ids, tc.wantIDs, out)
			}
			if out.Verdict != "unknown" {
				t.Fatalf("verdict=%q", out.Verdict)
			}
			data, _ := out.Data.(map[string]any)
			switch {
			case tc.port == 27017:
				if data["reason"] != "evidence_limited" || data["missing_capability"] != "mongodb.buildinfo" {
					t.Fatalf("unexpected MongoDB result %#v", data)
				}
			case tc.wantData != nil:
				reviewData, _ := data["affected_release_review"].(map[string]any)
				for key, want := range tc.wantData {
					if reviewData[key] != want {
						t.Fatalf("affected_release_review[%q]=%#v want %#v (data %#v)", key, reviewData[key], want, data)
					}
				}
			default:
				if _, present := data["affected_release_review"]; present {
					t.Fatalf("default mode reported review data %#v", data)
				}
			}
			if dump := fmt.Sprintf("%+v", out); strings.Contains(dump, "canary-secret") || strings.Contains(dump, "config_file") {
				t.Fatalf("output leaked INFO config_file: %+v", out)
			}
		})
	}
}
