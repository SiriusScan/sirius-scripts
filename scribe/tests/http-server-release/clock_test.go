package scribeclock

import (
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestHTTPServerClock(t *testing.T) {
	target := sdk.Target{Host: "127.0.0.1", Port: 80, Protocol: "tcp", State: "open", Service: "http"}
	const (
		active   = "active_upstream_branch_supported"
		outdated = "support_calendar_outdated"
		ended    = "upstream_eol_observed"
		noRule   = "no_applicable_release_rule_matched"
		apache   = "apache-http-server-eol"
	)
	for _, tc := range []clockCase{
		{"nginx ended, day before New Year", "nginx/1.28.3", "2026-12-31T12:00:00Z", "matched", ended, "nginx-eol"},
		{"nginx ended, New Year", "nginx/1.28.3", "2027-01-01T00:00:00Z", "matched", ended, "nginx-eol"},
		{"nginx ended, months later", "nginx/1.29.8", "2027-06-01T12:00:00Z", "matched", ended, "nginx-eol"},
		{"nginx ended, years later", "nginx/1.18.0", "2041-06-01T12:00:00Z", "matched", ended, "nginx-eol"},
		{"nginx stable, review day", "nginx/1.30.9", "2026-12-24T12:00:00Z", "not_matched", active, ""},
		{"nginx stable, horizon day", "nginx/1.30.9", "2027-04-10T23:59:59Z", "not_matched", active, ""},
		{"nginx stable, after the horizon", "nginx/1.30.9", "2027-04-11T00:00:00Z", "inconclusive", outdated, ""},
		{"nginx mainline, review day", "nginx/1.31.11", "2026-12-24T12:00:00Z", "not_matched", active, ""},
		{"nginx mainline, horizon day", "nginx/1.31.11", "2027-04-23T23:59:59Z", "not_matched", active, ""},
		{"nginx mainline, after the horizon", "nginx/1.31.11", "2027-04-24T00:00:00Z", "inconclusive", outdated, ""},
		{"nginx before the release", "nginx/1.30.9", "2026-12-08T12:00:00Z", "inconclusive", "clock_before_release", ""},
		{"apache ended, day before New Year", "Apache/2.2.34", "2026-12-31T12:00:00Z", "matched", ended, apache},
		{"apache ended, New Year", "Apache/2.2.34", "2027-01-01T00:00:00Z", "matched", ended, apache},
		{"apache ended, months later", "Apache/2.2.34", "2027-06-01T12:00:00Z", "matched", ended, apache},
		{"apache ended, years later", "Apache/2.0.65", "2041-06-01T12:00:00Z", "matched", ended, apache},
		{"apache 2.4, review day", "Apache/2.4.72", "2026-12-24T12:00:00Z", "not_matched", noRule, ""},
		{"apache 2.4, horizon day", "Apache/2.4.72", "2027-06-30T23:59:59Z", "not_matched", noRule, ""},
		{"apache 2.4, after the horizon", "Apache/2.4.72", "2027-07-01T00:00:00Z", "inconclusive", outdated, ""},
		{"apache 2.4, years later", "Apache/2.4.72", "2031-06-01T12:00:00Z", "inconclusive", outdated, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runAt(t, "http-server-release", target, nil, map[string]any{
				"http.head": httpReply(tc.at, map[string]any{"server": []any{tc.release}}, ""),
			})
			got.check(t, tc)
			if got.observations["policy_reviewed_on"] != "2026-12-24" {
				t.Fatalf("observations = %v", got.observations)
			}
			if tc.finding != "" && !strings.HasSuffix(got.findings[0].Evidence, "Support calendar reviewed on 2026-12-24.") {
				t.Fatalf("evidence = %q", got.findings[0].Evidence)
			}
		})
	}
}
