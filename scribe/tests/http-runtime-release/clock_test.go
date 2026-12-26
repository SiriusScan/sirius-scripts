package scribeclock

import (
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestPHPClock(t *testing.T) {
	target := sdk.Target{Host: "127.0.0.1", Port: 80, Protocol: "tcp", State: "open", Service: "http"}
	args := map[string]any{"path": "/", "runtime_role": "php-application"}
	const outdated = "support_calendar_outdated"
	for _, tc := range []clockCase{
		{"ended, day before New Year", "8.1.34", "2026-12-31T12:00:00Z", "matched", "", "php-runtime-eol"},
		{"ended, New Year", "8.1.34", "2027-01-01T00:00:00Z", "matched", "", "php-runtime-eol"},
		{"ended, months later", "8.1.34", "2027-06-01T12:00:00Z", "matched", "", "php-runtime-eol"},
		{"ended, years later", "5.6.40", "2041-06-01T12:00:00Z", "matched", "", "php-runtime-eol"},
		{"published cutoff, day before", "8.2.37", "2026-12-30T23:59:59Z", "not_matched", "", ""},
		{"published cutoff, that day", "8.2.37", "2026-12-31T12:00:00Z", "inconclusive", "", ""},
		{"published cutoff, day after", "8.2.37", "2027-01-01T00:00:00Z", "matched", "", "php-runtime-eol"},
		{"published cutoff, second day after", "8.2.37", "2027-01-02T12:00:00Z", "matched", "", "php-runtime-eol"},
		{"published cutoff, years later", "8.2.0", "2031-06-01T12:00:00Z", "matched", "", "php-runtime-eol"},
		{"supported, review day", "8.6.1", "2026-12-24T12:00:00Z", "not_matched", "", ""},
		{"supported, horizon day", "8.3.38", "2027-06-30T23:59:59Z", "not_matched", "", ""},
		{"supported, after the horizon", "8.3.38", "2027-07-01T00:00:00Z", "inconclusive", outdated, ""},
		{"later cutoff, after the horizon", "8.3.38", "2028-01-01T00:00:00Z", "matched", "", "php-runtime-eol"},
		{"before the release", "8.5.14", "2026-12-16T12:00:00Z", "inconclusive", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runAt(t, "http-runtime-release", target, args, map[string]any{
				"http.get": httpReply(tc.at, map[string]any{"x-powered-by": []any{"PHP/" + tc.release}}, ""),
			})
			got.check(t, tc)
			if tc.reason == "" && got.reason == outdated {
				t.Fatalf("unexpected reason %q", got.reason)
			}
			if tc.finding != "" && !strings.HasSuffix(got.findings[0].Evidence, "Support calendar reviewed on 2026-12-24.") {
				t.Fatalf("evidence = %q", got.findings[0].Evidence)
			}
		})
	}
}
