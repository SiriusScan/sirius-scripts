package scribeclock

import (
	"fmt"
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestSQLServerClock(t *testing.T) {
	const eol = "microsoft-sql-server-eol"
	target := sdk.Target{Host: "127.0.0.1", Port: 1433, Protocol: "tcp", State: "open", Service: "ms-sql-s"}
	for _, tc := range []clockCase{
		{"ended, day before New Year", "13.0.6500", "2026-12-31T12:00:00Z", "matched", "", eol},
		{"ended, New Year", "13.0.6500", "2027-01-01T00:00:00Z", "matched", "", eol},
		{"ended, months later", "13.0.6500", "2027-06-01T12:00:00Z", "matched", "", eol},
		{"ended, after paid updates also end", "13.0.6500", "2031-06-01T12:00:00Z", "matched", "", eol},
		{"ended service pack, last supported clock", "13.0.5893", "2037-12-31T23:59:59Z", "matched", "", eol},
		{"supported today", "14.0.3580", "2026-12-24T12:00:00Z", "not_matched", "extended_support_active", ""},
		{"supported on the horizon day", "14.0.3580", "2027-06-30T23:59:59Z", "not_matched", "extended_support_active", ""},
		{"supported after the horizon", "14.0.3580", "2027-07-01T00:00:00Z", "inconclusive", "support_calendar_outdated", ""},
		{"mainstream after the horizon", "17.0.5075", "2027-07-01T00:00:00Z", "inconclusive", "support_calendar_outdated", ""},
		{"last second of support, Pacific time", "14.0.3580", "2027-10-13T06:59:59Z", "inconclusive", "support_calendar_outdated", ""},
		{"published end date passes", "14.0.3580", "2027-10-13T07:00:00Z", "matched", "", eol},
		{"2019 before its end", "15.0.4520", "2030-01-09T07:59:59Z", "inconclusive", "support_calendar_outdated", ""},
		{"2019 after its end", "15.0.4520", "2030-01-09T08:00:00Z", "matched", "", eol},
		{"before the lower bound", "13.0.5893", "2022-12-31T23:59:59Z", "inconclusive", "unsupported_clock", ""},
		{"implausible clock", "13.0.6500", "2038-01-01T00:00:00Z", "inconclusive", "unsupported_clock", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var major, minor, build int64
			if _, err := fmt.Sscanf(tc.release, "%d.%d.%d", &major, &minor, &build); err != nil {
				t.Fatal(err)
			}
			result := runAt(t, "tds-prelogin-build", target, nil, map[string]any{"tds.prelogin": map[string]any{
				"observation_complete": true, "observed_at": tc.at, "version": tc.release,
				"major": major, "minor": minor, "build": build, "subbuild": int64(0),
				"encryption_mode": "encrypt_req", "instance_validity": int64(0),
			}})
			result.check(t, tc)
			if tc.reason != "unsupported_clock" && result.observations["policy_reviewed_on"] == nil {
				t.Fatalf("no review date in %v", result.observations)
			}
			if tc.finding != "" && !strings.HasSuffix(result.findings[0].Evidence, " Support calendar reviewed on 2026-12-24.") {
				t.Fatalf("evidence = %q", result.findings[0].Evidence)
			}
		})
	}
}
