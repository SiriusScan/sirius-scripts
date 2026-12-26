package scribeclock

import (
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestMySQLClock(t *testing.T) {
	const mysql, maria, outdated = "mysql-server-eol", "mariadb-server-eol", "support_calendar_outdated"
	target := sdk.Target{Host: "127.0.0.1", Port: 3306, Protocol: "tcp", State: "open", Service: "mysql"}
	for _, tc := range []clockCase{
		{"MySQL ended, day before New Year", "8.0.46-community", "2026-12-31T23:59:59Z", "matched", "", mysql},
		{"MySQL ended, New Year", "8.0.46-community", "2027-01-01T00:00:00Z", "matched", "", mysql},
		{"MySQL ended, months later", "5.7.44-commercial", "2027-06-01T12:00:00Z", "matched", "", mysql},
		{"MySQL ended, years later", "5.7.44-commercial", "2037-12-31T23:59:59Z", "matched", "", mysql},
		{"MariaDB ended, New Year", "5.5.5-10.6.28-MariaDB", "2027-01-01T00:00:00Z", "matched", "", maria},
		{"MariaDB ended, years later", "12.2.2-MariaDB", "2031-06-01T12:00:00Z", "matched", "", maria},

		{"LTS today", "8.4.13-community", "2026-12-24T12:00:00Z", "not_matched", "", ""},
		{"LTS on the horizon", "8.4.13-community", "2027-06-30T23:59:59Z", "not_matched", "", ""},
		{"LTS after the horizon", "8.4.13-community", "2027-07-01T00:00:00Z", "inconclusive", outdated, ""},
		{"9.7 LTS after the horizon", "9.7.4-community", "2027-07-01T00:00:00Z", "inconclusive", outdated, ""},
		{"Innovation on its recheck day", "26.10.0-community", "2027-01-18T23:59:59Z", "not_matched", "", ""},
		{"Innovation after its recheck day", "26.10.0-community", "2027-01-19T00:00:00Z", "inconclusive", outdated, ""},
		{"rolling on its recheck day", "13.1.2-MariaDB", "2027-02-03T23:59:59Z", "not_matched", "", ""},
		{"rolling after its recheck day", "13.1.2-MariaDB", "2027-02-04T00:00:00Z", "inconclusive", outdated, ""},

		{"rolling before its successor", "13.0.2-MariaDB", "2026-11-22T23:59:59Z", "not_matched", "", ""},
		{"rolling after its successor", "13.0.2-MariaDB", "2026-11-23T00:00:00Z", "matched", "", maria},
		{"published end ahead", "10.11.20-MariaDB", "2027-06-30T12:00:00Z", "not_matched", "", ""},
		{"published end ahead, past the horizon", "10.11.20-MariaDB", "2028-02-15T23:59:59Z", "inconclusive", outdated, ""},
		{"published end reached", "10.11.20-MariaDB", "2028-02-16T00:00:00Z", "matched", "", maria},

		{"clock too early", "5.7.44-commercial", "2022-12-31T23:59:59Z", "inconclusive", "unsupported_clock", ""},
		{"clock too late", "5.7.44-commercial", "2038-01-01T00:00:00Z", "inconclusive", "unsupported_clock", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runAt(t, "mysql-greeting", target, nil, map[string]any{"tcp.exchange": map[string]any{
				"server_version": tc.release, "observed_at": tc.at,
			}})
			got.check(t, tc)
			if got.observations != nil && got.observations["policy_reviewed_on"] == nil {
				t.Fatalf("observation does not state when its calendar was reviewed: %v", got.observations)
			}
		})
	}
}
