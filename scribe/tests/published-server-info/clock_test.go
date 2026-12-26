package scribeclock

import (
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestRedisClock(t *testing.T) {
	target := sdk.Target{Host: "127.0.0.1", Port: 6379, Protocol: "tcp", State: "open", Service: "redis"}
	for _, tc := range []clockCase{
		{"ended, day before New Year", "7.0.15", "2026-12-31T12:00:00Z", "matched", "", "redis-eol"},
		{"ended, New Year", "7.0.15", "2027-01-01T00:00:00Z", "matched", "", "redis-eol"},
		{"ended, months later", "7.0.15", "2027-06-01T12:00:00Z", "matched", "", "redis-eol"},
		{"ended, years later", "6.0.20", "2037-12-31T23:59:59Z", "matched", "", "redis-eol"},
		{"before the policy snapshot", "7.0.15", "2026-08-18T03:15:57Z", "inconclusive", "policy_snapshot_outside_scan_time", ""},
		{"implausible clock", "7.0.15", "2038-01-01T00:00:00Z", "inconclusive", "unsupported_clock", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runAt(t, "published-server-info", target, nil, map[string]any{"tcp.exchange": map[string]any{
				"server": "redis", "version": tc.release, "standard_fields": true, "observed_at": tc.at,
			}}).check(t, tc)
		})
	}
}
