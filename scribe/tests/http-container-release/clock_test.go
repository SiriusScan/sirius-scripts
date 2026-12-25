package scribeclock

import (
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestHTTPContainerClock(t *testing.T) {
	target := sdk.Target{Host: "127.0.0.1", Port: 8080, Protocol: "tcp", State: "open", Service: "http"}
	for _, tc := range []clockCase{
		{"ended, day before New Year", "9.4.58.v20250814", "2026-12-31T12:00:00Z", "matched", "", "eclipse-jetty-eol"},
		{"ended, New Year", "9.4.58.v20250814", "2027-01-01T00:00:00Z", "matched", "", "eclipse-jetty-eol"},
		{"ended, months later", "11.0.26", "2027-06-01T12:00:00Z", "matched", "", "eclipse-jetty-eol"},
		{"ended, years later", "10.0.26", "2039-06-01T12:00:00Z", "matched", "", "eclipse-jetty-eol"},
		{"unlisted branch", "12.1.16", "2027-06-01T12:00:00Z", "inconclusive", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := runAt(t, "http-container-release", target, nil, map[string]any{
				"http.get": httpReply(tc.at, map[string]any{"server": []any{"Jetty(" + tc.release + ")"}}, ""),
			})
			result.check(t, tc)
			if result.observations["lifecycle_verified_on"] != "2026-12-24" {
				t.Fatalf("observations = %v", result.observations)
			}
		})
	}
}
