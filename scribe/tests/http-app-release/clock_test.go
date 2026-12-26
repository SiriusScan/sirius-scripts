package scribeclock

import (
	"fmt"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestElasticsearchClock(t *testing.T) {
	const eol = "elasticsearch-eol"
	const outdated = "support_calendar_outdated"
	// Build hashes from Elastic's release tags. A build date only has to precede publication.
	builds := map[string][2]string{
		"7.17.29": {"580aff1a0064ce4c93293aaab6fcc55e22c10d1c", "2025-06-19T01:37:57.847711500Z"},
		"8.18.0":  {"04e979aa50b657bebd4a0937389308de82c2bdad", "2025-04-10T10:09:16.444104780Z"},
		"8.19.0":  {"93788a8c2882eb5b606510680fac214cff1c7a22", "2025-07-23T22:10:18.138212839Z"},
		"8.19.27": {"5d1577a0c2f953c0d874566f035376d893662d3b", "2026-12-16T20:23:11Z"},
		"9.4.0":   {"2e8528e92361c3399724226deaf2b46f933e925b", "2026-05-01T00:00:00Z"},
		"9.5.8":   {"2097d40679e90ca9c27e06bbe7f2c831fc68c213", "2026-12-09T19:20:42Z"},
		"9.5.9":   {"1bafa8e5d61acbf87d126443807d3bf50e694aab", "2026-12-17T18:04:42Z"},
		"9.6.0":   {"652adcbb4f0ec11fa3948fb0a1a1192149dcc5cf", "2026-12-01T21:35:14.664057884Z"},
	}
	target := sdk.Target{Host: "127.0.0.1", Port: 9200, Protocol: "tcp", State: "open", Service: "http"}
	const within, past, unknown = "within_published_term", "past_published_term", "unknown"
	for _, tc := range []struct {
		clockCase
		support string // vendor_support_term, empty when no lifecycle was observed
	}{
		{clockCase{"no clock", "8.18.0", "", "inconclusive", "", ""}, ""},
		{clockCase{"before publication", "8.18.0", "2025-04-01T00:00:00Z", "inconclusive", "", ""}, ""},
		{clockCase{"day before a past cutoff", "8.18.0", "2025-10-22T23:59:59Z", "not_matched", "", ""}, within},
		{clockCase{"past cutoff day", "8.18.0", "2025-10-23T00:00:00Z", "inconclusive", "insufficient_evidence", ""}, within},
		{clockCase{"day after a past cutoff", "8.18.0", "2025-10-24T00:00:00Z", "matched", "", eol}, within},

		{clockCase{"ended, day before New Year", "7.17.29", "2026-12-31T12:00:00Z", "matched", "", eol}, past},
		{clockCase{"ended, New Year", "7.17.29", "2027-01-01T00:00:00Z", "matched", "", eol}, past},
		{clockCase{"ended, months later", "7.17.29", "2027-06-01T12:00:00Z", "matched", "", eol}, past},
		{clockCase{"ended, years later", "7.17.29", "2039-06-01T12:00:00Z", "matched", "", eol}, past},
		{clockCase{"ended 9.x minor", "9.4.0", "2026-12-24T12:00:00Z", "matched", "", eol}, within},
		{clockCase{"ended 9.x minor past the major's floor", "9.4.0", "2028-04-15T00:00:00Z", "matched", "", eol}, unknown},

		{clockCase{"8.19 today", "8.19.27", "2026-12-24T12:00:00Z", "not_matched", "", ""}, within},
		{clockCase{"8.19 day before the cutoff", "8.19.0", "2027-01-14T23:59:59Z", "not_matched", "", ""}, within},
		{clockCase{"8.19 cutoff day", "8.19.0", "2027-01-15T12:00:00Z", "inconclusive", "insufficient_evidence", ""}, within},
		{clockCase{"8.19 day after the cutoff", "8.19.0", "2027-01-16T00:00:00Z", "matched", "", eol}, within},
		{clockCase{"8.19 last support day", "8.19.0", "2027-07-15T23:59:59Z", "matched", "", eol}, unknown},
		{clockCase{"8.19 past support and horizon", "8.19.0", "2027-07-20T12:00:00Z", "matched", "", eol}, past},

		{clockCase{"9.5 today", "9.5.9", "2026-12-24T12:00:00Z", "not_matched", "", ""}, within},
		{clockCase{"9.5 horizon day", "9.5.8", "2027-03-02T23:59:59Z", "not_matched", "", ""}, within},
		{clockCase{"9.5 after its horizon", "9.5.9", "2027-03-03T00:00:00Z", "inconclusive", outdated, ""}, within},
		{clockCase{"9.6 today", "9.6.0", "2026-12-24T12:00:00Z", "not_matched", "", ""}, within},
		{clockCase{"9.6 horizon day", "9.6.0", "2027-05-25T23:59:59Z", "not_matched", "", ""}, within},
		{clockCase{"9.6 after its horizon", "9.6.0", "2027-05-26T00:00:00Z", "inconclusive", outdated, ""}, within},
		{clockCase{"9.6 past the major's floor", "9.6.0", "2028-04-15T00:00:00Z", "inconclusive", outdated, ""}, unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := builds[tc.release]
			body := fmt.Sprintf(`{"name":"node","cluster_name":"elastic","cluster_uuid":"mJt0P152S32PusgZ4SlxUw",
				"tagline":"You Know, for Search","version":{"number":"%s","build_flavor":"default",
				"build_type":"docker","build_hash":"%s","build_date":"%s","build_snapshot":false,
				"lucene_version":"9.12.1","minimum_wire_compatibility_version":"7.17.0",
				"minimum_index_compatibility_version":"7.0.0"}}`, tc.release, build[0], build[1])
			// The Date header is the server's claim and must not be used as the clock.
			got := runAt(t, "http-app-release", target, nil, map[string]any{"http.get": httpReply(tc.at, map[string]any{
				"content-type":      []any{"application/json;charset=UTF-8"},
				"x-elastic-product": []any{"Elasticsearch"},
				"date":              []any{"Mon, 18 Jul 2039 00:00:00 GMT"},
			}, body)})
			got.check(t, tc.clockCase)
			if tc.support == "" {
				return
			}
			if got.observations["vendor_support_term"] != tc.support ||
				got.observations["deployment_support"] != "unknown" ||
				got.observations["policy_reviewed_on"] == nil {
				t.Fatalf("observations = %v, want support term %q", got.observations, tc.support)
			}
		})
	}
}
