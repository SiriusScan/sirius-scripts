package scribeclock

import (
	"fmt"
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

const webSiteinfo = `{"batchcomplete":true,"query":{"general":{
	"mainpage":"Main Page","sitename":"Test","base":"http://fixture.example/wiki/Main_Page",
	"generator":"MediaWiki %s","lang":"en","server":"http://fixture.example","servername":"fixture.example",
	"articlepath":"/wiki/$1","script":"/w/index.php","wikiid":"fixture","rtl":false,"timeoffset":0,"fallback":[]
}}}`

func webCheck(t *testing.T, args, replies map[string]any, tc clockCase) {
	t.Helper()
	target := sdk.Target{Host: "127.0.0.1", Port: 8080, Protocol: "tcp", State: "open", Service: "http"}
	result := runAt(t, "web-published-release", target, args, replies)
	result.check(t, tc)
	if tc.finding != "" && !strings.HasSuffix(result.findings[0].Evidence, "Support calendar reviewed on 2026-12-24.") {
		t.Fatalf("evidence = %q", result.findings[0].Evidence)
	}
	if (tc.outcome != "inconclusive" || tc.reason == "support_calendar_outdated") &&
		result.observations["policy_reviewed_on"] != "2026-12-24" {
		t.Fatalf("observations = %v", result.observations)
	}
}

func TestWebMediaWikiClock(t *testing.T) {
	const outdated = "support_calendar_outdated"
	for _, tc := range []clockCase{
		{"ended, day before New Year", "1.44.6", "2026-12-31T12:00:00Z", "matched", "", "mediawiki-eol"},
		{"ended, New Year", "1.44.6", "2027-01-01T00:00:00Z", "matched", "", "mediawiki-eol"},
		{"ended, months later", "1.44.6", "2027-06-01T12:00:00Z", "matched", "", "mediawiki-eol"},
		{"ended, years later", "1.42.7", "2039-06-01T12:00:00Z", "matched", "", "mediawiki-eol"},
		{"within the end month", "1.45.10", "2026-12-30T12:00:00Z", "inconclusive", "insufficient_evidence", ""},
		{"end month over", "1.45.10", "2027-01-01T00:00:00Z", "matched", "", "mediawiki-eol"},
		{"end month long over", "1.45.10", "2027-06-01T12:00:00Z", "matched", "", "mediawiki-eol"},
		{"supported at the review", "1.47.2", "2026-12-24T12:00:00Z", "not_matched", "", ""},
		{"supported on the horizon day", "1.47.2", "2027-06-30T23:59:59Z", "not_matched", "", ""},
		{"supported after the horizon", "1.47.2", "2027-07-01T00:00:00Z", "inconclusive", outdated, ""},
		{"1.46 on the horizon day", "1.46.6", "2027-06-30T12:00:00Z", "not_matched", "", ""},
		{"1.46 within its end month", "1.46.6", "2027-07-15T12:00:00Z", "inconclusive", "insufficient_evidence", ""},
		{"1.46 ended after the horizon", "1.46.6", "2027-08-01T00:00:00Z", "matched", "", "mediawiki-eol"},
		{"1.43 after the horizon", "1.43.15", "2027-11-30T12:00:00Z", "inconclusive", outdated, ""},
		{"1.43 ended after the horizon", "1.43.15", "2028-01-01T00:00:00Z", "matched", "", "mediawiki-eol"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			webCheck(t, map[string]any{"siteinfo_path": "/w/api.php"}, map[string]any{
				"http.get": httpReply(tc.at, map[string]any{"content-type": []any{"application/json"}},
					fmt.Sprintf(webSiteinfo, tc.release)),
			}, tc)
		})
	}
}

func TestWebDrupalClock(t *testing.T) {
	for _, tc := range []clockCase{
		{"ended, day before New Year", "9", "2026-12-31T12:00:00Z", "matched", "", "drupal-core-eol"},
		{"ended, New Year", "9", "2027-01-01T00:00:00Z", "matched", "", "drupal-core-eol"},
		{"ended, months later", "9", "2027-06-01T12:00:00Z", "matched", "", "drupal-core-eol"},
		{"ended, years later", "8", "2039-06-01T12:00:00Z", "matched", "", "drupal-core-eol"},
		{"unlisted major", "11", "2027-07-01T00:00:00Z", "inconclusive", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			webCheck(t, map[string]any{"drupal_path": "/"}, map[string]any{
				"http.get": httpReply(tc.at, map[string]any{
					"content-type": []any{"text/html; charset=UTF-8"},
					"x-generator":  []any{"Drupal " + tc.release + " (https://www.drupal.org)"},
				}, "<html></html>"),
			}, tc)
		})
	}
}

func TestWebZabbixClock(t *testing.T) {
	for _, tc := range []clockCase{
		{"7.2 before the unsupported notice", "7.2.15", "2026-12-10T12:00:00Z", "inconclusive", "", ""},
		{"7.2 unsupported, day before New Year", "7.2.15", "2026-12-31T12:00:00Z", "matched", "", "zabbix-eol"},
		{"7.2 unsupported, New Year", "7.2.15", "2027-01-01T00:00:00Z", "matched", "", "zabbix-eol"},
		{"7.2 unsupported, after the horizon", "7.2.15", "2027-07-01T00:00:00Z", "matched", "", "zabbix-eol"},
		{"7.2 unsupported, years later", "7.2.15", "2039-06-01T12:00:00Z", "matched", "", "zabbix-eol"},
		{"6.0 supported at the review", "6.0.49", "2026-12-24T12:00:00Z", "not_matched", "", ""},
		{"6.0 before its published end", "6.0.49", "2027-02-27T12:00:00Z", "not_matched", "", ""},
		{"6.0 on its published end", "6.0.49", "2027-02-28T12:00:00Z", "inconclusive", "", ""},
		{"6.0 past its published end", "6.0.49", "2027-03-01T00:00:00Z", "matched", "", "zabbix-eol"},
		{"6.0 ended, years later", "6.0.49", "2031-06-01T12:00:00Z", "matched", "", "zabbix-eol"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			methods, allowed := "POST,OPTIONS", "Content-Type,Authorization"
			if strings.HasPrefix(tc.release, "6.0.") {
				methods, allowed = "POST", "Content-Type"
			}
			webCheck(t, map[string]any{"zabbix_api_path": "/api_jsonrpc.php"}, map[string]any{
				"http.post": httpReply(tc.at, map[string]any{
					"content-type":                 []any{"application/json"},
					"access-control-allow-origin":  []any{"*"},
					"access-control-max-age":       []any{"1000"},
					"access-control-allow-methods": []any{methods},
					"access-control-allow-headers": []any{allowed},
				}, `{"jsonrpc":"2.0","result":"`+tc.release+`","id":1}`),
			}, tc)
		})
	}
}
