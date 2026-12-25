package scribeclock

import (
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
)

func TestVMwareClock(t *testing.T) {
	const eol = "vmware-esxi-eol"
	builds := map[string]string{"7.0.3": "24784741", "8.0.3": "25926933", "9.0.2": "25953133", "9.1.2": "25946735"}
	target := sdk.Target{Host: "127.0.0.1", Port: 443, Protocol: "tcp", State: "open", Service: "https", TLS: true}
	for _, tc := range []clockCase{
		{"ended, day before New Year", "7.0.3", "2026-12-31T12:00:00Z", "matched", "", eol},
		{"ended, New Year", "7.0.3", "2027-01-01T00:00:00Z", "matched", "", eol},
		{"ended, months later", "7.0.3", "2027-06-01T12:00:00Z", "matched", "", eol},
		{"ended, last supported clock", "7.0.3", "2037-12-31T23:59:59Z", "matched", "", eol},
		{"supported today", "8.0.3", "2026-12-24T12:00:00Z", "not_matched", "general_support_active", ""},
		{"supported on the horizon day", "8.0.3", "2027-06-30T23:59:59Z", "not_matched", "general_support_active", ""},
		{"supported after the horizon", "8.0.3", "2027-07-01T00:00:00Z", "inconclusive", "support_calendar_outdated", ""},
		{"8.0 on its end day", "8.0.3", "2027-10-11T12:00:00Z", "inconclusive", "support_cutoff_boundary_day", ""},
		{"8.0 after its end day", "8.0.3", "2027-10-12T00:00:00Z", "matched", "", eol},
		{"9.0 after its end day", "9.0.2", "2027-09-18T00:00:00Z", "matched", "", eol},
		{"9.1 supported on the horizon day", "9.1.2", "2027-06-30T23:59:59Z", "not_matched", "general_support_active", ""},
		{"9.1 before its end month", "9.1.2", "2028-07-31T23:59:59Z", "inconclusive", "support_calendar_outdated", ""},
		{"9.1 as its end month starts", "9.1.2", "2028-08-01T00:00:00Z", "inconclusive", "support_cutoff_imprecise", ""},
		{"9.1 as its end month closes", "9.1.2", "2028-08-31T23:59:59Z", "inconclusive", "support_cutoff_imprecise", ""},
		{"9.1 after its end month", "9.1.2", "2028-09-01T00:00:00Z", "matched", "", eol},
		{"9.1 in a later January", "9.1.2", "2029-01-01T00:00:00Z", "matched", "", eol},
		{"before the lower bound", "7.0.3", "2022-12-31T23:59:59Z", "inconclusive", "unsupported_clock", ""},
		{"implausible clock", "7.0.3", "2038-01-01T00:00:00Z", "inconclusive", "unsupported_clock", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := builds[tc.release]
			result := runAt(t, "virtualization-public-build", target,
				map[string]any{"service_role": "esxi-host-management"},
				map[string]any{"vmware.about": map[string]any{
					"observation_complete": true, "observed_at": tc.at, "http_status": int64(200),
					"name": "VMware ESXi", "vendor": "VMware, Inc.", "version": tc.release, "build": build,
					"full_name": "VMware ESXi " + tc.release + " build-" + build,
					"os_type":   "vmnix-x86", "product_line_id": "embeddedEsx", "api_type": "HostAgent",
					"api_version": tc.release + ".0",
				}})
			result.check(t, tc)
			if result.observations["policy_reviewed_on"] == nil {
				t.Fatalf("no review date in %v", result.observations)
			}
			if tc.finding == "" {
				return
			}
			finding := result.findings[0]
			if !strings.HasSuffix(finding.Evidence, " Support calendar reviewed on 2026-12-24.") {
				t.Fatalf("evidence = %q", finding.Evidence)
			}
			// Broadcom published only the month for 9.1, so no day may appear.
			if tc.release == "9.1.2" && (finding.Metadata["end_of_support_date"] != "2028-08" ||
				finding.Metadata["general_support_end_date"] != "2028-08" ||
				!strings.Contains(finding.Evidence, "ended on 2028-08. ")) {
				t.Fatalf("9.1 end date is not the published month: %q %v", finding.Evidence, finding.Metadata)
			}
		})
	}
}
