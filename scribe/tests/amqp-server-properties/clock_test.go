package scribeclock

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

// rabbitRunAt returns the module's own output, because its status is
// data.lifecycle_status and the shared harness reads data.outcome.
func rabbitRunAt(t *testing.T, release, day string) (map[string]any, []sdk.Finding) {
	t.Helper()
	source, err := os.ReadFile(filepath.Join(os.Getenv("SCRIBE_CLOCK_REPO"), "scribe", "amqp-server-properties.lua"))
	if err != nil {
		t.Fatal(err)
	}
	negotiate := func(context.Context, sdk.Target, []any) (any, error) {
		return map[string]any{
			"observation_complete": true, "protocol_version": "0-9-1",
			"product": "RabbitMQ", "release": release, "observed_on": day,
		}, nil
	}
	runtime, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{"amqp.negotiate": negotiate}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := runtime.Execute(context.Background(), sdk.Task{
		Target: sdk.Target{Host: "127.0.0.1", Port: 5672, Protocol: "tcp", State: "open", Service: "amqp"},
		Script: sdk.Script{ID: "amqp-server-properties", Dialect: sdk.Sirius, Source: source},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != sdk.Unknown {
		t.Fatalf("verdict = %q, want unknown", out.Verdict)
	}
	data, _ := out.Data.(map[string]any)
	return data, out.Findings
}

func TestRabbitMQClock(t *testing.T) {
	for _, tc := range []struct{ name, release, day, status string }{
		{"ended, day before New Year", "4.2.9", "2026-12-31", "ended"},
		{"ended, New Year", "4.2.9", "2027-01-01", "ended"},
		{"ended, months later", "4.2.9", "2027-06-01", "ended"},
		{"ended, years later", "3.12.14", "2035-06-01", "ended"},
		{"supported at the review", "4.4.2", "2026-12-24", "supported"},
		{"supported on the horizon day", "4.4.2", "2027-06-30", "supported"},
		{"supported after the horizon", "4.4.2", "2027-07-01", "support_calendar_outdated"},
		{"last supported day after the horizon", "4.4.2", "2027-07-31", "support_calendar_outdated"},
		{"published end passed after the horizon", "4.4.2", "2027-08-01", "ended"},
		{"last supported day before the horizon", "4.3.9", "2027-01-31", "supported"},
		{"published end passed", "4.3.9", "2027-02-01", "ended"},
		{"published end passed long ago", "4.3.9", "2031-01-01", "ended"},
		{"before the release was published", "4.4.2", "2026-12-06", "policy_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, findings := rabbitRunAt(t, tc.release, tc.day)
			if data["lifecycle_status"] != tc.status {
				t.Fatalf("lifecycle_status = %v, want %q", data["lifecycle_status"], tc.status)
			}
			if tc.status == "ended" {
				if len(findings) != 1 || findings[0].ID != "rabbitmq-eol" ||
					findings[0].Metadata["policy_reviewed_on"] != "2026-12-24" ||
					findings[0].Metadata["upstream_support_ended"] != true ||
					!strings.HasSuffix(findings[0].Evidence, "Support calendar reviewed on 2026-12-24.") {
					t.Fatalf("unexpected findings %+v", findings)
				}
				return
			}
			if len(findings) != 0 {
				t.Fatalf("unexpected findings %+v", findings)
			}
			if tc.status == "policy_unavailable" {
				return
			}
			lifecycle, _ := data["lifecycle"].(map[string]any)
			if lifecycle["policy_reviewed_on"] != "2026-12-24" {
				t.Fatalf("lifecycle does not state its review date: %v", lifecycle)
			}
			if ended, stated := lifecycle["upstream_support_ended"]; stated != (tc.status == "supported") || stated && ended != false {
				t.Fatalf("unexpected upstream_support_ended in %v", lifecycle)
			}
		})
	}
}
