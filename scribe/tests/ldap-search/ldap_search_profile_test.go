package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

const (
	ldapSearchIP     = "127.0.0.1"
	ldapSearchID     = "ldap-search"
	ldapSearchCanary = "dc=private-naming-context"
	ldapSearchField  = "naming_contexts_count"
)

type ldapSearchLogger struct {
	memoryScanLogger
	metadata map[string]any
}

func (l *ldapSearchLogger) LogToolExecution(_ string, _ string, tool string, _ time.Duration, _ bool, metadata map[string]any) {
	if tool == scribe.SourceName {
		l.metadata = metadata
	}
}

func ldapSearchTLV(tag byte, fields ...[]byte) []byte {
	body := bytes.Join(fields, nil)
	if len(body) < 128 {
		return append([]byte{tag, byte(len(body))}, body...)
	}
	return append([]byte{tag, 0x82, byte(len(body) >> 8), byte(len(body))}, body...)
}

func ldapSearchMessage(tag byte, fields ...[]byte) []byte {
	return ldapSearchTLV(0x30, ldapSearchTLV(0x02, []byte{1}), ldapSearchTLV(tag, fields...))
}

func ldapSearchReply(attributePresent bool, values ...string) []byte {
	var attribute []byte
	if attributePresent {
		var encodedValues [][]byte
		for _, value := range values {
			encodedValues = append(encodedValues, ldapSearchTLV(0x04, []byte(value)))
		}
		attribute = ldapSearchTLV(0x30, ldapSearchTLV(0x04, []byte("namingContexts")), ldapSearchTLV(0x31, encodedValues...))
	}
	entry := ldapSearchMessage(0x64, ldapSearchTLV(0x04), ldapSearchTLV(0x30, attribute))
	done := ldapSearchMessage(0x65, ldapSearchTLV(0x0a, []byte{0}), ldapSearchTLV(0x04), ldapSearchTLV(0x04))
	return append(entry, done...)
}

func TestLDAPSearchSavedProfile(t *testing.T) {
	ctx := t.Context()
	catalog := scribe.NewCatalog(os.Getenv("LDAP_SEARCH_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	t.Run("Lua output contract", testLDAPSearchLuaOutput)
	for _, tc := range []struct {
		name                                                   string
		reply                                                  []byte
		observed                                               bool
		count                                                  int64
		tls, wrongIP, wrongPort, forged, missingArgs, disabled bool
	}{
		{name: "two contexts", reply: ldapSearchReply(true, ldapSearchCanary, "dc=second"), observed: true, count: 2},
		{name: "omitted attribute", reply: ldapSearchReply(false), observed: true},
		{name: "empty value set", reply: ldapSearchReply(true), observed: true},
		{name: "missing reply", reply: []byte{}},
		{name: "malformed reply", reply: []byte{0x30, 0x80}},
		{name: "oversized reply", reply: ldapSearchReply(true, strings.Repeat("x", 4096))},
		{name: "TLS target", tls: true},
		{name: "wrong endpoint IP", wrongIP: true},
		{name: "wrong endpoint port", wrongPort: true},
		{name: "missing args", missingArgs: true},
		{name: "disabled dispatch", disabled: true},
		{name: "forged args", forged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener := ldapSearchListen(t)
			port := listener.Addr().(*net.TCPAddr).Port
			decoy := ldapSearchListen(t)
			decoyPort := decoy.Addr().(*net.TCPAddr).Port
			t.Setenv("SIRIUS_API_KEY_FILE", "")
			t.Setenv("SIRIUS_API_KEY", "fixture-key")
			selectedIP, selectedPort := ldapSearchIP, port
			if tc.wrongIP {
				selectedIP = "127.0.0.2"
			}
			if tc.wrongPort {
				selectedPort = 1
				for selectedPort == port || selectedPort == decoyPort {
					selectedPort++
				}
			}
			args := map[string]json.RawMessage{
				"endpoint_ip":   json.RawMessage(fmt.Sprintf("%q", selectedIP)),
				"endpoint_port": json.RawMessage(fmt.Sprint(selectedPort)),
			}
			if tc.forged {
				args[ldapSearchField] = json.RawMessage("17")
			}
			if tc.missingArgs {
				delete(args, "endpoint_port")
			}
			profile := Template{ID: "ldap-search-profile", Name: "LDAP search fixture", Type: CustomTemplate}
			profile.ScanOptions.ScanTypes = []string{"vulnerability"}
			if !tc.disabled {
				profile.EnabledScripts = []string{"scribe:" + ldapSearchID}
				profile.ScribePolicyArgs = scribe.ProfilePolicyArgs{ldapSearchID: args}
			}
			logger := &ldapSearchLogger{}
			manager := &ScanManager{
				logger: logger, scribe: &scribeRuntime{catalog: catalog, runner: runner},
				apiBaseURL: "http://127.0.0.1", apiHTTPClient: inventoryFixtureClient(500, "{}"),
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID},
				func(context.Context, string) (*Template, error) { return &profile, nil }, manager.scribeResolver(), nil)
			facts := scribe.HostFacts{IP: ldapSearchIP, Ports: []scribe.PortFact{
				{Port: port, Protocol: "tcp", State: "open", Service: "ldap", TLS: tc.tls},
				{Port: decoyPort, Protocol: "tcp", State: "open", Service: "ldap"},
			}}
			if tc.forged {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("expected profile admission to reject forged arguments, got %v", err)
				}
				records, _, err := runner.RunForHost(ctx, facts, scribe.Selection{
					IDs: []string{ldapSearchID}, PolicyArgs: profile.ScribePolicyArgs,
				})
				if len(records) != 0 || err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("expected RunForHost to reject forged arguments, got %v, %v", records, err)
				}
				ldapSearchIdle(t, listener)
				ldapSearchIdle(t, decoy)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := []scribe.EndpointObservation(nil)
			if !tc.disabled {
				want = []scribe.EndpointObservation{
					{ModuleID: ldapSearchID, Port: port, Protocol: "tcp", Outcome: "inconclusive"},
					{ModuleID: ldapSearchID, Port: decoyPort, Protocol: "tcp", Outcome: "inconclusive"},
				}
				if tc.observed {
					want[0].Outcome = "observed"
					want[0].Observations = map[string]any{ldapSearchField: tc.count}
				}
			}
			selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}
			ldapSearchExchange(t, listener, decoy, tc.reply, func() {
				records, summary, err := runner.RunForHost(ctx, facts, selection)
				if err != nil || len(records) != 0 || summary.Records != 0 || summary.Failed != 0 ||
					summary.Completed != len(want) || summary.Skipped != 0 {
					t.Fatalf("RunForHost records=%v summary=%+v err=%v", records, summary, err)
				}
				ldapSearchCheckRows(t, summary.EndpointObservations, want)
			})

			manager.scribeSelection, manager.scribePolicyArgs = plan.scribeSelection, plan.scribePolicyArgs
			host := sirius.Host{IP: ldapSearchIP, Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "ldap"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ldap"},
			}}
			var details []nmap.PortDetail
			if tc.tls {
				details = []nmap.PortDetail{{Port: port, Protocol: "tcp", Tunnel: "ssl"}}
			}
			ldapSearchExchange(t, listener, decoy, tc.reply, func() {
				reports := inventoryReportTally{}
				manager.forHostPorts("").runScribePhase(ctx, host.IP, host, details, nil, &reports)
				if tc.disabled {
					if logger.metadata != nil {
						t.Fatalf("disabled module logged an execution: %v", logger.metadata)
					}
					return
				}
				metadata := logger.metadata
				if metadata["records"] != 0 || metadata["failed"] != 0 || metadata["skipped"] != 0 ||
					metadata["completed"] != len(want) {
					t.Fatalf("unexpected Scribe execution: %v", metadata)
				}
				rows, ok := metadata["endpoint_observations"].([]scribe.EndpointObservation)
				if !ok {
					t.Fatalf("invalid endpoint observations: %#v", metadata["endpoint_observations"])
				}
				ldapSearchCheckRows(t, rows, want)
				ldapSearchCheckPrivacy(t, metadata)
			})
		})
	}
}

func testLDAPSearchLuaOutput(t *testing.T) {
	source, err := os.ReadFile(filepath.Join(os.Getenv("LDAP_SEARCH_REPO"), "scribe", "ldap-search.lua"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reason                     string
		forged, disabled, transportError bool
		response                         any
		wantCalls                        int
		wantCount                        int64
	}{
		{name: "forged argument bypassing admission", reason: "invalid_args", forged: true},
		{name: "dispatch unavailable", reason: "transport_error", disabled: true},
		{name: "transport error", reason: "transport_error", transportError: true, wantCalls: 1},
		{name: "incomplete reply", reason: "incomplete_reply", response: map[string]any{"complete": false}, wantCalls: 1},
		{name: "negative count", reason: "incomplete_reply", response: map[string]any{"complete": true, ldapSearchField: int64(-1)}, wantCalls: 1},
		{name: "over-cap count", reason: "incomplete_reply", response: map[string]any{"complete": true, ldapSearchField: int64(1048577)}, wantCalls: 1},
		{name: "noninteger count", reason: "incomplete_reply", response: map[string]any{"complete": true, ldapSearchField: 1.5}, wantCalls: 1},
		{name: "at cap count", reason: "observed", response: map[string]any{"complete": true, ldapSearchField: int64(1048576)}, wantCalls: 1, wantCount: 1048576},
		{name: "measured zero", reason: "observed", response: map[string]any{"complete": true, ldapSearchField: int64(0)}, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"endpoint_ip": ldapSearchIP, "endpoint_port": int64(389)}
			if tc.forged {
				args[ldapSearchField] = int64(42)
			}
			calls := 0
			var functions map[string]sdk.Function
			if !tc.disabled {
				functions = map[string]sdk.Function{scribe.CapLDAPRootDSE: func(_ context.Context, _ sdk.Target, args []any) (any, error) {
					calls++
					if !reflect.DeepEqual(args, []any{ldapSearchField}) {
						t.Errorf("unexpected capability args: %v", args)
					}
					if tc.transportError {
						return nil, fmt.Errorf("%s", ldapSearchCanary)
					}
					return tc.response, nil
				}}
			}
			runtime, err := lua54.NewNative(lua54.Options{Functions: functions})
			if err != nil {
				t.Fatal(err)
			}
			out, err := runtime.Execute(t.Context(), sdk.Task{
				Script: sdk.Script{ID: ldapSearchID, Dialect: sdk.Sirius, Source: source, Args: args},
				Target: sdk.Target{Host: ldapSearchIP, IP: ldapSearchIP, Port: 389, Protocol: "tcp"},
			})
			if err != nil || out.Skipped || out.Verdict != sdk.Unknown || len(out.Findings) != 0 || calls != tc.wantCalls {
				t.Fatalf("output=%+v err=%v capability calls=%d, want %d", out, err, calls, tc.wantCalls)
			}
			data, _ := out.Data.(map[string]any)
			reason, _ := data["reason"].(map[string]any)
			assessment, _ := data["assessment"].(map[string]any)
			if data["schema_version"] != int64(1) || reason["code"] != tc.reason || assessment["verdict"] != "unknown" {
				t.Fatalf("unexpected assessment: %v", data)
			}
			if tc.reason == "observed" {
				want := map[string]any{ldapSearchField: tc.wantCount}
				if assessment["outcome"] != "observed" || assessment["confidence"] != "high" ||
					!reflect.DeepEqual(assessment["observations"], want) {
					t.Fatalf("unexpected measured zero: %v", assessment)
				}
			} else if assessment["outcome"] != "inconclusive" || assessment["confidence"] != "none" ||
				assessment["observations"] != nil {
				t.Fatalf("unexpected inconclusive assessment: %v", assessment)
			}
			ldapSearchCheckPrivacy(t, data)
		})
	}
}

func ldapSearchCheckRows(t *testing.T, got, want []scribe.EndpointObservation) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("endpoint observations = %+v, want %+v", got, want)
	}
	byPort := map[int]scribe.EndpointObservation{}
	for _, row := range got {
		byPort[row.Port] = row
	}
	for _, expected := range want {
		if !reflect.DeepEqual(byPort[expected.Port], expected) {
			t.Fatalf("endpoint observation = %+v, want %+v", byPort[expected.Port], expected)
		}
	}
	ldapSearchCheckPrivacy(t, got)
}

func ldapSearchCheckPrivacy(t *testing.T, value any) {
	t.Helper()
	serialized, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(serialized, []byte(ldapSearchCanary)) {
		t.Fatal("serialized metadata contains a raw naming context")
	}
}

func ldapSearchListen(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(ldapSearchIP)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func ldapSearchExchange(t *testing.T, listener, decoy *net.TCPListener, reply []byte, run func()) {
	t.Helper()
	served := make(chan error, 1)
	if reply != nil {
		if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		go func() {
			served <- ldapSearchServe(listener, reply)
		}()
	}
	run()
	if reply != nil {
		if err := <-served; err != nil {
			t.Fatal(err)
		}
	}
	ldapSearchIdle(t, listener)
	ldapSearchIdle(t, decoy)
}

func ldapSearchServe(listener *net.TCPListener, reply []byte) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	want := ldapSearchMessage(0x63,
		ldapSearchTLV(0x04), ldapSearchTLV(0x0a, []byte{0}), ldapSearchTLV(0x0a, []byte{0}),
		ldapSearchTLV(0x02, []byte{1}), ldapSearchTLV(0x02, []byte{2}), ldapSearchTLV(0x01, []byte{0}),
		ldapSearchTLV(0x87, []byte("objectClass")), ldapSearchTLV(0x30, ldapSearchTLV(0x04, []byte("namingContexts"))))
	request := make([]byte, len(want))
	if _, err := io.ReadFull(conn, request); err != nil {
		return err
	}
	if !bytes.Equal(request, want) {
		return fmt.Errorf("LDAP request = %x, want %x", request, want)
	}
	_, err = conn.Write(reply)
	return err
}

func ldapSearchIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected LDAP connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}
