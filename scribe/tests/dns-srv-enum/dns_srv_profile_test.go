package scan

import (
	"bytes"
	"context"
	"encoding/binary"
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
	"golang.org/x/net/dns/dnsmessage"
)

const (
	srvProfileIP     = "127.0.0.1"
	srvProfileID     = "dns-srv-enum"
	srvProfileCanary = "private-srv-target.test"
	srvProfileDomain = "private-query-domain.test"
	srvProfileField  = "srv_record_count"
)

type srvProfileLogger struct {
	memoryScanLogger
	metadata map[string]any
}

func (l *srvProfileLogger) LogToolExecution(_ string, _ string, tool string, _ time.Duration, _ bool, metadata map[string]any) {
	if tool == scribe.SourceName {
		l.metadata = metadata
	}
}

func TestDNSSRVEnumSavedProfile(t *testing.T) {
	ctx := t.Context()
	catalog := scribe.NewCatalog(os.Getenv("DNS_SRV_ENUM_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	t.Run("Lua output contract", testDNSSRVEnumLuaOutput)
	for _, protocol := range []string{"udp", "tcp"} {
		for _, tc := range []struct {
			name                                                         string
			reply                                                        string
			observed                                                     bool
			count                                                        int64
			tls, wrongIP, wrongPort, wrongTransport, forged, missingArgs bool
		}{
			{name: "two records", reply: "two", observed: true, count: 2},
			{name: "root target", reply: "root", observed: true, count: 1},
			{name: "NODATA", reply: "nodata", observed: true},
			{name: "NXDOMAIN", reply: "nxdomain", observed: true},
			{name: "non-authoritative reply", reply: "non-authoritative"},
			{name: "TLS target", tls: true},
			{name: "wrong endpoint IP", wrongIP: true},
			{name: "wrong endpoint port", wrongPort: true},
			{name: "wrong resolver transport", wrongTransport: true},
			{name: "missing args", missingArgs: true},
			{name: "forged args", forged: true},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				listener := srvProfileListen(t, protocol)
				port := listener.port
				decoy := srvProfileListen(t, protocol)
				decoyPort := decoy.port
				t.Setenv("SIRIUS_API_KEY_FILE", "")
				t.Setenv("SIRIUS_API_KEY", "fixture-key")
				selectedIP, selectedPort := srvProfileIP, port
				if tc.wrongIP {
					selectedIP = "127.0.0.2"
				}
				if tc.wrongPort {
					selectedPort = 1
					for selectedPort == port || selectedPort == decoyPort {
						selectedPort++
					}
				}
				transport := protocol
				if tc.wrongTransport {
					transport = map[string]string{"udp": "tcp", "tcp": "udp"}[protocol]
				}
				args := map[string]json.RawMessage{
					"service":            json.RawMessage(`"sip-udp"`),
					"domain":             json.RawMessage(fmt.Sprintf("%q", strings.ToUpper(srvProfileDomain))),
					"resolver_transport": json.RawMessage(fmt.Sprintf("%q", transport)),
					"endpoint_ip":        json.RawMessage(fmt.Sprintf("%q", selectedIP)),
					"endpoint_port":      json.RawMessage(fmt.Sprint(selectedPort)),
				}
				if tc.forged {
					args[srvProfileField] = json.RawMessage("17")
				}
				if tc.missingArgs {
					delete(args, "endpoint_port")
				}
				profile := Template{ID: "dns-srv-enum-profile", Name: "LDAP search fixture", Type: CustomTemplate}
				profile.ScanOptions.ScanTypes = []string{"vulnerability"}
				profile.EnabledScripts = []string{"scribe:" + srvProfileID}
				profile.ScribePolicyArgs = scribe.ProfilePolicyArgs{srvProfileID: args}
				logger := &srvProfileLogger{}
				manager := &ScanManager{
					logger: logger, scribe: &scribeRuntime{catalog: catalog, runner: runner},
					apiBaseURL: "http://127.0.0.1", apiHTTPClient: inventoryFixtureClient(500, "{}"),
				}
				plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID},
					func(context.Context, string) (*Template, error) { return &profile, nil }, manager.scribeResolver(), nil)
				facts := scribe.HostFacts{IP: srvProfileIP, Ports: []scribe.PortFact{
					{Port: port, Protocol: protocol, State: "open", Service: "domain", TLS: tc.tls},
					{Port: decoyPort, Protocol: protocol, State: "open", Service: "domain"},
				}}
				if tc.forged {
					if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
						t.Fatalf("expected profile admission to reject forged arguments, got %v", err)
					}
					records, _, err := runner.RunForHost(ctx, facts, scribe.Selection{
						IDs: []string{srvProfileID}, PolicyArgs: profile.ScribePolicyArgs,
					})
					if len(records) != 0 || err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
						t.Fatalf("expected RunForHost to reject forged arguments, got %v, %v", records, err)
					}
					manager.scribeSelection = []string{srvProfileID}
					manager.scribePolicyArgs = profile.ScribePolicyArgs
					host := sirius.Host{IP: srvProfileIP, Ports: []sirius.Port{
						{Number: port, Protocol: protocol, State: "open", ServiceName: "domain"},
					}}
					reports := inventoryReportTally{}
					manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
					if logger.metadata != nil {
						t.Fatalf("phase logged execution for rejected args: %v", logger.metadata)
					}
					listener.idle(t)
					decoy.idle(t)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				want := []scribe.EndpointObservation{
					{ModuleID: srvProfileID, Port: port, Protocol: protocol, Outcome: "inconclusive"},
					{ModuleID: srvProfileID, Port: decoyPort, Protocol: protocol, Outcome: "inconclusive"},
				}
				if tc.observed {
					want[0].Outcome = "observed"
					want[0].Observations = map[string]any{srvProfileField: tc.count}
				}
				selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}
				srvProfileExchange(t, listener, decoy, tc.reply, func() {
					records, summary, err := runner.RunForHost(ctx, facts, selection)
					if err != nil || len(records) != 0 || summary.Records != 0 || summary.Failed != 0 ||
						summary.Completed != len(want) || summary.Skipped != 0 {
						t.Fatalf("RunForHost records=%v summary=%+v err=%v", records, summary, err)
					}
					srvProfileCheckRows(t, summary.EndpointObservations, want)
				})

				manager.scribeSelection, manager.scribePolicyArgs = plan.scribeSelection, plan.scribePolicyArgs
				host := sirius.Host{IP: srvProfileIP, Ports: []sirius.Port{
					{Number: port, Protocol: protocol, State: "open", ServiceName: "domain"},
					{Number: decoyPort, Protocol: protocol, State: "open", ServiceName: "domain"},
				}}
				var details []nmap.PortDetail
				if tc.tls {
					details = []nmap.PortDetail{{Port: port, Protocol: protocol, Tunnel: "ssl"}}
				}
				srvProfileExchange(t, listener, decoy, tc.reply, func() {
					reports := inventoryReportTally{}
					manager.forHostPorts("").runScribePhase(ctx, host.IP, host, details, nil, &reports)
					metadata := logger.metadata
					if metadata["records"] != 0 || metadata["failed"] != 0 || metadata["skipped"] != 0 ||
						metadata["completed"] != len(want) {
						t.Fatalf("unexpected Scribe execution: %v", metadata)
					}
					rows, ok := metadata["endpoint_observations"].([]scribe.EndpointObservation)
					if !ok {
						t.Fatalf("invalid endpoint observations: %#v", metadata["endpoint_observations"])
					}
					srvProfileCheckRows(t, rows, want)
					srvProfileCheckPrivacy(t, metadata)
				})
			})
		}
	}
}

func testDNSSRVEnumLuaOutput(t *testing.T) {
	source, err := os.ReadFile(filepath.Join(os.Getenv("DNS_SRV_ENUM_REPO"), "scribe", "dns-srv-enum.lua"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reason, domain, endpointIP string
		forged, disabled, transportError bool
		response                         any
		wantCalls                        int
	}{
		{name: "forged argument bypassing admission", reason: "invalid_args", forged: true},
		{name: "dispatch unavailable", reason: "transport_error", disabled: true},
		{name: "transport error", reason: "transport_error", transportError: true, wantCalls: 1},
		{name: "incomplete reply", reason: "incomplete_reply", response: map[string]any{"complete": false}, wantCalls: 1},
		{name: "numeric final label", reason: "invalid_args", domain: "example.123"},
		{name: "IPv4 domain", reason: "invalid_args", domain: "192.0.2.1"},
		{name: "IPv6 domain", reason: "invalid_args", domain: "2001:db8::1"},
		{name: "empty label", reason: "invalid_args", domain: "example..test"},
		{name: "trailing dot", reason: "invalid_args", domain: "example.test."},
		{name: "non-ASCII label", reason: "invalid_args", domain: "exámple.test"},
		{name: "leading hyphen", reason: "invalid_args", domain: "-example.test"},
		{name: "oversized label", reason: "invalid_args", domain: strings.Repeat("a", 64) + ".test"},
		{name: "oversized owner", reason: "invalid_args", domain: strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 53)},
		{name: "nonliteral endpoint", reason: "endpoint_mismatch", endpointIP: srvProfileDomain},
		{name: "over-cap count", reason: "incomplete_reply", response: map[string]any{"complete": true, srvProfileField: int64(65)}, wantCalls: 1},
		{name: "negative count", reason: "incomplete_reply", response: map[string]any{"complete": true, srvProfileField: int64(-1)}, wantCalls: 1},
		{name: "noninteger count", reason: "incomplete_reply", response: map[string]any{"complete": true, srvProfileField: 1.5}, wantCalls: 1},
		{name: "measured zero", reason: "observed", response: map[string]any{"complete": true, srvProfileField: int64(0)}, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{
				"endpoint_ip": srvProfileIP, "endpoint_port": int64(53), "resolver_transport": "tcp",
				"domain": srvProfileDomain, "service": "sip-udp",
			}
			if tc.forged {
				args[srvProfileField] = int64(42)
			}
			if tc.domain != "" {
				args["domain"] = tc.domain
			}
			if tc.endpointIP != "" {
				args["endpoint_ip"] = tc.endpointIP
			}
			calls := 0
			var functions map[string]sdk.Function
			if !tc.disabled {
				functions = map[string]sdk.Function{scribe.CapDNSQuery: func(_ context.Context, _ sdk.Target, args []any) (any, error) {
					calls++
					if !reflect.DeepEqual(args, []any{"_sip._udp." + srvProfileDomain, "SRV"}) {
						t.Errorf("unexpected capability args: %v", args)
					}
					if tc.transportError {
						return nil, fmt.Errorf("%s", srvProfileCanary)
					}
					return tc.response, nil
				}}
			}
			runtime, err := lua54.NewNative(lua54.Options{Functions: functions})
			if err != nil {
				t.Fatal(err)
			}
			out, err := runtime.Execute(t.Context(), sdk.Task{
				Script: sdk.Script{ID: srvProfileID, Dialect: sdk.Sirius, Source: source, Args: args},
				Target: sdk.Target{Host: srvProfileIP, IP: srvProfileIP, Port: 53, Protocol: "tcp"},
			})
			if err != nil || out.Skipped || out.Verdict != sdk.Unknown || len(out.Findings) != 0 || calls != tc.wantCalls {
				t.Fatalf("output=%+v err=%v capability calls=%d, want %d", out, err, calls, tc.wantCalls)
			}
			data, _ := out.Data.(map[string]any)
			reason, _ := data["reason"].(map[string]any)
			assessment, _ := data["assessment"].(map[string]any)
			if data["schema_version"] != int64(1) || reason["status"] != "unknown" || reason["code"] != tc.reason || assessment["verdict"] != "unknown" {
				t.Fatalf("unexpected assessment: %v", data)
			}
			if tc.reason == "observed" {
				want := map[string]any{srvProfileField: int64(0)}
				if assessment["outcome"] != "observed" || assessment["confidence"] != "high" ||
					!reflect.DeepEqual(assessment["observations"], want) {
					t.Fatalf("unexpected measured zero: %v", assessment)
				}
			} else if assessment["outcome"] != "inconclusive" || assessment["confidence"] != "none" ||
				assessment["observations"] != nil {
				t.Fatalf("unexpected inconclusive assessment: %v", assessment)
			}
			srvProfileCheckPrivacy(t, data)
		})
	}
}

func srvProfileCheckRows(t *testing.T, got, want []scribe.EndpointObservation) {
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
	srvProfileCheckPrivacy(t, got)
}

func srvProfileCheckPrivacy(t *testing.T, value any) {
	t.Helper()
	serialized, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, sentinel := range []string{srvProfileCanary, srvProfileDomain, srvProfileIP} {
		if bytes.Contains(bytes.ToLower(serialized), []byte(sentinel)) {
			t.Fatalf("serialized result contains private endpoint or DNS data: %s", serialized)
		}
	}
}

type srvProfileListener struct {
	port int
	udp  *net.UDPConn
	tcp  *net.TCPListener
}

func srvProfileListen(t *testing.T, protocol string) srvProfileListener {
	t.Helper()
	ip := net.ParseIP(srvProfileIP)
	if protocol == "udp" {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return srvProfileListener{port: conn.LocalAddr().(*net.UDPAddr).Port, udp: conn}
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return srvProfileListener{port: listener.Addr().(*net.TCPAddr).Port, tcp: listener}
}

func srvProfileExchange(t *testing.T, listener, decoy srvProfileListener, reply string, run func()) {
	t.Helper()
	served := make(chan error, 1)
	if reply != "" {
		go func() { served <- listener.serve(reply) }()
	}
	run()
	if reply != "" {
		if err := <-served; err != nil {
			t.Fatal(err)
		}
	}
	listener.idle(t)
	decoy.idle(t)
}

func (l srvProfileListener) idle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Millisecond)
	var err error
	if l.udp != nil {
		if err := l.udp.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		_, _, err = l.udp.ReadFromUDP(make([]byte, 1))
	} else {
		if err := l.tcp.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		var conn *net.TCPConn
		conn, err = l.tcp.AcceptTCP()
		if err == nil {
			_ = conn.Close()
		}
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("expected idle resolver port %d, got %v", l.port, err)
	}
}

func (l srvProfileListener) serve(kind string) error {
	deadline := time.Now().Add(4 * time.Second)
	if l.udp != nil {
		if err := l.udp.SetReadDeadline(deadline); err != nil {
			return err
		}
		query := make([]byte, 512)
		n, peer, err := l.udp.ReadFromUDP(query)
		if err != nil {
			return err
		}
		reply, err := srvProfileReply(query[:n], kind)
		if err != nil {
			return err
		}
		_, err = l.udp.WriteToUDP(reply, peer)
		return err
	}
	if err := l.tcp.SetDeadline(deadline); err != nil {
		return err
	}
	conn, err := l.tcp.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return err
	}
	query := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, query); err != nil {
		return err
	}
	reply, err := srvProfileReply(query, kind)
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint16(size[:], uint16(len(reply)))
	_, err = conn.Write(append(size[:], reply...))
	return err
}

func srvProfileReply(wire []byte, kind string) ([]byte, error) {
	var req dnsmessage.Message
	if err := req.Unpack(wire); err != nil {
		return nil, err
	}
	want := dnsmessage.Message{
		Header: dnsmessage.Header{ID: req.ID},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("_sip._udp." + srvProfileDomain + "."),
			Class: dnsmessage.ClassINET, Type: dnsmessage.TypeSRV,
		}},
	}
	expected, err := want.Pack()
	if err != nil || !bytes.Equal(wire, expected) {
		return nil, fmt.Errorf("unexpected DNS request %x, want %x: %v", wire, expected, err)
	}
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: req.ID, Response: true, Authoritative: kind != "non-authoritative"},
		Questions: req.Questions,
	}
	owner := dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Class: dnsmessage.ClassINET}
	canary := dnsmessage.MustNewName(srvProfileCanary + ".")
	switch kind {
	case "two":
		reply.Answers = []dnsmessage.Resource{
			{Header: owner, Body: &dnsmessage.SRVResource{Port: 5060, Target: canary}},
			{Header: owner, Body: &dnsmessage.SRVResource{Port: 5061, Target: canary}},
		}
	case "root", "non-authoritative":
		reply.Answers = []dnsmessage.Resource{
			{Header: owner, Body: &dnsmessage.SRVResource{Target: dnsmessage.MustNewName(".")}},
		}
	case "nodata", "nxdomain":
		if kind == "nxdomain" {
			reply.RCode = dnsmessage.RCodeNameError
		}
		reply.Authorities = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(srvProfileDomain + "."), Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.SOAResource{NS: canary, MBox: canary},
		}}
	default:
		return nil, fmt.Errorf("unknown DNS fixture kind %q", kind)
	}
	return reply.Pack()
}
