package scan

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

func mysqlGreeting(flags uint16) []byte {
	payload := append([]byte("\x0a8.4.0\x00"), []byte("\x01\x00\x00\x00abcdefgh\x00")...)
	payload = binary.LittleEndian.AppendUint16(payload, flags)
	payload = append(payload, 45, 2, 0, 8, 0, 21) // Charset, status, upper flags, challenge length.
	payload = append(payload, make([]byte, 10)...)
	payload = append(payload, []byte("ijklmnopqrst\x00caching_sha2_password\x00")...)
	return append([]byte{byte(len(payload)), 0, 0, 0}, payload...)
}

func TestDatabaseTransportProfile(t *testing.T) {
	ctx := context.Background()
	catalog := scribe.NewCatalog(os.Getenv("DATABASE_TRANSPORT_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	resolver := &scribeRuntime{catalog: catalog, runner: runner}
	const baseFlags = 0x8201
	greeting := mysqlGreeting(baseFlags)
	badPlugin := append([]byte(nil), greeting...)
	badPlugin[len(badPlugin)-2] = 0
	outOfSequence := append([]byte(nil), greeting...)
	outOfSequence[3] = 1

	for _, tc := range []struct {
		name       string
		reply      []byte
		policy     bool
		wrongPort  bool
		wantRecord bool
	}{
		{name: "complete fragmented greeting", reply: greeting, policy: true, wantRecord: true},
		{name: "TLS offered", reply: mysqlGreeting(baseFlags | 0x0800), policy: true},
		{name: "complete packet with malformed plugin", reply: badPlugin, policy: true},
		{name: "out of sequence greeting", reply: outOfSequence, policy: true},
		{name: "truncated greeting", reply: greeting[:len(greeting)-1], policy: true},
		{name: "oversize claimed payload", reply: []byte{1, 4, 0, 0}, policy: true},
		{name: "unidentified bare refusal byte", reply: []byte("N"), policy: true},
		{name: "socket close", policy: true},
		{name: "no explicit policy", reply: greeting},
		{name: "different configured port", reply: greeting, policy: true, wrongPort: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := listener.Addr().(*net.TCPAddr).Port
			policyPort := port
			if tc.wrongPort {
				policyPort = 1
			}
			profile := Template{EnabledScripts: []string{"scribe:database-transport"}}
			if tc.policy {
				if err := json.Unmarshal(fmt.Appendf(nil, `{"scribe_policy_args":{"database-transport":{"endpoint_ip":"127.0.0.1","endpoint_port":%d,"require_tls":true,"policy_id":"db-tls","vantage_class":"loopback"}}}`, policyPort), &profile); err != nil {
					t.Fatal(err)
				}
			}
			plan := admit(t, profile, resolver)
			if len(plan.scribeSelection) != 1 || len(plan.droppedScribe) != 0 {
				t.Fatalf("module admission failed: %+v", plan)
			}
			dialed := tc.policy && !tc.wrongPort
			server := make(chan error, 1)
			if dialed {
				listener.SetDeadline(time.Now().Add(2 * time.Second))
				go func() {
					conn, err := listener.AcceptTCP()
					if err != nil {
						server <- err
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(2 * time.Second))
					for start := 0; start < len(tc.reply); {
						end := len(tc.reply)
						if tc.wantRecord && start == 0 {
							end = 2 // Split the header across separate writes.
						}
						if _, err := conn.Write(tc.reply[start:end]); err != nil {
							server <- err
							return
						}
						start = end
						if start < len(tc.reply) {
							time.Sleep(10 * time.Millisecond)
						}
					}
					conn.CloseWrite()
					extra, err := io.ReadAll(io.LimitReader(conn, 1))
					if err == nil && len(extra) != 0 {
						err = fmt.Errorf("client sent unexpected bytes: %x", extra)
					}
					server <- err
				}()
			}
			// Prior product and service labels deliberately contradict the live evidence.
			facts := scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{{
				Port: port, Protocol: "tcp", State: "open", Service: "postgresql", Version: "16.0",
			}}}
			records, summary, err := runner.RunForHost(ctx, facts, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
			if err != nil || summary.Completed != 1 {
				t.Fatalf("run %v, summary %+v", err, summary)
			}
			if dialed {
				if err := <-server; err != nil {
					t.Fatal(err)
				}
			}
			listener.SetDeadline(time.Now().Add(20 * time.Millisecond))
			if unexpected, err := listener.AcceptTCP(); err == nil {
				unexpected.Close()
				t.Fatal("unexpected additional connection")
			} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
				t.Fatal(err)
			}
			if !tc.wantRecord {
				if len(records) != 0 {
					t.Fatalf("unexpected records: %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != "SCRIBE-DATABASE-TRANSPORT-MYSQL-NO-TLS" {
				t.Fatalf("got records %+v", records)
			}
			raw, err := json.Marshal(records[0].Metadata)
			if err != nil {
				t.Fatal(err)
			}
			var mapped map[string]any
			if err := json.Unmarshal(raw, &mapped); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"protocol": "mysql", "transport_mode": "mysql-greeting", "tls_offered": false,
				"negotiation_complete": true, "policy_id": "db-tls", "vantage_class": "loopback",
				"policy_match": true, "source_kind": "live-mysql-greeting",
				"capability_flags_lower": float64(baseFlags), "greeting_payload_bytes": float64(len(greeting) - 4),
			}
			if !reflect.DeepEqual(mapped["finding_metadata"], want) || mapped["port"] != float64(port) ||
				mapped["engine"] != "scribe" || mapped["module_id"] != "database-transport" {
				t.Fatalf("mapped evidence: %s", raw)
			}
		})
	}
}
