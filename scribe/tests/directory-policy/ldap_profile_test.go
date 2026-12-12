package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
)

func ldapTLV(tag byte, fields ...[]byte) []byte {
	body := bytes.Join(fields, nil)
	if len(body) >= 128 {
		panic("fixture uses only short BER lengths")
	}
	return append([]byte{tag, byte(len(body))}, body...)
}

func ldapMessage(id, tag byte, fields ...[]byte) []byte {
	return ldapTLV(0x30, ldapTLV(0x02, []byte{id}), ldapTLV(tag, fields...))
}

func ldapEntry(dn, attribute, mechanism string) []byte {
	return ldapMessage(1, 0x64, ldapTLV(0x04, []byte(dn)),
		ldapTLV(0x30, ldapTLV(0x30, ldapTLV(0x04, []byte(attribute)),
			ldapTLV(0x31, ldapTLV(0x04, []byte(mechanism))))))
}

func ldapDone(id, code byte) []byte {
	return ldapMessage(id, 0x65, ldapTLV(0x0a, []byte{code}), ldapTLV(0x04), ldapTLV(0x04))
}

func TestDirectoryPolicySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DIRECTORY_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	plain := ldapEntry("", "supportedSASLMechanisms", "PLAIN")
	success := ldapDone(1, 0)
	for _, tc := range []struct {
		name             string
		reply            []byte
		tls, wrongPort   bool
		disabled, forged bool
		finding          bool
	}{
		{name: "plain", reply: bytes.Join([][]byte{plain, success}, nil), finding: true},
		{name: "other mechanism", reply: append(ldapEntry("", "supportedSASLMechanisms", "EXTERNAL"), success...)},
		{name: "similar mechanism", reply: append(ldapEntry("", "supportedSASLMechanisms", "XPLAIN"), success...)},
		{name: "bind required", reply: ldapDone(1, 1)},
		{name: "entry followed by bind required", reply: append(bytes.Clone(plain), ldapDone(1, 1)...)},
		{name: "missing attribute", reply: append(ldapMessage(1, 0x64, ldapTLV(0x04), ldapTLV(0x30)), success...)},
		{name: "truncated done", reply: append(bytes.Clone(plain), success[:len(success)-1]...)},
		{name: "wrong transaction", reply: append(bytes.Clone(plain), ldapDone(2, 0)...)},
		{name: "non-root entry", reply: append(ldapEntry("cn=forged", "supportedSASLMechanisms", "PLAIN"), success...)},
		{name: "wrong attribute", reply: append(ldapEntry("", "description", "PLAIN"), success...)},
		{name: "duplicate entry", reply: bytes.Join([][]byte{plain, plain, success}, nil)},
		{name: "referral", reply: bytes.Join([][]byte{plain, ldapMessage(1, 0x73, ldapTLV(0x04, []byte("ldap://127.0.0.1/"))), success}, nil)},
		{name: "oversized response", reply: []byte{0x30, 0x82, 0x10, 0x00}},
		{name: "TLS endpoint", tls: true},
		{name: "wrong endpoint", wrongPort: true},
		{name: "policy off", disabled: true},
		{name: "forged profile evidence", forged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := listener.Addr().(*net.TCPAddr).Port
			decoy, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer decoy.Close()
			kv := &fakeKVStore{data: map[string]string{"scan:ldap-policy": encodeTestScan(t, activeTestScan("ldap-policy", 1))}}
			submitted := make(chan SourcedHostRequest, 8)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request SourcedHostRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				submitted <- request
				w.WriteHeader(http.StatusOK)
			}))
			defer api.Close()
			manager := &ScanManager{
				ctx: ctx, currentScanID: "ldap-policy", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}
			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			injected := ""
			if tc.forged {
				injected = `,"advertised_sasl":["PLAIN"],"prerequisite_met":true`
			}
			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ldap-policy", "name":"LDAP directory policy", "type":"custom",
				"enabled_scripts":["scribe:directory-policy"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"directory-policy":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"disallow_plain_sasl":%t,
					"policy_id":"directory-cleartext-rules"%s}}
			}`, selectedPort, !tc.disabled, injected)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forged {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged evidence escaped admission: %v", err)
				}
				assertLDAPListenerIdle(t, listener)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			served := make(chan error, 1)
			if tc.reply != nil {
				if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				go func() { served <- serveLDAPFixture(listener, tc.reply) }()
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "ldap"},
				{Number: decoy.Addr().(*net.TCPAddr).Port, Protocol: "tcp", State: "open", ServiceName: "ldap"},
			}}
			var details []nmap.PortDetail
			if tc.tls {
				details = []nmap.PortDetail{{Port: port, Protocol: "tcp", Tunnel: "ssl"}}
			}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, details, nil, &reports)
			if tc.reply != nil {
				if err := <-served; err != nil {
					t.Fatal(err)
				}
			}
			assertLDAPListenerIdle(t, listener)
			assertLDAPListenerIdle(t, decoy)
			if !tc.finding {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want one", len(submitted))
			}
			req := <-submitted
			if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
				len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			record := req.Host.Vulnerabilities[0]
			if record.VID != "SCRIBE-DIRECTORY-POLICY-LDAP-PLAIN-SASL" ||
				record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
				t.Fatalf("unexpected finding or endpoint: %+v", record)
			}
			want := map[string]any{
				"bind_state": "anonymous", "attribute_class": "supportedSASLMechanisms", "advertised_sasl": []any{"PLAIN"},
				"transport_encrypted": false, "prerequisite_met": true, "impact_demonstrated": false,
				"policy_id": "directory-cleartext-rules",
			}
			if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
				t.Errorf("serialized metadata = %#v, want %#v", got, want)
			}
		})
	}
}

func serveLDAPFixture(listener *net.TCPListener, reply []byte) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	want := ldapMessage(1, 0x63,
		ldapTLV(0x04), ldapTLV(0x0a, []byte{0}), ldapTLV(0x0a, []byte{0}),
		ldapTLV(0x02, []byte{1}), ldapTLV(0x02, []byte{2}), ldapTLV(0x01, []byte{0}),
		ldapTLV(0x87, []byte("objectClass")), ldapTLV(0x30, ldapTLV(0x04, []byte("supportedSASLMechanisms"))))
	request := make([]byte, len(want))
	if _, err := io.ReadFull(conn, request); err != nil {
		return err
	}
	if !bytes.Equal(request, want) {
		return fmt.Errorf("unexpected LDAP request %x, want %x", request, want)
	}
	if _, err := conn.Write(reply); err != nil {
		return err
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || (err != io.EOF && !errors.Is(err, syscall.ECONNRESET)) {
		return fmt.Errorf("expected EOF after one LDAP request, read %d bytes: %v", n, err)
	}
	return nil
}

func assertLDAPListenerIdle(t *testing.T, listener *net.TCPListener) {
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
