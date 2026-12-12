package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
	"github.com/SiriusScan/scribe/capability/tdscap"
)

func databaseTDSReply(encryption byte, instance byte) []byte {
	return []byte{
		0x04, 0x01, 0, 32, 0, 0, 1, 0, // TDS table response with EOM.
		0, 0, 16, 0, 6, // VERSION
		1, 0, 22, 0, 1, // ENCRYPTION
		2, 0, 23, 0, 1, // INSTOPT
		0xff,
		16, 0, 0x10, 0xef, 0, 0,
		encryption, instance,
	}
}

func TestDatabaseTransportTDSSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	catalog := scribe.NewCatalog(os.Getenv("DATABASE_TRANSPORT_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	certificateFixture := httptest.NewTLSServer(http.NotFoundHandler())
	tlsConfig := certificateFixture.TLS.Clone()
	certificateFixture.Close()

	for _, tc := range []struct {
		name      string
		reply     []byte
		encrypted bool
		policy    bool
		injected  string
		wantMode  string
		wantTLS   bool
		wantCode  int
		wantName  string
	}{
		{name: "login packet protection only", reply: databaseTDSReply(0, 0), policy: true,
			wantMode: "login-packet-only", wantTLS: true, wantCode: 0, wantName: "encrypt_off"},
		{name: "no encryption support", reply: databaseTDSReply(2, 0), policy: true,
			wantMode: "unencrypted", wantCode: 2, wantName: "encrypt_not_sup"},
		{name: "full encryption offered", reply: databaseTDSReply(1, 0), policy: true},
		{name: "full encryption required", reply: databaseTDSReply(3, 0), policy: true},
		{name: "already TLS", reply: databaseTDSReply(0, 0), encrypted: true, policy: true},
		{name: "unrecognized encryption code", reply: databaseTDSReply(0x80, 0), policy: true},
		{name: "mismatched instance", reply: databaseTDSReply(0, 1), policy: true},
		{name: "incomplete response", reply: databaseTDSReply(0, 0)[:31], policy: true},
		{name: "no encryption requirement", reply: databaseTDSReply(0, 0)},
		{name: "injected wire evidence", reply: databaseTDSReply(0, 0), policy: true,
			injected: `,"encryption_code":0,"observation_complete":true`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := listener.Addr().(*net.TCPAddr).Port
			kv := &fakeKVStore{data: map[string]string{"scan:tds-policy": encodeTestScan(t, activeTestScan("tds-policy", 1))}}
			submitted := make(chan SourcedHostRequest, 2)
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
				ctx: ctx, currentScanID: "tds-policy", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"tds-policy", "name":"TDS transport policy", "type":"custom",
				"enabled_scripts":["scribe:database-transport"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"database-transport":{"database_protocol":"tds",
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"require_tls":%t,
					"policy_id":"encrypt-app-traffic","vantage_class":"loopback"%s}}
			}`, port, tc.policy, tc.injected)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.injected != "" {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("injected observation was not rejected during admission: %v", err)
				}
				assertNoDatabaseConnection(t, listener)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			served := make(chan error, 1)
			if tc.policy {
				if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				go func() {
					conn, err := listener.AcceptTCP()
					if err != nil {
						served <- err
						return
					}
					defer conn.Close()
					if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
						served <- err
						return
					}
					var stream net.Conn = conn
					if tc.encrypted {
						stream = tls.Server(conn, tlsConfig)
					}
					served <- serveDatabasePrelogin(stream, conn, tc.reply)
				}()
			}

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{
				Number: port, Protocol: "tcp", State: "open", ServiceName: "ms-sql-s",
				ServiceProduct: "Microsoft SQL Server", ServiceVersion: "16.0.4335",
			}}}
			var details []nmap.PortDetail
			if tc.encrypted {
				details = []nmap.PortDetail{{Port: port, Protocol: "tcp", Tunnel: "ssl"}}
			}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, details, nil, &reports)
			if tc.policy {
				if err := <-served; err != nil {
					t.Fatal(err)
				}
			}
			assertNoDatabaseConnection(t, listener)

			if tc.wantMode == "" {
				select {
				case req := <-submitted:
					t.Fatalf("unexpected sourced submission: %+v", req)
				default:
				}
				return
			}
			select {
			case req := <-submitted:
				if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
					len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
					t.Fatalf("unexpected sourced submission: %+v", req)
				}
				record := req.Host.Vulnerabilities[0]
				if record.VID != "SCRIBE-DATABASE-TRANSPORT-TDS-CLEAR" || record.Metadata["port"] != float64(port) {
					t.Fatalf("unexpected record: %+v", record)
				}
				meta, _ := record.Metadata["finding_metadata"].(map[string]any)
				for key, want := range map[string]any{
					"protocol": "tds", "transport_mode": tc.wantMode, "transport_encrypted": false,
					"encryption_mode": tc.wantName, "encryption_code": float64(tc.wantCode),
					"tls_offered": tc.wantTLS, "negotiation_complete": true, "policy_match": true,
					"policy_id": "encrypt-app-traffic", "vantage_class": "loopback", "source_kind": "live-tds-prelogin",
					"request_bytes": float64(len(tdscap.PreloginRequest())), "packet_bytes": float64(len(tc.reply)),
					"packet_count": float64(1),
				} {
					if meta[key] != want {
						t.Errorf("serialized %s = %#v, want %#v", key, meta[key], want)
					}
				}
			default:
				t.Fatal("missing sourced submission")
			}
		})
	}
}

func serveDatabasePrelogin(stream net.Conn, conn *net.TCPConn, reply []byte) error {
	want := tdscap.PreloginRequest()
	request := make([]byte, len(want))
	if _, err := io.ReadFull(stream, request); err != nil {
		return err
	}
	if !bytes.Equal(request, want) || request[0] != 0x12 || int(binary.BigEndian.Uint16(request[2:4])) != len(request) {
		return fmt.Errorf("unexpected PRELOGIN request: %x", request)
	}
	if _, err := stream.Write(reply); err != nil {
		return err
	}
	if stream == conn {
		if err := conn.CloseWrite(); err != nil {
			return err
		}
	}
	var extra [1]byte
	n, err := stream.Read(extra[:])
	if n != 0 || (err != io.EOF && !errors.Is(err, syscall.ECONNRESET)) {
		return fmt.Errorf("expected close immediately after PRELOGIN, read %d bytes: %v", n, err)
	}
	return nil
}

func assertNoDatabaseConnection(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.AcceptTCP(); err == nil {
		conn.Close()
		t.Fatal("unexpected additional connection")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
}
