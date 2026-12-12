package scan

import (
	"bufio"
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

func TestFTPCapabilitiesSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("FTP_CAPABILITIES_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		name      string
		greeting  string
		userReply string
		bannerEOF bool
		tls       bool
		wrongPort bool
		disabled  bool
		forged    bool
		finding   bool
	}{
		{
			name:      "single line 220 then 331",
			greeting:  "220 vsFTPd 3.0.5 ready\r\n",
			userReply: "331 Please specify the password.\r\n",
			finding:   true,
		},
		{
			name:      "multiline 220 then 331",
			greeting:  "220-Authorized users only\r\n220-Anonymous logins disabled\r\n220 FTP server ready\r\n",
			userReply: "331 Password required for sirius_probe\r\n",
			finding:   true,
		},
		{
			name:      "negative 530 tls required",
			greeting:  "220 ProFTPD ready\r\n",
			userReply: "530 Non-anonymous sessions must use encryption.\r\n",
		},
		{
			name:      "negative 534 ssl required",
			greeting:  "220 FileZilla Server ready\r\n",
			userReply: "534 Policy requires SSL.\r\n",
		},
		{
			name:      "negative 230 anonymous logged in",
			greeting:  "220 FTP ready\r\n",
			userReply: "230 User logged in, proceed.\r\n",
		},
		{
			name:      "negative smtp 220 returning 500",
			greeting:  "220 mail.example.test ESMTP Postfix\r\n",
			userReply: "500 5.5.2 Error: command not recognized\r\n",
		},
		{
			name:      "inconclusive banner only eof",
			greeting:  "220 FTP ready\r\n",
			bannerEOF: true,
		},
		{
			name:      "inconclusive ssh banner",
			greeting:  "SSH-2.0-OpenSSH_9.6\r\n",
			bannerEOF: true,
		},
		{
			name:      "inconclusive incomplete multiline greeting",
			greeting:  "220-Notice line only\r\n",
			userReply: "331 Please specify the password.\r\n",
		},
		{
			name:      "inconclusive truncated 331 without newline",
			greeting:  "220 FTP ready\r\n",
			userReply: "331 Please specify",
		},
		{
			name:     "tls endpoint skipped",
			greeting: "220 FTP ready\r\n",
			tls:      true,
		},
		{
			name:      "wrong endpoint",
			greeting:  "220 FTP ready\r\n",
			wrongPort: true,
		},
		{
			name:     "policy off",
			greeting: "220 FTP ready\r\n",
			disabled: true,
		},
		{
			name:     "forged profile evidence",
			greeting: "220 FTP ready\r\n",
			forged:   true,
		},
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

			kv := &fakeKVStore{data: map[string]string{"scan:ftp-cap": encodeTestScan(t, activeTestScan("ftp-cap", 1))}}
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
				ctx: ctx, currentScanID: "ftp-cap", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			injected := ""
			if tc.forged {
				injected = `,"password_exchange_offered":true,"prerequisite_met":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ftp-cap","name":"FTP clear auth","type":"custom",
				"enabled_scripts":["scribe:ftp-capabilities"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ftp-capabilities":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,
					"policy_id":"ftp-transport-policy","check_cleartext_auth":%t%s}}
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
				assertFTPListenerIdle(t, listener)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			expectDial := !tc.tls && !tc.wrongPort && !tc.disabled
			served := make(chan error, 1)
			if expectDial {
				if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				go func() {
					served <- serveFTPFixture(listener, tc.greeting, tc.userReply, tc.bannerEOF)
				}()
			}

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "ftp"},
				{Number: decoy.Addr().(*net.TCPAddr).Port, Protocol: "tcp", State: "open", ServiceName: "ftp"},
			}}
			var details []nmap.PortDetail
			if tc.tls {
				details = []nmap.PortDetail{{Port: port, Protocol: "tcp", Tunnel: "ssl"}}
			}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, details, nil, &reports)
			if expectDial {
				if err := <-served; err != nil {
					t.Fatal(err)
				}
			}
			assertFTPListenerIdle(t, listener)
			assertFTPListenerIdle(t, decoy)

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
			if record.VID != "SCRIBE-FTP-CAPABILITIES-FTP-CLEAR-AUTH" ||
				record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
				t.Fatalf("unexpected finding or endpoint: %+v", record)
			}
			want := map[string]any{
				"transport_encrypted":       false,
				"password_exchange_offered": true,
				"evidence_origin":           "user_command_331",
				"prerequisite_met":          true,
				"impact_demonstrated":       false,
				"policy_id":                 "ftp-transport-policy",
			}
			if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
				t.Errorf("serialized metadata = %#v, want %#v", got, want)
			}
		})
	}
}

func serveFTPFixture(listener *net.TCPListener, greeting, userReply string, bannerEOF bool) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, greeting); err != nil {
		return err
	}
	if bannerEOF {
		return conn.CloseWrite()
	}

	reader := bufio.NewReader(conn)
	cmd1, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if cmd1 != "USER sirius_probe\r\n" {
		return fmt.Errorf("unexpected first FTP command %q", cmd1)
	}
	if _, err := io.WriteString(conn, userReply); err != nil {
		return err
	}
	cmd2, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if cmd2 != "QUIT\r\n" {
		return fmt.Errorf("unexpected second FTP command %q (must never send PASS)", cmd2)
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := reader.Read(extra[:]); n != 0 || (err != io.EOF && !errors.Is(err, syscall.ECONNRESET)) {
		return fmt.Errorf("expected EOF after QUIT, read %d bytes: %v", n, err)
	}
	return nil
}

func assertFTPListenerIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected FTP connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}
