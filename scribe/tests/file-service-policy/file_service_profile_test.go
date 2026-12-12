package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/app-scanner/modules/nmap"
	"github.com/SiriusScan/go-api/sirius"
)

func TestFileServicePolicySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("FILE_SERVICE_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const canaryModule = "secret-backup-canary"
	const canaryComment = "Internal payroll archive canary"

	for _, tc := range []struct {
		name       string
		greeting   string
		listing    string
		bannerOnly bool
		tls        bool
		wrongPort  bool
		disabled   bool
		forged     bool
		finding    bool
		wantCount  float64
	}{
		{
			name:      "two exposed modules without leaking names",
			greeting:  "@RSYNCD: 31.0\n",
			listing:   canaryModule + "\t" + canaryComment + "\npublic-mirror\tMirror share\n@RSYNCD: EXIT\n",
			finding:   true,
			wantCount: 2,
		},
		{
			name:      "rsync 3.2 digest greeting with one module",
			greeting:  "@RSYNCD: 31.0 sha512 sha256 sha1 md5\n",
			listing:   canaryModule + "\t" + canaryComment + "\n@RSYNCD: EXIT\n",
			finding:   true,
			wantCount: 1,
		},
		{
			name:     "negative empty module list",
			greeting: "@RSYNCD: 31.0\n",
			listing:  "@RSYNCD: EXIT\n",
		},
		{
			name:     "negative access denied error",
			greeting: "@RSYNCD: 31.0\n",
			listing:  "@ERROR: access denied\n",
		},
		{
			name:     "inconclusive missing exit marker",
			greeting: "@RSYNCD: 31.0\n",
			listing:  canaryModule + "\t" + canaryComment + "\n",
		},
		{
			name:       "inconclusive non rsync banner",
			greeting:   "SSH-2.0-OpenSSH_9.6\n",
			bannerOnly: true,
		},
		{
			name:     "inconclusive oversized truncated listing",
			greeting: "@RSYNCD: 31.0\n",
			listing:  strings.Repeat("modname\tcomment line padding text\n", 2600) + "@RSYNCD: EXIT\n",
		},
		{
			name:     "tls endpoint skipped",
			greeting: "@RSYNCD: 31.0\n",
			tls:      true,
		},
		{
			name:      "wrong endpoint",
			greeting:  "@RSYNCD: 31.0\n",
			wrongPort: true,
		},
		{
			name:     "policy off",
			greeting: "@RSYNCD: 31.0\n",
			disabled: true,
		},
		{
			name:     "forged profile evidence",
			greeting: "@RSYNCD: 31.0\n",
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

			kv := &fakeKVStore{data: map[string]string{"scan:rsync-policy": encodeTestScan(t, activeTestScan("rsync-policy", 1))}}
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
				ctx: ctx, currentScanID: "rsync-policy", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			injected := ""
			if tc.forged {
				injected = `,"item_count":3,"policy_match":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"rsync-policy","name":"Rsync module policy","type":"custom",
				"enabled_scripts":["scribe:file-service-policy"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"file-service-policy":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,
					"policy_id":"rsync-module-confidentiality","vantage_class":"internal",
					"disallow_public_module_list":%t%s}}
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
				assertRsyncListenerIdle(t, listener)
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
					served <- serveRsyncFixture(listener, tc.greeting, tc.listing, tc.bannerOnly)
				}()
			}

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "rsync"},
				{Number: decoy.Addr().(*net.TCPAddr).Port, Protocol: "tcp", State: "open", ServiceName: "rsync"},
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
			assertRsyncListenerIdle(t, listener)
			assertRsyncListenerIdle(t, decoy)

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
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), canaryModule) || strings.Contains(string(encoded), canaryComment) {
				t.Fatalf("serialized submission leaked module name or comment: %s", encoded)
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
				len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			record := req.Host.Vulnerabilities[0]
			if record.VID != "SCRIBE-FILE-SERVICE-POLICY-RSYNC-MODULES" ||
				record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
				t.Fatalf("unexpected finding or endpoint: %+v", record)
			}
			want := map[string]any{
				"protocol":         "rsync",
				"resource_class":   "module_list",
				"visibility_scope": "unauthenticated",
				"item_count":       tc.wantCount,
				"policy_id":        "rsync-module-confidentiality",
				"vantage_class":    "internal",
				"policy_match":     true,
			}
			if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
				t.Errorf("serialized metadata = %#v, want %#v", got, want)
			}
		})
	}
}

func serveRsyncFixture(listener *net.TCPListener, greeting, listing string, bannerOnly bool) error {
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
	if bannerOnly {
		return conn.CloseWrite()
	}

	reader := bufio.NewReader(conn)
	clientVer, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if clientVer != "@RSYNCD: 31.0\n" {
		return fmt.Errorf("unexpected client handshake %q", clientVer)
	}
	cmd, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if cmd != "#list\n" {
		return fmt.Errorf("unexpected rsync command %q", cmd)
	}
	if _, err := io.WriteString(conn, listing); err != nil {
		return err
	}
	return conn.CloseWrite()
}

func assertRsyncListenerIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected rsync connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}
