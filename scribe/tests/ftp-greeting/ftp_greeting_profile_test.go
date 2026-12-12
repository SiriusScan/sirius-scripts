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
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

func TestFTPGreetingSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("FTP_GREETING_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		name             string
		greetingChunks   []string
		postQuit         string
		closeAfterBanner bool
		wrongPort        bool
		forgedArgs       bool
		wantRelease      string
		wantMatch        bool
	}{
		{
			name:           "1.3.5 affected",
			greetingChunks: []string{"220 ProFTPD 1.3.5 Server (ProFTPD Default Installation) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
			wantRelease:    "1.3.5",
			wantMatch:      true,
		},
		{
			name:           "1.3.5a affected before 1.3.5b",
			greetingChunks: []string{"220 ProFTPD 1.3.5a Server (Example) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
			wantRelease:    "1.3.5a",
			wantMatch:      true,
		},
		{
			name:           "1.3.6rc1 affected before 1.3.6rc2",
			greetingChunks: []string{"220 ProFTPD 1.3.6rc1 Server (Example) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
			wantRelease:    "1.3.6rc1",
			wantMatch:      true,
		},
		{
			name: "split multiline 220 greeting affected",
			greetingChunks: []string{
				"220-Authorized users only.\r\n",
				"220 ProFTPD 1.3.5 Server (Example) [127.0.0.1]\r\n",
			},
			postQuit:    "221 Goodbye.\r\n",
			wantRelease: "1.3.5",
			wantMatch:   true,
		},
		{
			name:           "1.3.5b patched boundary zero findings",
			greetingChunks: []string{"220 ProFTPD 1.3.5b Server (Example) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "1.3.6rc2 patched boundary zero findings",
			greetingChunks: []string{"220 ProFTPD 1.3.6rc2 Server (Example) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "1.3.6 patched release zero findings",
			greetingChunks: []string{"220 ProFTPD 1.3.6 Server (Example) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "1.3.8b clean release zero findings",
			greetingChunks: []string{"220 ProFTPD 1.3.8b Server (Example) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "distro backport debian comment rejected",
			greetingChunks: []string{"220 ProFTPD 1.3.5 Server (Debian) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "distro backport +deb suffix rejected",
			greetingChunks: []string{"220 ProFTPD 1.3.5a+deb8u1 Server (FTP)\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "distro backport ubuntu comment rejected",
			greetingChunks: []string{"220 ProFTPD 1.3.5 Server (Ubuntu)\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "distro backport ~bpo suffix rejected",
			greetingChunks: []string{"220 ProFTPD 1.3.5~bpo8+1 Server\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "hidden version inconclusive",
			greetingChunks: []string{"220 ProFTPD Server (Example) [127.0.0.1]\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "wrong product vsftpd inconclusive",
			greetingChunks: []string{"220 vsFTPd 3.0.5 ready\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "wrong product postfix smtp 220 inconclusive",
			greetingChunks: []string{"220 mail.example.test ESMTP Postfix\r\n"},
			postQuit:       "221 2.0.0 Bye\r\n",
		},
		{
			name:             "wrong protocol ssh banner inconclusive",
			greetingChunks:   []string{"SSH-2.0-OpenSSH_9.7p1\r\n"},
			closeAfterBanner: true,
		},
		{
			name:             "incomplete multiline 220 greeting inconclusive",
			greetingChunks:   []string{"220-Authorized users only.\r\n"},
			closeAfterBanner: true,
		},
		{
			name:             "truncated greeting without newline inconclusive",
			greetingChunks:   []string{"220 ProFTPD 1.3.5 Server"},
			closeAfterBanner: true,
		},
		{
			name:           "prerelease 1.3.5-beta1 inconclusive",
			greetingChunks: []string{"220 ProFTPD 1.3.5-beta1 Server\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "prerelease 1.3.7rc1 inconclusive",
			greetingChunks: []string{"220 ProFTPD 1.3.7rc1 Server\r\n"},
			postQuit:       "221 Goodbye.\r\n",
		},
		{
			name:           "wrong port skipped without dialing",
			greetingChunks: []string{"220 ProFTPD 1.3.5 Server (ProFTPD Default Installation)\r\n"},
			wrongPort:      true,
		},
		{
			name:           "forged profile args rejected before dial",
			greetingChunks: []string{"220 ProFTPD 1.3.5 Server (ProFTPD Default Installation)\r\n"},
			forgedArgs:     true,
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
			decoyPort := decoy.Addr().(*net.TCPAddr).Port

			kv := &fakeKVStore{data: map[string]string{"scan:ftp-greet": encodeTestScan(t, activeTestScan("ftp-greet", 1))}}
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
				ctx: ctx, currentScanID: "ftp-greet", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.forgedArgs {
				extra = `,"observed_release":"1.3.5","backport_risk":false`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ftp-greet","name":"FTP greeting review","type":"custom",
				"enabled_scripts":["scribe:ftp-greeting"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ftp-greeting":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d%s}}
			}`, selectedPort, extra)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forgedArgs {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged evidence escaped admission: %v", err)
				}
				assertFTPGreetingListenerIdle(t, listener)
				assertFTPGreetingListenerIdle(t, decoy)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			expectDial := !tc.wrongPort
			var hits atomic.Int32
			served := make(chan error, 1)
			if expectDial {
				if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				go func() {
					served <- serveFTPGreetingFixture(listener, tc.greetingChunks, tc.postQuit, tc.closeAfterBanner, &hits)
				}()
			}

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "ftp"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ftp"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if expectDial {
				if err := <-served; err != nil {
					t.Fatal(err)
				}
				if hits.Load() != 1 {
					t.Fatalf("expected 1 connection, got %d", hits.Load())
				}
			} else if hits.Load() != 0 {
				t.Fatalf("expected 0 connections, got %d", hits.Load())
			}
			assertFTPGreetingListenerIdle(t, listener)
			assertFTPGreetingListenerIdle(t, decoy)

			if !tc.wantMatch {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
				len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			record := req.Host.Vulnerabilities[0]
			wantTags := []string{"scribe", "patch-review"}
			if strings.HasPrefix(record.VID, "CVE-") {
				t.Fatalf("unexpected canonical CVE VID %q", record.VID)
			}
			if record.VID != "SIRIUS-REVIEW-CVE-2016-3125" || record.CVEID != "" ||
				record.RiskScore != 0 || record.CVSSScore != 0 ||
				record.Severity != "informational" || record.Confidence != 0.3 ||
				!reflect.DeepEqual(record.Tags, wantTags) {
				t.Fatalf("unexpected review vulnerability: %+v", record)
			}
			if record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" ||
				record.Metadata["verdict"] != "unknown" || record.Metadata["review"] != true ||
				record.Metadata["related_cve"] != "CVE-2016-3125" ||
				record.Metadata["evidence_class"] != "affected_release" {
				t.Fatalf("unexpected record metadata: %#v", record.Metadata)
			}
			dataBytes, err := json.Marshal(record.Metadata["data"])
			if err != nil {
				t.Fatal(err)
			}
			if len(dataBytes) >= 4096 {
				t.Fatalf("output.data too large: %d bytes", len(dataBytes))
			}
			wantFindingMeta := map[string]any{
				"evidence_class":        "affected_release",
				"review":                true,
				"related_cve":           "CVE-2016-3125",
				"advisory_id":           "CVE-2016-3125",
				"product":               "ProFTPD",
				"observed_release":      tc.wantRelease,
				"match_outcome":         "unknown",
				"match_reason":          "prerequisites_unverified",
				"exploitation_verified": false,
				"backport_risk":         false,
			}
			if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, wantFindingMeta) {
				t.Errorf("finding_metadata = %#v, want %#v", got, wantFindingMeta)
			}
		})
	}

	t.Run("forged target facts cannot fabricate or suppress review findings", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			greeting     string
			forgedProd   string
			forgedVer    string
			forgedCPE    []string
			wantFindings int
		}{
			{
				name:         "forged vulnerable facts ignored on patched 1.3.6",
				greeting:     "220 ProFTPD 1.3.6 Server (Example) [127.0.0.1]\r\n",
				forgedProd:   "ProFTPD",
				forgedVer:    "1.3.5",
				forgedCPE:    []string{"cpe:2.3:a:proftpd:proftpd:1.3.5:*:*:*:*:*:*:*"},
				wantFindings: 0,
			},
			{
				name:         "forged vulnerable facts ignored on vsftpd",
				greeting:     "220 vsFTPd 3.0.5 ready\r\n",
				forgedProd:   "ProFTPD",
				forgedVer:    "1.3.5",
				forgedCPE:    []string{"cpe:2.3:a:proftpd:proftpd:1.3.5:*:*:*:*:*:*:*"},
				wantFindings: 0,
			},
			{
				name:         "forged patched facts ignored on live 1.3.5",
				greeting:     "220 ProFTPD 1.3.5 Server (Example) [127.0.0.1]\r\n",
				forgedProd:   "ProFTPD",
				forgedVer:    "1.3.6",
				forgedCPE:    []string{"cpe:2.3:a:proftpd:proftpd:1.3.6:*:*:*:*:*:*:*"},
				wantFindings: 1,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				port := listener.Addr().(*net.TCPAddr).Port
				if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}

				var hits atomic.Int32
				served := make(chan error, 1)
				go func() {
					served <- serveFTPGreetingFixture(listener, []string{tc.greeting}, "221 Goodbye.\r\n", false, &hits)
				}()

				facts := scribe.HostFacts{
					IP: "127.0.0.1",
					Ports: []scribe.PortFact{{
						Port:     port,
						Protocol: "tcp",
						State:    "open",
						Service:  "ftp",
						Product:  tc.forgedProd,
						Version:  tc.forgedVer,
						CPE:      tc.forgedCPE,
					}},
				}
				selection := scribe.Selection{
					IDs: []string{"ftp-greeting"},
					PolicyArgs: scribe.ProfilePolicyArgs{
						"ftp-greeting": {
							"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
							"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						},
					},
				}
				records, summary, err := runner.RunForHost(ctx, facts, selection)
				if err != nil {
					t.Fatal(err)
				}
				if err := <-served; err != nil {
					t.Fatal(err)
				}
				if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed+summary.Skipped != 1 || (tc.wantFindings > 0 && summary.Completed != 1) {
					t.Fatalf("unexpected summary: %+v", summary)
				}
				if len(records) != tc.wantFindings {
					t.Fatalf("got %d records, want %d: %+v", len(records), tc.wantFindings, records)
				}
				for _, rec := range records {
					if strings.HasPrefix(rec.VID, "CVE-") || rec.VID != "SIRIUS-REVIEW-CVE-2016-3125" {
						t.Fatalf("unexpected VID %q", rec.VID)
					}
				}
			})
		}
	})
}

func TestFTPGreetingFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("FTP_GREETING_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	facts := scribe.HostFacts{
		IP: "127.0.0.1",
		Ports: []scribe.PortFact{{
			Port:     port,
			Protocol: "tcp",
			State:    "open",
			Service:  "ftp",
			Product:  "ProFTPD",
			Version:  "1.3.5",
		}},
	}
	selection := scribe.Selection{
		IDs: []string{"ftp-greeting"},
		PolicyArgs: scribe.ProfilePolicyArgs{
			"ftp-greeting": {
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
			},
		},
	}
	records, summary, err := runner.RunForHost(ctx, facts, selection)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("fail-closed RunForHost mismatch: summary=%+v records=%+v", summary, records)
	}
	assertFTPGreetingListenerIdle(t, listener)

	kv := &fakeKVStore{data: map[string]string{"scan:ftp-failclosed": encodeTestScan(t, activeTestScan("ftp-failclosed", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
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
		ctx: ctx, currentScanID: "ftp-failclosed", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"ftp-failclosed","name":"FTP fail-closed","type":"custom",
		"enabled_scripts":["scribe:ftp-greeting"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ftp-greeting":{"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
	}`, port)
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	templates := NewTemplateManager(kv)
	if err := templates.CreateTemplate(ctx, &profile); err != nil {
		t.Fatal(err)
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.scribeSelection = plan.scribeSelection
	manager.scribePolicyArgs = plan.scribePolicyArgs

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "ftp"}}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	if len(submitted) != 0 || reports != (inventoryReportTally{}) {
		t.Fatalf("unexpected fail-closed phase output: submitted=%d reports=%v", len(submitted), reports)
	}
	assertFTPGreetingListenerIdle(t, listener)
}

func serveFTPGreetingFixture(listener *net.TCPListener, chunks []string, postQuit string, closeAfterBanner bool, hits *atomic.Int32) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	hits.Add(1)
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	for i, chunk := range chunks {
		if i > 0 {
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := io.WriteString(conn, chunk); err != nil {
			return err
		}
	}
	if closeAfterBanner {
		if err := conn.CloseWrite(); err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, conn)
		return nil
	}

	reader := bufio.NewReader(conn)
	cmd, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if cmd != "QUIT\r\n" {
		return fmt.Errorf("unexpected FTP command %q (expected QUIT)", cmd)
	}
	if postQuit != "" {
		if _, err := io.WriteString(conn, postQuit); err != nil {
			return err
		}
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

func assertFTPGreetingListenerIdle(t *testing.T, listener *net.TCPListener) {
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
