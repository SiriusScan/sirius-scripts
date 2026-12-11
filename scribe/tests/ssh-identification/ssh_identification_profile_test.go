package scan

import (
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

func TestSSHIdentificationSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("SSH_IDENTIFICATION_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		name        string
		banner      string
		wrongPort   bool
		forgedArgs  bool
		wantRelease string
		wantCVEs    []string
	}{
		{
			name:        "multi-cve simultaneous 9.7p1",
			banner:      "SSH-2.0-OpenSSH_9.7p1\r\n",
			wantRelease: "9.7p1",
			wantCVEs: []string{
				"CVE-2024-6387",
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2025-26466",
				"CVE-2026-123158",
			},
		},
		{
			name:        "9.8p1 patched for regreSSHion but affected by later CVEs",
			banner:      "SSH-2.0-OpenSSH_9.8p1\r\n",
			wantRelease: "9.8p1",
			wantCVEs: []string{
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2025-26466",
				"CVE-2026-123158",
			},
		},
		{
			name:        "9.9p1 workbook range boundary",
			banner:      "SSH-2.0-OpenSSH_9.9p1\r\n",
			wantRelease: "9.9p1",
			wantCVEs: []string{
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2025-26466",
				"CVE-2026-123158",
			},
		},
		{
			name:        "9.9p2 patched for CVE-2025-26466",
			banner:      "SSH-2.0-OpenSSH_9.9p2\r\n",
			wantRelease: "9.9p2",
			wantCVEs: []string{
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2026-123158",
			},
		},
		{
			name:        "9.1p1 matches CVE-2023-25136",
			banner:      "SSH-2.0-OpenSSH_9.1p1\r\n",
			wantRelease: "9.1p1",
			wantCVEs: []string{
				"CVE-2024-6387",
				"CVE-2023-25136",
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2026-123158",
			},
		},
		{
			name:        "8.5p1 matches regreSSHion",
			banner:      "SSH-2.0-OpenSSH_8.5p1\r\n",
			wantRelease: "8.5p1",
			wantCVEs: []string{
				"CVE-2024-6387",
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2026-123158",
			},
		},
		{
			name:        "8.5 without p1 excludes regreSSHion",
			banner:      "SSH-2.0-OpenSSH_8.5\r\n",
			wantRelease: "8.5",
			wantCVEs: []string{
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2026-123158",
			},
		},
		{
			name:        "7.7p1 matches CVE-2018-15473",
			banner:      "SSH-2.0-OpenSSH_7.7p1\r\n",
			wantRelease: "7.7p1",
			wantCVEs: []string{
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2026-123158",
				"CVE-2018-15473",
			},
		},
		{
			name:        "7.2p2 matches legacy 7.2 CVEs",
			banner:      "SSH-2.0-OpenSSH_7.2p2\r\n",
			wantRelease: "7.2p2",
			wantCVEs: []string{
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2026-123158",
				"CVE-2016-10708",
				"CVE-2018-15473",
				"CVE-2016-6210",
				"CVE-2016-6515",
			},
		},
		{
			name:        "4.7p1 exact boundary",
			banner:      "SSH-2.0-OpenSSH_4.7p1\r\n",
			wantRelease: "4.7p1",
			wantCVEs: []string{
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2026-123158",
				"CVE-2016-10708",
				"CVE-2018-15473",
				"CVE-2016-6210",
				"CVE-2016-6515",
				"CVE-2015-5600",
				"CVE-2014-1692",
				"CVE-2010-5107",
				"CVE-2010-4478",
				"CVE-2008-5161",
			},
		},
		{
			name:        "1.99 legacy 3.3p1 matches 14 rules",
			banner:      "SSH-1.99-OpenSSH_3.3p1\r\n",
			wantRelease: "3.3p1",
			wantCVEs: []string{
				"CVE-2024-6387",
				"CVE-2026-60000",
				"CVE-2026-60001",
				"CVE-2026-123158",
				"CVE-2016-10708",
				"CVE-2018-15473",
				"CVE-2016-6210",
				"CVE-2016-6515",
				"CVE-2015-5600",
				"CVE-2014-1692",
				"CVE-2010-5107",
				"CVE-2010-4478",
				"CVE-2002-0639",
				"CVE-2006-5051",
			},
		},
		{
			name:        "10.4 patched for 10.4 CVEs but in range for 10.6p1 CVE",
			banner:      "SSH-2.0-OpenSSH_10.4\r\n",
			wantRelease: "10.4",
			wantCVEs:    []string{"CVE-2026-123158"},
		},
		{
			name:        "10.6p1 affected boundary",
			banner:      "SSH-2.0-OpenSSH_10.6p1\r\n",
			wantRelease: "10.6p1",
			wantCVEs:    []string{"CVE-2026-123158"},
		},
		{
			name:   "10.6p2 patched boundary zero findings",
			banner: "SSH-2.0-OpenSSH_10.6p2\r\n",
		},
		{
			name:   "10.7 clean zero findings",
			banner: "SSH-2.0-OpenSSH_10.7\r\n",
		},
		{
			name:   "distro backport ubuntu rejected with zero findings",
			banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n",
		},
		{
			name:   "distro backport debian rejected with zero findings",
			banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n",
		},
		{
			name:   "distro backport freebsd rejected with zero findings",
			banner: "SSH-2.0-OpenSSH_9.3p1 FreeBSD-20230719\r\n",
		},
		{
			name:   "distro backport hpn suffix rejected with zero findings",
			banner: "SSH-2.0-OpenSSH_8.0p1-hpn14v15\r\n",
		},
		{
			name:   "distro backport bpo suffix rejected with zero findings",
			banner: "SSH-2.0-OpenSSH_9.7p1~bpo12+1\r\n",
		},
		{
			name:   "distro backport rhel rejected with zero findings",
			banner: "SSH-2.0-OpenSSH_8.7p1 RHEL\r\n",
		},
		{
			name:   "wrong product dropbear inconclusive",
			banner: "SSH-2.0-dropbear_2022.83\r\n",
		},
		{
			name:   "wrong protocol ftp greeting inconclusive",
			banner: "220 ProFTPD 1.3.5 Server (ProFTPD Default Installation)\r\n",
		},
		{
			name:   "hidden version inconclusive",
			banner: "SSH-2.0-OpenSSH_\r\n",
		},
		{
			name:   "truncated banner without newline inconclusive",
			banner: "SSH-2.0-OpenSSH_9.7p1",
		},
		{
			name:   "prerelease banner inconclusive",
			banner: "SSH-2.0-OpenSSH_9.7p1-rc1\r\n",
		},
		{
			name:   "leading zero version inconclusive",
			banner: "SSH-2.0-OpenSSH_09.7p1\r\n",
		},
		{
			name:   "empty eof inconclusive",
			banner: "",
		},
		{
			name:      "wrong port skipped without dialing",
			banner:    "SSH-2.0-OpenSSH_9.7p1\r\n",
			wrongPort: true,
		},
		{
			name:       "forged profile args rejected before dial",
			banner:     "SSH-2.0-OpenSSH_9.7p1\r\n",
			forgedArgs: true,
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

			kv := &fakeKVStore{data: map[string]string{"scan:ssh-ident": encodeTestScan(t, activeTestScan("ssh-ident", 1))}}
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
				ctx: ctx, currentScanID: "ssh-ident", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.forgedArgs {
				extra = `,"observed_release":"9.7p1","backport_risk":false`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ssh-ident","name":"SSH identification review","type":"custom",
				"enabled_scripts":["scribe:ssh-identification"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ssh-identification":{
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
				assertSSHListenerIdle(t, listener)
				assertSSHListenerIdle(t, decoy)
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
					served <- serveSSHFixture(listener, tc.banner, &hits)
				}()
			}

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "ssh"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ssh"},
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
			assertSSHListenerIdle(t, listener)
			assertSSHListenerIdle(t, decoy)

			if len(tc.wantCVEs) == 0 {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission envelope: %+v", req)
			}
			if len(req.Host.Vulnerabilities) != len(tc.wantCVEs) {
				t.Fatalf("got %d vulnerabilities, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantCVEs), req.Host.Vulnerabilities)
			}

			wantTags := []string{"scribe", "patch-review"}
			for i, wantCVE := range tc.wantCVEs {
				record := req.Host.Vulnerabilities[i]
				wantVID := "SIRIUS-REVIEW-" + wantCVE
				if strings.HasPrefix(record.VID, "CVE-") {
					t.Fatalf("unexpected canonical CVE VID %q", record.VID)
				}
				if record.VID != wantVID || record.CVEID != "" || record.RiskScore != 0 || record.CVSSScore != 0 ||
					record.Severity != "informational" || record.Confidence != 0.3 || !reflect.DeepEqual(record.Tags, wantTags) {
					t.Fatalf("unexpected review vulnerability[%d]: %+v", i, record)
				}
				if record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" ||
					record.Metadata["verdict"] != "unknown" || record.Metadata["review"] != true ||
					record.Metadata["related_cve"] != wantCVE || record.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("unexpected record metadata[%d]: %#v", i, record.Metadata)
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
					"related_cve":           wantCVE,
					"advisory_id":           wantCVE,
					"product":               "OpenSSH",
					"observed_release":      tc.wantRelease,
					"match_outcome":         "unknown",
					"match_reason":          "prerequisites_unverified",
					"exploitation_verified": false,
					"backport_risk":         false,
				}
				if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, wantFindingMeta) {
					t.Errorf("finding_metadata[%d] = %#v, want %#v", i, got, wantFindingMeta)
				}
			}
		})
	}

	t.Run("forged target facts cannot fabricate or suppress review findings", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			banner       string
			forgedProd   string
			forgedVer    string
			forgedCPE    []string
			wantFindings int
		}{
			{
				name:         "forged vulnerable facts ignored on patched 10.7",
				banner:       "SSH-2.0-OpenSSH_10.7\r\n",
				forgedProd:   "OpenSSH",
				forgedVer:    "9.7p1",
				forgedCPE:    []string{"cpe:2.3:a:openbsd:openssh:9.7:p1:*:*:*:*:*"},
				wantFindings: 0,
			},
			{
				name:         "forged vulnerable facts ignored on dropbear",
				banner:       "SSH-2.0-dropbear_2022.83\r\n",
				forgedProd:   "OpenSSH",
				forgedVer:    "7.2p2",
				forgedCPE:    []string{"cpe:2.3:a:openbsd:openssh:7.2:p2:*:*:*:*:*"},
				wantFindings: 0,
			},
			{
				name:         "forged patched facts ignored on live 9.7p1",
				banner:       "SSH-2.0-OpenSSH_9.7p1\r\n",
				forgedProd:   "OpenSSH",
				forgedVer:    "10.7",
				forgedCPE:    []string{"cpe:2.3:a:openbsd:openssh:10.7:-:*:*:*:*:*"},
				wantFindings: 5,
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
					served <- serveSSHFixture(listener, tc.banner, &hits)
				}()

				facts := scribe.HostFacts{
					IP: "127.0.0.1",
					Ports: []scribe.PortFact{{
						Port:     port,
						Protocol: "tcp",
						State:    "open",
						Service:  "ssh",
						Product:  tc.forgedProd,
						Version:  tc.forgedVer,
						CPE:      tc.forgedCPE,
					}},
				}
				selection := scribe.Selection{
					IDs: []string{"ssh-identification"},
					PolicyArgs: scribe.ProfilePolicyArgs{
						"ssh-identification": {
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
					if strings.HasPrefix(rec.VID, "CVE-") || !strings.HasPrefix(rec.VID, "SIRIUS-REVIEW-") {
						t.Fatalf("unexpected VID %q", rec.VID)
					}
				}
			})
		}
	})
}

func TestSSHIdentificationFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("SSH_IDENTIFICATION_REPO"), nil)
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
			Service:  "ssh",
			Product:  "OpenSSH",
			Version:  "9.7p1",
		}},
	}
	selection := scribe.Selection{
		IDs: []string{"ssh-identification"},
		PolicyArgs: scribe.ProfilePolicyArgs{
			"ssh-identification": {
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
	assertSSHListenerIdle(t, listener)

	kv := &fakeKVStore{data: map[string]string{"scan:ssh-failclosed": encodeTestScan(t, activeTestScan("ssh-failclosed", 1))}}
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
		ctx: ctx, currentScanID: "ssh-failclosed", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"ssh-failclosed","name":"SSH fail-closed","type":"custom",
		"enabled_scripts":["scribe:ssh-identification"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ssh-identification":{"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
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

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "ssh"}}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	if len(submitted) != 0 || reports != (inventoryReportTally{}) {
		t.Fatalf("unexpected fail-closed phase output: submitted=%d reports=%v", len(submitted), reports)
	}
	assertSSHListenerIdle(t, listener)
}

func serveSSHFixture(listener *net.TCPListener, banner string, hits *atomic.Int32) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	hits.Add(1)
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, banner); err != nil {
		return err
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || (err != io.EOF && !errors.Is(err, syscall.ECONNRESET)) {
		return fmt.Errorf("expected EOF without client bytes, read %d bytes: %v", n, err)
	}
	return nil
}

func assertSSHListenerIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected SSH connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}
