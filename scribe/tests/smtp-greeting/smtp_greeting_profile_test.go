package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	"github.com/SiriusScan/go-api/sirius"
)

var eximUnverifiedPrereqCVEs = map[string]bool{
	"CVE-2020-28026": true,
	"CVE-2023-42114": true,
	"CVE-2023-42115": true,
	"CVE-2023-42116": true,
	"CVE-2023-42117": true,
	"CVE-2026-48840": true,
	"CVE-2025-26794": true,
	"CVE-2022-37451": true,
	"CVE-2020-28018": true,
	"CVE-2019-13917": true,
	"CVE-2019-15846": true,
}

func TestSMTPGreetingSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("SMTP_GREETING_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const canaryHost = "canary-smtp-host.corp.local"

	for _, tc := range []struct {
		name        string
		lines       []string
		lineDelay   time.Duration
		expectQuit  bool
		quitReply   string
		wrongPort   bool
		forged      bool
		wantRelease string
		wantCVEs    []string
	}{
		{
			name:        "exim 4.96 multi-cve simultaneous findings",
			lines:       []string{fmt.Sprintf("220 %s ESMTP Exim 4.96 Mon, 01 Jan 2026 00:00:00 +0000\r\n", canaryHost)},
			expectQuit:  true,
			quitReply:   "221 mail closing connection\r\n",
			wantRelease: "4.96",
			wantCVEs: []string{
				"CVE-2023-42114", "CVE-2023-42115", "CVE-2023-42116",
				"CVE-2023-42117", "CVE-2026-48840", "CVE-2023-51766",
			},
		},
		{
			name:        "exim 4.96.1 boundary excludes 4.96.1-patched CVEs",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.96.1\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.96.1",
			wantCVEs:    []string{"CVE-2023-42117", "CVE-2026-48840", "CVE-2023-51766"},
		},
		{
			name:        "exim 4.96.2 boundary excludes CVE-2023-42117",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.96.2\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.96.2",
			wantCVEs:    []string{"CVE-2026-48840", "CVE-2023-51766"},
		},
		{
			name:        "exim 4.97.1 boundary excludes CVE-2023-51766",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.97.1\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.97.1",
			wantCVEs:    []string{"CVE-2026-48840"},
		},
		{
			name:        "exim 4.98 matches sql injection and proxy CVE",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.98 #2 Mon, 01 Jan 2026 00:00:00 +0000\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.98",
			wantCVEs:    []string{"CVE-2026-48840", "CVE-2025-26794"},
		},
		{
			name: "multiline 220- greeting version on first line",
			lines: []string{
				"220-mail.example.test ESMTP Exim 4.98.1\r\n220-Authorized users only.\r\n220 Ready for mail.\r\n",
			},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.98.1",
			wantCVEs:    []string{"CVE-2026-48840"},
		},
		{
			name: "multiline 220- greeting streamed across writes version on final line",
			lines: []string{
				"220-Authorized users only.\r\n",
				"220-Unauthorized relay prohibited.\r\n",
				fmt.Sprintf("220 %s ESMTP Exim 4.98\r\n", canaryHost),
			},
			lineDelay:   5 * time.Millisecond,
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.98",
			wantCVEs:    []string{"CVE-2026-48840", "CVE-2025-26794"},
		},
		{
			name:        "server exits immediately on QUIT without 221",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.98.1\r\n"},
			expectQuit:  true,
			quitReply:   "",
			wantRelease: "4.98.1",
			wantCVEs:    []string{"CVE-2026-48840"},
		},
		{
			name:       "exim 4.99.4 patched boundary yields zero findings",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.99.4\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:        "exim 4.94.1 boundary matches 4.94.2 range not 4.94.1",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.94.1\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.94.1",
			wantCVEs: []string{
				"CVE-2020-28023", "CVE-2020-28024", "CVE-2020-28026",
				"CVE-2023-42114", "CVE-2023-42115", "CVE-2023-42116",
				"CVE-2023-42117", "CVE-2026-48840", "CVE-2023-51766",
				"CVE-2022-37451", "CVE-2020-28018", "CVE-2020-28019",
				"CVE-2020-28022", "CVE-2020-28025",
			},
		},
		{
			name:        "exim 4.94.2 boundary excludes all 21nails 4.94.2 CVEs",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.94.2\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.94.2",
			wantCVEs: []string{
				"CVE-2023-42114", "CVE-2023-42115", "CVE-2023-42116",
				"CVE-2023-42117", "CVE-2026-48840", "CVE-2023-51766",
				"CVE-2022-37451",
			},
		},
		{
			name:        "exim 4.92 inclusive boundary",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.92\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.92",
			wantCVEs: []string{
				"CVE-2020-28023", "CVE-2020-28024", "CVE-2020-28026",
				"CVE-2023-42114", "CVE-2023-42115", "CVE-2023-42116",
				"CVE-2023-42117", "CVE-2026-48840", "CVE-2023-51766",
				"CVE-2022-37451", "CVE-2020-28017", "CVE-2020-28018",
				"CVE-2020-28019", "CVE-2020-28022", "CVE-2020-28025",
				"CVE-2019-13917", "CVE-2019-15846", "CVE-2019-16928",
			},
		},
		{
			name:        "exim 4.92.2 inclusive upper boundary",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.92.2\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.92.2",
			wantCVEs: []string{
				"CVE-2020-28023", "CVE-2020-28024", "CVE-2020-28026",
				"CVE-2023-42114", "CVE-2023-42115", "CVE-2023-42116",
				"CVE-2023-42117", "CVE-2026-48840", "CVE-2023-51766",
				"CVE-2022-37451", "CVE-2020-28017", "CVE-2020-28018",
				"CVE-2020-28019", "CVE-2020-28022", "CVE-2020-28025",
				"CVE-2019-16928",
			},
		},
		{
			name:        "exim 4.88 exact CVE-2017-16943 match",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.88\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.88",
			wantCVEs: []string{
				"CVE-2020-28020", "CVE-2020-28023", "CVE-2020-28024",
				"CVE-2020-28026", "CVE-2023-42114", "CVE-2023-42115",
				"CVE-2023-42116", "CVE-2023-42117", "CVE-2026-48840",
				"CVE-2023-51766", "CVE-2022-37451", "CVE-2020-28017",
				"CVE-2020-28019", "CVE-2020-28022", "CVE-2020-28025",
				"CVE-2017-16943", "CVE-2019-10149", "CVE-2019-13917",
				"CVE-2019-15846", "CVE-2018-6789",
			},
		},
		{
			name:        "exim 4.89.1 excludes exact CVE-2017-16943",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.89.1\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.89.1",
			wantCVEs: []string{
				"CVE-2020-28020", "CVE-2020-28023", "CVE-2020-28024",
				"CVE-2020-28026", "CVE-2023-42114", "CVE-2023-42115",
				"CVE-2023-42116", "CVE-2023-42117", "CVE-2026-48840",
				"CVE-2023-51766", "CVE-2022-37451", "CVE-2020-28017",
				"CVE-2020-28019", "CVE-2020-28022", "CVE-2020-28025",
				"CVE-2019-10149", "CVE-2019-13917", "CVE-2019-15846",
				"CVE-2018-6789",
			},
		},
		{
			name:        "exim 4.69 matches CVE-2010-4344",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.69\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.69",
			wantCVEs: []string{
				"CVE-2020-28020", "CVE-2020-28023", "CVE-2020-28024",
				"CVE-2020-28026", "CVE-2023-42114", "CVE-2023-42115",
				"CVE-2023-42116", "CVE-2023-42117", "CVE-2023-51766",
				"CVE-2022-37451", "CVE-2020-28017", "CVE-2020-28022",
				"CVE-2020-28025", "CVE-2019-15846", "CVE-2018-6789",
				"CVE-2010-4344",
			},
		},
		{
			name:        "exim 4.70 excludes CVE-2010-4344",
			lines:       []string{"220 mail.example.test ESMTP Exim 4.70\r\n"},
			expectQuit:  true,
			quitReply:   "221 bye\r\n",
			wantRelease: "4.70",
			wantCVEs: []string{
				"CVE-2020-28020", "CVE-2020-28023", "CVE-2020-28024",
				"CVE-2020-28026", "CVE-2023-42114", "CVE-2023-42115",
				"CVE-2023-42116", "CVE-2023-42117", "CVE-2023-51766",
				"CVE-2022-37451", "CVE-2020-28017", "CVE-2020-28022",
				"CVE-2020-28025", "CVE-2019-15846", "CVE-2018-6789",
			},
		},
		{
			name:       "distro backport ubuntu banner rejected with zero findings",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.96 Ubuntu Mon, 01 Jan 2026 00:00:00 +0000\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "distro backport debian +deb suffix rejected",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.94.2-7+deb11u1 Debian\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "distro backport ~bpo suffix rejected",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.96~bpo11+1\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "distro backport ~ubuntu suffix rejected",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.96-1~ubuntu22.04.1\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "distro backport el8 suffix rejected",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.94.2-1.el8\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "distro backport multiline FreeBSD rejected",
			lines:      []string{"220-mail.example.test ESMTP Exim 4.96\r\n220 (FreeBSD)\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "non-exim bare ESMTP rejected",
			lines:      []string{"220 mail.example.test ESMTP\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "non-exim postfix rejected",
			lines:      []string{"220 mail.example.test ESMTP Postfix (Ubuntu)\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "non-exim sendmail rejected",
			lines:      []string{"220 mail.example.test ESMTP Sendmail 8.17.1/8.17.1\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "hidden exim version rejected",
			lines:      []string{"220 mail.example.test ESMTP Exim\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "prerelease RC rejected",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.98-RC1\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "leading zero numeric version rejected",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.00\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "non-220 greeting rejected",
			lines:      []string{"421 mail.example.test Service not available\r\n"},
			expectQuit: true,
			quitReply:  "221 bye\r\n",
		},
		{
			name:       "incomplete multiline greeting rejected",
			lines:      []string{"220-mail.example.test ESMTP Exim 4.96\r\n"},
			expectQuit: false,
		},
		{
			name:       "truncated single-line greeting without newline rejected",
			lines:      []string{"220 mail.example.test ESMTP Exim 4.96"},
			expectQuit: false,
		},
		{
			name:      "wrong endpoint port skips dial",
			lines:     []string{"220 mail.example.test ESMTP Exim 4.96\r\n"},
			wrongPort: true,
		},
		{
			name:   "forged profile args rejected before dial",
			lines:  []string{"220 mail.example.test ESMTP Exim 4.96\r\n"},
			forged: true,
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

			kv := &fakeKVStore{data: map[string]string{"scan:smtp-greeting": encodeTestScan(t, activeTestScan("smtp-greeting", 1))}}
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
				ctx: ctx, currentScanID: "smtp-greeting", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			injected := ""
			if tc.forged {
				injected = `,"observed_release":"4.50","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"smtp-greeting","name":"Exim SMTP greeting review","type":"custom",
				"enabled_scripts":["scribe:smtp-greeting"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"smtp-greeting":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d%s}}
			}`, selectedPort, injected)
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
				assertSMTPListenerIdle(t, listener)
				assertSMTPListenerIdle(t, decoy)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			expectDial := !tc.wrongPort
			served := make(chan error, 1)
			if expectDial {
				if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				go func() {
					served <- serveSMTPFixture(listener, tc.lines, tc.lineDelay, tc.expectQuit, tc.quitReply)
				}()
			}

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "smtp"},
				{Number: decoy.Addr().(*net.TCPAddr).Port, Protocol: "tcp", State: "open", ServiceName: "smtp"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if expectDial {
				if err := <-served; err != nil {
					t.Fatal(err)
				}
			}
			assertSMTPListenerIdle(t, listener)
			assertSMTPListenerIdle(t, decoy)

			if len(tc.wantCVEs) == 0 {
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
			if strings.Contains(string(encoded), canaryHost) {
				t.Fatalf("serialized submission leaked greeting hostname %q: %s", canaryHost, encoded)
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
				len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != len(tc.wantCVEs) {
				t.Fatalf("got %d vulnerabilities, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantCVEs), req)
			}

			for i, wantCVE := range tc.wantCVEs {
				record := req.Host.Vulnerabilities[i]
				if strings.HasPrefix(record.VID, "CVE-") {
					t.Fatalf("canonical CVE VID emitted: %+v", record)
				}
				wantVID := "SIRIUS-REVIEW-" + wantCVE
				if record.VID != wantVID {
					t.Fatalf("finding[%d].VID = %q, want %q", i, record.VID, wantVID)
				}
				if record.RiskScore != 0 {
					t.Errorf("finding[%d].RiskScore = %v, want 0", i, record.RiskScore)
				}
				if record.CVEID != "" {
					t.Errorf("finding[%d].CVEID = %q, want empty", i, record.CVEID)
				}
				if record.CVSSScore != 0 {
					t.Errorf("finding[%d].CVSSScore = %v, want 0", i, record.CVSSScore)
				}
				if record.Severity != "informational" {
					t.Errorf("finding[%d].Severity = %q, want informational", i, record.Severity)
				}
				if math.Abs(record.Confidence-0.3) > 1e-9 {
					t.Errorf("finding[%d].Confidence = %v, want 0.3", i, record.Confidence)
				}
				if !reflect.DeepEqual(record.Tags, []string{"scribe", "patch-review"}) {
					t.Errorf("finding[%d].Tags = %#v, want [scribe patch-review]", i, record.Tags)
				}
				if record.Metadata["review"] != true {
					t.Errorf("finding[%d].Metadata[review] = %#v, want true", i, record.Metadata["review"])
				}
				if record.Metadata["evidence_class"] != "affected_release" {
					t.Errorf("finding[%d].Metadata[evidence_class] = %#v, want affected_release", i, record.Metadata["evidence_class"])
				}
				if record.Metadata["related_cve"] != wantCVE {
					t.Errorf("finding[%d].Metadata[related_cve] = %#v, want %q", i, record.Metadata["related_cve"], wantCVE)
				}
				if record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
					t.Errorf("finding[%d] endpoint mismatch: %#v", i, record.Metadata)
				}
				fm, ok := record.Metadata["finding_metadata"].(map[string]any)
				if !ok {
					t.Fatalf("finding[%d] missing finding_metadata: %#v", i, record.Metadata)
				}
				if fm["product"] != "Exim" || fm["observed_release"] != tc.wantRelease ||
					fm["exploitation_verified"] != false || fm["backport_risk"] != false ||
					fm["review"] != true || fm["evidence_class"] != "affected_release" {
					t.Errorf("finding[%d] unexpected finding_metadata: %#v", i, fm)
				}
				if eximUnverifiedPrereqCVEs[wantCVE] {
					if fm["match_outcome"] != "unknown" || fm["match_reason"] != "prerequisites_unverified" || fm["prerequisites_verified"] != false {
						t.Errorf("finding[%d] (%s) expected prerequisites_unverified metadata, got %#v", i, wantCVE, fm)
					}
				} else {
					if fm["match_outcome"] != "matched" || fm["match_reason"] != "release_in_range" || fm["prerequisites_verified"] != true {
						t.Errorf("finding[%d] (%s) expected matched/release_in_range metadata, got %#v", i, wantCVE, fm)
					}
				}
			}
		})
	}

	t.Run("ignores caller-supplied target facts and rejects unknown args directly before dial", func(t *testing.T) {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		port := listener.Addr().(*net.TCPAddr).Port

		// 1. Direct RunForHost with forged arg must not dial or emit findings.
		badArgs := scribe.ProfilePolicyArgs{
			"smtp-greeting": {
				"endpoint_ip":      json.RawMessage(`"127.0.0.1"`),
				"endpoint_port":    json.RawMessage(fmt.Sprintf("%d", port)),
				"observed_release": json.RawMessage(`"4.50"`),
			},
		}
		spoofedFacts := scribe.HostFacts{
			IP:       "127.0.0.1",
			Hostname: "spoofed.example.test",
			Ports: []scribe.PortFact{{
				Port:     port,
				Protocol: "tcp",
				State:    "open",
				Service:  "smtp",
				Product:  "Exim",
				Version:  "4.50",
				CPE:      []string{"cpe:2.3:a:exim:exim:4.50:*:*:*:*:*:*:*"},
			}},
		}
		records, summary, err := runner.RunForHost(ctx, spoofedFacts, scribe.Selection{
			IDs:        []string{"smtp-greeting"},
			PolicyArgs: badArgs,
		})
		if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") || summary.Tasks != 0 || summary.Failed != 0 || len(summary.Failures) != 0 || len(records) != 0 {
			t.Fatalf("unexpected direct forged-arg result: records=%+v summary=%+v err=%v", records, summary, err)
		}
		assertSMTPListenerIdle(t, listener)

		// 2. Spoofed HostFacts claiming Exim 4.50 against a live Postfix listener must ignore spoofed facts and emit 0 findings.
		if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		served := make(chan error, 1)
		go func() {
			served <- serveSMTPFixture(listener, []string{"220 mail.example.test ESMTP Postfix\r\n"}, 0, true, "221 bye\r\n")
		}()
		validArgs := scribe.ProfilePolicyArgs{
			"smtp-greeting": {
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
			},
		}
		records, summary, err = runner.RunForHost(ctx, spoofedFacts, scribe.Selection{
			IDs:        []string{"smtp-greeting"},
			PolicyArgs: validArgs,
		})
		if err := <-served; err != nil {
			t.Fatal(err)
		}
		if err != nil || summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("spoofed PortFact influenced result: records=%+v summary=%+v err=%v", records, summary, err)
		}
		assertSMTPListenerIdle(t, listener)
	})
}

func TestSMTPGreetingFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("SMTP_GREETING_REPO"), nil)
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

	decoy, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer decoy.Close()

	kv := &fakeKVStore{data: map[string]string{"scan:smtp-fail-closed": encodeTestScan(t, activeTestScan("smtp-fail-closed", 1))}}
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
		ctx: ctx, currentScanID: "smtp-fail-closed", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"smtp-fail-closed","name":"Exim SMTP greeting fail-closed","type":"custom",
		"enabled_scripts":["scribe:smtp-greeting"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"smtp-greeting":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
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

	facts := scribe.HostFacts{
		IP:    "127.0.0.1",
		Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "smtp"}},
	}
	records, summary, err := runner.RunForHost(ctx, facts, scribe.Selection{
		IDs:        plan.scribeSelection,
		PolicyArgs: plan.scribePolicyArgs,
	})
	if err != nil || summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("fail-closed RunForHost unexpected result: records=%+v summary=%+v err=%v", records, summary, err)
	}

	manager.scribeSelection = plan.scribeSelection
	manager.scribePolicyArgs = plan.scribePolicyArgs
	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "smtp"},
		{Number: decoy.Addr().(*net.TCPAddr).Port, Protocol: "tcp", State: "open", ServiceName: "smtp"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	if len(submitted) != 0 || reports != (inventoryReportTally{}) {
		t.Fatalf("fail-closed runScribePhase unexpected state: submitted=%d reports=%v", len(submitted), reports)
	}
	assertSMTPListenerIdle(t, listener)
	assertSMTPListenerIdle(t, decoy)
}

func serveSMTPFixture(listener *net.TCPListener, greetingLines []string, delayBetweenLines time.Duration, expectQuit bool, quitReply string) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	for i, line := range greetingLines {
		if i > 0 && delayBetweenLines > 0 {
			time.Sleep(delayBetweenLines)
		}
		if _, err := io.WriteString(conn, line); err != nil {
			return err
		}
	}
	if !expectQuit {
		return conn.CloseWrite()
	}
	reader := bufio.NewReader(conn)
	cmd, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if cmd != "QUIT\r\n" {
		return fmt.Errorf("unexpected SMTP command %q, want QUIT\\r\\n", cmd)
	}
	if quitReply != "" {
		if _, err := io.WriteString(conn, quitReply); err != nil {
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

func assertSMTPListenerIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected SMTP connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}
