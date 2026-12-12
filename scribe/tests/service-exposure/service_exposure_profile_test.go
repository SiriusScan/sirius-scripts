package scan

import (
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

func TestServiceExposureSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("SERVICE_EXPOSURE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const canaryQuote = "Canary QOTD text must never appear in Sirius JSON.\r\n"

	for _, tc := range []struct {
		name        string
		check       string
		proto       string
		echoMode    string
		qotdPayload string
		qotdCount   int
		tls         bool
		wrongPort   bool
		policyOff   bool
		forged      bool
		wantVID     string
	}{
		{
			name:     "tcp echo positive",
			check:    "echo",
			proto:    "tcp",
			echoMode: "exact",
			wantVID:  "SCRIBE-SERVICE-EXPOSURE-ECHO",
		},
		{
			name:     "udp echo positive",
			check:    "echo",
			proto:    "udp",
			echoMode: "exact",
			wantVID:  "SCRIBE-SERVICE-EXPOSURE-ECHO",
		},
		{
			name:     "tcp echo static banner negative",
			check:    "echo",
			proto:    "tcp",
			echoMode: "static",
		},
		{
			name:     "udp echo second probe mismatch negative",
			check:    "echo",
			proto:    "udp",
			echoMode: "mismatch_second",
		},
		{
			name:        "tcp qotd positive without leaking quote",
			check:       "qotd",
			proto:       "tcp",
			qotdPayload: canaryQuote,
			qotdCount:   2,
			wantVID:     "SCRIBE-SERVICE-EXPOSURE-QOTD",
		},
		{
			name:        "udp qotd positive without leaking quote",
			check:       "qotd",
			proto:       "udp",
			qotdPayload: canaryQuote,
			qotdCount:   2,
			wantVID:     "SCRIBE-SERVICE-EXPOSURE-QOTD",
		},
		{
			name:        "tcp qotd ssh banner negative",
			check:       "qotd",
			proto:       "tcp",
			qotdPayload: "SSH-2.0-OpenSSH_9.6\r\n",
			qotdCount:   1,
		},
		{
			name:        "tcp qotd smtp banner negative",
			check:       "qotd",
			proto:       "tcp",
			qotdPayload: "220 mail.example.test ESMTP Postfix\r\n",
			qotdCount:   1,
		},
		{
			name:        "tcp qotd http banner negative",
			check:       "qotd",
			proto:       "tcp",
			qotdPayload: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			qotdCount:   1,
		},
		{
			name:        "tcp qotd oversized >512 negative",
			check:       "qotd",
			proto:       "tcp",
			qotdPayload: strings.Repeat("Q", 513),
			qotdCount:   1,
		},
		{
			name:        "tcp qotd truncated >64KiB non-eof inconclusive",
			check:       "qotd",
			proto:       "tcp",
			qotdPayload: strings.Repeat("Q", 65540),
			qotdCount:   1,
		},
		{
			name:        "udp qotd oversized >512 negative",
			check:       "qotd",
			proto:       "udp",
			qotdPayload: strings.Repeat("Q", 600),
			qotdCount:   1,
		},
		{
			name:        "tls skipped",
			check:       "echo",
			proto:       "tcp",
			echoMode:    "exact",
			tls:         true,
		},
		{
			name:        "qotd policy off",
			check:       "qotd",
			proto:       "tcp",
			qotdPayload: canaryQuote,
			policyOff:   true,
		},
		{
			name:        "wrong endpoint",
			check:       "echo",
			proto:       "tcp",
			echoMode:    "exact",
			wrongPort:   true,
		},
		{
			name:   "forged profile evidence",
			check:  "qotd",
			proto:  "tcp",
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var port int
			var tcpListener, tcpDecoy *net.TCPListener
			var udpConn, udpDecoy *net.UDPConn
			var err error

			if tc.proto == "tcp" {
				tcpListener, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer tcpListener.Close()
				port = tcpListener.Addr().(*net.TCPAddr).Port

				tcpDecoy, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer tcpDecoy.Close()
			} else {
				udpConn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer udpConn.Close()
				port = udpConn.LocalAddr().(*net.UDPAddr).Port

				udpDecoy, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer udpDecoy.Close()
			}

			kv := &fakeKVStore{data: map[string]string{"scan:svc-exp": encodeTestScan(t, activeTestScan("svc-exp", 1))}}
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
				ctx: ctx, currentScanID: "svc-exp", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.check == "qotd" {
				extra = fmt.Sprintf(`,"policy_id":"legacy-services-policy","disallow_legacy_small_services":%t`, !tc.policyOff)
			}
			if tc.forged {
				extra += `,"policy_match":true,"observation_complete":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"svc-exp","name":"Service exposure","type":"custom",
				"enabled_scripts":["scribe:service-exposure"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"service-exposure":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,
					"check":"%s","vantage_class":"internal"%s}}
			}`, selectedPort, tc.check, extra)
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
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			expectDial := !tc.tls && !tc.wrongPort && !tc.policyOff
			served := make(chan error, 1)
			if expectDial {
				if tc.proto == "tcp" {
					if err := tcpListener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
						t.Fatal(err)
					}
					go func() {
						if tc.check == "echo" {
							served <- serveTCPEchoFixture(tcpListener, tc.echoMode)
						} else {
							served <- serveTCPQOTDFixture(tcpListener, tc.qotdPayload, tc.qotdCount)
						}
					}()
				} else {
					if err := udpConn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
						t.Fatal(err)
					}
					go func() {
						if tc.check == "echo" {
							served <- serveUDPEchoFixture(udpConn, tc.echoMode)
						} else {
							served <- serveUDPQOTDFixture(udpConn, tc.qotdPayload, tc.qotdCount)
						}
					}()
				}
			}

			var decoyPort int
			if tc.proto == "tcp" {
				decoyPort = tcpDecoy.Addr().(*net.TCPAddr).Port
			} else {
				decoyPort = udpDecoy.LocalAddr().(*net.UDPAddr).Port
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: tc.proto, State: "open", ServiceName: tc.check},
				{Number: decoyPort, Protocol: tc.proto, State: "open", ServiceName: tc.check},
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

			if tc.proto == "tcp" {
				assertTCPIdle(t, tcpListener)
				assertTCPIdle(t, tcpDecoy)
			} else {
				assertUDPIdle(t, udpConn)
				assertUDPIdle(t, udpDecoy)
			}

			if tc.wantVID == "" {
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
			if strings.Contains(string(encoded), "Canary QOTD") {
				t.Fatalf("serialized submission leaked quote text: %s", encoded)
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
				len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			record := req.Host.Vulnerabilities[0]
			if record.VID != tc.wantVID ||
				record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != tc.proto {
				t.Fatalf("unexpected finding or endpoint: %+v", record)
			}

			var want map[string]any
			if tc.check == "echo" {
				want = map[string]any{
					"protocol":             tc.proto,
					"reply_class":          "exact_two_probe_echo",
					"vantage_class":        "internal",
					"observation_complete": true,
				}
			} else {
				want = map[string]any{
					"protocol":      tc.proto,
					"reply_class":   "bounded_quote_reply",
					"vantage_class": "internal",
					"policy_id":     "legacy-services-policy",
					"policy_match":  true,
				}
			}
			if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
				t.Errorf("serialized metadata = %#v, want %#v", got, want)
			}
		})
	}
}

func serveTCPEchoFixture(listener *net.TCPListener, mode string) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	p1 := make([]byte, len("sirius-rfc862-probe-alpha\r\n"))
	if _, err := io.ReadFull(conn, p1); err != nil {
		return err
	}
	if mode == "static" {
		if _, err := io.WriteString(conn, "STATIC-ECHO-BANNER-ONLY!!\r\n"); err != nil {
			return err
		}
		return nil
	}
	if _, err := conn.Write(p1); err != nil {
		return err
	}
	p2 := make([]byte, len("sirius-rfc862-probe-bravo\r\n"))
	if _, err := io.ReadFull(conn, p2); err != nil {
		return err
	}
	if _, err := conn.Write(p2); err != nil {
		return err
	}
	return conn.CloseWrite()
}

func serveUDPEchoFixture(conn *net.UDPConn, mode string) error {
	buf := make([]byte, 512)
	for i := 0; i < 2; i++ {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		reply := buf[:n]
		if mode == "mismatch_second" && i == 1 {
			reply = []byte("sirius-rfc862-wrong-reply\r\n")
		}
		if _, err := conn.WriteToUDP(reply, addr); err != nil {
			return err
		}
	}
	return nil
}

func serveTCPQOTDFixture(listener *net.TCPListener, quote string, acceptCount int) error {
	for i := 0; i < acceptCount; i++ {
		conn, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		_, writeErr := io.WriteString(conn, quote)
		_ = conn.Close()
		if writeErr != nil {
			return writeErr
		}
	}
	return nil
}

func serveUDPQOTDFixture(conn *net.UDPConn, quote string, acceptCount int) error {
	buf := make([]byte, 512)
	for i := 0; i < acceptCount; i++ {
		_, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		if _, err := conn.WriteToUDP([]byte(quote), addr); err != nil {
			return err
		}
	}
	return nil
}

func assertTCPIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected TCP connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}

func assertUDPIdle(t *testing.T, conn *net.UDPConn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, _, err := conn.ReadFromUDP(buf[:])
	if err == nil {
		t.Fatalf("unexpected UDP datagram (%d bytes)", n)
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}
