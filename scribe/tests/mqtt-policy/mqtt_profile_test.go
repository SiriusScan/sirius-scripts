package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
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

var (
	wantMQTT311Connect = []byte("\x10\x17\x00\x04MQTT\x04\x02\x00\x0a\x00\x0bsiriusprobe")
	wantMQTT500Connect = []byte("\x10\x18\x00\x04MQTT\x05\x02\x00\x0a\x00\x00\x0bsiriusprobe")
)

func selfSignedLoopbackCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestMQTTPolicySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("MQTT_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	serverCert := selfSignedLoopbackCert(t)
	for _, tc := range []struct {
		name           string
		protocolLevel  int
		wantConnect    []byte
		reply          []byte
		tls            bool
		wrongPort      bool
		disabled       bool
		missingVantage bool
		forged         bool
		finding        bool
	}{
		{
			name:        "mqtt 3.1.1 accepted",
			wantConnect: wantMQTT311Connect,
			reply:       []byte{0x20, 0x02, 0x00, 0x00},
			finding:     true,
		},
		{
			name:          "mqtt 3.1.1 tls accepted without client cert",
			protocolLevel: 4,
			wantConnect:   wantMQTT311Connect,
			reply:         []byte{0x20, 0x02, 0x00, 0x00},
			tls:           true,
			finding:       true,
		},
		{
			name:          "mqtt 5.0 accepted with properties",
			protocolLevel: 5,
			wantConnect:   wantMQTT500Connect,
			reply:         []byte{0x20, 0x05, 0x00, 0x00, 0x02, 0x22, 0x00},
			finding:       true,
		},
		{
			name:        "mqtt 3.1.1 rejected bad credentials",
			wantConnect: wantMQTT311Connect,
			reply:       []byte{0x20, 0x02, 0x00, 0x04},
		},
		{
			name:        "mqtt 3.1.1 rejected not authorized",
			wantConnect: wantMQTT311Connect,
			reply:       []byte{0x20, 0x02, 0x00, 0x05},
		},
		{
			name:          "mqtt 5.0 rejected not authorized",
			protocolLevel: 5,
			wantConnect:   wantMQTT500Connect,
			reply:         []byte{0x20, 0x03, 0x00, 0x87, 0x00},
		},
		{
			name:        "inconclusive session present set",
			wantConnect: wantMQTT311Connect,
			reply:       []byte{0x20, 0x02, 0x01, 0x00},
		},
		{
			name:        "inconclusive wrong packet type",
			wantConnect: wantMQTT311Connect,
			reply:       []byte{0x30, 0x02, 0x00, 0x00},
		},
		{
			name:        "inconclusive wrong remaining length",
			wantConnect: wantMQTT311Connect,
			reply:       []byte{0x20, 0x03, 0x00, 0x00},
		},
		{
			name:        "inconclusive truncated reply",
			wantConnect: wantMQTT311Connect,
			reply:       []byte{0x20, 0x02, 0x00},
		},
		{
			name:        "inconclusive http banner",
			wantConnect: wantMQTT311Connect,
			reply:       []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		},
		{
			name:        "wrong endpoint",
			wantConnect: wantMQTT311Connect,
			wrongPort:   true,
		},
		{
			name:        "policy off",
			wantConnect: wantMQTT311Connect,
			disabled:    true,
		},
		{
			name:           "missing vantage",
			wantConnect:    wantMQTT311Connect,
			missingVantage: true,
		},
		{
			name:        "forged profile evidence",
			wantConnect: wantMQTT311Connect,
			forged:      true,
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

			kv := &fakeKVStore{data: map[string]string{"scan:mqtt-policy": encodeTestScan(t, activeTestScan("mqtt-policy", 1))}}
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
				ctx: ctx, currentScanID: "mqtt-policy", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			vantageJSON := `"vantage_class":"internal",`
			if tc.missingVantage {
				vantageJSON = ""
			}
			levelJSON := ""
			wantLevel := int64(4)
			if tc.protocolLevel != 0 {
				levelJSON = fmt.Sprintf(`,"protocol_level":%d`, tc.protocolLevel)
				wantLevel = int64(tc.protocolLevel)
			}
			injected := ""
			if tc.forged {
				injected = `,"session_accepted":true,"policy_match":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"mqtt-policy","name":"MQTT auth policy","type":"custom",
				"enabled_scripts":["scribe:mqtt-policy"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"mqtt-policy":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,
					"policy_id":"mqtt-auth-required",%s"require_authentication":%t%s%s}}
			}`, selectedPort, vantageJSON, !tc.disabled, levelJSON, injected)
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
				assertMQTTListenerIdle(t, listener)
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
				var tlsCfg *tls.Config
				if tc.tls {
					tlsCfg = &tls.Config{
						Certificates: []tls.Certificate{serverCert},
						ClientAuth:   tls.RequestClientCert,
					}
				}
				go func() { served <- serveMQTTFixture(listener, tlsCfg, tc.wantConnect, tc.reply) }()
			}

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "mqtt"},
				{Number: decoy.Addr().(*net.TCPAddr).Port, Protocol: "tcp", State: "open", ServiceName: "mqtt"},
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
			assertMQTTListenerIdle(t, listener)
			assertMQTTListenerIdle(t, decoy)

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
			if record.VID != "SCRIBE-MQTT-POLICY-ANONYMOUS-CONNECT" ||
				record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
				t.Fatalf("unexpected finding or endpoint: %+v", record)
			}
			want := map[string]any{
				"protocol_level":   float64(wantLevel),
				"session_accepted": true,
				"username_sent":    false,
				"client_cert_used": false,
				"policy_id":        "mqtt-auth-required",
				"vantage_class":    "internal",
				"policy_match":     true,
			}
			if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
				t.Errorf("serialized metadata = %#v, want %#v", got, want)
			}
		})
	}
}

func serveMQTTFixture(listener *net.TCPListener, tlsCfg *tls.Config, wantConnect, reply []byte) error {
	rawConn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer rawConn.Close()
	if err := rawConn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	var conn net.Conn = rawConn
	if tlsCfg != nil {
		tlsConn := tls.Server(rawConn, tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return err
		}
		if len(tlsConn.ConnectionState().PeerCertificates) != 0 {
			return fmt.Errorf("unexpected client certificate presented")
		}
		conn = tlsConn
	}
	request := make([]byte, len(wantConnect))
	if _, err := io.ReadFull(conn, request); err != nil {
		return err
	}
	if !bytes.Equal(request, wantConnect) {
		return fmt.Errorf("unexpected MQTT CONNECT %x, want %x", request, wantConnect)
	}
	if _, err := conn.Write(reply); err != nil {
		return err
	}
	if tlsCfg == nil {
		if err := rawConn.CloseWrite(); err != nil {
			return err
		}
	}
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || (err != io.EOF && !errors.Is(err, syscall.ECONNRESET)) {
		return fmt.Errorf("expected EOF after one MQTT CONNECT, read %d bytes: %v", n, err)
	}
	return nil
}

func assertMQTTListenerIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected MQTT connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}
