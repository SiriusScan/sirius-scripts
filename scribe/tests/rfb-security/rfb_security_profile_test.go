package scan

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

type rfbFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *rfbFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *rfbFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func makeRFBSelfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func startMockRFBServer(t *testing.T, useTLS bool, handler func(conn net.Conn)) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if useTLS {
		ln = tls.NewListener(ln, makeRFBSelfSignedTLSConfig(t))
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				handler(c)
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func rfbHandshakeHandler(banner string, secReply []byte) func(net.Conn) {
	return func(conn net.Conn) {
		_, _ = conn.Write([]byte(banner))
		r := bufio.NewReader(conn)
		_, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if len(secReply) > 0 {
			_, _ = conn.Write(secReply)
		}
	}
}

func TestRFBSecuritySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("RFB_SECURITY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	boolPtr := func(v bool) *bool { return &v }

	oversizedReply := make([]byte, 34)
	oversizedReply[0] = 33
	for i := 1; i < len(oversizedReply); i++ {
		oversizedReply[i] = 1
	}

	strict37Handler := func(conn net.Conn) {
		_, _ = conn.Write([]byte("RFB 003.007\n"))
		r := bufio.NewReader(conn)
		clientLine, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if clientLine == "RFB 003.007\n" {
			_, _ = conn.Write([]byte{1, 1})
			return
		}
		_, _ = conn.Write([]byte{0})
	}

	for _, tc := range []struct {
		name              string
		useTLS            bool
		disallowNone      *bool
		disallowCleartext *bool
		wrongPort         bool
		forged            bool
		spoofedPortFact   bool
		handler           func(net.Conn)
		wantVIDs          []string
		wantVersion       string
		wantOffered       []any
		wantEncOffered    *bool
		wantMinDials      int32
		wantMaxDials      int32
	}{
		{
			name:           "positive RFB 3.8 None and VNC Auth over non-TLS",
			handler:        rfbHandshakeHandler("RFB 003.008\n", []byte{2, 1, 2}),
			wantVIDs:       []string{"SCRIBE-RFB-SECURITY-CLEARTEXT", "SCRIBE-RFB-SECURITY-NONE"},
			wantVersion:    "3.8",
			wantOffered:    []any{float64(1), float64(2)},
			wantEncOffered: boolPtr(false),
			wantMinDials:   1,
			wantMaxDials:   1,
		},
		{
			name:           "positive RFB 3.8 VNC Auth only over non-TLS",
			handler:        rfbHandshakeHandler("RFB 003.008\n", []byte{1, 2}),
			wantVIDs:       []string{"SCRIBE-RFB-SECURITY-CLEARTEXT"},
			wantVersion:    "3.8",
			wantOffered:    []any{float64(2)},
			wantEncOffered: boolPtr(false),
			wantMinDials:   1,
			wantMaxDials:   1,
		},
		{
			name:           "positive RFB 3.8 None plus VeNCrypt over non-TLS",
			handler:        rfbHandshakeHandler("RFB 003.008\n", []byte{2, 1, 19}),
			wantVIDs:       []string{"SCRIBE-RFB-SECURITY-CLEARTEXT", "SCRIBE-RFB-SECURITY-NONE"},
			wantVersion:    "3.8",
			wantOffered:    []any{float64(1), float64(19)},
			wantEncOffered: boolPtr(true),
			wantMinDials:   1,
			wantMaxDials:   1,
		},
		{
			name:           "positive RFB 3.8 None over TLS suppresses cleartext only",
			useTLS:         true,
			handler:        rfbHandshakeHandler("RFB 003.008\n", []byte{1, 1}),
			wantVIDs:       []string{"SCRIBE-RFB-SECURITY-NONE"},
			wantVersion:    "3.8",
			wantOffered:    []any{float64(1)},
			wantEncOffered: boolPtr(true),
			wantMinDials:   1,
			wantMaxDials:   1,
		},
		{
			name:         "negative RFB 3.8 VNC Auth over TLS is clean",
			useTLS:       true,
			handler:      rfbHandshakeHandler("RFB 003.008\n", []byte{1, 2}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:           "positive strict RFB 3.7 server offering None",
			handler:        strict37Handler,
			wantVIDs:       []string{"SCRIBE-RFB-SECURITY-CLEARTEXT", "SCRIBE-RFB-SECURITY-NONE"},
			wantVersion:    "3.7",
			wantOffered:    []any{float64(1)},
			wantEncOffered: boolPtr(false),
			wantMinDials:   2,
			wantMaxDials:   2,
		},
		{
			name:           "policy disallow_none_auth=false emits cleartext only",
			disallowNone:   boolPtr(false),
			handler:        rfbHandshakeHandler("RFB 003.008\n", []byte{1, 1}),
			wantVIDs:       []string{"SCRIBE-RFB-SECURITY-CLEARTEXT"},
			wantVersion:    "3.8",
			wantOffered:    []any{float64(1)},
			wantEncOffered: boolPtr(false),
			wantMinDials:   1,
			wantMaxDials:   1,
		},
		{
			name:              "policy disallow_cleartext=false emits none only",
			disallowCleartext: boolPtr(false),
			handler:           rfbHandshakeHandler("RFB 003.008\n", []byte{1, 1}),
			wantVIDs:          []string{"SCRIBE-RFB-SECURITY-NONE"},
			wantVersion:       "3.8",
			wantOffered:       []any{float64(1)},
			wantEncOffered:    boolPtr(false),
			wantMinDials:      1,
			wantMaxDials:      1,
		},
		{
			name:              "policy disallow_cleartext=false on VNC Auth only is clean",
			disallowCleartext: boolPtr(false),
			handler:           rfbHandshakeHandler("RFB 003.008\n", []byte{1, 2}),
			wantMinDials:      1,
			wantMaxDials:      1,
		},
		{
			name:         "negative encrypted-only VeNCrypt (19) clean",
			handler:      rfbHandshakeHandler("RFB 003.008\n", []byte{1, 19}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:         "negative encrypted-only TLS (18) and Tight (16) clean",
			handler:      rfbHandshakeHandler("RFB 003.008\n", []byte{2, 16, 18}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:            "negative spoofed PortFact ignored on encrypted-only server",
			spoofedPortFact: true,
			handler:         rfbHandshakeHandler("RFB 003.008\n", []byte{1, 19}),
			wantMinDials:    1,
			wantMaxDials:    1,
		},
		{
			name:         "inconclusive non-RFB banner fails closed",
			handler:      rfbHandshakeHandler("SSH-2.0-OpenSSH_9.6\r\n", nil),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:         "inconclusive RFB 3.3 fails closed",
			handler:      rfbHandshakeHandler("RFB 003.003\n", []byte{0, 0, 0, 1}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:         "inconclusive N==0 connection failed reply fails closed",
			handler:      rfbHandshakeHandler("RFB 003.008\n", []byte{0, 0, 0, 0, 4, 'f', 'a', 'i', 'l'}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:         "inconclusive N>32 fails closed",
			handler:      rfbHandshakeHandler("RFB 003.008\n", oversizedReply),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:         "inconclusive truncated security types fails closed",
			handler:      rfbHandshakeHandler("RFB 003.008\n", []byte{3, 1, 2}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:         "inconclusive non-UTF-8 vendor byte >= 0x80 fails closed without Lua error",
			handler:      rfbHandshakeHandler("RFB 003.008\n", []byte{2, 1, 0x80}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:              "inconclusive both policies disabled makes zero dials",
			disallowNone:      boolPtr(false),
			disallowCleartext: boolPtr(false),
			handler:           rfbHandshakeHandler("RFB 003.008\n", []byte{1, 1}),
			wantMinDials:      0,
			wantMaxDials:      0,
		},
		{
			name:         "wrong endpoint port skipped with zero dials",
			wrongPort:    true,
			handler:      rfbHandshakeHandler("RFB 003.008\n", []byte{1, 1}),
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:    "forged undeclared policy arg rejected at admission",
			forged:  true,
			handler: rfbHandshakeHandler("RFB 003.008\n", []byte{1, 1}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			port, closeServer := startMockRFBServer(t, tc.useTLS, func(conn net.Conn) {
				dialCount.Add(1)
				tc.handler(conn)
			})
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startMockRFBServer(t, false, func(conn net.Conn) {
				decoyHits.Add(1)
				_, _ = conn.Write([]byte("RFB 003.008\n"))
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:rfb-sec": encodeTestScan(t, activeTestScan("rfb-sec", 1))}}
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

			logger := &rfbFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "rfb-sec", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.disallowNone != nil {
				extra += fmt.Sprintf(`,"disallow_none_auth":%t`, *tc.disallowNone)
			}
			if tc.disallowCleartext != nil {
				extra += fmt.Sprintf(`,"disallow_cleartext":%t`, *tc.disallowCleartext)
			}
			if tc.forged {
				extra += `,"protocol_version":"3.8"`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"rfb-sec","name":"RFB security","type":"custom",
				"enabled_scripts":["scribe:rfb-security"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"rfb-security":{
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
			if tc.forged {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged policy arg escaped admission: %v", err)
				}
				if dialCount.Load() != 0 {
					t.Fatalf("forged profile dialed target %d times", dialCount.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			serviceName := "vnc"
			if tc.useTLS {
				serviceName = "ssl/vnc"
			}
			targetPort := sirius.Port{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName}
			if tc.spoofedPortFact {
				targetPort.ServiceProduct = "RealVNC None Cleartext"
				targetPort.ServiceVersion = "RFB 003.008"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				targetPort,
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "vnc"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if summary := logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if got := dialCount.Load(); got < tc.wantMinDials || got > tc.wantMaxDials {
				t.Fatalf("dial count = %d, want [%d..%d]", got, tc.wantMinDials, tc.wantMaxDials)
			}

			if len(tc.wantVIDs) == 0 {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			if !utf8.Valid(encoded) {
				t.Fatalf("serialized submission is not valid UTF-8")
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			if len(req.Host.Vulnerabilities) != len(tc.wantVIDs) {
				t.Fatalf("got %d vulnerabilities, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantVIDs), req.Host.Vulnerabilities)
			}

			gotVIDs := make([]string, 0, len(req.Host.Vulnerabilities))
			for _, v := range req.Host.Vulnerabilities {
				gotVIDs = append(gotVIDs, v.VID)
				if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" || v.Metadata["verdict"] != "vulnerable" {
					t.Errorf("%s unexpected endpoint/verdict metadata: %#v", v.VID, v.Metadata)
				}
				dataBytes, err := json.Marshal(v.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
					t.Errorf("%s data size=%d validUTF8=%v (want < 4096 and valid UTF-8)", v.VID, len(dataBytes), utf8.Valid(dataBytes))
				}
				fm, _ := v.Metadata["finding_metadata"].(map[string]any)
				if tc.wantVersion != "" && fm["protocol_version"] != tc.wantVersion {
					t.Errorf("%s protocol_version = %#v, want %q", v.VID, fm["protocol_version"], tc.wantVersion)
				}
				if tc.wantOffered != nil && !reflect.DeepEqual(fm["offered_security_types"], tc.wantOffered) {
					t.Errorf("%s offered_security_types = %#v, want %#v", v.VID, fm["offered_security_types"], tc.wantOffered)
				}
				if tc.wantEncOffered != nil && fm["encryption_offered"] != *tc.wantEncOffered {
					t.Errorf("%s encryption_offered = %#v, want %v", v.VID, fm["encryption_offered"], *tc.wantEncOffered)
				}
				switch v.VID {
				case "SCRIBE-RFB-SECURITY-CLEARTEXT":
					if fm["evidence_class"] != "observed" || fm["transport_encrypted"] != false {
						t.Errorf("cleartext metadata = %#v", fm)
					}
				case "SCRIBE-RFB-SECURITY-NONE":
					if fm["evidence_class"] != "prerequisite" || fm["prerequisite_met"] != true || fm["impact_demonstrated"] != false {
						t.Errorf("none metadata = %#v", fm)
					}
				}
			}
			slices.Sort(gotVIDs)
			wantSorted := append([]string(nil), tc.wantVIDs...)
			slices.Sort(wantSorted)
			if !slices.Equal(gotVIDs, wantSorted) {
				t.Fatalf("got VIDs %v, want %v", gotVIDs, wantSorted)
			}
		})
	}
}
