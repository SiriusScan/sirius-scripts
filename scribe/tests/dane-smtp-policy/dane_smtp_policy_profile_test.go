package scan

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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

type daneFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *daneFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *daneFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func daneMakeCertChain(t *testing.T, dnsName string) (tls.Certificate, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Secret Test DANE CA Do Not Leak"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "secret-cert-cn." + dnsName},
		DNSNames:     []string{dnsName, "secret-san." + dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	return tlsCert, leafCert, caCert
}

func daneStartSMTPServer(t *testing.T, advertiseSTARTTLS bool, tlsCert *tls.Certificate, sawSNI *atomic.Value) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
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
				hits.Add(1)
				_, _ = c.Write([]byte("220 mx1.example.test ESMTP ready\r\n"))
				r := bufio.NewReader(c)
				line, err := r.ReadString('\n')
				if err != nil || !strings.HasPrefix(strings.ToUpper(line), "EHLO") {
					return
				}
				if !advertiseSTARTTLS {
					_, _ = c.Write([]byte("250-mx1.example.test\r\n250 PIPELINING\r\n"))
					return
				}
				_, _ = c.Write([]byte("250-mx1.example.test\r\n250 STARTTLS\r\n"))
				line, err = r.ReadString('\n')
				if err != nil || strings.TrimSpace(strings.ToUpper(line)) != "STARTTLS" {
					return
				}
				_, _ = c.Write([]byte("220 2.0.0 Ready to start TLS\r\n"))
				tlsConn := tls.Server(c, &tls.Config{
					Certificates: []tls.Certificate{*tlsCert},
					GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						if sawSNI != nil {
							sawSNI.Store(hello.ServerName)
						}
						return nil, nil
					},
				})
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				tr := bufio.NewReader(tlsConn)
				_, _ = tr.ReadString('\n')
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, &hits, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestDANESMTPPolicySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DANE_SMTP_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	tlsCert, leafCert, caCert := daneMakeCertChain(t, "mx1.example.test")

	leafSPKISHA256 := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
	leafRawSHA256 := sha256.Sum256(leafCert.Raw)
	caRawSHA512 := sha512.Sum512(caCert.Raw)

	wrongSHA256 := sha256.Sum256([]byte("completely-different-spki-not-on-server"))

	tlsaMatchLeafSPKI := fmt.Sprintf("3-1-1-%s", hex.EncodeToString(leafSPKISHA256[:]))
	tlsaMatchLeafRaw := fmt.Sprintf("3-0-1-%s", hex.EncodeToString(leafRawSHA256[:]))
	tlsaMatchCARollover := fmt.Sprintf("2-0-2-%s", hex.EncodeToString(caRawSHA512[:]))
	tlsaMismatch := fmt.Sprintf("3-1-1-%s", hex.EncodeToString(wrongSHA256[:]))
	tlsaUnsupported := fmt.Sprintf("3-1-9-%s", hex.EncodeToString(wrongSHA256[:]))

	type testCase struct {
		name              string
		advertiseSTARTTLS bool
		useTLS            bool
		wrongPort         bool
		forged            bool
		policyArgs        map[string]any
		wantVID           string
		wantSNI           string
		wantMinDials      int32
		wantMaxDials      int32
	}

	cases := []testCase{
		{
			name:              "positive DANE-EE SPKI mismatch emits dane-bogus",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMismatch,
				"tlsa_dnssec_validated": true,
			},
			wantVID:      "SCRIBE-DANE-SMTP-POLICY-DANE-BOGUS",
			wantSNI:      "mx1.example.test",
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:              "negative DANE-EE SPKI match is not_vulnerable",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMatchLeafSPKI,
				"tlsa_dnssec_validated": true,
			},
			wantSNI:      "mx1.example.test",
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:              "negative DANE-EE full cert SHA-256 match is not_vulnerable",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMatchLeafRaw,
				"tlsa_dnssec_validated": true,
			},
			wantSNI:      "mx1.example.test",
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:              "negative DANE-TA rollover match suppresses mismatch",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMismatch,
				"tlsa_record_rollover":  tlsaMatchCARollover,
				"tlsa_dnssec_validated": true,
			},
			wantSNI:      "mx1.example.test",
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:              "unknown server without STARTTLS fails closed",
			advertiseSTARTTLS: false,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMismatch,
				"tlsa_dnssec_validated": true,
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:              "unknown unsupported TLSA matching type fails closed",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaUnsupported,
				"tlsa_dnssec_validated": true,
			},
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:              "pre-dial tlsa_dnssec_validated=false makes zero dials",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMismatch,
				"tlsa_dnssec_validated": false,
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:              "pre-dial IP literal mail_host makes zero dials",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "127.0.0.1",
				"tlsa_record":           tlsaMismatch,
				"tlsa_dnssec_validated": true,
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:              "pre-dial malformed TLSA SHA-256 length makes zero dials",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           "3-1-1-deadbeef",
				"tlsa_dnssec_validated": true,
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:              "pre-dial malformed rollover TLSA makes zero dials",
			advertiseSTARTTLS: true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMismatch,
				"tlsa_record_rollover":  "bad-tlsa",
				"tlsa_dnssec_validated": true,
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:              "TLS target skipped with zero dials",
			advertiseSTARTTLS: true,
			useTLS:            true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMismatch,
				"tlsa_dnssec_validated": true,
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:              "wrong endpoint port skipped with zero dials",
			advertiseSTARTTLS: true,
			wrongPort:         true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMismatch,
				"tlsa_dnssec_validated": true,
			},
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:              "forged undeclared policy arg rejected at admission",
			advertiseSTARTTLS: true,
			forged:            true,
			policyArgs: map[string]any{
				"mail_host":             "mx1.example.test",
				"tlsa_record":           tlsaMismatch,
				"tlsa_dnssec_validated": true,
				"dane_mismatch":         true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sawSNI atomic.Value
			port, dialCount, closeServer := daneStartSMTPServer(t, tc.advertiseSTARTTLS, &tlsCert, &sawSNI)
			defer closeServer()

			decoyPort, decoyHits, closeDecoy := daneStartSMTPServer(t, true, &tlsCert, nil)
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:dane-smtp": encodeTestScan(t, activeTestScan("dane-smtp", 1))}}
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

			logger := &daneFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "dane-smtp", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			argsMap := map[string]any{
				"endpoint_ip":   "127.0.0.1",
				"endpoint_port": selectedPort,
			}
			for k, v := range tc.policyArgs {
				argsMap[k] = v
			}
			profileObj := map[string]any{
				"id":              "dane-smtp",
				"name":            "DANE SMTP policy",
				"type":            "custom",
				"enabled_scripts": []string{"scribe:dane-smtp-policy"},
				"scan_options":    map[string]any{"scan_types": []string{"vulnerability"}},
				"scribe_policy_args": map[string]any{
					"dane-smtp-policy": argsMap,
				},
			}
			raw, err := json.Marshal(profileObj)
			if err != nil {
				t.Fatal(err)
			}
			var profile Template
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

			serviceName := "smtp"
			if tc.useTLS {
				serviceName = "ssl/smtp"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "smtp"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if summary := logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy SMTP server received %d unexpected hits", decoyHits.Load())
			}
			if got := dialCount.Load(); got < tc.wantMinDials || got > tc.wantMaxDials {
				t.Fatalf("dial count = %d, want [%d..%d]", got, tc.wantMinDials, tc.wantMaxDials)
			}
			if tc.wantSNI != "" {
				gotSNI, _ := sawSNI.Load().(string)
				if gotSNI != tc.wantSNI {
					t.Errorf("observed SNI = %q, want %q", gotSNI, tc.wantSNI)
				}
			}

			if tc.wantVID == "" {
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
			serialized := string(encoded)
			for _, forbidden := range []string{
				"secret-cert-cn",
				"secret-san",
				"Secret Test DANE CA",
				"BEGIN CERTIFICATE",
				"mx1.example.test",
			} {
				if strings.Contains(serialized, forbidden) {
					t.Fatalf("submission leaked certificate/host payload %q: %s", forbidden, serialized)
				}
			}
			if len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("got %d vulnerabilities, want 1: %+v", len(req.Host.Vulnerabilities), req.Host.Vulnerabilities)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != tc.wantVID {
				t.Errorf("VID = %q, want %q", v.VID, tc.wantVID)
			}
			if v.Severity != "high" {
				t.Errorf("Severity = %q, want high", v.Severity)
			}
			if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" || v.Metadata["verdict"] != "vulnerable" {
				t.Errorf("unexpected endpoint/verdict metadata: %#v", v.Metadata)
			}
			dataBytes, err := json.Marshal(v.Metadata["data"])
			if err != nil {
				t.Fatal(err)
			}
			if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
				t.Errorf("data size=%d validUTF8=%v (want < 4096 and valid UTF-8)", len(dataBytes), utf8.Valid(dataBytes))
			}
			fm, _ := v.Metadata["finding_metadata"].(map[string]any)
			if fm["condition_id"] != "SCRIBE-EMAIL-DOMAIN-POLICY-DANE-BOGUS" {
				t.Errorf("condition_id = %#v, want SCRIBE-EMAIL-DOMAIN-POLICY-DANE-BOGUS", fm["condition_id"])
			}
			if fm["observation_complete"] != true {
				t.Errorf("observation_complete = %#v, want true", fm["observation_complete"])
			}
		})
	}
}

func TestDANESMTPPolicyFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DANE_SMTP_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	tlsCert, _, _ := daneMakeCertChain(t, "mx1.example.test")
	port, hits, closeServer := daneStartSMTPServer(t, true, &tlsCert, nil)
	defer closeServer()

	wrongSHA256 := sha256.Sum256([]byte("completely-different-spki-not-on-server"))
	tlsaMismatch := fmt.Sprintf("3-1-1-%s", hex.EncodeToString(wrongSHA256[:]))

	args := map[string]any{
		"endpoint_ip":           "127.0.0.1",
		"endpoint_port":         port,
		"mail_host":             "mx1.example.test",
		"tlsa_record":           tlsaMismatch,
		"tlsa_dnssec_validated": true,
	}
	rawArgs := make(map[string]json.RawMessage, len(args))
	for k, v := range args {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		rawArgs[k] = b
	}

	records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
		IP: "127.0.0.1",
		Ports: []scribe.PortFact{
			{Port: port, Protocol: "tcp", State: "open", Service: "smtp"},
		},
	}, scribe.Selection{
		IDs:        []string{"dane-smtp-policy"},
		PolicyArgs: scribe.ProfilePolicyArgs{"dane-smtp-policy": rawArgs},
	})
	if err != nil {
		t.Fatalf("RunForHost error: %v", err)
	}
	if !slices.Contains(summary.Unsupported, "dane-smtp-policy") {
		t.Fatalf("expected dane-smtp-policy in Unsupported, got %v", summary.Unsupported)
	}
	if len(records) != 0 {
		t.Fatalf("fail-closed run emitted unexpected records: %+v", records)
	}
	if summary.Failed != 1 || len(summary.Failures) != 1 || !strings.Contains(summary.Failures[0], `capability "dns.dane_smtp_check" denied`) {
		t.Fatalf("expected clean capability denial for dns.dane_smtp_check, got summary=%+v", summary)
	}
	if hits.Load() != 0 {
		t.Fatalf("fail-closed scanner dialed loopback SMTP server %d times", hits.Load())
	}
}
