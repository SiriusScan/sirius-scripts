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
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	"golang.org/x/net/dns/dnsmessage"
)

// The opt-in SMTP DANE check of email-domain-policy (check_dane=true) emits
// catalog rank 130 through the module's own namespace.
const edpDANEBogusVID = "SCRIBE-EMAIL-DOMAIN-POLICY-DANE-BOGUS"
const edpSPFAllVID = "SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ALL"

type edpDANELogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *edpDANELogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *edpDANELogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func edpDANECatalogRunner(t *testing.T) (*scribe.Catalog, *scribe.Runner) {
	t.Helper()
	root := os.Getenv("EMAIL_DOMAIN_POLICY_REPO")
	if root == "" {
		t.Fatal("set EMAIL_DOMAIN_POLICY_REPO to the scripts checkout")
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	return catalog, runner
}

func edpDANECertChain(t *testing.T, dnsName string) (tls.Certificate, *x509.Certificate, *x509.Certificate) {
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
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey, Leaf: leafCert}, leafCert, caCert
}

// edpDANESMTPServer counts every accepted TCP connection as one dial.
func edpDANESMTPServer(t *testing.T, advertiseSTARTTLS bool, tlsCert *tls.Certificate, sawSNI *atomic.Value) (int, *atomic.Int32) {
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
				_, _ = bufio.NewReader(tlsConn).ReadString('\n')
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().(*net.TCPAddr).Port, &hits
}

// edpDANEDNSServer is an authoritative loopback UDP DNS endpoint for
// spf-all.example.test: TXT "v=spf1 +all" and one ordinary MX.
func edpDANEDNSServer(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var queries atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) != 1 {
				continue
			}
			q := req.Questions[0]
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeSuccess},
				Questions: req.Questions,
			}
			if strings.ToLower(q.Name.String()) != "spf-all.example.test." {
				t.Errorf("unexpected DNS query name %s", q.Name.String())
				continue
			}
			switch q.Type {
			case dnsmessage.TypeTXT:
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{"v=spf1 +all"}},
				}}
			case dnsmessage.TypeMX:
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.MXResource{Pref: 10, MX: dnsmessage.MustNewName("relay.spf-all.example.test.")},
				}}
			default:
				t.Errorf("unexpected DNS query type %v", q.Type)
				continue
			}
			if wire, err := resp.Pack(); err == nil {
				_, _ = pc.WriteTo(wire, addr)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, &queries
}

func edpDANEProfile(t *testing.T, args map[string]any) Template {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"id":                 "edp-dane",
		"name":               "Email domain policy DANE",
		"type":               "custom",
		"enabled_scripts":    []string{"scribe:email-domain-policy"},
		"scan_options":       map[string]any{"scan_types": []string{"vulnerability"}},
		"scribe_policy_args": map[string]any{"email-domain-policy": args},
	})
	if err != nil {
		t.Fatal(err)
	}
	var profile Template
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	return profile
}

func edpDANETLSA(t *testing.T) (mismatch, leafSPKI, leafRaw, caRollover, unsupported string, tlsCert tls.Certificate) {
	t.Helper()
	tlsCert, leafCert, caCert := edpDANECertChain(t, "mx1.example.test")
	leafSPKISHA256 := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
	leafRawSHA256 := sha256.Sum256(leafCert.Raw)
	caRawSHA512 := sha512.Sum512(caCert.Raw)
	wrongSHA256 := sha256.Sum256([]byte("completely-different-spki-not-on-server"))
	return fmt.Sprintf("3-1-1-%s", hex.EncodeToString(wrongSHA256[:])),
		fmt.Sprintf("3-1-1-%s", hex.EncodeToString(leafSPKISHA256[:])),
		fmt.Sprintf("3-0-1-%s", hex.EncodeToString(leafRawSHA256[:])),
		fmt.Sprintf("2-0-2-%s", hex.EncodeToString(caRawSHA512[:])),
		fmt.Sprintf("3-1-9-%s", hex.EncodeToString(wrongSHA256[:])),
		tlsCert
}

func edpRecordVIDs(records []sirius.Vulnerability) []string {
	vids := make([]string, 0, len(records))
	for _, rec := range records {
		vids = append(vids, rec.VID)
	}
	sort.Strings(vids)
	return vids
}

// TestEmailDomainPolicyDANESavedProfile drives saved profiles through
// admission, the Scribe scan phase, the mapper and host submission against a
// runtime that registers dns.dane_smtp_check (app-scanner#58).
func TestEmailDomainPolicyDANESavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog, runner := edpDANECatalogRunner(t)

	module, ok := catalog.Lookup("email-domain-policy")
	if !ok || !slices.Contains(module.Capabilities, "dns.dane_smtp_check") || !slices.Contains(module.Capabilities, "dns.query") {
		t.Fatalf("email-domain-policy must declare dns.query and dns.dane_smtp_check: %+v", module.Capabilities)
	}

	tlsaMismatch, tlsaLeafSPKI, tlsaLeafRaw, tlsaCARollover, tlsaUnsupported, tlsCert := edpDANETLSA(t)

	daneArgs := func(extra map[string]any) map[string]any {
		args := map[string]any{
			"mail_domain":                "example.test",
			"check_dane":                 true,
			"dane_mail_host":             "mx1.example.test",
			"dane_tlsa_record":           tlsaMismatch,
			"dane_tlsa_dnssec_validated": true,
		}
		for k, v := range extra {
			if v == nil {
				delete(args, k)
			} else {
				args[k] = v
			}
		}
		return args
	}

	type testCase struct {
		name              string
		advertiseSTARTTLS bool
		useTLS            bool
		wrongPort         bool
		forged            bool
		args              map[string]any
		wantVID           string
		wantSNI           string
		wantDials         int32
		wantPolicyID      string
	}
	cases := []testCase{
		{name: "positive DANE-EE SPKI mismatch emits SCRIBE-EMAIL-DOMAIN-POLICY-DANE-BOGUS", advertiseSTARTTLS: true,
			args: daneArgs(nil), wantVID: edpDANEBogusVID, wantSNI: "mx1.example.test", wantDials: 1},
		{name: "positive mismatch carries optional policy context", advertiseSTARTTLS: true,
			args:    daneArgs(map[string]any{"policy_id": "mail-dane-enforcement", "vantage_class": "loopback", "check_spf": false, "check_mx": false}),
			wantVID: edpDANEBogusVID, wantSNI: "mx1.example.test", wantDials: 1, wantPolicyID: "mail-dane-enforcement"},
		{name: "negative DANE-EE SPKI match", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_tlsa_record": tlsaLeafSPKI}), wantSNI: "mx1.example.test", wantDials: 1},
		{name: "negative DANE-EE full certificate SHA-256 match", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_tlsa_record": tlsaLeafRaw}), wantSNI: "mx1.example.test", wantDials: 1},
		{name: "negative DANE-TA rollover match suppresses mismatch", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_tlsa_record_rollover": tlsaCARollover}), wantSNI: "mx1.example.test", wantDials: 1},
		{name: "unknown without STARTTLS", advertiseSTARTTLS: false, args: daneArgs(nil), wantDials: 1},
		{name: "unknown unsupported TLSA matching type", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_tlsa_record": tlsaUnsupported}), wantDials: 1},
		{name: "pre-dial dane_tlsa_dnssec_validated=false makes zero dials", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_tlsa_dnssec_validated": false})},
		{name: "pre-dial missing dane_tlsa_dnssec_validated makes zero dials", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_tlsa_dnssec_validated": nil})},
		{name: "pre-dial IP literal dane_mail_host makes zero dials", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_mail_host": "127.0.0.1"})},
		{name: "pre-dial malformed TLSA SHA-256 length makes zero dials", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_tlsa_record": "3-1-1-deadbeef"})},
		{name: "pre-dial malformed rollover TLSA makes zero dials", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"dane_tlsa_record_rollover": "bad-tlsa"})},
		{name: "TLS target skipped with zero dials", advertiseSTARTTLS: true, useTLS: true, args: daneArgs(nil)},
		{name: "wrong pinned endpoint port skipped with zero dials", advertiseSTARTTLS: true, wrongPort: true, args: daneArgs(nil)},
		{name: "check_dane=false gate keeps DANE arguments inert", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"check_dane": false})},
		{name: "check_dane omitted keeps DANE arguments inert", advertiseSTARTTLS: true,
			args: daneArgs(map[string]any{"check_dane": nil})},
		{name: "forged undeclared observation argument rejected at admission", advertiseSTARTTLS: true, forged: true,
			args: daneArgs(map[string]any{"dane_mismatch": true})},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sawSNI atomic.Value
			port, dials := edpDANESMTPServer(t, tc.advertiseSTARTTLS, &tlsCert, &sawSNI)
			decoyPort, decoyHits := edpDANESMTPServer(t, true, &tlsCert, nil)

			kv := &fakeKVStore{data: map[string]string{"scan:edp-dane": encodeTestScan(t, activeTestScan("edp-dane", 1))}}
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

			logger := &edpDANELogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "edp-dane", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			pinnedPort := port
			if tc.wrongPort {
				pinnedPort = 1
			}
			args := map[string]any{"dane_endpoint_ip": "127.0.0.1", "dane_endpoint_port": pinnedPort}
			for k, v := range tc.args {
				args[k] = v
			}
			profile := edpDANEProfile(t, args)
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forged {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged policy arg escaped admission: %v", err)
				}
				if dials.Load() != 0 {
					t.Fatalf("forged profile dialed target %d times", dials.Load())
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
			if got := dials.Load(); got != tc.wantDials {
				t.Fatalf("dial count = %d, want %d", got, tc.wantDials)
			}
			if tc.wantSNI != "" {
				if gotSNI, _ := sawSNI.Load().(string); gotSNI != tc.wantSNI {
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
			for _, forbidden := range []string{"secret-cert-cn", "secret-san", "Secret Test DANE CA", "BEGIN CERTIFICATE", "mx1.example.test", tlsaMismatch[6:30]} {
				if strings.Contains(string(encoded), forbidden) {
					t.Fatalf("submission leaked certificate/host/TLSA payload %q: %s", forbidden, encoded)
				}
			}
			if len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("got %d vulnerabilities, want 1: %+v", len(req.Host.Vulnerabilities), req.Host.Vulnerabilities)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != tc.wantVID {
				t.Fatalf("VID = %q, want %q", v.VID, tc.wantVID)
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
			if fm["condition_id"] != edpDANEBogusVID || fm["policy_kind"] != "dane" || fm["effective_mode"] != "mismatch" ||
				fm["scope"] != "smtp_starttls" || fm["mail_domain"] != "example.test" || fm["observation_complete"] != true ||
				fm["starttls_supported"] != true || fm["matched_tlsa_count"] != float64(0) || fm["supported_tlsa_count"] != float64(1) {
				t.Errorf("unexpected finding_metadata: %#v", fm)
			}
			if tc.wantPolicyID != "" && (fm["policy_id"] != tc.wantPolicyID || fm["vantage_class"] != "loopback") {
				t.Errorf("policy context missing from finding_metadata: %#v", fm)
			}
		})
	}
}

// TestEmailDomainPolicyDANECombinedProfile runs one saved profile that keeps
// the existing SPF/MX checks on a DNS endpoint and adds the pinned DANE check
// on an SMTP endpoint of the same host. The DNS invocation sends exactly the
// two queries it sends without check_dane.
func TestEmailDomainPolicyDANECombinedProfile(t *testing.T) {
	catalog, runner := edpDANECatalogRunner(t)
	resolver := &scribeRuntime{catalog: catalog, runner: runner}
	tlsaMismatch, _, _, _, _, tlsCert := edpDANETLSA(t)
	dnsPort, queries := edpDANEDNSServer(t)
	smtpPort, dials := edpDANESMTPServer(t, true, &tlsCert, nil)

	base := map[string]any{"mail_domain": "spf-all.example.test", "policy_id": "mail-baseline", "vantage_class": "loopback"}
	withDANE := map[string]any{
		"check_dane": true, "dane_endpoint_ip": "127.0.0.1", "dane_endpoint_port": smtpPort,
		"dane_mail_host": "mx1.example.test", "dane_tlsa_record": tlsaMismatch, "dane_tlsa_dnssec_validated": true,
	}
	for k, v := range base {
		withDANE[k] = v
	}
	for _, tc := range []struct {
		name      string
		args      map[string]any
		facts     []scribe.PortFact
		wantVIDs  []string
		wantDNS   int32
		wantDials int32
		wantDone  int
		wantSkip  int
	}{
		{
			name:     "existing profile without check_dane on the DNS endpoint",
			args:     base,
			facts:    []scribe.PortFact{{Port: dnsPort, Protocol: "udp", State: "open", Service: "dns"}},
			wantVIDs: []string{edpSPFAllVID}, wantDNS: 2, wantDone: 1,
		},
		{
			name: "combined profile: DNS endpoint keeps SPF/MX request count, pinned SMTP endpoint adds DANE",
			args: withDANE,
			facts: []scribe.PortFact{
				{Port: dnsPort, Protocol: "udp", State: "open", Service: "dns"},
				{Port: smtpPort, Protocol: "tcp", State: "open", Service: "smtp"},
			},
			wantVIDs: []string{edpDANEBogusVID, edpSPFAllVID}, wantDNS: 2, wantDials: 1, wantDone: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queries.Store(0)
			dials.Store(0)
			plan := admit(t, edpDANEProfile(t, tc.args), resolver)
			records, summary, err := runner.RunForHost(context.Background(), scribe.HostFacts{IP: "127.0.0.1", Ports: tc.facts},
				scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
			if err != nil || summary.Failed != 0 || summary.Completed != tc.wantDone || summary.Skipped != tc.wantSkip {
				t.Fatalf("summary=%+v err=%v", summary, err)
			}
			if queries.Load() != tc.wantDNS || dials.Load() != tc.wantDials {
				t.Fatalf("dns queries=%d (want %d) smtp dials=%d (want %d)", queries.Load(), tc.wantDNS, dials.Load(), tc.wantDials)
			}
			if got := edpRecordVIDs(records); !slices.Equal(got, tc.wantVIDs) {
				t.Fatalf("VIDs=%v, want %v", got, tc.wantVIDs)
			}
		})
	}
}

// TestEmailDomainPolicyDANEFailClosed runs against a runtime without
// dns.dane_smtp_check (app-scanner main). The module stays admissible and its
// pre-existing DNS checks keep working; only the pinned DANE invocation fails
// closed with a capability denial and zero SMTP dials.
func TestEmailDomainPolicyDANEFailClosed(t *testing.T) {
	catalog, runner := edpDANECatalogRunner(t)
	resolver := &scribeRuntime{catalog: catalog, runner: runner}
	tlsaMismatch, _, _, _, _, tlsCert := edpDANETLSA(t)
	dnsPort, queries := edpDANEDNSServer(t)
	smtpPort, dials := edpDANESMTPServer(t, true, &tlsCert, nil)

	daneOnly := map[string]any{
		"mail_domain": "spf-all.example.test",
		"check_dane":  true, "dane_endpoint_ip": "127.0.0.1", "dane_endpoint_port": smtpPort,
		"dane_mail_host": "mx1.example.test", "dane_tlsa_record": tlsaMismatch, "dane_tlsa_dnssec_validated": true,
	}
	combined := map[string]any{"policy_id": "mail-baseline", "vantage_class": "loopback"}
	for k, v := range daneOnly {
		combined[k] = v
	}
	existing := map[string]any{"mail_domain": "spf-all.example.test", "policy_id": "mail-baseline", "vantage_class": "loopback"}
	bothPorts := []scribe.PortFact{
		{Port: dnsPort, Protocol: "udp", State: "open", Service: "dns"},
		{Port: smtpPort, Protocol: "tcp", State: "open", Service: "smtp"},
	}

	for _, tc := range []struct {
		name       string
		args       map[string]any
		facts      []scribe.PortFact
		wantVIDs   []string
		wantDNS    int32
		wantDone   int
		wantSkip   int
		wantFailed int
	}{
		{
			name:     "existing profile keeps its findings and request count",
			args:     existing,
			facts:    []scribe.PortFact{{Port: dnsPort, Protocol: "udp", State: "open", Service: "dns"}},
			wantVIDs: []string{edpSPFAllVID}, wantDNS: 2, wantDone: 1,
		},
		{
			name:     "DANE-only profile fails closed on the pinned endpoint and skips the DNS endpoint",
			args:     daneOnly,
			facts:    bothPorts,
			wantVIDs: []string{}, wantDNS: 0, wantSkip: 1, wantFailed: 1,
		},
		{
			name:     "combined profile keeps SPF/MX findings while DANE fails closed",
			args:     combined,
			facts:    bothPorts,
			wantVIDs: []string{edpSPFAllVID}, wantDNS: 2, wantDone: 1, wantFailed: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queries.Store(0)
			dials.Store(0)
			plan := admit(t, edpDANEProfile(t, tc.args), resolver)
			records, summary, err := runner.RunForHost(context.Background(), scribe.HostFacts{IP: "127.0.0.1", Ports: tc.facts},
				scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
			if err != nil {
				t.Fatalf("RunForHost error: %v", err)
			}
			if !slices.Contains(summary.Unsupported, "email-domain-policy") {
				t.Fatalf("expected email-domain-policy in Unsupported on a runtime without dns.dane_smtp_check, got %v", summary.Unsupported)
			}
			if summary.Completed != tc.wantDone || summary.Skipped != tc.wantSkip || summary.Failed != tc.wantFailed {
				t.Fatalf("summary=%+v", summary)
			}
			if tc.wantFailed > 0 && (len(summary.Failures) != 1 ||
				!strings.Contains(summary.Failures[0], fmt.Sprintf("email-domain-policy@%d", smtpPort)) ||
				!strings.Contains(summary.Failures[0], `capability "dns.dane_smtp_check" denied`)) {
				t.Fatalf("expected a capability denial on the pinned SMTP endpoint only, got %v", summary.Failures)
			}
			if dials.Load() != 0 {
				t.Fatalf("fail-closed runtime dialed the SMTP endpoint %d times", dials.Load())
			}
			if queries.Load() != tc.wantDNS {
				t.Fatalf("dns queries=%d, want %d", queries.Load(), tc.wantDNS)
			}
			if got := edpRecordVIDs(records); !slices.Equal(got, tc.wantVIDs) {
				t.Fatalf("VIDs=%v, want %v", got, tc.wantVIDs)
			}
		})
	}
}
