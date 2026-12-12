package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

func makeProfileCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "profile-tlsneg.test"},
		DNSNames:     []string{"profile-tlsneg.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startProfileTLS(t *testing.T, minVer, maxVer uint16, cert tls.Certificate) (string, int, *atomic.Int64) {
	t.Helper()
	var conns atomic.Int64
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
	})
	if err != nil {
		t.Fatal(err)
	}
	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portText)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
				_ = tc.Handshake()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return host, portNum, &conns
}

func TestTLSNegotiationCommunityProfileAdmissionEndToEnd(t *testing.T) {
	repo := os.Getenv("TLS_NEGOTIATION_REPO")
	if repo == "" {
		t.Skip("TLS_NEGOTIATION_REPO not set")
	}
	prevRepo := moduleRepoPath
	moduleRepoPath = func() string { return repo }
	t.Cleanup(func() { moduleRepoPath = prevRepo })

	catalog := scribe.NewCatalog(repo, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatalf("catalog refresh: %v", err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatalf("new runner: %v", err)
	}
	t.Cleanup(runner.Close)
	rt := &scribeRuntime{catalog: catalog, runner: runner}

	cert := makeProfileCert(t)
	ip10, port10, conns10 := startProfileTLS(t, tls.VersionTLS10, tls.VersionTLS10, cert)
	_, port10Other, conns10Other := startProfileTLS(t, tls.VersionTLS10, tls.VersionTLS10, cert)
	ip11, port11, conns11 := startProfileTLS(t, tls.VersionTLS11, tls.VersionTLS11, cert)
	ip13, port13, conns13 := startProfileTLS(t, tls.VersionTLS13, tls.VersionTLS13, cert)

	admit := func(tpl *Template) (admittedScanPlan, error) {
		return resolveScanPlanWithModules(context.Background(), ScanOptions{
			TemplateID: tpl.ID,
			ScanTypes:  []string{"vulnerability"},
		}, func(context.Context, string) (*Template, error) {
			return tpl, nil
		}, rt, nil)
	}

	mustRaw := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return json.RawMessage(b)
	}

	// 1. Positive TLS 1.0 via actual Community profile admission + multi-port host proves zero endpoint sweep.
	tpl10 := &Template{
		ID:             "tls-neg-10",
		Name:           "TLS 1.0 check",
		Type:           "custom",
		EnabledScripts: []string{"scribe:tls-negotiation"},
		ScanOptions:    TemplateOptions{ScanTypes: []string{"vulnerability"}},
		ScribePolicyArgs: scribe.ProfilePolicyArgs{
			"tls-negotiation": {
				"policy_id":       mustRaw("rfc8996-min-tls12"),
				"vantage_class":   mustRaw("internal"),
				"min_tls_version": mustRaw("tls1.2"),
				"endpoint_ip":     mustRaw(ip10),
				"endpoint_port":   mustRaw(port10),
				"sni":             mustRaw("profile-tlsneg.test"),
			},
		},
	}
	plan10, err := admit(tpl10)
	if err != nil {
		t.Fatalf("profile admission failed for TLS 1.0: %v", err)
	}
	recs10, sum10, err := runner.RunForHost(context.Background(), scribe.HostFacts{
		IP:       ip10,
		Hostname: "profile-tlsneg.test",
		Ports: []scribe.PortFact{
			{Port: port10, Protocol: "tcp", State: "open", Service: "https", TLS: true},
			{Port: port10Other, Protocol: "tcp", State: "open", Service: "https-alt", TLS: true},
			{Port: 80, Protocol: "tcp", State: "open", Service: "http", TLS: false},
		},
	}, scribe.Selection{
		IDs:        plan10.scribeSelection,
		PolicyArgs: plan10.scribePolicyArgs,
	})
	if err != nil {
		t.Fatalf("RunForHost failed: %v", err)
	}
	if sum10.Completed != 1 || sum10.Skipped != 2 || sum10.Failed != 0 {
		t.Fatalf("unexpected multi-port summary: %+v", sum10)
	}
	if conns10.Load() != 1 || conns10Other.Load() != 0 {
		t.Fatalf("endpoint sweep check failed: selected=%d otherTLS=%d", conns10.Load(), conns10Other.Load())
	}
	if len(recs10) != 1 || recs10[0].VID != "SCRIBE-TLS-NEGOTIATION-TLS10" {
		t.Fatalf("records = %+v, want single SCRIBE-TLS-NEGOTIATION-TLS10", recs10)
	}
	fm10 := recs10[0].Metadata["finding_metadata"].(map[string]any)
	if fm10["protocol"] != "TLS 1.0" || fm10["observation_complete"] != true || fm10["policy_id"] != "rfc8996-min-tls12" {
		t.Fatalf("typed finding_metadata = %#v", fm10)
	}

	// 2. Positive TLS 1.1 via actual Community profile admission.
	tpl11 := &Template{
		ID:             "tls-neg-11",
		Name:           "TLS 1.1 check",
		Type:           "custom",
		EnabledScripts: []string{"scribe:tls-negotiation"},
		ScanOptions:    TemplateOptions{ScanTypes: []string{"vulnerability"}},
		ScribePolicyArgs: scribe.ProfilePolicyArgs{
			"tls-negotiation": {
				"policy_id":       mustRaw("rfc8996-min-tls12"),
				"vantage_class":   mustRaw("external"),
				"min_tls_version": mustRaw("tls1.2"),
				"endpoint_ip":     mustRaw(ip11),
				"endpoint_port":   mustRaw(port11),
			},
		},
	}
	plan11, err := admit(tpl11)
	if err != nil {
		t.Fatalf("profile admission failed for TLS 1.1: %v", err)
	}
	if plan11.digest == plan10.digest {
		t.Fatal("distinct policy arguments must produce distinct plan digests")
	}
	recs11, _, err := runner.RunForHost(context.Background(), scribe.HostFacts{
		IP: ip11,
		Ports: []scribe.PortFact{
			{Port: port11, Protocol: "tcp", State: "open", Service: "https", TLS: true},
		},
	}, scribe.Selection{IDs: plan11.scribeSelection, PolicyArgs: plan11.scribePolicyArgs})
	if err != nil {
		t.Fatalf("RunForHost TLS 1.1 failed: %v", err)
	}
	if conns11.Load() != 1 || len(recs11) != 1 || recs11[0].VID != "SCRIBE-TLS-NEGOTIATION-TLS11" {
		t.Fatalf("TLS 1.1 conns=%d records=%+v", conns11.Load(), recs11)
	}

	// 3. Modern TLS 1.3 with forged legacy target hints -> 0 records.
	tpl13 := &Template{
		ID:             "tls-neg-13",
		Name:           "TLS 1.3 modern check",
		Type:           "custom",
		EnabledScripts: []string{"scribe:tls-negotiation"},
		ScanOptions:    TemplateOptions{ScanTypes: []string{"vulnerability"}},
		ScribePolicyArgs: scribe.ProfilePolicyArgs{
			"tls-negotiation": {
				"policy_id":       mustRaw("rfc8996-min-tls12"),
				"vantage_class":   mustRaw("loopback"),
				"min_tls_version": mustRaw("tls1.2"),
				"endpoint_ip":     mustRaw(ip13),
				"endpoint_port":   mustRaw(port13),
			},
		},
	}
	plan13, err := admit(tpl13)
	if err != nil {
		t.Fatalf("profile admission failed for TLS 1.3: %v", err)
	}
	recs13, sum13, err := runner.RunForHost(context.Background(), scribe.HostFacts{
		IP: ip13,
		Ports: []scribe.PortFact{
			{Port: port13, Protocol: "tcp", State: "open", Service: "tlsv1", Product: "OpenSSL", Version: "0.9.8", TLS: true},
		},
	}, scribe.Selection{IDs: plan13.scribeSelection, PolicyArgs: plan13.scribePolicyArgs})
	if err != nil {
		t.Fatalf("RunForHost TLS 1.3 failed: %v", err)
	}
	if conns13.Load() != 1 || sum13.Completed != 1 || len(recs13) != 0 {
		t.Fatalf("modern TLS 1.3 conns=%d sum=%+v records=%+v", conns13.Load(), sum13, recs13)
	}

	// 4. Forged/undeclared/out-of-bounds profile policy arguments MUST fail at admission!
	for _, bad := range []struct {
		name string
		args map[string]json.RawMessage
	}{
		{
			"ForgedProtocolEvidence",
			map[string]json.RawMessage{
				"policy_id": mustRaw("p1"), "vantage_class": mustRaw("internal"),
				"min_tls_version": mustRaw("tls1.2"), "endpoint_ip": mustRaw(ip10),
				"endpoint_port": mustRaw(port10), "protocol": mustRaw("TLS 1.0"),
			},
		},
		{
			"ForgedObservationComplete",
			map[string]json.RawMessage{
				"policy_id": mustRaw("p1"), "observation_complete": mustRaw(true),
			},
		},
		{
			"UnsupportedSSL3Policy",
			map[string]json.RawMessage{
				"policy_id": mustRaw("p1"), "vantage_class": mustRaw("internal"),
				"min_tls_version": mustRaw("ssl3"),
			},
		},
		{
			"OutOfRangePort",
			map[string]json.RawMessage{
				"policy_id": mustRaw("p1"), "endpoint_port": mustRaw(70000),
			},
		},
	} {
		t.Run("RejectAtAdmission_"+bad.name, func(t *testing.T) {
			_, err := admit(&Template{
				ID:               "bad-" + bad.name,
				Name:             "Bad policy",
				Type:             "custom",
				EnabledScripts:   []string{"scribe:tls-negotiation"},
				ScanOptions:      TemplateOptions{ScanTypes: []string{"vulnerability"}},
				ScribePolicyArgs: scribe.ProfilePolicyArgs{"tls-negotiation": bad.args},
			})
			if err == nil {
				t.Fatalf("expected admission rejection for %s", bad.name)
			}
		})
	}
}
