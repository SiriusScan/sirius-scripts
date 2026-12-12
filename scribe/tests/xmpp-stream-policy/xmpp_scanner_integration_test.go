package scribe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

func TestRegisteredXMPPStreamPolicyModuleEndToEnd(t *testing.T) {
	root := os.Getenv("XMPP_CATALOG_REPO")
	if root == "" {
		t.Fatal("XMPP_CATALOG_REPO is required")
	}

	catalog := NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	mod, ok := catalog.Lookup("xmpp-stream-policy")
	if !ok {
		t.Fatal("xmpp-stream-policy not registered in catalog manifest")
	}
	if !slices.Equal(mod.Capabilities, []string{CapXMPPFeatures}) {
		t.Fatalf("capabilities = %v, want [%s]", mod.Capabilities, CapXMPPFeatures)
	}

	runner, err := NewRunner(catalog, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	// 1. Plaintext c2s responder advertising SASL PLAIN -> maps SCRIBE-XMPP-STREAM-POLICY-PLAIN with typed metadata.
	plainPort, plainHits := startLoopbackXMPPResponder(t, nil, func(conn net.Conn, _ string) {
		_, _ = io.WriteString(conn, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"+
			"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>")
		_, _ = io.Copy(io.Discard, conn)
	})

	// 2. Direct-TLS responder (self-signed cert) advertising PLAIN without STARTTLS -> excluded (0 findings).
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "xmpp.local"},
		DNSNames:     []string{"xmpp.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &tlsKey.PublicKey, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsPort, tlsHits := startLoopbackXMPPResponder(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: tlsKey}},
	}, func(conn net.Conn, _ string) {
		_, _ = io.WriteString(conn, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"+
			"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>")
		_, _ = io.Copy(io.Discard, conn)
	})

	// 3. Clean plaintext c2s responder (STARTTLS required, SCRAM-SHA-256 only) -> 0 findings.
	cleanPort, cleanHits := startLoopbackXMPPResponder(t, nil, func(conn net.Conn, _ string) {
		_, _ = io.WriteString(conn, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"+
			"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>")
		_, _ = io.Copy(io.Discard, conn)
	})

	// 4. Truncated responder -> 0 findings.
	truncPort, truncHits := startLoopbackXMPPResponder(t, nil, func(conn net.Conn, _ string) {
		_, _ = io.WriteString(conn, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"+
			"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism>")
	})

	facts := HostFacts{
		IP:       "127.0.0.1",
		Hostname: "xmpp.local",
		Ports: []PortFact{
			{Port: int(plainPort), Protocol: "tcp", State: "open", Service: "xmpp-client", TLS: false},
			{Port: int(tlsPort), Protocol: "tcp", State: "open", Service: "xmpps-client", TLS: true},
			{Port: int(cleanPort), Protocol: "tcp", State: "open", Service: "xmpp-client", TLS: false},
			{Port: int(truncPort), Protocol: "tcp", State: "open", Service: "xmpp-client", TLS: false},
		},
	}

	records, summary, err := runner.RunForHost(context.Background(), facts, Selection{IDs: []string{"scribe:xmpp-stream-policy"}})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Modules != 1 || summary.Targets != 4 || summary.Completed != 4 || summary.Failed != 0 || summary.Skipped != 0 || len(summary.Unsupported) != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if plainHits() != 1 || tlsHits() != 1 || cleanHits() != 1 || truncHits() != 1 {
		t.Fatalf("hits plain=%d tls=%d clean=%d trunc=%d", plainHits(), tlsHits(), cleanHits(), truncHits())
	}
	if len(records) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(records), records)
	}
	r := records[0]
	if r.VID != "SCRIBE-XMPP-STREAM-POLICY-PLAIN" || r.Metadata["port"] != int(plainPort) {
		t.Fatalf("unexpected record: %+v", r)
	}
	fm, ok := r.Metadata["finding_metadata"].(map[string]any)
	if !ok {
		t.Fatalf("missing finding_metadata: %#v", r.Metadata)
	}
	if fm["stream_role"] != "c2s" || fm["encrypted"] != false || fm["starttls_offered"] != true ||
		fm["prerequisite_met"] != true || fm["impact_demonstrated"] != false || fm["observation_complete"] != true {
		t.Fatalf("unexpected finding_metadata: %#v", fm)
	}
	mechs, ok := fm["sasl_mechanisms"].([]any)
	if !ok || len(mechs) != 2 || mechs[0] != "PLAIN" || mechs[1] != "SCRAM-SHA-256" {
		t.Fatalf("unexpected sasl_mechanisms: %#v", fm["sasl_mechanisms"])
	}
}
