package scribe

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // RFC 6960 SHA-1 CertID test fixture
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"net"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/capability/tlscap"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

var (
	testOIDTLSFeature     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
	testOIDOCSPBasic      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	testOIDHashSHA1       = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	testOIDECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	testROCAPrimes        = []uint64{
		3, 5, 7, 11, 13, 17, 19, 23, 29, 31,
		37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
		79, 83, 89, 97, 101, 103, 107, 109, 113, 127,
		131, 137, 139, 149, 151, 157, 163, 167,
	}
)

type testOCSPResponse struct {
	Status   asn1.Enumerated
	Response testOCSPResponseBytes `asn1:"explicit,tag:0,optional"`
}

type testOCSPResponseBytes struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

type testBasicOCSPResponse struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

type testResponseData struct {
	Version     int `asn1:"optional,default:0,explicit,tag:0"`
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []testSingleResp
}

type testSingleResp struct {
	CertID     testCertID
	CertStatus asn1.RawValue
	ThisUpdate time.Time `asn1:"generalized"`
	NextUpdate time.Time `asn1:"optional,explicit,tag:0,generalized"`
}

type testCertID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type testRevokedInfo struct {
	RevocationTime time.Time `asn1:"generalized"`
}

type testSPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func certChainSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func startLoopbackCertServer(t *testing.T, cfg *tls.Config) (string, uint16, *atomic.Int32) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return host, uint16(port), &conns
}

func generateROCARSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	mPrime := big.NewInt(2)
	for _, p := range testROCAPrimes {
		mPrime.Mul(mPrime, new(big.Int).SetUint64(p))
	}
	e := big.NewInt(65537)
	findPrime := func(exp int64, kStart *big.Int) *big.Int {
		rem := new(big.Int).Exp(e, big.NewInt(exp), mPrime)
		k := new(big.Int).Set(kStart)
		cand := new(big.Int)
		for i := 0; i < 200000; i++ {
			cand.Mul(k, mPrime)
			cand.Add(cand, rem)
			if cand.ProbablyPrime(20) {
				return new(big.Int).Set(cand)
			}
			k.Add(k, big.NewInt(1))
		}
		t.Fatal("failed to construct synthetic ROCA-structured prime")
		return nil
	}
	baseK := new(big.Int).Lsh(big.NewInt(1), 805)
	baseKq := new(big.Int).Add(baseK, new(big.Int).Lsh(big.NewInt(1), 803))
	p := findPrime(17, baseK)
	q := findPrime(29, baseKq)
	n := new(big.Int).Mul(p, q)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
	d := new(big.Int).ModInverse(e, phi)
	if d == nil {
		t.Fatal("failed to invert e mod phi")
	}
	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: n, E: 65537},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	key.Precompute()
	if err := key.Validate(); err != nil {
		t.Fatalf("synthetic ROCA RSA key invalid: %v", err)
	}
	return key
}

func makeCatalogOCSPStaple(t *testing.T, leaf, issuer *x509.Certificate, signerKey crypto.Signer, status int, thisUpdate, nextUpdate, revTime time.Time) []byte {
	t.Helper()
	var spki testSPKI
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		t.Fatal(err)
	}
	nameHash := sha1.Sum(issuer.RawSubject)
	keyHash := sha1.Sum(spki.PublicKey.RightAlign())

	var certStatus asn1.RawValue
	switch status {
	case 0:
		certStatus = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0}
	case 1:
		revDER, err := asn1.Marshal(testRevokedInfo{RevocationTime: revTime.UTC()})
		if err != nil {
			t.Fatal(err)
		}
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(revDER, &raw); err != nil {
			t.Fatal(err)
		}
		certStatus = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: raw.Bytes}
	}
	tbsBytes, err := asn1.Marshal(testResponseData{
		Version:     0,
		ResponderID: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: issuer.RawSubject},
		ProducedAt:  thisUpdate.UTC(),
		Responses: []testSingleResp{{
			CertID: testCertID{
				HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: testOIDHashSHA1},
				IssuerNameHash: nameHash[:],
				IssuerKeyHash:  keyHash[:],
				SerialNumber:   leaf.SerialNumber,
			},
			CertStatus: certStatus,
			ThisUpdate: thisUpdate.UTC(),
			NextUpdate: nextUpdate.UTC(),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbsBytes)
	sig, err := signerKey.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	basicDER, err := asn1.Marshal(testBasicOCSPResponse{
		TBSResponseData:    asn1.RawValue{FullBytes: tbsBytes},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: testOIDECDSAWithSHA256},
		Signature:          asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(testOCSPResponse{
		Status: 0,
		Response: testOCSPResponseBytes{
			ResponseType: testOIDOCSPBasic,
			Response:     basicDER,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCertificateChainAll22ConditionsAndControls(t *testing.T) {
	repoRoot := os.Getenv("CERT_CHAIN_REPO")
	if repoRoot == "" {
		t.Fatal("CERT_CHAIN_REPO env var is required")
	}
	catalog := NewCatalog(repoRoot, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	mod, ok := catalog.Lookup("certificate-chain")
	if !ok {
		t.Fatal("certificate-chain module not registered in scribe/manifest.json")
	}

	now := time.Now().UTC().Truncate(time.Second)

	// Shared test CA hierarchy: root -> intermediate
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Catalog Fixture Root CA"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	intKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Catalog Fixture Issuing CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intDER, _ := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	intCert, _ := x509.ParseCertificate(intDER)

	httpClient, err := NewHTTPClient(HTTPOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	// Host-injected trust roots via the shared tlscap.Client (no per-call trust_anchors_pem needed).
	tlsClient, err := tlscap.New(tlscap.Options{
		Timeout:      2 * time.Second,
		TrustStoreID: "fixture-ca",
		RootCerts:    []*x509.Certificate{rootCert},
	})
	if err != nil {
		t.Fatal(err)
	}
	fns := FunctionsWithTLS(httpClient, tlsClient)
	rt, err := lua54.NewNative(lua54.Options{Functions: fns})
	if err != nil {
		t.Fatal(err)
	}

	runModule := func(t *testing.T, target sdk.Target, args map[string]any) (sdk.Output, []sirius.Vulnerability, error) {
		t.Helper()
		task := sdk.Task{
			Script:       sdk.Script{ID: mod.ID, Dialect: sdk.Sirius, Source: mod.Source, Args: args},
			Target:       target,
			Capabilities: grantCapabilities(mod.Capabilities, fns),
		}
		out, execErr := rt.Execute(context.Background(), task)
		if execErr != nil {
			return out, nil, execErr
		}
		res := sdk.Result{
			ScriptID:     mod.ID,
			ScriptSHA256: mod.SHA256,
			Status:       sdk.Completed,
			Verdict:      out.Verdict,
			Target:       target,
			Output:       out,
		}
		if out.Skipped {
			res.Status = sdk.Skipped
		}
		return out, MapResult(mod, res), nil
	}

	testedVIDs := map[string]bool{}
	recordVIDs := func(vulns []sirius.Vulnerability) map[string]sirius.Vulnerability {
		m := make(map[string]sirius.Vulnerability, len(vulns))
		for _, v := range vulns {
			m[v.VID] = v
			testedVIDs[v.VID] = true
		}
		return m
	}

	// --- Case 1: Clean trusted chain with fresh good OCSP staple + forged target metadata negative control ---
	t.Run("negative_clean_trusted_chain_ignores_forged_target_inventory", func(t *testing.T) {
		mustStapleDER, _ := asn1.Marshal([]int{5})
		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafTmpl := &x509.Certificate{
			SerialNumber:    big.NewInt(10),
			Subject:         pkix.Name{CommonName: "clean.example.test"},
			DNSNames:        []string{"clean.example.test"},
			NotBefore:       now.Add(-2 * time.Hour),
			NotAfter:        now.Add(180 * 24 * time.Hour),
			KeyUsage:        x509.KeyUsageDigitalSignature,
			ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			ExtraExtensions: []pkix.Extension{{Id: testOIDTLSFeature, Value: mustStapleDER}},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &leafKey.PublicKey, intKey)
		leafCert, _ := x509.ParseCertificate(leafDER)
		goodStaple := makeCatalogOCSPStaple(t, leafCert, intCert, intKey, 0, now.Add(-time.Minute), now.Add(time.Hour), time.Time{})
		ip, port, conns := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafDER, intDER},
				PrivateKey:  leafKey,
				OCSPStaple:  goodStaple,
			}},
		})
		target := sdk.Target{
			Host: "clean.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true,
			Service: "expired-ssl", Product: "ROCA-vulnerable-TPM", Version: "expired-1999",
			CPE: []string{"cpe:/a:vendor:expired-cert:1.0"},
		}
		out, vulns, err := runModule(t, target, map[string]any{
			"policy_id":                 "corp-tls-v1",
			"vantage_class":             "scanner",
			"renewal_window_days":       30,
			"forbid_ca_leaf":            true,
			"max_validity_days":         398,
			"validity_rule_revision":    "cabf-398d",
			"require_ordered_chain":     true,
			"forbid_extra_certificates": true,
			"require_dns_san":           true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if conns.Load() != 1 || out.Verdict != sdk.Unknown || len(out.Findings) != 0 || len(vulns) != 0 {
			t.Fatalf("expected 0 findings on clean trusted chain; conns=%d verdict=%s findings=%d", conns.Load(), out.Verdict, len(out.Findings))
		}
	})

	// --- Case 2: Multi-condition expired broken leaf using Community scalar policy args ---
	t.Run("positive_multi_condition_scalar_profile_args", func(t *testing.T) {
		mustStapleDER, _ := asn1.Marshal([]int{5})
		rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024)
		leafTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(20),
			Subject:               pkix.Name{CommonName: "ok.example\x00.evil.test"},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(-time.Hour),
			KeyUsage:              x509.KeyUsageCRLSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
			SignatureAlgorithm:    x509.SHA1WithRSA,
			ExtraExtensions:       []pkix.Extension{{Id: testOIDTLSFeature, Value: mustStapleDER}},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &rsaKey.PublicKey, rsaKey)
		if err != nil {
			t.Fatal(err)
		}
		leafCert, _ := x509.ParseCertificate(leafDER)
		leafSPKI := certChainSHA256Hex(leafCert.RawSubjectPublicKeyInfo)
		leafSHA := certChainSHA256Hex(leafCert.Raw)

		ip, port, conns := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: rsaKey}},
		})
		target := sdk.Target{Host: "dns-service.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}

		// Provenance negative control: configured key match WITHOUT known_shared_key_source must NOT assert known-shared-key.
		_, noProvVulns, err := runModule(t, target, map[string]any{
			"known_shared_key_sha256":   leafSHA,
			"known_shared_key_revision": "vendor-keys-2026-01",
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range noProvVulns {
			if v.VID == "SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY" {
				t.Fatal("known-shared-key asserted without trusted provenance source")
			}
		}

		// With explicit trusted provenance source + scalar blocked SPKI -> all 14 conditions fire.
		out, vulns, err := runModule(t, target, map[string]any{
			"policy_id":                  "corp-tls-v1",
			"vantage_class":              "external",
			"forbid_ca_leaf":             true,
			"require_dns_san":            true,
			"known_shared_key_sha256":    leafSHA,
			"known_shared_key_revision":  "vendor-keys-2026-01",
			"known_shared_key_source":    "vendor-advisory-2026-01",
			"blocked_leaf_spki_sha256":   leafSPKI,
			"blocked_leaf_spki_revision": "org-blocklist-2026-01",
		})
		if err != nil {
			t.Fatal(err)
		}
		if conns.Load() != 2 || out.Verdict != sdk.Vulnerable {
			t.Fatalf("conns=%d verdict=%s", conns.Load(), out.Verdict)
		}
		byVID := recordVIDs(vulns)
		wantVIDs := []string{
			"SCRIBE-CERTIFICATE-CHAIN-EXPIRED",
			"SCRIBE-CERTIFICATE-CHAIN-UNTRUSTED",
			"SCRIBE-CERTIFICATE-CHAIN-SELF-SIGNED",
			"SCRIBE-CERTIFICATE-CHAIN-NAME-MISMATCH",
			"SCRIBE-CERTIFICATE-CHAIN-SMALL-RSA",
			"SCRIBE-CERTIFICATE-CHAIN-WEAK-SIGNATURE",
			"SCRIBE-CERTIFICATE-CHAIN-CONSTRAINTS",
			"SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY",
			"SCRIBE-CERTIFICATE-CHAIN-EMBEDDED-NUL",
			"SCRIBE-CERTIFICATE-CHAIN-WRONG-EKU",
			"SCRIBE-CERTIFICATE-CHAIN-CA-LEAF",
			"SCRIBE-CERTIFICATE-CHAIN-MUST-STAPLE",
			"SCRIBE-CERTIFICATE-CHAIN-LEAF-DISTRUSTED-SPKI",
			"SCRIBE-CERTIFICATE-CHAIN-SAN-REQUIRED",
		}
		for _, vid := range wantVIDs {
			v, exists := byVID[vid]
			if !exists {
				t.Errorf("missing expected VID %s", vid)
				continue
			}
			fm, ok := v.Metadata["finding_metadata"].(map[string]any)
			if !ok {
				t.Errorf("%s missing typed finding_metadata", vid)
				continue
			}
			if _, isInt := fm["observed_at_unix"].(int64); !isInt {
				t.Errorf("%s observed_at_unix is %T, want int64", vid, fm["observed_at_unix"])
			}
			leafMeta, _ := fm["leaf"].(map[string]any)
			if leafMeta == nil || leafMeta["sha256"] != leafSHA {
				t.Errorf("%s leaf metadata = %#v", vid, leafMeta)
			}
		}
		if fm := byVID["SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY"].Metadata["finding_metadata"].(map[string]any); fm["provenance_source"] != "vendor-advisory-2026-01" {
			t.Errorf("known-shared-key provenance_source = %#v", fm)
		}
	})

	// --- Case 3: Not-yet-valid + validity-duration ---
	t.Run("positive_not_yet_valid_and_validity_duration", func(t *testing.T) {
		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(30),
			Subject:      pkix.Name{CommonName: "future.example.test"},
			DNSNames:     []string{"future.example.test"},
			NotBefore:    now.Add(24 * time.Hour),
			NotAfter:     now.Add(500 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &leafKey.PublicKey, intKey)
		ip, port, _ := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, intDER}, PrivateKey: leafKey}},
		})
		_, vulns, err := runModule(t, sdk.Target{Host: "future.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}, map[string]any{
			"policy_id":              "corp-tls-v1",
			"vantage_class":          "scanner",
			"max_validity_days":      398,
			"validity_rule_revision": "cabf-br-398d",
		})
		if err != nil {
			t.Fatal(err)
		}
		byVID := recordVIDs(vulns)
		for _, vid := range []string{"SCRIBE-CERTIFICATE-CHAIN-NOT-YET-VALID", "SCRIBE-CERTIFICATE-CHAIN-VALIDITY-DURATION"} {
			if _, ok := byVID[vid]; !ok {
				t.Errorf("missing expected VID %s", vid)
			}
		}
	})

	// --- Case 4: Soon + scalar distrusted-anchor + revoked + chain-order + extra-chain + ROCA (CVE-2017-15361) ---
	t.Run("positive_soon_distrusted_revoked_order_extra_roca", func(t *testing.T) {
		rocaKey := generateROCARSAKey(t)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(40),
			Subject:      pkix.Name{CommonName: "roca-order.example.test"},
			DNSNames:     []string{"roca-order.example.test"},
			NotBefore:    now.Add(-2 * time.Hour),
			NotAfter:     now.Add(5 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &rocaKey.PublicKey, intKey)
		if err != nil {
			t.Fatal(err)
		}
		leafCert, _ := x509.ParseCertificate(leafDER)

		extraKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		extraTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(41),
			Subject:      pkix.Name{CommonName: "Extraneous Cert"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
		}
		extraDER, _ := x509.CreateCertificate(rand.Reader, extraTmpl, extraTmpl, &extraKey.PublicKey, extraKey)
		revStaple := makeCatalogOCSPStaple(t, leafCert, intCert, intKey, 1, now.Add(-time.Minute), now.Add(time.Hour), now.Add(-5*time.Minute))

		ip, port, _ := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafDER, extraDER, intDER},
				PrivateKey:  rocaKey,
				OCSPStaple:  revStaple,
			}},
		})
		rootSHA := certChainSHA256Hex(rootCert.Raw)
		_, vulns, err := runModule(t, sdk.Target{Host: "roca-order.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}, map[string]any{
			"policy_id":                              "corp-tls-v1",
			"vantage_class":                          "scanner",
			"renewal_window_days":                    30,
			"require_ordered_chain":                  true,
			"forbid_extra_certificates":              true,
			"distrusted_anchor_sha256":               rootSHA,
			"distrusted_anchor_revision":             "distrust-2026-01",
			"distrusted_anchor_effective_after_unix": now.Add(-time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		byVID := recordVIDs(vulns)
		wantVIDs := []string{
			"SCRIBE-CERTIFICATE-CHAIN-SOON",
			"SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR",
			"CVE-2017-15361",
			"SCRIBE-CERTIFICATE-CHAIN-REVOKED",
			"SCRIBE-CERTIFICATE-CHAIN-CHAIN-ORDER",
			"SCRIBE-CERTIFICATE-CHAIN-EXTRA-CHAIN",
		}
		for _, vid := range wantVIDs {
			if _, ok := byVID[vid]; !ok {
				t.Errorf("missing expected VID %s", vid)
			}
		}
		rocaVuln := byVID["CVE-2017-15361"]
		if rocaVuln.CVEID != "CVE-2017-15361" {
			t.Errorf("ROCA CVEID = %q, want CVE-2017-15361", rocaVuln.CVEID)
		}
		rocaMeta := rocaVuln.Metadata["finding_metadata"].(map[string]any)
		if rocaMeta["prerequisite_met"] != true || rocaMeta["impact_demonstrated"] != false {
			t.Errorf("ROCA metadata = %#v", rocaMeta)
		}
	})

	if len(testedVIDs) != 22 {
		var got []string
		for k := range testedVIDs {
			got = append(got, k)
		}
		slices.Sort(got)
		t.Fatalf("tested positive VIDs = %d (want 22): %v", len(testedVIDs), got)
	}

	// --- Case 5: Forged/stale inventory args rejected BEFORE dialing (0 wire connections) ---
	t.Run("negative_forged_inventory_args_rejected_zero_connections", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var conns atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				conns.Add(1)
				_ = c.Close()
			}
		}()
		host, portText, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portText)
		target := sdk.Target{Host: host, IP: host, Port: uint16(port), Protocol: "tcp", State: "open", TLS: true}

		forged := []map[string]any{
			{"certificate": map[string]any{"issuer_dn": "CN=Forged", "not_after_unix": 1, "observed_at_unix": 2}},
			{"observed_at_unix": 2000000000},
			{"chain": []any{"forged"}},
			{"leaf": map[string]any{"expired": true}},
			{"inventory": map[string]any{"expired": true}},
		}
		for _, args := range forged {
			_, vulns, err := runModule(t, target, args)
			if err == nil || len(vulns) != 0 {
				t.Errorf("forged args %#v were not rejected cleanly: err=%v vulns=%d", args, err, len(vulns))
			}
		}
		if conns.Load() != 0 {
			t.Fatalf("connections = %d, want 0", conns.Load())
		}
	})

	// --- Case 6: Production Runner.RunForHost end-to-end with host-injected TLSCertOptions ---
	t.Run("production_runner_end_to_end", func(t *testing.T) {
		rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(99),
			Subject:      pkix.Name{CommonName: "runner-fixture.example.test"},
			DNSNames:     []string{"other.example.test"},
			NotBefore:    now.Add(-48 * time.Hour),
			NotAfter:     now.Add(-time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &rsaKey.PublicKey, rsaKey)
		ip, port, conns := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: rsaKey}},
		})

		runner, err := NewRunner(catalog, Options{
			TLSCertOptions: tlscap.Options{
				Timeout:      2 * time.Second,
				TrustStoreID: "fixture-ca",
				RootCerts:    []*x509.Certificate{rootCert},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer runner.Close()

		records, summary, err := runner.RunForHost(context.Background(), HostFacts{
			IP:       ip,
			Hostname: "runner-fixture.example.test",
			Ports:    []PortFact{{Port: int(port), Protocol: "tcp", State: "open", Service: "https", TLS: true}},
		}, Selection{IDs: []string{"scribe:certificate-chain"}})
		if err != nil {
			t.Fatal(err)
		}
		if summary.Completed != 1 || summary.Failed != 0 || len(summary.Unsupported) != 0 || conns.Load() != 1 {
			t.Fatalf("summary=%+v conns=%d", summary, conns.Load())
		}
		got := map[string]bool{}
		for _, r := range records {
			got[r.VID] = true
		}
		for _, want := range []string{
			"SCRIBE-CERTIFICATE-CHAIN-EXPIRED",
			"SCRIBE-CERTIFICATE-CHAIN-UNTRUSTED",
			"SCRIBE-CERTIFICATE-CHAIN-SELF-SIGNED",
			"SCRIBE-CERTIFICATE-CHAIN-NAME-MISMATCH",
			"SCRIBE-CERTIFICATE-CHAIN-SMALL-RSA",
		} {
			if !got[want] {
				t.Errorf("Runner.RunForHost missing %s (got %v)", want, got)
			}
		}
	})
}
