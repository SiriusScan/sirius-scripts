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
	testOIDTLSFeature      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
	testOIDOCSPBasic       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	testOIDHashSHA1        = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	testOIDECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	testROCAPrimes         = []uint64{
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

	makeRoot := func(cn string, serial int64) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert, k
	}

	rootCert, rootKey := makeRoot("Catalog Fixture Root CA", 1)
	altRootCert, altRootKey := makeRoot("Catalog Alternate Valid Root CA", 3)
	unrelatedDistrustedCA, _ := makeRoot("Unrelated Extra Distrusted CA", 4)

	intKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	makeInt := func(parent *x509.Certificate, parentKey *ecdsa.PrivateKey, serial int64) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: "Catalog Fixture Issuing CA"},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &intKey.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert
	}
	intCert := makeInt(rootCert, rootKey, 2)
	altIntCert := makeInt(altRootCert, altRootKey, 5)

	httpClient, err := NewHTTPClient(HTTPOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()

	runWithTLSOpts := func(t *testing.T, tlsOpts tlscap.Options, target sdk.Target, args map[string]any) (sdk.Output, []sirius.Vulnerability, error) {
		t.Helper()
		tlsClient, err := tlscap.New(tlsOpts)
		if err != nil {
			t.Fatal(err)
		}
		fns := FunctionsWithTLS(httpClient, tlsClient)
		rt, err := lua54.NewNative(lua54.Options{Functions: fns})
		if err != nil {
			t.Fatal(err)
		}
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

	defaultTLSOpts := tlscap.Options{
		Timeout:      2 * time.Second,
		TrustStoreID: "fixture-ca",
		RootCerts:    []*x509.Certificate{rootCert},
	}

	testedConditionIDs := map[string]bool{}
	recordFindings := func(out sdk.Output, vulns []sirius.Vulnerability) map[string]sirius.Vulnerability {
		m := make(map[string]sirius.Vulnerability, len(vulns))
		for _, v := range vulns {
			m[v.VID] = v
			testedConditionIDs[v.VID] = true
		}
		return m
	}

	// --- Case 1: Clean trusted chain + forged target metadata + unrelated extra CA negative controls ---
	t.Run("negative_clean_trusted_chain_and_unrelated_extra_ca_controls", func(t *testing.T) {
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
		// Append unrelatedDistrustedCA to a valid chain! Neither known-shared-key nor distrusted-anchor may fire on it.
		ip, port, conns := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafDER, intCert.Raw, unrelatedDistrustedCA.Raw},
				PrivateKey:  leafKey,
				OCSPStaple:  goodStaple,
			}},
		})
		unrelatedSHA := certChainSHA256Hex(unrelatedDistrustedCA.Raw)
		unrelatedSPKI := certChainSHA256Hex(unrelatedDistrustedCA.RawSubjectPublicKeyInfo)
		intSPKI := certChainSHA256Hex(intCert.RawSubjectPublicKeyInfo)

		optsWithUnrelatedSharedKey := tlscap.Options{
			Timeout:      2 * time.Second,
			TrustStoreID: "fixture-ca",
			RootCerts:    []*x509.Certificate{rootCert},
			KnownSharedKeys: []tlscap.SharedKeyRecord{
				{
					RecordID:     "unrelated-ca-key",
					Source:       "vendor-advisory-ca",
					ListRevision: "curated-2026-01",
					CertSHA256:   unrelatedSHA,
					SPKISHA256:   unrelatedSPKI,
				},
				{
					RecordID:     "intermediate-ca-key",
					Source:       "vendor-advisory-int",
					ListRevision: "curated-2026-01",
					SPKISHA256:   intSPKI,
				},
			},
		}
		target := sdk.Target{
			Host: "clean.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true,
			Service: "expired-ssl", Product: "ROCA-vulnerable-TPM", Version: "expired-1999",
			CPE: []string{"cpe:/a:vendor:expired-cert:1.0"},
		}
		out, vulns, err := runWithTLSOpts(t, optsWithUnrelatedSharedKey, target, map[string]any{
			"policy_id":                  "corp-tls-v1",
			"vantage_class":              "scanner",
			"renewal_window_days":        30,
			"forbid_ca_leaf":             true,
			"max_validity_days":          398,
			"validity_rule_revision":     "cabf-398d",
			"require_dns_san":            true,
			"distrusted_anchor_sha256":   unrelatedSHA,
			"distrusted_anchor_revision": "distrust-2026-01",
		})
		if err != nil {
			t.Fatal(err)
		}
		if conns.Load() != 1 || out.Verdict != sdk.Unknown || len(out.Findings) != 0 || len(vulns) != 0 {
			t.Fatalf("expected 0 findings (unrelated extra CA must not trigger distrusted-anchor or known-shared-key); verdict=%s findings=%+v", out.Verdict, out.Findings)
		}
	})

	// --- Case 2: Alternate valid cross-signed paths must withhold distrusted-anchor affirmative ---
	t.Run("negative_alternate_valid_path_withholds_distrusted_anchor", func(t *testing.T) {
		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(15),
			Subject:      pkix.Name{CommonName: "cross-signed.example.test"},
			DNSNames:     []string{"cross-signed.example.test"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &leafKey.PublicKey, intKey)
		// Server sends cross-signed intermediates intCert (under rootCert) and altIntCert (under altRootCert).
		ip, port, _ := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafDER, intCert.Raw, altIntCert.Raw},
				PrivateKey:  leafKey,
			}},
		})
		dualRootOpts := tlscap.Options{
			Timeout:      2 * time.Second,
			TrustStoreID: "dual-roots",
			RootCerts:    []*x509.Certificate{rootCert, altRootCert},
		}
		target := sdk.Target{Host: "cross-signed.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}
		// Distrust ONLY rootCert; altRootCert still forms a valid non-distrusted path!
		out, vulns, err := runWithTLSOpts(t, dualRootOpts, target, map[string]any{
			"distrusted_anchor_sha256":   certChainSHA256Hex(rootCert.Raw),
			"distrusted_anchor_revision": "distrust-root-a-2026",
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Findings) != 0 || len(vulns) != 0 {
			t.Fatalf("expected distrusted-anchor withheld on alternate valid path, got %+v", out.Findings)
		}
		obs := out.Data.(map[string]any)["assessment"].(map[string]any)["observations"].(map[string]any)
		if obs["distrusted_anchor_status"] != "alternate_valid_path" {
			t.Fatalf("distrusted_anchor_status = %v, want alternate_valid_path", obs["distrusted_anchor_status"])
		}

		// When trust store is disabled (untrusted), the two distinct signing intermediates create ambiguous presented branching -> also withheld!
		outAmb, vulnsAmb, err := runWithTLSOpts(t, dualRootOpts, target, map[string]any{
			"trust_store_mode":           "none",
			"distrusted_anchor_sha256":   certChainSHA256Hex(intCert.Raw),
			"distrusted_anchor_revision": "distrust-int-a-2026",
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(outAmb.Findings) != 0 || len(vulnsAmb) != 0 {
			t.Fatalf("expected distrusted-anchor withheld on ambiguous presented branching, got %+v", outAmb.Findings)
		}
		obsAmb := outAmb.Data.(map[string]any)["assessment"].(map[string]any)["observations"].(map[string]any)
		if obsAmb["distrusted_anchor_status"] != "path_ambiguous" {
			t.Fatalf("distrusted_anchor_status = %v, want path_ambiguous", obsAmb["distrusted_anchor_status"])
		}
	})

	// --- Case 3: Multi-condition expired broken leaf + host-trusted leaf SharedKeyRecord + invented record negative control ---
	t.Run("positive_multi_condition_and_host_trusted_shared_key", func(t *testing.T) {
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

		ip, port, _ := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: rsaKey}},
		})
		target := sdk.Target{Host: "dns-service.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}

		hostOpts := tlscap.Options{
			Timeout:      2 * time.Second,
			TrustStoreID: "fixture-ca",
			RootCerts:    []*x509.Certificate{rootCert},
			KnownSharedKeys: []tlscap.SharedKeyRecord{{
				RecordID:     "vendor-default-2026-01",
				Source:       "curated-vendor-advisory-2026-01",
				ListRevision: "curated-shared-keys-2026-01",
				CertSHA256:   leafSHA,
			}},
		}

		// Invented record ID must return record_not_found and emit NO known-shared-key finding.
		outInv, vulnsInv, err := runWithTLSOpts(t, hostOpts, target, map[string]any{
			"known_shared_key_record_id": "invented-source-record",
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vulnsInv {
			if v.VID == "SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY" {
				t.Fatal("invented known_shared_key_record_id produced known-shared-key finding")
			}
		}
		obsInv := outInv.Data.(map[string]any)["assessment"].(map[string]any)["observations"].(map[string]any)
		if obsInv["known_shared_key_status"] != "record_not_found" {
			t.Fatalf("known_shared_key_status = %v, want record_not_found", obsInv["known_shared_key_status"])
		}

		// Referencing the real host-trusted record fires known-shared-key + all sibling conditions.
		out, vulns, err := runWithTLSOpts(t, hostOpts, target, map[string]any{
			"policy_id":                  "corp-tls-v1",
			"vantage_class":              "external",
			"forbid_ca_leaf":             true,
			"require_dns_san":            true,
			"known_shared_key_record_id": "vendor-default-2026-01",
			"blocked_leaf_spki_sha256":   leafSPKI,
			"blocked_leaf_spki_revision": "org-blocklist-2026-01",
		})
		if err != nil {
			t.Fatal(err)
		}
		if out.Verdict != sdk.Vulnerable {
			t.Fatalf("verdict = %s, want vulnerable", out.Verdict)
		}
		byVID := recordFindings(out, vulns)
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
		}
		kskMeta := byVID["SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY"].Metadata["finding_metadata"].(map[string]any)
		if kskMeta["record_id"] != "vendor-default-2026-01" ||
			kskMeta["provenance_source"] != "curated-vendor-advisory-2026-01" ||
			kskMeta["list_revision"] != "curated-shared-keys-2026-01" ||
			kskMeta["match_target"] != "leaf_cert_sha256" {
			t.Fatalf("unexpected known-shared-key metadata: %#v", kskMeta)
		}
	})

	// --- Case 4: Not-yet-valid + validity-duration ---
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
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, intCert.Raw}, PrivateKey: leafKey}},
		})
		out, vulns, err := runWithTLSOpts(t, defaultTLSOpts, sdk.Target{Host: "future.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}, map[string]any{
			"policy_id":              "corp-tls-v1",
			"vantage_class":          "scanner",
			"max_validity_days":      398,
			"validity_rule_revision": "cabf-br-398d",
		})
		if err != nil {
			t.Fatal(err)
		}
		byVID := recordFindings(out, vulns)
		for _, vid := range []string{"SCRIBE-CERTIFICATE-CHAIN-NOT-YET-VALID", "SCRIBE-CERTIFICATE-CHAIN-VALIDITY-DURATION"} {
			if _, ok := byVID[vid]; !ok {
				t.Errorf("missing expected VID %s", vid)
			}
		}
	})

	// --- Case 5: Soon + distrusted-anchor (rule-specific revision/timestamp) + revoked + chain-order + extra-chain + ROCA review ---
	t.Run("positive_soon_distrusted_revoked_order_extra_roca_review", func(t *testing.T) {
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
				Certificate: [][]byte{leafDER, extraDER, intCert.Raw},
				PrivateKey:  rocaKey,
				OCSPStaple:  revStaple,
			}},
		})
		effTime := now.Add(-time.Hour).Unix()
		rootSHA := certChainSHA256Hex(rootCert.Raw)
		out, vulns, err := runWithTLSOpts(t, defaultTLSOpts, sdk.Target{Host: "roca-order.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}, map[string]any{
			"policy_id":                              "corp-tls-v1",
			"vantage_class":                          "scanner",
			"renewal_window_days":                    30,
			"require_ordered_chain":                  true,
			"forbid_extra_certificates":              true,
			"distrusted_anchor_sha256":               rootSHA,
			"distrusted_anchor_revision":             "distrust-2026-01",
			"distrusted_anchor_effective_after_unix": effTime,
		})
		if err != nil {
			t.Fatal(err)
		}
		byVID := recordFindings(out, vulns)
		for _, vid := range []string{
			"SCRIBE-CERTIFICATE-CHAIN-SOON",
			"SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR",
			"SCRIBE-CERTIFICATE-CHAIN-REVOKED",
			"SCRIBE-CERTIFICATE-CHAIN-CHAIN-ORDER",
			"SCRIBE-CERTIFICATE-CHAIN-EXTRA-CHAIN",
		} {
			if _, ok := byVID[vid]; !ok {
				t.Errorf("missing expected VID %s", vid)
			}
		}
		// Check distrusted-anchor preserved rule-specific revision and effective_after_unix.
		daMeta := byVID["SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR"].Metadata["finding_metadata"].(map[string]any)
		if daMeta["list_revision"] != "distrust-2026-01" || daMeta["effective_after_unix"] != effTime || daMeta["path_basis"] != "verified_path" {
			t.Fatalf("unexpected distrusted-anchor metadata: %#v", daMeta)
		}
		// ROCA finding must stay zero-risk informational review signal even with vulnerable siblings!
		var rocaVuln *sirius.Vulnerability
		for i := range vulns {
			if vulns[i].VID == "SIRIUS-REVIEW-CVE-2017-15361" || vulns[i].VID == "SCRIBE-CERTIFICATE-CHAIN-REVIEW-CVE-2017-15361" {
				rocaVuln = &vulns[i]
				break
			}
		}
		if rocaVuln == nil {
			t.Fatalf("missing ROCA review finding in %+v", vulns)
		}
		if rocaVuln.CVEID != "" || rocaVuln.RiskScore != 0 || rocaVuln.CVSSScore != 0 || rocaVuln.Severity != "informational" {
			t.Fatalf("ROCA review record must be zero-risk informational with empty CVEID: %+v", *rocaVuln)
		}
		rocaMeta := rocaVuln.Metadata["finding_metadata"].(map[string]any)
		if rocaMeta["review"] != true || rocaMeta["related_cve"] != "CVE-2017-15361" ||
			rocaMeta["evidence_class"] != "prerequisite" || rocaMeta["prerequisite_met"] != true || rocaMeta["impact_demonstrated"] != false {
			t.Fatalf("unexpected ROCA review finding_metadata: %#v", rocaMeta)
		}
	})

	// --- Case 6: ROCA-only valid trusted cert yields verdict=unknown + zero-risk review finding ---
	t.Run("roca_only_valid_cert_verdict_unknown_zero_risk", func(t *testing.T) {
		rocaKey := generateROCARSAKey(t)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(42),
			Subject:      pkix.Name{CommonName: "roca-only.example.test"},
			DNSNames:     []string{"roca-only.example.test"},
			NotBefore:    now.Add(-2 * time.Hour),
			NotAfter:     now.Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &rocaKey.PublicKey, intKey)
		ip, port, _ := startLoopbackCertServer(t, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, intCert.Raw}, PrivateKey: rocaKey}},
		})
		out, vulns, err := runWithTLSOpts(t, defaultTLSOpts, sdk.Target{Host: "roca-only.example.test", IP: ip, Port: port, Protocol: "tcp", State: "open", TLS: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out.Verdict != sdk.Unknown || len(vulns) != 1 || vulns[0].RiskScore != 0 || vulns[0].CVEID != "" {
			t.Fatalf("ROCA-only must stay verdict=unknown and zero-risk: verdict=%s vulns=%+v", out.Verdict, vulns)
		}
	})

	// Verify all 22 catalog conditions were exercised (21 confirmed VIDs + 1 ROCA review signal).
	if len(testedConditionIDs) != 22 {
		var got []string
		for k := range testedConditionIDs {
			got = append(got, k)
		}
		slices.Sort(got)
		t.Fatalf("tested catalog conditions = %d (want 22): %v", len(testedConditionIDs), got)
	}

	// --- Case 7: Forged args, caller shared-key args, and conflicting scalar/list records rejected BEFORE dialing ---
	t.Run("negative_forged_and_conflicting_args_rejected_zero_connections", func(t *testing.T) {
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

		rejected := []map[string]any{
			{"certificate": map[string]any{"issuer_dn": "CN=Forged", "not_after_unix": 1, "observed_at_unix": 2}},
			{"observed_at_unix": 2000000000},
			{"chain": []any{"forged"}},
			{"known_shared_key_sha256": certChainSHA256Hex(rootCert.Raw), "known_shared_key_source": "invented"},
			{
				"distrusted_anchor_sha256":    certChainSHA256Hex(rootCert.Raw),
				"distrusted_anchor_revision":  "scalar-rev",
				"distrusted_anchors":          []any{map[string]any{"sha256": certChainSHA256Hex(altRootCert.Raw)}},
				"distrusted_anchors_revision": "list-rev",
			},
			{
				"blocked_leaf_spki_sha256":   certChainSHA256Hex(rootCert.RawSubjectPublicKeyInfo),
				"blocked_leaf_spki_revision": "scalar-rev",
				"distrusted_spki_sha256":     []any{certChainSHA256Hex(altRootCert.RawSubjectPublicKeyInfo)},
				"distrusted_spki_revision":   "list-rev",
			},
		}
		for _, args := range rejected {
			_, vulns, err := runWithTLSOpts(t, defaultTLSOpts, target, args)
			if err == nil || len(vulns) != 0 {
				t.Errorf("bad args %#v were not rejected cleanly: err=%v vulns=%d", args, err, len(vulns))
			}
		}
		if conns.Load() != 0 {
			t.Fatalf("connections = %d, want 0", conns.Load())
		}
	})

	// --- Case 8: Production Runner.RunForHost end-to-end ---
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

		runner, err := NewRunner(catalog, Options{TLSCertOptions: defaultTLSOpts})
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
