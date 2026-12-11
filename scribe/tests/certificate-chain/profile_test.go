package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/scribe/capability/tlscap"
)

var profileTestROCAPrimes = []uint64{
	3, 5, 7, 11, 13, 17, 19, 23, 29, 31,
	37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
	79, 83, 89, 97, 101, 103, 107, 109, 113, 127,
	131, 137, 139, 149, 151, 157, 163, 167,
}

func profileSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func startProfileTLSServer(t *testing.T, cfg *tls.Config) (string, int) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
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
	return host, port
}

func generateProfileROCAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	mPrime := big.NewInt(2)
	for _, p := range profileTestROCAPrimes {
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
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 65537}, D: d, Primes: []*big.Int{p, q}}
	key.Precompute()
	if err := key.Validate(); err != nil {
		t.Fatal(err)
	}
	return key
}

// TestCertificateChainSavedProfileRegression exercises saved profile admission
// (app-scanner#33) -> live loopback TLS handshake (app-scanner#39 / tlscap) ->
// per-finding review & canonical vulnerability mapping (app-scanner#36).
func TestCertificateChainSavedProfileRegression(t *testing.T) {
	repoRoot := os.Getenv("CERT_CHAIN_REPO")
	if repoRoot == "" {
		t.Fatal("CERT_CHAIN_REPO env var is required")
	}
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	makeRoot := func(cn string, serial int64) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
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

	rootCert, rootKey := makeRoot("Profile Regression Root CA", 1)
	altRootCert, altRootKey := makeRoot("Profile Regression Alt Root CA", 2)
	unrelatedCA, _ := makeRoot("Profile Regression Unrelated CA", 3)

	catalog := scribe.NewCatalog(repoRoot, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	// 1. Saved profile referencing host-owned shared-key record + scalar blocked SPKI + scalar distrusted anchor + sibling expired + ROCA review
	t.Run("saved_profile_positive_and_roca_zero_risk_with_expired_sibling", func(t *testing.T) {
		rocaKey := generateProfileROCAKey(t)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(77),
			Subject:      pkix.Name{CommonName: "saved-profile.example.test"},
			DNSNames:     []string{"saved-profile.example.test"},
			NotBefore:    now.Add(-48 * time.Hour),
			NotAfter:     now.Add(-time.Hour), // expired sibling alongside ROCA prerequisite!
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &rocaKey.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		leafCert, _ := x509.ParseCertificate(leafDER)
		leafSPKI := profileSHA256Hex(leafCert.RawSubjectPublicKeyInfo)
		rootSHA := profileSHA256Hex(rootCert.Raw)
		host, port := startProfileTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: rocaKey}},
		})

		runner, err := scribe.NewRunner(catalog, scribe.Options{
			TLSCertOptions: tlscap.Options{
				Timeout:      2 * time.Second,
				TrustStoreID: "operator-ca-2026",
				RootCerts:    []*x509.Certificate{rootCert},
				KnownSharedKeys: []tlscap.SharedKeyRecord{{
					RecordID:     "curated-vendor-leaf-1",
					Source:       "vendor-advisory-2026-01",
					ListRevision: "curated-shared-keys-2026-01",
					SPKISHA256:   leafSPKI,
				}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer runner.Close()
		resolver := &scribeRuntime{catalog: catalog, runner: runner}

		eff := now.Add(-time.Hour).Unix()
		rawProfile := fmt.Sprintf(`{
			"id": "cert-saved-profile",
			"enabled_scripts": ["scribe:certificate-chain"],
			"scribe_policy_args": {
				"certificate-chain": {
					"policy_id": "corp-tls-2026",
					"vantage_class": "scanner",
					"blocked_leaf_spki_sha256": %q,
					"blocked_leaf_spki_revision": "org-spki-2026-01",
					"distrusted_anchor_sha256": %q,
					"distrusted_anchor_revision": "distrust-2026-01",
					"distrusted_anchor_effective_after_unix": %d,
					"known_shared_key_record_id": "curated-vendor-leaf-1"
				}
			}
		}`, leafSPKI, rootSHA, eff)
		var profile Template
		if err := json.Unmarshal([]byte(rawProfile), &profile); err != nil {
			t.Fatal(err)
		}
		plan := admit(t, profile, resolver)
		records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
			IP:       host,
			Hostname: "saved-profile.example.test",
			Ports:    []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "https", TLS: true}},
		}, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
		if err != nil || summary.Completed != 1 || summary.Failed != 0 || len(summary.Unsupported) != 0 {
			t.Fatalf("err=%v summary=%+v", err, summary)
		}

		byVID := map[string]int{}
		for i, r := range records {
			byVID[r.VID] = i
		}
		// Confirmed sibling expiry keeps normal risk score (5.0) and review=false.
		expIdx, ok := byVID["SCRIBE-CERTIFICATE-CHAIN-EXPIRED"]
		if !ok {
			t.Fatalf("missing SCRIBE-CERTIFICATE-CHAIN-EXPIRED in %+v", records)
		}
		if records[expIdx].RiskScore != 5.0 || records[expIdx].Metadata["review"] != false {
			t.Fatalf("unexpected expired record: %+v", records[expIdx])
		}
		// ROCA prerequisite maps to zero-risk SIRIUS-REVIEW-CVE-2017-15361 under app-scanner#36 even alongside confirmed expiry!
		revIdx, ok := byVID["SIRIUS-REVIEW-CVE-2017-15361"]
		if !ok {
			t.Fatalf("missing SIRIUS-REVIEW-CVE-2017-15361 in %+v", records)
		}
		rev := records[revIdx]
		if rev.CVEID != "" || rev.RiskScore != 0 || rev.CVSSScore != 0 || rev.Severity != "informational" ||
			rev.Metadata["review"] != true || rev.Metadata["related_cve"] != "CVE-2017-15361" || rev.Metadata["evidence_class"] != "prerequisite" {
			t.Fatalf("unexpected ROCA review record: %+v", rev)
		}
		// Ensure canonical CVE-2017-15361 was NEVER persisted.
		if _, hasCanonical := byVID["CVE-2017-15361"]; hasCanonical {
			t.Fatal("canonical CVE-2017-15361 was emitted instead of SIRIUS-REVIEW-CVE-2017-15361")
		}
		// Verify host-bound shared key, distrusted anchor, and blocked leaf SPKI mapped cleanly.
		for _, want := range []string{
			"SCRIBE-CERTIFICATE-CHAIN-KNOWN-SHARED-KEY",
			"SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR",
			"SCRIBE-CERTIFICATE-CHAIN-LEAF-DISTRUSTED-SPKI",
		} {
			if _, ok := byVID[want]; !ok {
				t.Errorf("missing expected VID %s", want)
			}
		}
		daMeta := records[byVID["SCRIBE-CERTIFICATE-CHAIN-DISTRUSTED-ANCHOR"]].Metadata["finding_metadata"].(map[string]any)
		if daMeta["list_revision"] != "distrust-2026-01" || daMeta["effective_after_unix"] != eff {
			t.Fatalf("distrusted-anchor metadata = %#v", daMeta)
		}
	})

	// 2. Negative controls: invented record ID, unrelated extra CA, alternate valid path, and rejected forged/invented profile args
	t.Run("saved_profile_negative_controls", func(t *testing.T) {
		intKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		makeInt := func(parent *x509.Certificate, parentKey *ecdsa.PrivateKey, serial int64) *x509.Certificate {
			tmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(serial),
				Subject:               pkix.Name{CommonName: "Cross-Signed Issuing CA"},
				NotBefore:             now.Add(-24 * time.Hour),
				NotAfter:              now.Add(180 * 24 * time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
			}
			der, _ := x509.CreateCertificate(rand.Reader, tmpl, parent, &intKey.PublicKey, parentKey)
			c, _ := x509.ParseCertificate(der)
			return c
		}
		intA := makeInt(rootCert, rootKey, 20)
		intB := makeInt(altRootCert, altRootKey, 21)

		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(88),
			Subject:      pkix.Name{CommonName: "controls.example.test"},
			DNSNames:     []string{"controls.example.test"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, intA, &leafKey.PublicKey, intKey)
		// Send cross-signed intA + intB + unrelatedCA alongside valid leaf!
		host, port := startProfileTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafDER, intA.Raw, intB.Raw, unrelatedCA.Raw},
				PrivateKey:  leafKey,
			}},
		})
		unrelatedSHA := profileSHA256Hex(unrelatedCA.Raw)
		unrelatedSPKI := profileSHA256Hex(unrelatedCA.RawSubjectPublicKeyInfo)

		runner, err := scribe.NewRunner(catalog, scribe.Options{
			TLSCertOptions: tlscap.Options{
				Timeout:      2 * time.Second,
				TrustStoreID: "dual-roots",
				RootCerts:    []*x509.Certificate{rootCert, altRootCert},
				KnownSharedKeys: []tlscap.SharedKeyRecord{{
					RecordID:     "unrelated-ca-record",
					Source:       "vendor-advisory-ca",
					ListRevision: "curated-2026-01",
					CertSHA256:   unrelatedSHA,
					SPKISHA256:   unrelatedSPKI,
				}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer runner.Close()
		resolver := &scribeRuntime{catalog: catalog, runner: runner}

		// Profile with invented known_shared_key_record_id + distrusting rootCert (when altRootCert provides an alternate valid path) -> 0 records!
		rawNeg := fmt.Sprintf(`{
			"id": "cert-neg-controls",
			"enabled_scripts": ["scribe:certificate-chain"],
			"scribe_policy_args": {
				"certificate-chain": {
					"known_shared_key_record_id": "made-up-record-id",
					"distrusted_anchor_sha256": %q,
					"distrusted_anchor_revision": "distrust-root-a-2026"
				}
			}
		}`, profileSHA256Hex(rootCert.Raw))
		var negProfile Template
		if err := json.Unmarshal([]byte(rawNeg), &negProfile); err != nil {
			t.Fatal(err)
		}
		negPlan := admit(t, negProfile, resolver)
		records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
			IP:       host,
			Hostname: "controls.example.test",
			Ports:    []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "https", TLS: true}},
		}, scribe.Selection{IDs: negPlan.scribeSelection, PolicyArgs: negPlan.scribePolicyArgs})
		if err != nil || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("expected 0 records on invented record + alternate valid path + unrelated extra CA; err=%v summary=%+v records=%+v", err, summary, records)
		}

		// Profile trying to pass raw caller shared-key digest or invented provenance label MUST be rejected at admission!
		for _, badJSON := range []string{
			`{"id":"bad1","enabled_scripts":["scribe:certificate-chain"],"scribe_policy_args":{"certificate-chain":{"known_shared_key_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","known_shared_key_source":"made-up"}}}`,
			`{"id":"bad2","enabled_scripts":["scribe:certificate-chain"],"scribe_policy_args":{"certificate-chain":{"certificate":"forged","observed_at_unix":2000000000}}}`,
		} {
			var bad Template
			if err := json.Unmarshal([]byte(badJSON), &bad); err != nil {
				t.Fatal(err)
			}
			if _, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: bad.ID},
				func(context.Context, string) (*Template, error) { return &bad, nil }, resolver, nil); err == nil {
				t.Fatalf("forged/undeclared profile %s was admitted", bad.ID)
			}
		}
	})
}
