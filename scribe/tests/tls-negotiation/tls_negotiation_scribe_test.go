package scribe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type tlsNegFixtureServer struct {
	ip       string
	port     uint16
	conns    atomic.Int64
	appBytes atomic.Int64
	mu       sync.Mutex
	lastSNI  string
	offered  []uint16
	suites   []uint16
}

func makeLoopbackCert(t *testing.T, useRSA bool) tls.Certificate {
	t.Helper()
	var priv, pub any
	if useRSA {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, &k.PublicKey
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, &k.PublicKey
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tlsneg-prod.test"},
		DNSNames:     []string{"tlsneg-prod.test", "legacy10.example.test", "legacy11.example.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func startLoopbackTLS(t *testing.T, minVer, maxVer uint16, cert tls.Certificate) *tlsNegFixtureServer {
	t.Helper()
	srv := &tlsNegFixtureServer{}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			srv.mu.Lock()
			srv.lastSNI = hello.ServerName
			srv.offered = append([]uint16(nil), hello.SupportedVersions...)
			srv.suites = append([]uint16(nil), hello.CipherSuites...)
			srv.mu.Unlock()
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	portNum, _ := strconv.Atoi(portText)
	srv.ip = host
	srv.port = uint16(portNum)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 256)
				if n, _ := tc.Read(buf); n > 0 {
					srv.appBytes.Add(int64(n))
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return srv
}

func startPlaintextOrEOF(t *testing.T, sendHTTP bool) (string, uint16, *atomic.Int64) {
	t.Helper()
	var conns atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				if sendHTTP {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return host, uint16(portNum), &conns
}

func TestTLSNegotiationProductionModuleLoopback(t *testing.T) {
	repo := os.Getenv("TLS_NEGOTIATION_REPO")
	if repo == "" {
		t.Skip("TLS_NEGOTIATION_REPO not set")
	}
	catalog := NewCatalog(repo, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatalf("catalog refresh: %v", err)
	}
	mod, ok := catalog.Lookup("tls-negotiation")
	if !ok {
		t.Fatal("tls-negotiation not found in catalog")
	}
	// tls.wire_probe serves the opt-in wire_posture check; the default
	// negotiation check only calls tls.negotiation.
	if !slices.Equal(mod.Capabilities, []string{CapTLSNegotiation, "tls.wire_probe"}) {
		t.Fatalf("capabilities = %v, want [%s tls.wire_probe]", mod.Capabilities, CapTLSNegotiation)
	}

	httpClient := newTestClient(t)
	fns := Functions(httpClient)
	rt, err := lua54.NewNative(lua54.Options{Functions: fns})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sdk.New(sdk.Options{ScriptTimeout: 5 * time.Second}, rt)
	if err != nil {
		t.Fatal(err)
	}
	grants := grantCapabilities(mod.Capabilities, fns)

	runTask := func(target sdk.Target, args map[string]any) sdk.Result {
		t.Helper()
		results, err := engine.Batch(context.Background(), []sdk.Task{{
			Script:       sdk.Script{ID: mod.ID, Dialect: sdk.Sirius, Source: mod.Source, Args: args},
			Target:       target,
			Capabilities: grants,
		}})
		if err != nil && len(results) == 0 {
			t.Fatalf("engine.Batch error: %v", err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(results))
		}
		return results[0]
	}

	insecureSuites := map[uint16]bool{}
	for _, cs := range tls.InsecureCipherSuites() {
		insecureSuites[cs.ID] = true
	}

	rsaCert := makeLoopbackCert(t, true)
	ecdsaCert := makeLoopbackCert(t, false)

	t.Run("PositiveTLS10_And_ForgedModernHints", func(t *testing.T) {
		srv := startLoopbackTLS(t, tls.VersionTLS10, tls.VersionTLS10, rsaCert)
		// Forged modern hints on target must NOT suppress the live TLS 1.0 observation.
		target := sdk.Target{
			Host:       "legacy10.example.test",
			IP:         srv.ip,
			Port:       srv.port,
			Protocol:   "tcp",
			State:      "open",
			Service:    "https",
			Product:    "ModernTLS13Only",
			Version:    "99.0",
			TLSVersion: "TLS 1.3",
			TLS:        true,
		}
		args := map[string]any{
			"policy_id":       "rfc8996-min-tls12",
			"vantage_class":   "internal",
			"min_tls_version": "tls1.2",
			"endpoint_ip":     srv.ip,
			"endpoint_port":   int64(srv.port),
			"sni":             "legacy10.example.test",
		}
		res := runTask(target, args)
		if res.Status != sdk.Completed || res.Verdict != sdk.Vulnerable {
			t.Fatalf("status=%s verdict=%s error=%s", res.Status, res.Verdict, res.Error)
		}
		if srv.conns.Load() != 1 || srv.appBytes.Load() != 0 {
			t.Fatalf("conns=%d appBytes=%d, want 1, 0", srv.conns.Load(), srv.appBytes.Load())
		}
		srv.mu.Lock()
		offered := append([]uint16(nil), srv.offered...)
		suites := append([]uint16(nil), srv.suites...)
		srv.mu.Unlock()
		if !slices.Contains(offered, tls.VersionTLS13) || !slices.Contains(offered, tls.VersionTLS10) {
			t.Fatalf("ClientHello offered=%x", offered)
		}
		for _, id := range suites {
			if insecureSuites[id] {
				t.Fatalf("ClientHello forced insecure cipher suite 0x%04x", id)
			}
		}

		records := MapResult(mod, res)
		if len(records) != 1 {
			t.Fatalf("records=%d, want 1", len(records))
		}
		rec := records[0]
		if rec.VID != "SCRIBE-TLS-NEGOTIATION-TLS10" || rec.CVEID != "" || rec.Severity != "medium" {
			t.Fatalf("mapped record mismatch: VID=%q CVE=%q Severity=%q", rec.VID, rec.CVEID, rec.Severity)
		}
		// Verify exact JSON round-trip of typed source fields.
		rawJSON, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(rawJSON, &decoded); err != nil {
			t.Fatal(err)
		}
		meta := decoded["metadata"].(map[string]any)
		fm := meta["finding_metadata"].(map[string]any)
		if fm["protocol"] != "TLS 1.0" || fm["tls_version"] != "TLS 1.0" || fm["tls_version_code"] != float64(tls.VersionTLS10) {
			t.Fatalf("protocol fields = %#v", fm)
		}
		if fm["bulk_cipher"] != "AES-128-CBC" || fm["block_bits"] != float64(128) || fm["effective_key_bits"] != float64(128) || fm["dh_bits"] != float64(0) {
			t.Fatalf("cipher fields = %#v", fm)
		}
		if fm["observation_complete"] != true || fm["evidence_class"] != "observed" || fm["policy_id"] != "rfc8996-min-tls12" || fm["vantage_class"] != "internal" || fm["min_tls_version"] != "tls1.2" || fm["policy_match"] != true {
			t.Fatalf("policy/evidence fields = %#v", fm)
		}
	})

	t.Run("PositiveTLS11_And_PolicyThresholdTLS11", func(t *testing.T) {
		srv := startLoopbackTLS(t, tls.VersionTLS11, tls.VersionTLS11, ecdsaCert)
		target := sdk.Target{
			Host:     "legacy11.example.test",
			IP:       srv.ip,
			Port:     srv.port,
			Protocol: "tcp",
			State:    "open",
			TLS:      true,
		}
		args := map[string]any{
			"policy_id":       "rfc8996-min-tls12",
			"vantage_class":   "external",
			"min_tls_version": "tls1.2",
			"endpoint_ip":     srv.ip,
			"endpoint_port":   int64(srv.port),
		}
		res := runTask(target, args)
		if res.Status != sdk.Completed || res.Verdict != sdk.Vulnerable {
			t.Fatalf("status=%s verdict=%s error=%s", res.Status, res.Verdict, res.Error)
		}
		records := MapResult(mod, res)
		if len(records) != 1 || records[0].VID != "SCRIBE-TLS-NEGOTIATION-TLS11" {
			t.Fatalf("records = %+v, want SCRIBE-TLS-NEGOTIATION-TLS11", records)
		}
		fm := records[0].Metadata["finding_metadata"].(map[string]any)
		if fm["protocol"] != "TLS 1.1" || fm["tls_version_code"] != int64(tls.VersionTLS11) || fm["observation_complete"] != true {
			t.Fatalf("finding_metadata = %#v", fm)
		}

		// Under a min_tls_version="tls1.1" policy, TLS 1.1 meets policy -> 0 findings, verdict unknown.
		args["min_tls_version"] = "tls1.1"
		resMet := runTask(target, args)
		if resMet.Status != sdk.Completed || resMet.Verdict != sdk.Unknown || len(MapResult(mod, resMet)) != 0 {
			t.Fatalf("tls1.1 under tls1.1 policy: status=%s verdict=%s findings=%d", resMet.Status, resMet.Verdict, len(resMet.Output.Findings))
		}
		if srv.conns.Load() != 2 {
			t.Fatalf("conns = %d, want 2 (1 per invocation)", srv.conns.Load())
		}
	})

	t.Run("ModernTLS12_TLS13_MultiVersion_And_ForgedLegacyHints", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			minVer    uint16
			maxVer    uint16
			wantProto string
		}{
			{"TLS12", tls.VersionTLS12, tls.VersionTLS12, "TLS 1.2"},
			{"TLS13", tls.VersionTLS13, tls.VersionTLS13, "TLS 1.3"},
			{"MultiVersion_NoFallback", tls.VersionTLS10, tls.VersionTLS13, "TLS 1.3"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := startLoopbackTLS(t, tc.minVer, tc.maxVer, rsaCert)
				// Forged legacy hints on target MUST NOT manufacture a TLS 1.0/1.1 finding.
				target := sdk.Target{
					Host:       "tlsneg-prod.test",
					IP:         srv.ip,
					Port:       srv.port,
					Protocol:   "tcp",
					State:      "open",
					Service:    "tlsv1",
					Product:    "OpenSSL",
					Version:    "0.9.8-tls10",
					TLSVersion: "TLS 1.0",
					CPE:        []string{"cpe:/a:openssl:openssl:0.9.8"},
					TLS:        true,
				}
				args := map[string]any{
					"policy_id":       "rfc8996-min-tls12",
					"vantage_class":   "scanner",
					"min_tls_version": "tls1.2",
					"endpoint_ip":     srv.ip,
					"endpoint_port":   int64(srv.port),
				}
				res := runTask(target, args)
				if res.Status != sdk.Completed || res.Verdict != sdk.Unknown {
					t.Fatalf("modern negotiation must be completed+unknown, got status=%s verdict=%s err=%s", res.Status, res.Verdict, res.Error)
				}
				if len(res.Output.Findings) != 0 || len(MapResult(mod, res)) != 0 {
					t.Fatalf("modern negotiation must produce 0 findings")
				}
				if srv.conns.Load() != 1 {
					t.Fatalf("conns=%d, want exactly 1 (no fallback enumeration)", srv.conns.Load())
				}
				data := res.Output.Data.(map[string]any)
				obs := data["assessment"].(map[string]any)["observations"].(map[string]any)
				if obs["protocol"] != tc.wantProto || obs["older_versions_disabled_proven"] != false || obs["observation_complete"] != true {
					t.Fatalf("observations = %#v", obs)
				}
			})
		}
	})

	t.Run("MissingPolicy_MissingEndpoint_NonTLS_Plaintext_EOF_ForgedArgs", func(t *testing.T) {
		srv := startLoopbackTLS(t, tls.VersionTLS10, tls.VersionTLS10, rsaCert)
		target := sdk.Target{Host: srv.ip, IP: srv.ip, Port: srv.port, Protocol: "tcp", State: "open", TLS: true}

		// 1. Missing policy -> 0 connections, unknown, 0 findings.
		res := runTask(target, map[string]any{"endpoint_ip": srv.ip, "endpoint_port": int64(srv.port)})
		if res.Status != sdk.Completed || res.Verdict != sdk.Unknown || len(res.Output.Findings) != 0 {
			t.Fatalf("missing policy: status=%s verdict=%s findings=%d", res.Status, res.Verdict, len(res.Output.Findings))
		}
		if res.Output.Data.(map[string]any)["reason"].(map[string]any)["code"] != "missing_policy" {
			t.Fatalf("reason = %#v", res.Output.Data.(map[string]any)["reason"])
		}

		// 2. Missing endpoint selection -> 0 connections, unknown, 0 findings.
		res = runTask(target, map[string]any{"policy_id": "p1", "vantage_class": "internal", "min_tls_version": "tls1.2"})
		if res.Status != sdk.Completed || res.Verdict != sdk.Unknown || len(res.Output.Findings) != 0 {
			t.Fatalf("missing endpoint: status=%s verdict=%s", res.Status, res.Verdict)
		}
		if res.Output.Data.(map[string]any)["reason"].(map[string]any)["code"] != "missing_endpoint_selection" {
			t.Fatalf("reason = %#v", res.Output.Data.(map[string]any)["reason"])
		}

		// 3. Non-selected port -> skipped, 0 connections.
		res = runTask(target, map[string]any{
			"policy_id": "p1", "vantage_class": "internal", "min_tls_version": "tls1.2",
			"endpoint_ip": srv.ip, "endpoint_port": int64(srv.port + 1),
		})
		if res.Status != sdk.Skipped || res.Verdict != sdk.Unknown {
			t.Fatalf("non-selected port: status=%s verdict=%s", res.Status, res.Verdict)
		}

		// 4. Non-TLS target -> skipped, 0 connections.
		nonTLS := target
		nonTLS.TLS = false
		res = runTask(nonTLS, map[string]any{
			"policy_id": "p1", "vantage_class": "internal", "min_tls_version": "tls1.2",
			"endpoint_ip": srv.ip, "endpoint_port": int64(srv.port),
		})
		if res.Status != sdk.Skipped || res.Verdict != sdk.Unknown {
			t.Fatalf("non-TLS target: status=%s verdict=%s", res.Status, res.Verdict)
		}

		// 5. Forged evidence args -> validation error, 0 connections.
		res = runTask(target, map[string]any{
			"policy_id": "p1", "vantage_class": "internal", "min_tls_version": "tls1.2",
			"endpoint_ip": srv.ip, "endpoint_port": int64(srv.port),
			"protocol": "TLS 1.0",
		})
		if res.Status != sdk.Failed || res.Verdict != sdk.Unknown || len(MapResult(mod, res)) != 0 {
			t.Fatalf("forged args should fail cleanly with 0 records: status=%s verdict=%s", res.Status, res.Verdict)
		}

		if srv.conns.Load() != 0 {
			t.Fatalf("zero-dial guard cases dialed %d times, want 0", srv.conns.Load())
		}

		// 6. Plaintext HTTP and immediate EOF on selected TLS target -> completed+unknown, 0 findings.
		for _, sendHTTP := range []bool{true, false} {
			pip, pport, pconns := startPlaintextOrEOF(t, sendHTTP)
			ptarget := sdk.Target{Host: pip, IP: pip, Port: pport, Protocol: "tcp", State: "open", TLS: true}
			pres := runTask(ptarget, map[string]any{
				"policy_id": "p1", "vantage_class": "loopback", "min_tls_version": "tls1.2",
				"endpoint_ip": pip, "endpoint_port": int64(pport),
			})
			if pres.Status != sdk.Completed || pres.Verdict != sdk.Unknown || len(MapResult(mod, pres)) != 0 {
				t.Fatalf("sendHTTP=%v: status=%s verdict=%s findings=%d", sendHTTP, pres.Status, pres.Verdict, len(pres.Output.Findings))
			}
			if pconns.Load() != 1 {
				t.Fatalf("sendHTTP=%v: conns=%d, want 1", sendHTTP, pconns.Load())
			}
		}
	})

	t.Run("GracefulDegradationWithoutCapability", func(t *testing.T) {
		noCapRT, err := lua54.NewNative(lua54.Options{Functions: map[string]sdk.Function{}})
		if err != nil {
			t.Fatal(err)
		}
		noCapEngine, err := sdk.New(sdk.Options{ScriptTimeout: 5 * time.Second}, noCapRT)
		if err != nil {
			t.Fatal(err)
		}
		results, err := noCapEngine.Batch(context.Background(), []sdk.Task{{
			Script: sdk.Script{
				ID: mod.ID, Dialect: sdk.Sirius, Source: mod.Source,
				Args: map[string]any{
					"policy_id": "p1", "vantage_class": "loopback", "min_tls_version": "tls1.2",
					"endpoint_ip": "127.0.0.1", "endpoint_port": int64(443),
				},
			},
			Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 443, Protocol: "tcp", State: "open", TLS: true},
		}})
		if err != nil || len(results) != 1 {
			t.Fatalf("err=%v results=%v", err, results)
		}
		if results[0].Status != sdk.Completed || results[0].Verdict != sdk.Unknown {
			t.Fatalf("status=%s verdict=%s err=%s", results[0].Status, results[0].Verdict, results[0].Error)
		}
		reasonCode := results[0].Output.Data.(map[string]any)["reason"].(map[string]any)["code"]
		if reasonCode != "capability_unavailable" {
			t.Fatalf("reason.code = %#v, want capability_unavailable", reasonCode)
		}
		_ = filepath.Clean(repo)
	})
}
