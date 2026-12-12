package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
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
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type tlsWireFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *tlsWireFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *tlsWireFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

type parsedClientHello struct {
	isSSL2       bool
	helloVersion uint16
	ciphers      []uint16
	compressions []byte
	offersTLS13  bool
	sni          string
}

func readAndParseClientHello(conn net.Conn) (parsedClientHello, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return parsedClientHello{}, err
	}
	if hdr[0]&0x80 != 0 {
		recLen := (int(hdr[0]&0x7f) << 8) | int(hdr[1])
		if recLen > 3 {
			rest := make([]byte, recLen-3)
			_, _ = io.ReadFull(conn, rest)
		}
		return parsedClientHello{isSSL2: true}, nil
	}
	if hdr[0] != 22 {
		return parsedClientHello{}, fmt.Errorf("unexpected record type %d", hdr[0])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return parsedClientHello{}, err
	}
	if len(body) < 42 || body[0] != 0x01 {
		return parsedClientHello{}, fmt.Errorf("invalid ClientHello")
	}
	ch := body[4:]
	out := parsedClientHello{
		helloVersion: binary.BigEndian.Uint16(ch[0:2]),
	}
	pos := 34
	if pos >= len(ch) {
		return out, nil
	}
	sessLen := int(ch[pos])
	pos += 1 + sessLen
	if pos+2 > len(ch) {
		return out, nil
	}
	cipherLen := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2
	if pos+cipherLen > len(ch) {
		return out, nil
	}
	for i := 0; i+1 < cipherLen; i += 2 {
		out.ciphers = append(out.ciphers, binary.BigEndian.Uint16(ch[pos+i:pos+i+2]))
	}
	pos += cipherLen
	if pos >= len(ch) {
		return out, nil
	}
	compLen := int(ch[pos])
	pos++
	if pos+compLen > len(ch) {
		return out, nil
	}
	out.compressions = append([]byte(nil), ch[pos:pos+compLen]...)
	pos += compLen

	if pos+2 <= len(ch) {
		extTotal := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
		pos += 2
		extEnd := min(pos+extTotal, len(ch))
		for pos+4 <= extEnd {
			extType := binary.BigEndian.Uint16(ch[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(ch[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > extEnd {
				break
			}
			extData := ch[pos : pos+extLen]
			pos += extLen
			switch extType {
			case 0x0000: // SNI
				if len(extData) >= 5 && extData[2] == 0x00 {
					nameLen := int(binary.BigEndian.Uint16(extData[3:5]))
					if 5+nameLen <= len(extData) {
						out.sni = string(extData[5 : 5+nameLen])
					}
				}
			case 0x002b: // supported_versions
				if len(extData) >= 3 {
					listLen := int(extData[0])
					for i := 1; i+1 < min(1+listLen, len(extData)); i += 2 {
						if binary.BigEndian.Uint16(extData[i:i+2]) == 0x0304 {
							out.offersTLS13 = true
						}
					}
				}
			}
		}
	}
	return out, nil
}

func buildTLSRecordBytes(contentType byte, ver uint16, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = contentType
	binary.BigEndian.PutUint16(out[1:3], ver)
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func buildTLSAlertBytes(ver uint16, level, desc byte) []byte {
	return buildTLSRecordBytes(21, ver, []byte{level, desc})
}

func buildTLSHandshakeBytes(hsType byte, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = hsType
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func buildServerHelloBytes(ver uint16, cipher uint16, comp byte, renegInfo bool, tls13 bool) []byte {
	wireVer := ver
	if tls13 {
		wireVer = 0x0303
	}
	var body []byte
	body = binary.BigEndian.AppendUint16(body, wireVer)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = binary.BigEndian.AppendUint16(body, cipher)
	body = append(body, comp)

	var exts []byte
	if renegInfo && !tls13 {
		exts = binary.BigEndian.AppendUint16(exts, 0xff01)
		exts = binary.BigEndian.AppendUint16(exts, 1)
		exts = append(exts, 0x00)
	}
	if tls13 {
		exts = binary.BigEndian.AppendUint16(exts, 0x002b)
		exts = binary.BigEndian.AppendUint16(exts, 2)
		exts = binary.BigEndian.AppendUint16(exts, 0x0304)
	}
	if len(exts) > 0 {
		body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
		body = append(body, exts...)
	}
	recVer := wireVer
	if recVer == 0x0300 {
		recVer = 0x0300
	}
	return buildTLSRecordBytes(22, recVer, buildTLSHandshakeBytes(0x02, body))
}

func buildDHEServerKeyExchangeRecord(ver uint16, bits int) []byte {
	byteLen := (bits + 7) / 8
	dhP := make([]byte, byteLen)
	topBit := bits % 8
	if topBit == 0 {
		dhP[0] = 0x80
	} else {
		dhP[0] = byte(1 << (topBit - 1))
	}
	dhP[byteLen-1] |= 0x01

	var body []byte
	body = binary.BigEndian.AppendUint16(body, uint16(len(dhP)))
	body = append(body, dhP...)
	body = binary.BigEndian.AppendUint16(body, 1)
	body = append(body, 0x02)
	ys := make([]byte, 32)
	ys[0] = 0x55
	body = binary.BigEndian.AppendUint16(body, uint16(len(ys)))
	body = append(body, ys...)
	body = append(body, 0x04, 0x01, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04)

	ske := buildTLSHandshakeBytes(0x0c, body)
	shd := buildTLSHandshakeBytes(0x0e, nil)
	return buildTLSRecordBytes(22, ver, append(ske, shd...))
}

func buildSSL2ServerHelloBytes(cipherSpec [3]byte) []byte {
	cert := []byte{0x30, 0x82, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}
	connID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	payloadLen := 11 + len(cert) + 3 + len(connID)
	buf := make([]byte, 2+payloadLen)
	buf[0] = 0x80 | byte((payloadLen>>8)&0x7f)
	buf[1] = byte(payloadLen & 0xff)
	buf[2] = 0x04 // SERVER-HELLO
	buf[3] = 0x00
	buf[4] = 0x01
	binary.BigEndian.PutUint16(buf[5:7], 0x0002)
	binary.BigEndian.PutUint16(buf[7:9], uint16(len(cert)))
	binary.BigEndian.PutUint16(buf[9:11], 3)
	binary.BigEndian.PutUint16(buf[11:13], uint16(len(connID)))
	pos := 13
	copy(buf[pos:], cert)
	pos += len(cert)
	copy(buf[pos:], cipherSpec[:])
	pos += 3
	copy(buf[pos:], connID)
	return buf
}

type mockTLSWireServer struct {
	acceptTLS13       bool
	acceptTLS12       bool
	acceptTLS10       bool
	acceptSSL3        bool
	acceptSSL2        bool
	ssl2OnlyDropTLS   bool
	ssl2Cipher        [3]byte
	tls12Ciphers      []uint16
	tls10Ciphers      []uint16
	ssl3Ciphers       []uint16
	dheBits           int
	acceptCompression byte
	renegInfo         bool
	modernTimeout     bool
	sniObserved       *atomic.Value
}

func (m *mockTLSWireServer) handle(conn net.Conn, stopCh <-chan struct{}) {
	ch, err := readAndParseClientHello(conn)
	if err != nil {
		return
	}
	if m.sniObserved != nil && ch.sni != "" {
		m.sniObserved.Store(ch.sni)
	}

	if ch.isSSL2 {
		if m.acceptSSL2 {
			_, _ = conn.Write(buildSSL2ServerHelloBytes(m.ssl2Cipher))
			return
		}
		_, _ = conn.Write(buildTLSAlertBytes(0x0303, 2, 70))
		return
	}

	if m.ssl2OnlyDropTLS {
		return
	}

	if m.modernTimeout && ch.offersTLS13 {
		select {
		case <-stopCh:
		case <-time.After(7 * time.Second):
		}
		return
	}

	// SSL 3.0 ClientHello
	if ch.helloVersion == 0x0300 {
		if m.acceptSSL3 {
			for _, allowed := range m.ssl3Ciphers {
				if slices.Contains(ch.ciphers, allowed) {
					_, _ = conn.Write(buildServerHelloBytes(0x0300, allowed, 0x00, m.renegInfo, false))
					return
				}
			}
		}
		_, _ = conn.Write(buildTLSAlertBytes(0x0300, 2, 70))
		return
	}

	// Legacy TLS 1.0/1.1 ClientHello (helloVersion == 0x0302)
	if ch.helloVersion == 0x0302 {
		if m.acceptTLS10 {
			for _, allowed := range m.tls10Ciphers {
				if slices.Contains(ch.ciphers, allowed) {
					_, _ = conn.Write(buildServerHelloBytes(0x0301, allowed, 0x00, m.renegInfo, false))
					return
				}
			}
		}
		_, _ = conn.Write(buildTLSAlertBytes(0x0301, 2, 70))
		return
	}

	// TLS 1.3 offer
	if ch.offersTLS13 && m.acceptTLS13 {
		if slices.Contains(ch.ciphers, 0x1301) {
			_, _ = conn.Write(buildServerHelloBytes(0x0304, 0x1301, 0x00, false, true))
			return
		}
	}

	// TLS 1.2 offer
	if ch.helloVersion >= 0x0303 && m.acceptTLS12 {
		for _, allowed := range m.tls12Ciphers {
			if slices.Contains(ch.ciphers, allowed) {
				comp := byte(0x00)
				if m.acceptCompression > 0 && slices.Contains(ch.compressions, m.acceptCompression) {
					comp = m.acceptCompression
				}
				_, _ = conn.Write(buildServerHelloBytes(0x0303, allowed, comp, m.renegInfo, false))
				if m.dheBits > 0 && isMockDHECipher(allowed) {
					_, _ = conn.Write(buildDHEServerKeyExchangeRecord(0x0303, m.dheBits))
				}
				return
			}
		}
	}

	_, _ = conn.Write(buildTLSAlertBytes(0x0303, 2, 40))
}

func isMockDHECipher(id uint16) bool {
	switch id {
	case 0x009e, 0x009f, 0xccaa, 0x0067, 0x006b, 0x0033, 0x0039, 0x0016,
		0x00a2, 0x00a3, 0x0040, 0x006a, 0x0032, 0x0038, 0x0013, 0x00a6, 0x00a7:
		return true
	}
	return false
}

func startTLSWireLoopback(t *testing.T, handler func(conn net.Conn, stopCh <-chan struct{})) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopCh := make(chan struct{})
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
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handler(c, stopCh)
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		close(stopCh)
		_ = ln.Close()
		wg.Wait()
	}
}

func startTLSWireRealServer(t *testing.T) (int, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"tls-wire-test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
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
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

// tlsNegWireObservations returns data.assessment.observations from a module envelope.
func tlsNegWireObservations(data any) map[string]any {
	envelope, _ := data.(map[string]any)
	assessment, _ := envelope["assessment"].(map[string]any)
	observations, _ := assessment["observations"].(map[string]any)
	return observations
}

func tlsNegWireCatalog(t *testing.T) (*scribe.Catalog, scribe.Module) {
	t.Helper()
	repoPath := os.Getenv("TLS_NEGOTIATION_REPO")
	if repoPath == "" {
		t.Fatal("TLS_NEGOTIATION_REPO must be set")
	}
	catalog := scribe.NewCatalog(repoPath, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("tls-negotiation")
	if !ok {
		t.Fatal("tls-negotiation not found in catalog")
	}
	if _, found := catalog.Lookup("tls-wire-posture"); found {
		t.Fatal("tls-wire-posture must not be published; its checks live in tls-negotiation")
	}
	if !slices.Equal(module.Capabilities, []string{"tls.negotiation", "tls.wire_probe"}) {
		t.Fatalf("capabilities = %v", module.Capabilities)
	}
	return catalog, module
}

// TestTLSNegotiationWirePostureSavedProfile drives saved Community profiles that
// select scribe:tls-negotiation through admission, Runner.RunForHost, MapResult and
// sourced-host submission, asserting the exact catalog VIDs of the folded checks.
func TestTLSNegotiationWirePostureSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog, _ := tlsNegWireCatalog(t)
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	var sniObserved atomic.Value

	type wantFindingMeta struct {
		severity   string
		cveID      string
		prereqOnly bool
		dhBits     int
		policyID   string
		vantage    string
	}

	boolPtr := func(v bool) *bool { return &v }

	for _, tc := range []struct {
		name            string
		useRealGoTLS    bool
		mock            *mockTLSWireServer
		customHandler   func(net.Conn, <-chan struct{})
		check           string // "" omits the argument (profiles saved before it existed)
		minTLS          string
		sni             string
		requireTLS12Min *bool
		policyID        string
		vantageClass    string
		wrongPort       bool
		forged          string
		spoofedPortFact bool
		serviceName     string // nmap service name of the selected port; "" means "https" (TLS-flagged)
		wantTargetTLS   *bool  // when set, assert data.dispatch.target_tls of every record
		wantVIDs        []string
		wantMeta        map[string]wantFindingMeta
		wantRenegInData *bool
		wantMinDials    int32
		wantMaxDials    int32
		expectSNI       string
	}{
		{
			name:            "clean real Go TLS 1.2/1.3 listener yields no record",
			useRealGoTLS:    true,
			check:           "wire_posture",
			sni:             "tls-wire-test.local",
			requireTLS12Min: boolPtr(true),
			policyID:        "corp-tls12",
			vantageClass:    "internal",
		},
		{
			name: "clean mock TLS 1.3 with SNI and 2048-bit DHE yields no record",
			mock: &mockTLSWireServer{
				acceptTLS13:  true,
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0x009e},
				dheBits:      2048,
				renegInfo:    true,
				sniObserved:  &sniObserved,
			},
			check:           "wire_posture",
			sni:             "service.example.test",
			requireTLS12Min: boolPtr(true),
			policyID:        "corp-tls12",
			vantageClass:    "internal",
			wantMinDials:    13,
			wantMaxDials:    13,
			expectSNI:       "service.example.test",
		},
		{
			name: "rank 14 SSL 3.0 accepted (non-CBC RC4 does not trigger POODLE)",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f},
				acceptSSL3:   true,
				ssl3Ciphers:  []uint16{0x0005},
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-SSL3", "SCRIBE-TLS-NEGOTIATION-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-SSL3": {severity: "medium"},
				"SCRIBE-TLS-NEGOTIATION-RC4":  {severity: "medium"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 15 SSL 2.0 only legacy listener via ssl2 fallback",
			mock: &mockTLSWireServer{
				acceptSSL2:      true,
				ssl2OnlyDropTLS: true,
				ssl2Cipher:      [3]byte{0x01, 0x00, 0x80}, // SSL2_CK_RC4_128_WITH_MD5
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-SSL2", "SCRIBE-TLS-NEGOTIATION-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-SSL2": {severity: "high"},
				"SCRIBE-TLS-NEGOTIATION-RC4":  {severity: "medium"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			// nmap reports an SSLv2-only listener it cannot tunnel as a bare "ssl"
			// service, so the Community port fact has TLS=false. The wire posture
			// probes still run on the explicitly selected endpoint, as tls-wire-posture did.
			name: "rank 15 SSL 2.0 only listener inventoried as bare ssl (target.tls=false)",
			mock: &mockTLSWireServer{
				acceptSSL2:      true,
				ssl2OnlyDropTLS: true,
				ssl2Cipher:      [3]byte{0x01, 0x00, 0x80}, // SSL2_CK_RC4_128_WITH_MD5
			},
			check:         "wire_posture",
			serviceName:   "ssl",
			wantTargetTLS: boolPtr(false),
			wantVIDs:      []string{"SCRIBE-TLS-NEGOTIATION-SSL2", "SCRIBE-TLS-NEGOTIATION-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-SSL2": {severity: "high"},
				"SCRIBE-TLS-NEGOTIATION-RC4":  {severity: "medium"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			// check=all keeps the negotiation check's target.tls requirement: the
			// wire phase emits its VIDs, the handshake is skipped (12 dials, not 13).
			name: "check=all on bare ssl SSL 2.0 only listener skips the handshake",
			mock: &mockTLSWireServer{
				acceptSSL2:      true,
				ssl2OnlyDropTLS: true,
				ssl2Cipher:      [3]byte{0x01, 0x00, 0x80},
			},
			check:         "all",
			minTLS:        "tls1.2",
			policyID:      "corp-tls12",
			vantageClass:  "internal",
			serviceName:   "ssl",
			wantTargetTLS: boolPtr(false),
			wantVIDs:      []string{"SCRIBE-TLS-NEGOTIATION-SSL2", "SCRIBE-TLS-NEGOTIATION-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-SSL2": {severity: "high"},
				"SCRIBE-TLS-NEGOTIATION-RC4":  {severity: "medium"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "default check on bare ssl endpoint stays ineligible with zero dials",
			mock: &mockTLSWireServer{
				acceptSSL2:      true,
				ssl2OnlyDropTLS: true,
				ssl2Cipher:      [3]byte{0x01, 0x00, 0x80},
			},
			minTLS:       "tls1.2",
			policyID:     "corp-tls12",
			vantageClass: "internal",
			serviceName:  "ssl",
		},
		{
			name: "explicit check=negotiation on bare ssl endpoint stays ineligible with zero dials",
			mock: &mockTLSWireServer{
				acceptSSL2:      true,
				ssl2OnlyDropTLS: true,
				ssl2Cipher:      [3]byte{0x01, 0x00, 0x80},
			},
			check:        "negotiation",
			minTLS:       "tls1.2",
			policyID:     "corp-tls12",
			vantageClass: "internal",
			serviceName:  "ssl",
		},
		{
			name: "rank 16 CVE-2014-3566 POODLE prerequisite (SSL 3.0 + CBC)",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f},
				acceptSSL3:   true,
				ssl3Ciphers:  []uint16{0x002f},
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-SSL3", "CVE-2014-3566"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-SSL3": {severity: "medium"},
				"CVE-2014-3566":               {severity: "low", cveID: "CVE-2014-3566", prereqOnly: true},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 17 CVE-2016-2183 SWEET32 prerequisite (64-bit block IDEA)",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0x0007},
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"CVE-2016-2183"},
			wantMeta: map[string]wantFindingMeta{
				"CVE-2016-2183": {severity: "medium", cveID: "CVE-2016-2183", prereqOnly: true},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 18 RC4 cipher suite accepted",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0xc011},
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-RC4": {severity: "medium"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 19 medium-strength 3DES suite accepted (also 64-bit SWEET32)",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0x000a},
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-MEDIUM", "CVE-2016-2183"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-MEDIUM": {severity: "medium"},
				"CVE-2016-2183":                 {severity: "medium", cveID: "CVE-2016-2183", prereqOnly: true},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 20 NULL-encryption suite accepted",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0x003b},
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-NULL-ENCRYPTION"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-NULL-ENCRYPTION": {severity: "high"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 21 anonymous-authentication suite accepted",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0xc018},
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-ANONYMOUS"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-ANONYMOUS": {severity: "high"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 22 short DHE modulus 1024 bits",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0x009e},
				dheBits:      1024,
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-SHORT-DH"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-SHORT-DH": {severity: "medium", dhBits: 1024},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 54 non-null TLS 1.2 compression accepted",
			mock: &mockTLSWireServer{
				acceptTLS12:       true,
				tls12Ciphers:      []uint16{0xc02f},
				acceptCompression: 0x01,
				renegInfo:         true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-COMPRESSION"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-COMPRESSION": {severity: "medium"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 56 export-grade cipher accepted",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0x0003},
				renegInfo:    true,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-EXPORT-SUITE", "SCRIBE-TLS-NEGOTIATION-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-EXPORT-SUITE": {severity: "high"},
				"SCRIBE-TLS-NEGOTIATION-RC4":          {severity: "medium"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 92 no-tls12plus positive (legacy TLS 1.0 accepted + modern alert rejected)",
			mock: &mockTLSWireServer{
				acceptTLS10:  true,
				tls10Ciphers: []uint16{0xc013},
				renegInfo:    true,
			},
			check:           "wire_posture",
			requireTLS12Min: boolPtr(true),
			policyID:        "tls12-min-policy",
			vantageClass:    "external",
			wantVIDs:        []string{"SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS": {severity: "medium", policyID: "tls12-min-policy", vantage: "external"},
			},
			wantMinDials: 13,
			wantMaxDials: 13,
		},
		{
			name: "rank 92 timeout non-match (modern timeout must never trigger no-tls12plus)",
			mock: &mockTLSWireServer{
				modernTimeout: true,
				acceptTLS10:   true,
				tls10Ciphers:  []uint16{0xc013},
				renegInfo:     true,
			},
			check:           "wire_posture",
			requireTLS12Min: boolPtr(true),
			policyID:        "tls12-min-policy",
			vantageClass:    "external",
			wantMinDials:    13,
			wantMaxDials:    13,
		},
		{
			name: "rank 92 missing policy scope yields no no-tls12plus record",
			mock: &mockTLSWireServer{
				acceptTLS10:  true,
				tls10Ciphers: []uint16{0xc013},
				renegInfo:    true,
			},
			check:           "wire_posture",
			requireTLS12Min: boolPtr(true),
			wantMinDials:    12,
			wantMaxDials:    12,
		},
		{
			name: "rank 55 CVE-2009-3555 non-emission on clean TLS 1.2 without renegotiation_info",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f},
				renegInfo:    false,
			},
			check:        "wire_posture",
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 55 records renegotiation_info_present=false without emitting CVE-2009-3555",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0xc011},
				renegInfo:    false,
			},
			check:    "wire_posture",
			wantVIDs: []string{"SCRIBE-TLS-NEGOTIATION-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-RC4": {severity: "medium"},
			},
			wantRenegInData: boolPtr(false),
			wantMinDials:    12,
			wantMaxDials:    12,
		},
		{
			name: "non-TLS HTTP server fails closed as unknown with bounded dials",
			customHandler: func(conn net.Conn, _ <-chan struct{}) {
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			},
			check:        "wire_posture",
			wantMinDials: 2,
			wantMaxDials: 2,
		},
		{
			name: "spoofed PortFact ignored on clean TLS 1.2 server",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f},
				renegInfo:    true,
			},
			check:           "wire_posture",
			spoofedPortFact: true,
			wantMinDials:    12,
			wantMaxDials:    12,
		},
		{
			name: "wrong endpoint port skipped with zero dials",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0xc011},
			},
			check:     "wire_posture",
			wrongPort: true,
		},
		{
			name: "default check on a saved profile without check makes one handshake and no wire probe",
			mock: &mockTLSWireServer{
				acceptTLS13:  true,
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0xc011},
				acceptSSL3:   true,
				ssl3Ciphers:  []uint16{0x0005},
			},
			minTLS:       "tls1.2",
			policyID:     "rfc8996-min-tls12",
			vantageClass: "internal",
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name: "check=all runs wire posture and the negotiation handshake",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f},
				acceptSSL3:   true,
				ssl3Ciphers:  []uint16{0x0005},
				renegInfo:    true,
			},
			check:        "all",
			minTLS:       "tls1.2",
			policyID:     "rfc8996-min-tls12",
			vantageClass: "internal",
			wantVIDs:     []string{"SCRIBE-TLS-NEGOTIATION-SSL3", "SCRIBE-TLS-NEGOTIATION-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-NEGOTIATION-SSL3": {severity: "medium"},
				"SCRIBE-TLS-NEGOTIATION-RC4":  {severity: "medium"},
			},
			wantMinDials: 13,
			wantMaxDials: 13,
		},
		{
			name: "check=all without the negotiation policy makes zero dials",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0xc011},
			},
			check: "all",
		},
		{
			name:   "forged undeclared policy arg rejected at admission",
			mock:   &mockTLSWireServer{acceptTLS12: true, tls12Ciphers: []uint16{0xc02f}},
			check:  "wire_posture",
			forged: `,"protocol_version":"SSL 3.0"`,
		},
		{
			name:   "unknown check value rejected at admission",
			mock:   &mockTLSWireServer{acceptTLS12: true, tls12Ciphers: []uint16{0xc02f}},
			forged: `,"check":"exploit"`,
		},
		{
			name:   "non-boolean require_tls12_min rejected at admission",
			mock:   &mockTLSWireServer{acceptTLS12: true, tls12Ciphers: []uint16{0xc02f}},
			check:  "wire_posture",
			forged: `,"require_tls12_min":"yes"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			var port int
			var closeServer func()
			if tc.useRealGoTLS {
				port, closeServer = startTLSWireRealServer(t)
			} else {
				handler := tc.customHandler
				if handler == nil {
					mock := tc.mock
					handler = func(conn net.Conn, stopCh <-chan struct{}) {
						mock.handle(conn, stopCh)
					}
				}
				port, closeServer = startTLSWireLoopback(t, func(conn net.Conn, stopCh <-chan struct{}) {
					dialCount.Add(1)
					handler(conn, stopCh)
				})
			}
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startTLSWireLoopback(t, func(conn net.Conn, _ <-chan struct{}) {
				decoyHits.Add(1)
				_, _ = conn.Write(buildTLSAlertBytes(0x0303, 2, 40))
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:tls-neg-wire": encodeTestScan(t, activeTestScan("tls-neg-wire", 1))}}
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

			logger := &tlsWireFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "tls-neg-wire", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.check != "" {
				extra += fmt.Sprintf(`,"check":%q`, tc.check)
			}
			if tc.minTLS != "" {
				extra += fmt.Sprintf(`,"min_tls_version":%q`, tc.minTLS)
			}
			if tc.sni != "" {
				extra += fmt.Sprintf(`,"sni":%q`, tc.sni)
			}
			if tc.requireTLS12Min != nil {
				extra += fmt.Sprintf(`,"require_tls12_min":%t`, *tc.requireTLS12Min)
			}
			if tc.policyID != "" {
				extra += fmt.Sprintf(`,"policy_id":%q`, tc.policyID)
			}
			if tc.vantageClass != "" {
				extra += fmt.Sprintf(`,"vantage_class":%q`, tc.vantageClass)
			}
			extra += tc.forged

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"tls-neg-wire","name":"TLS negotiation wire posture","type":"custom",
				"enabled_scripts":["scribe:tls-negotiation"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"tls-negotiation":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d%s}}
			}`, selectedPort, extra)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				if tc.forged != "" {
					// Template validation may reject the forged value before plan admission.
					if dialCount.Load() != 0 {
						t.Fatalf("forged profile dialed target %d times", dialCount.Load())
					}
					return
				}
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forged != "" {
				if err == nil {
					t.Fatalf("forged policy arg %s escaped admission", tc.forged)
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

			serviceName := tc.serviceName
			if serviceName == "" {
				serviceName = "https"
			}
			targetPort := sirius.Port{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName}
			if tc.spoofedPortFact {
				targetPort.ServiceProduct = "OpenSSL 0.9.8 SSLv2 SSLv3 RC4 EXPORT NULL"
				targetPort.ServiceVersion = "0.9.8a"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				targetPort,
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "https"},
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
			if !tc.useRealGoTLS {
				if got := dialCount.Load(); got < tc.wantMinDials || got > tc.wantMaxDials {
					t.Fatalf("dial count = %d, want [%d..%d]", got, tc.wantMinDials, tc.wantMaxDials)
				}
			}
			if tc.expectSNI != "" {
				gotSNI, _ := sniObserved.Load().(string)
				if gotSNI != tc.expectSNI {
					t.Fatalf("observed SNI = %q, want %q", gotSNI, tc.expectSNI)
				}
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

			gotVIDs := make([]string, 0, len(req.Host.Vulnerabilities))
			for _, v := range req.Host.Vulnerabilities {
				if v.VID == "CVE-2009-3555" {
					t.Fatalf("CVE-2009-3555 must never be emitted")
				}
				if strings.HasPrefix(v.VID, "SCRIBE-TLS-WIRE-POSTURE") {
					t.Fatalf("non-catalog VID %s emitted", v.VID)
				}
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
				// Every record's catalog condition_id must equal the mapped VID.
				if fm["condition_id"] != v.VID {
					t.Errorf("%s finding_metadata.condition_id = %#v, want the mapped VID", v.VID, fm["condition_id"])
				}
				if fm["observation_complete"] != true || fm["source_kind"] != "live-tls-wire-probe" {
					t.Errorf("%s finding_metadata = %#v", v.VID, fm)
				}
				observations := tlsNegWireObservations(v.Metadata["data"])
				if tc.wantTargetTLS != nil {
					envelope, _ := v.Metadata["data"].(map[string]any)
					dispatch, _ := envelope["dispatch"].(map[string]any)
					if got, ok := dispatch["target_tls"].(bool); !ok || got != *tc.wantTargetTLS {
						t.Errorf("%s dispatch.target_tls = %#v, want %v", v.VID, dispatch["target_tls"], *tc.wantTargetTLS)
					}
					if tc.check == "all" && !*tc.wantTargetTLS {
						reason, _ := envelope["reason"].(map[string]any)
						if observations["negotiation_skipped"] != true || reason["code"] != "assessed" {
							t.Errorf("%s check=all negotiation phase: observations=%#v reason=%#v", v.VID, observations, reason)
						}
					}
				}
				if tc.check == "all" {
					observations, _ = observations["wire_posture"].(map[string]any)
				}
				if tc.wantRenegInData != nil {
					if got, ok := observations["renegotiation_info_present"].(bool); !ok || got != *tc.wantRenegInData {
						t.Errorf("%s observations.renegotiation_info_present = %#v, want %v", v.VID, observations["renegotiation_info_present"], *tc.wantRenegInData)
					}
				}
				want, ok := tc.wantMeta[v.VID]
				if !ok {
					t.Errorf("unexpected VID %s", v.VID)
					continue
				}
				if v.Severity != want.severity {
					t.Errorf("%s severity = %q, want %q", v.VID, v.Severity, want.severity)
				}
				if want.cveID != "" && v.CVEID != want.cveID {
					t.Errorf("%s CVEID = %q, want %q", v.VID, v.CVEID, want.cveID)
				}
				if want.cveID == "" && v.CVEID != "" {
					t.Errorf("%s CVEID = %q, want empty", v.VID, v.CVEID)
				}
				if want.prereqOnly {
					if fm["evidence_class"] != "prerequisite" || fm["prerequisite_met"] != true || fm["impact_demonstrated"] != false {
						t.Errorf("%s prerequisite flags = %#v", v.VID, fm)
					}
				}
				if want.dhBits > 0 && fm["dh_bits"] != float64(want.dhBits) {
					t.Errorf("%s dh_bits = %#v, want %d", v.VID, fm["dh_bits"], want.dhBits)
				}
				if want.policyID != "" {
					if fm["evidence_class"] != "policy" || fm["policy_id"] != want.policyID || fm["vantage_class"] != want.vantage || fm["policy_match"] != true {
						t.Errorf("%s policy metadata = %#v", v.VID, fm)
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

// tlsNegWireEngine runs the module directly through the Scribe engine with the
// runtime's registered capabilities granted, as Runner does, so tests can read the
// verdict and envelope that RunForHost summarizes.
func tlsNegWireEngine(t *testing.T, module scribe.Module, fns map[string]sdk.Function, target sdk.Target, args map[string]any) sdk.Result {
	t.Helper()
	rt, err := lua54.NewNative(lua54.Options{Functions: fns})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sdk.New(sdk.Options{ScriptTimeout: 20 * time.Second}, rt)
	if err != nil {
		t.Fatal(err)
	}
	grants := make([]string, 0, len(fns))
	for name := range fns {
		grants = append(grants, name)
	}
	slices.Sort(grants)
	results, err := engine.Batch(context.Background(), []sdk.Task{{
		Script:       sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: args},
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

// TestTLSNegotiationWirePostureEligibility checks the dispatch gates that run
// before any dial. It makes no capability call, so it runs on every runtime.
func TestTLSNegotiationWirePostureEligibility(t *testing.T) {
	_, module := tlsNegWireCatalog(t)
	httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	fns := scribe.Functions(httpClient)

	var dials atomic.Int32
	port, closeServer := startTLSWireLoopback(t, func(conn net.Conn, _ <-chan struct{}) {
		dials.Add(1)
	})
	defer closeServer()
	bareSSL := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(port), Protocol: "tcp", State: "open", Service: "ssl"}
	tlsTarget := bareSSL
	tlsTarget.TLS = true
	policy := map[string]any{"policy_id": "p1", "vantage_class": "internal", "min_tls_version": "tls1.2"}
	with := func(base map[string]any, kv ...any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}
	// Not TLS-flagged and no explicit endpoint: the wire checks never sweep.
	for _, check := range []string{"wire_posture", "all"} {
		res := tlsNegWireEngine(t, module, fns, bareSSL, with(policy, "check", check))
		if res.Status != sdk.Skipped || dials.Load() != 0 {
			t.Fatalf("check=%s without endpoint on non-TLS target: status=%s dials=%d", check, res.Status, dials.Load())
		}
		res = tlsNegWireEngine(t, module, fns, bareSSL, with(policy, "check", check, "endpoint_ip", "127.0.0.1", "endpoint_port", int64(port+1)))
		if res.Status != sdk.Skipped || dials.Load() != 0 {
			t.Fatalf("check=%s on another port: status=%s dials=%d", check, res.Status, dials.Load())
		}
	}
	// The negotiation check keeps requiring target.tls, with or without `check`.
	for _, args := range []map[string]any{with(with(policy), "endpoint_ip", "127.0.0.1", "endpoint_port", int64(port)), with(with(policy, "check", "negotiation"), "endpoint_ip", "127.0.0.1", "endpoint_port", int64(port))} {
		res := tlsNegWireEngine(t, module, fns, bareSSL, args)
		if res.Status != sdk.Skipped || dials.Load() != 0 {
			t.Fatalf("negotiation on non-TLS target: status=%s dials=%d", res.Status, dials.Load())
		}
	}

	// require_tls12_min only applies to the wire checks, and only with the
	// internal/external/loopback vantage classes tls-wire-posture accepted.
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{with(with(policy, "require_tls12_min", true), "endpoint_ip", "127.0.0.1", "endpoint_port", int64(port)), "require_tls12_min requires check"},
		{with(with(policy, "check", "negotiation", "require_tls12_min", true), "endpoint_ip", "127.0.0.1", "endpoint_port", int64(port)), "require_tls12_min requires check"},
		{with(with(policy, "check", "wire_posture", "require_tls12_min", true, "vantage_class", "scanner"), "endpoint_ip", "127.0.0.1", "endpoint_port", int64(port)), "require_tls12_min requires vantage_class"},
		{with(with(policy, "check", "all", "require_tls12_min", true, "vantage_class", "scanner"), "endpoint_ip", "127.0.0.1", "endpoint_port", int64(port)), "require_tls12_min requires vantage_class"},
	} {
		res := tlsNegWireEngine(t, module, fns, tlsTarget, tc.args)
		if res.Status != sdk.Failed || !strings.Contains(res.Error, tc.want) || dials.Load() != 0 {
			t.Fatalf("args %v: status=%s error=%q dials=%d, want Failed with %q", tc.args, res.Status, res.Error, dials.Load(), tc.want)
		}
	}
	// require_tls12_min=false stays harmless on the default check; vantage
	// "scanner" stays valid for the negotiation check.
	res := tlsNegWireEngine(t, module, fns, bareSSL, with(with(policy, "require_tls12_min", false, "vantage_class", "scanner"), "endpoint_ip", "127.0.0.1", "endpoint_port", int64(port)))
	if res.Status != sdk.Skipped || dials.Load() != 0 {
		t.Fatalf("require_tls12_min=false default check: status=%s error=%q", res.Status, res.Error)
	}

	// Without script args the module keeps the pre-fold one-request budget in
	// its envelope (missing endpoint selection, zero dials).
	rt, err := lua54.NewNative(lua54.Options{Functions: fns})
	if err != nil {
		t.Fatal(err)
	}
	out, err := rt.Execute(context.Background(), sdk.Task{
		Target: tlsTarget,
		Script: sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source},
	})
	if err != nil {
		t.Fatalf("nil args: %v", err)
	}
	data, _ := out.Data.(map[string]any)
	io, _ := data["io"].(map[string]any)
	reason, _ := data["reason"].(map[string]any)
	if out.Verdict != sdk.Unknown || io["max_requests"] != int64(1) || reason["code"] != "missing_endpoint_selection" || dials.Load() != 0 {
		t.Fatalf("nil args: verdict=%s io=%#v reason=%#v dials=%d", out.Verdict, io, reason, dials.Load())
	}
	if _, present := data["dispatch"].(map[string]any)["check"]; present {
		t.Fatalf("nil args must keep the default dispatch envelope: %#v", data["dispatch"])
	}
}

// TestTLSNegotiationWirePostureEnvelope checks the verdicts and request budgets
// the selected check reports in the module envelope.
func TestTLSNegotiationWirePostureEnvelope(t *testing.T) {
	_, module := tlsNegWireCatalog(t)
	httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	fns := scribe.Functions(httpClient)
	if _, ok := fns["tls.wire_probe"]; !ok {
		t.Fatal("this test needs a runtime that registers tls.wire_probe")
	}

	// TLS 1.2 only, so the first accepted probe carries renegotiation_info.
	clean := &mockTLSWireServer{acceptTLS12: true, tls12Ciphers: []uint16{0xc02f}, renegInfo: true}
	var dials atomic.Int32
	port, closeServer := startTLSWireLoopback(t, func(conn net.Conn, stopCh <-chan struct{}) {
		dials.Add(1)
		clean.handle(conn, stopCh)
	})
	defer closeServer()
	target := sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(port), Protocol: "tcp", State: "open", Service: "https", TLS: true}

	wireArgs := map[string]any{"check": "wire_posture", "endpoint_ip": "127.0.0.1", "endpoint_port": int64(port)}

	// The module reports a clean, complete wire posture run as not_vulnerable.
	rt, err := lua54.NewNative(lua54.Options{Functions: fns})
	if err != nil {
		t.Fatal(err)
	}
	out, err := rt.Execute(context.Background(), sdk.Task{
		Target: target,
		Script: sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: wireArgs},
	})
	if err != nil || out.Verdict != sdk.NotVulnerable || len(out.Findings) != 0 {
		t.Fatalf("clean wire posture: verdict=%s findings=%d err=%v", out.Verdict, len(out.Findings), err)
	}
	data := out.Data.(map[string]any)
	io := data["io"].(map[string]any)
	if data["dispatch"].(map[string]any)["check"] != "wire_posture" || io["max_requests"] != int64(13) || io["requests_attempted"] != int64(12) {
		t.Fatalf("dispatch=%#v io=%#v", data["dispatch"], io)
	}
	if code := data["reason"].(map[string]any)["code"]; code != "not_matched" {
		t.Fatalf("reason.code = %#v", code)
	}
	obs := tlsNegWireObservations(data)
	if obs["observation_complete"] != true || obs["renegotiation_info_present"] != true || obs["probes_completed"] != int64(12) {
		t.Fatalf("observations = %#v", obs)
	}
	if dials.Load() != 12 {
		t.Fatalf("dials = %d, want 12", dials.Load())
	}

	// The module keeps its `match` script header (tls-wire-posture used the same
	// one), so the engine turns a clean verdict without product identification
	// into skipped. No record is mapped either way.
	dials.Store(0)
	res := tlsNegWireEngine(t, module, fns, target, wireArgs)
	if res.Status != sdk.Skipped || res.Verdict != sdk.Unknown || len(scribe.MapResult(module, res)) != 0 || dials.Load() != 12 {
		t.Fatalf("engine clean wire posture: status=%s verdict=%s dials=%d", res.Status, res.Verdict, dials.Load())
	}

	// The default check keeps the negotiation envelope and its one-request budget.
	dials.Store(0)
	res = tlsNegWireEngine(t, module, fns, target, map[string]any{
		"policy_id": "p1", "vantage_class": "loopback", "min_tls_version": "tls1.2",
		"endpoint_ip": "127.0.0.1", "endpoint_port": int64(port),
	})
	data = res.Output.Data.(map[string]any)
	if res.Status != sdk.Completed || res.Verdict != sdk.Unknown || dials.Load() != 1 {
		t.Fatalf("default check: status=%s verdict=%s dials=%d", res.Status, res.Verdict, dials.Load())
	}
	if _, present := data["dispatch"].(map[string]any)["check"]; present {
		t.Fatalf("default check must keep the pre-existing dispatch envelope: %#v", data["dispatch"])
	}
	if data["io"].(map[string]any)["max_requests"] != int64(1) {
		t.Fatalf("default check io = %#v", data["io"])
	}

	// check=all against the clean listener stays unknown: one handshake cannot
	// prove older TLS versions are disabled.
	dials.Store(0)
	res = tlsNegWireEngine(t, module, fns, target, map[string]any{
		"check": "all", "policy_id": "p1", "vantage_class": "loopback", "min_tls_version": "tls1.2",
		"endpoint_ip": "127.0.0.1", "endpoint_port": int64(port),
	})
	data = res.Output.Data.(map[string]any)
	if res.Status != sdk.Completed || res.Verdict != sdk.Unknown || len(res.Output.Findings) != 0 || dials.Load() != 13 {
		t.Fatalf("check=all clean: status=%s verdict=%s findings=%d dials=%d", res.Status, res.Verdict, len(res.Output.Findings), dials.Load())
	}
	wire := tlsNegWireObservations(data)["wire_posture"].(map[string]any)
	if wire["verdict"] != "not_vulnerable" || data["io"].(map[string]any)["max_requests"] != int64(14) || data["io"].(map[string]any)["requests_attempted"] != int64(13) {
		t.Fatalf("check=all wire=%#v io=%#v", wire, data["io"])
	}
}

// TestTLSNegotiationWirePostureFailClosed runs against a scanner that does not
// register tls.wire_probe. The folded wire checks must fail closed with zero
// dials and no records, while the pre-existing negotiation check keeps working
// whenever the runtime registers tls.negotiation.
func TestTLSNegotiationWirePostureFailClosed(t *testing.T) {
	ctx := context.Background()
	catalog, module := tlsNegWireCatalog(t)

	httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	fns := scribe.Functions(httpClient)
	if _, registered := fns["tls.wire_probe"]; registered {
		t.Fatalf("expected tls.wire_probe to be unregistered in the fail-closed scanner checkout")
	}
	_, hasNegotiation := fns["tls.negotiation"]
	t.Logf("runtime registers tls.negotiation: %v", hasNegotiation)

	var dialCount atomic.Int32
	port, closeServer := startTLSWireLoopback(t, func(conn net.Conn, _ <-chan struct{}) {
		dialCount.Add(1)
		_, _ = conn.Write(buildServerHelloBytes(0x0300, 0x002f, 0x00, false, false))
	})
	defer closeServer()

	// Part A: direct Scribe runtime without grants. pcall catches the unregistered
	// capability and the module reports capability_unavailable with zero dials.
	rt, err := lua54.NewNative(lua54.Options{
		Limits:    lua54.Limits{CPU: 10_000_000, Memory: 32 << 20, Timeout: 10 * time.Second},
		Functions: fns,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{
		{"check": "wire_posture", "endpoint_ip": "127.0.0.1", "endpoint_port": int64(port)},
		{
			"check": "all", "policy_id": "p1", "vantage_class": "loopback", "min_tls_version": "tls1.2",
			"endpoint_ip": "127.0.0.1", "endpoint_port": int64(port),
		},
	} {
		out, err := rt.Execute(ctx, sdk.Task{
			Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(port), Protocol: "tcp", State: "open", TLS: true},
			Script: sdk.Script{ID: module.ID, Dialect: sdk.Sirius, Source: module.Source, Args: args},
		})
		if err != nil {
			t.Fatalf("check=%v direct fail-closed execution returned runtime error: %v", args["check"], err)
		}
		if out.Verdict != sdk.Unknown || len(out.Findings) != 0 {
			t.Fatalf("check=%v direct fail-closed verdict=%q findings=%d", args["check"], out.Verdict, len(out.Findings))
		}
		dataMap, _ := out.Data.(map[string]any)
		assessment, _ := dataMap["assessment"].(map[string]any)
		reason, _ := dataMap["reason"].(map[string]any)
		if assessment["outcome"] != "unavailable" || reason["code"] != "capability_unavailable" {
			t.Fatalf("check=%v direct fail-closed data = %#v", args["check"], dataMap)
		}
		if dialCount.Load() != 0 {
			t.Fatalf("check=%v direct fail-closed run dialed %d times, want 0", args["check"], dialCount.Load())
		}
	}

	// Part B: Runner.RunForHost grants only registered capabilities. The wire
	// checks are denied by the engine before any dial; nothing is mapped.
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	// The wire checks also run on a selected endpoint inventoried as a bare
	// "ssl" service (TLS=false); they must fail closed there in the same way.
	for _, fact := range []scribe.PortFact{
		{Port: port, Protocol: "tcp", State: "open", Service: "https", TLS: true},
		{Port: port, Protocol: "tcp", State: "open", Service: "ssl", TLS: false},
	} {
		facts := scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{fact}}
		for _, check := range []string{"wire_posture", "all"} {
			rawArgs := map[string]json.RawMessage{
				"check":           json.RawMessage(fmt.Sprintf("%q", check)),
				"policy_id":       json.RawMessage(`"p1"`),
				"vantage_class":   json.RawMessage(`"loopback"`),
				"min_tls_version": json.RawMessage(`"tls1.2"`),
				"endpoint_ip":     json.RawMessage(`"127.0.0.1"`),
				"endpoint_port":   json.RawMessage(fmt.Sprintf("%d", port)),
			}
			records, summary, err := runner.RunForHost(ctx, facts, scribe.Selection{
				IDs:        []string{"tls-negotiation"},
				PolicyArgs: scribe.ProfilePolicyArgs{"tls-negotiation": rawArgs},
			})
			if err != nil {
				t.Fatalf("check=%s RunForHost error: %v", check, err)
			}
			if !slices.Contains(summary.Unsupported, "tls-negotiation") {
				t.Fatalf("check=%s: expected tls-negotiation in summary.Unsupported, got %+v", check, summary)
			}
			if len(records) != 0 || summary.Completed != 0 || summary.Failed != 1 {
				t.Fatalf("check=%s fail-closed run: records=%d summary=%+v", check, len(records), summary)
			}
			if dialCount.Load() != 0 {
				t.Fatalf("check=%s fail-closed run dialed target %d times, want 0", check, dialCount.Load())
			}
			for _, failure := range summary.Failures {
				if !strings.Contains(failure, `capability "tls.wire_probe" denied`) {
					t.Fatalf("check=%s tls=%v unexpected non-capability failure: %s", check, fact.TLS, failure)
				}
			}
		}
	}

	// Part C: a saved profile without `check` behaves exactly as before on this
	// runtime: one ordinary handshake and the TLS 1.0 record when tls.negotiation
	// is registered; otherwise the same denial as before the fold.
	cert := makeTLSWireNegCert(t)
	var negConns atomic.Int32
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			negConns.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	defer func() {
		_ = ln.Close()
		wg.Wait()
	}()
	negPort := ln.Addr().(*net.TCPAddr).Port
	records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
		IP:    "127.0.0.1",
		Ports: []scribe.PortFact{{Port: negPort, Protocol: "tcp", State: "open", Service: "https", TLS: true}},
	}, scribe.Selection{
		IDs: []string{"tls-negotiation"},
		PolicyArgs: scribe.ProfilePolicyArgs{"tls-negotiation": {
			"policy_id":       json.RawMessage(`"rfc8996-min-tls12"`),
			"vantage_class":   json.RawMessage(`"internal"`),
			"min_tls_version": json.RawMessage(`"tls1.2"`),
			"endpoint_ip":     json.RawMessage(`"127.0.0.1"`),
			"endpoint_port":   json.RawMessage(fmt.Sprintf("%d", negPort)),
		}},
	})
	if err != nil {
		t.Fatalf("default-check RunForHost error: %v", err)
	}
	if hasNegotiation {
		if summary.Completed != 1 || summary.Failed != 0 || negConns.Load() != 1 {
			t.Fatalf("default check on runtime without tls.wire_probe: conns=%d summary=%+v", negConns.Load(), summary)
		}
		if len(records) != 1 || records[0].VID != "SCRIBE-TLS-NEGOTIATION-TLS10" {
			t.Fatalf("default check records = %+v, want SCRIBE-TLS-NEGOTIATION-TLS10", records)
		}
	} else {
		if len(records) != 0 || summary.Failed != 1 || negConns.Load() != 0 {
			t.Fatalf("default check on runtime without tls.negotiation: conns=%d records=%d summary=%+v", negConns.Load(), len(records), summary)
		}
		for _, failure := range summary.Failures {
			if !strings.Contains(failure, `capability "tls.negotiation" denied`) {
				t.Fatalf("unexpected non-capability failure: %s", failure)
			}
		}
	}
}

// TestTLSNegotiationAllChecksRealTLS10 admits a saved profile with check=all and
// runs it against a real Go crypto/tls TLS 1.0-only listener: the negotiation
// handshake and the wire posture probes each contribute their catalog VID.
func TestTLSNegotiationAllChecksRealTLS10(t *testing.T) {
	ctx := context.Background()
	catalog, _ := tlsNegWireCatalog(t)
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	rt := &scribeRuntime{catalog: catalog, runner: runner}

	cert := makeTLSWireNegCert(t)
	var conns atomic.Int32
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
	})
	if err != nil {
		t.Fatal(err)
	}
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
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	defer func() {
		_ = ln.Close()
		wg.Wait()
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	raw := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tpl := &Template{
		ID: "tls-neg-all", Name: "TLS negotiation all checks", Type: "custom",
		EnabledScripts: []string{"scribe:tls-negotiation"},
		ScanOptions:    TemplateOptions{ScanTypes: []string{"vulnerability"}},
		ScribePolicyArgs: scribe.ProfilePolicyArgs{"tls-negotiation": {
			"check":             raw("all"),
			"policy_id":         raw("rfc8996-min-tls12"),
			"vantage_class":     raw("internal"),
			"min_tls_version":   raw("tls1.2"),
			"require_tls12_min": raw(true),
			"endpoint_ip":       raw("127.0.0.1"),
			"endpoint_port":     raw(port),
		}},
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: tpl.ID, ScanTypes: []string{"vulnerability"}},
		func(context.Context, string) (*Template, error) { return tpl, nil }, rt, nil)
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
		IP:    "127.0.0.1",
		Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "https", TLS: true}},
	}, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Completed != 1 || summary.Failed != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	// 13 wire probes (tls_modern, 11 standard profiles, tls_legacy) + 1 handshake.
	if conns.Load() != 14 {
		t.Fatalf("connections = %d, want 14", conns.Load())
	}
	got := make([]string, 0, len(records))
	for _, rec := range records {
		got = append(got, rec.VID)
		fm, _ := rec.Metadata["finding_metadata"].(map[string]any)
		if rec.VID == "SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS" && (fm["condition_id"] != rec.VID || fm["policy_id"] != "rfc8996-min-tls12") {
			t.Errorf("%s finding_metadata = %#v", rec.VID, fm)
		}
		if rec.VID == "SCRIBE-TLS-NEGOTIATION-TLS10" && (fm["protocol"] != "TLS 1.0" || fm["policy_match"] != true) {
			t.Errorf("%s finding_metadata = %#v", rec.VID, fm)
		}
	}
	slices.Sort(got)
	if want := []string{"SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS", "SCRIBE-TLS-NEGOTIATION-TLS10"}; !slices.Equal(got, want) {
		t.Fatalf("VIDs = %v, want %v", got, want)
	}
}

func makeTLSWireNegCert(t *testing.T) tls.Certificate {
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
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
