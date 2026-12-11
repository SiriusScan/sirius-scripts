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

func startLoopbackTCP(t *testing.T, handler func(conn net.Conn, stopCh <-chan struct{})) (int, func()) {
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

func startRealGoTLSServer(t *testing.T) (int, func()) {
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

func TestTLSWirePostureSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	repoPath := os.Getenv("TLS_WIRE_POSTURE_REPO")
	if repoPath == "" {
		t.Fatal("TLS_WIRE_POSTURE_REPO must be set")
	}
	catalog := scribe.NewCatalog(repoPath, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	var sniObserved atomic.Value

	type wantFindingMeta struct {
		conditionID string
		severity    string
		cveID       string
		prereqOnly  bool
		dhBits      int
		policyID    string
		vantage     string
	}

	boolPtr := func(v bool) *bool { return &v }

	for _, tc := range []struct {
		name             string
		useRealGoTLS     bool
		mock             *mockTLSWireServer
		customHandler    func(net.Conn, <-chan struct{})
		sni              string
		requireTLS12Min  *bool
		policyID         string
		vantageClass     string
		wrongPort        bool
		forged           bool
		spoofedPortFact  bool
		wantVIDs         []string
		wantMeta         map[string]wantFindingMeta
		wantRenegInData  *bool
		wantMinDials     int32
		wantMaxDials     int32
		expectSNI        string
	}{
		{
			name:            "clean real Go TLS 1.2/1.3 listener is not_vulnerable",
			useRealGoTLS:    true,
			sni:             "tls-wire-test.local",
			requireTLS12Min: boolPtr(true),
			policyID:        "corp-tls12",
			vantageClass:    "internal",
			wantVIDs:        nil,
		},
		{
			name: "clean mock TLS 1.3 with SNI and 2048-bit DHE is not_vulnerable",
			mock: &mockTLSWireServer{
				acceptTLS13:  true,
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0x009e},
				dheBits:      2048,
				renegInfo:    true,
				sniObserved:  &sniObserved,
			},
			sni:             "service.example.test",
			requireTLS12Min: boolPtr(true),
			policyID:        "corp-tls12",
			vantageClass:    "internal",
			wantVIDs:        nil,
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-SSL3", "SCRIBE-TLS-WIRE-POSTURE-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-SSL3": {conditionID: "SCRIBE-TLS-NEGOTIATION-SSL3", severity: "medium"},
				"SCRIBE-TLS-WIRE-POSTURE-RC4":  {conditionID: "SCRIBE-TLS-NEGOTIATION-RC4", severity: "medium"},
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-SSL2", "SCRIBE-TLS-WIRE-POSTURE-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-SSL2": {conditionID: "SCRIBE-TLS-NEGOTIATION-SSL2", severity: "high"},
				"SCRIBE-TLS-WIRE-POSTURE-RC4":  {conditionID: "SCRIBE-TLS-NEGOTIATION-RC4", severity: "medium"},
			},
			wantMinDials: 12,
			wantMaxDials: 12,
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-SSL3", "CVE-2014-3566"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-SSL3": {conditionID: "SCRIBE-TLS-NEGOTIATION-SSL3", severity: "medium"},
				"CVE-2014-3566":                {conditionID: "CVE-2014-3566", severity: "low", cveID: "CVE-2014-3566", prereqOnly: true},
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
			wantVIDs: []string{"CVE-2016-2183"},
			wantMeta: map[string]wantFindingMeta{
				"CVE-2016-2183": {conditionID: "CVE-2016-2183", severity: "medium", cveID: "CVE-2016-2183", prereqOnly: true},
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-RC4": {conditionID: "SCRIBE-TLS-NEGOTIATION-RC4", severity: "medium"},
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-MEDIUM", "CVE-2016-2183"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-MEDIUM": {conditionID: "SCRIBE-TLS-NEGOTIATION-MEDIUM", severity: "medium"},
				"CVE-2016-2183":                  {conditionID: "CVE-2016-2183", severity: "medium", cveID: "CVE-2016-2183", prereqOnly: true},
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-NULL-ENCRYPTION"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-NULL-ENCRYPTION": {conditionID: "SCRIBE-TLS-NEGOTIATION-NULL-ENCRYPTION", severity: "high"},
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-ANONYMOUS"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-ANONYMOUS": {conditionID: "SCRIBE-TLS-NEGOTIATION-ANONYMOUS", severity: "high"},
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-SHORT-DH"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-SHORT-DH": {conditionID: "SCRIBE-TLS-NEGOTIATION-SHORT-DH", severity: "medium", dhBits: 1024},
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-COMPRESSION"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-COMPRESSION": {conditionID: "SCRIBE-TLS-NEGOTIATION-COMPRESSION", severity: "medium"},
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
			wantVIDs: []string{"SCRIBE-TLS-WIRE-POSTURE-EXPORT-SUITE", "SCRIBE-TLS-WIRE-POSTURE-RC4"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-EXPORT-SUITE": {conditionID: "SCRIBE-TLS-NEGOTIATION-EXPORT-SUITE", severity: "high"},
				"SCRIBE-TLS-WIRE-POSTURE-RC4":          {conditionID: "SCRIBE-TLS-NEGOTIATION-RC4", severity: "medium"},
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
			requireTLS12Min: boolPtr(true),
			policyID:        "tls12-min-policy",
			vantageClass:    "external",
			wantVIDs:        []string{"SCRIBE-TLS-WIRE-POSTURE-NO-TLS12PLUS"},
			wantMeta: map[string]wantFindingMeta{
				"SCRIBE-TLS-WIRE-POSTURE-NO-TLS12PLUS": {
					conditionID: "SCRIBE-TLS-NEGOTIATION-NO-TLS12PLUS",
					severity:    "medium",
					policyID:    "tls12-min-policy",
					vantage:     "external",
				},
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
			requireTLS12Min: boolPtr(true),
			policyID:        "tls12-min-policy",
			vantageClass:    "external",
			wantVIDs:        nil,
			wantMinDials:    13,
			wantMaxDials:    13,
		},
		{
			name: "rank 92 missing policy scope yields unknown without no-tls12plus",
			mock: &mockTLSWireServer{
				acceptTLS10:  true,
				tls10Ciphers: []uint16{0xc013},
				renegInfo:    true,
			},
			requireTLS12Min: boolPtr(true),
			wantVIDs:        nil,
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
			wantVIDs:     nil,
			wantMinDials: 12,
			wantMaxDials: 12,
		},
		{
			name: "rank 55 records renegotiation_info_present=false in data without emitting CVE-2009-3555",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0xc011},
				renegInfo:    false,
			},
			wantVIDs:        []string{"SCRIBE-TLS-WIRE-POSTURE-RC4"},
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
			wantVIDs:     nil,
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
			spoofedPortFact: true,
			wantVIDs:        nil,
			wantMinDials:    12,
			wantMaxDials:    12,
		},
		{
			name: "wrong endpoint port skipped with zero dials",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f, 0xc011},
			},
			wrongPort:    true,
			wantVIDs:     nil,
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name: "forged undeclared policy arg rejected at admission",
			mock: &mockTLSWireServer{
				acceptTLS12:  true,
				tls12Ciphers: []uint16{0xc02f},
			},
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			var port int
			var closeServer func()
			if tc.useRealGoTLS {
				port, closeServer = startRealGoTLSServer(t)
			} else {
				handler := tc.customHandler
				if handler == nil {
					mock := tc.mock
					handler = func(conn net.Conn, stopCh <-chan struct{}) {
						mock.handle(conn, stopCh)
					}
				}
				port, closeServer = startLoopbackTCP(t, func(conn net.Conn, stopCh <-chan struct{}) {
					dialCount.Add(1)
					handler(conn, stopCh)
				})
			}
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startLoopbackTCP(t, func(conn net.Conn, _ <-chan struct{}) {
				decoyHits.Add(1)
				_, _ = conn.Write(buildTLSAlertBytes(0x0303, 2, 40))
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:tls-wire": encodeTestScan(t, activeTestScan("tls-wire", 1))}}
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
				ctx: ctx, currentScanID: "tls-wire", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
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
			if tc.forged {
				extra += `,"protocol_version":"SSL 3.0"`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"tls-wire","name":"TLS wire posture","type":"custom",
				"enabled_scripts":["scribe:tls-wire-posture"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"tls-wire-posture":{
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

			targetPort := sirius.Port{Number: port, Protocol: "tcp", State: "open", ServiceName: "https"}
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
				if tc.wantRenegInData != nil {
					dataMap, _ := v.Metadata["data"].(map[string]any)
					if got, ok := dataMap["renegotiation_info_present"].(bool); !ok || got != *tc.wantRenegInData {
						t.Errorf("%s data.renegotiation_info_present = %#v, want %v", v.VID, dataMap["renegotiation_info_present"], *tc.wantRenegInData)
					}
				}
				if want, ok := tc.wantMeta[v.VID]; ok {
					if v.Severity != want.severity {
						t.Errorf("%s severity = %q, want %q", v.VID, v.Severity, want.severity)
					}
					if want.cveID != "" && v.CVEID != want.cveID {
						t.Errorf("%s CVEID = %q, want %q", v.VID, v.CVEID, want.cveID)
					}
					fm, _ := v.Metadata["finding_metadata"].(map[string]any)
					if fm["condition_id"] != want.conditionID {
						t.Errorf("%s finding_metadata.condition_id = %#v, want %q", v.VID, fm["condition_id"], want.conditionID)
					}
					if want.prereqOnly {
						if fm["prerequisite_met"] != true || fm["impact_demonstrated"] != false {
							t.Errorf("%s prerequisite flags = %#v", v.VID, fm)
						}
					}
					if want.dhBits > 0 && fm["dh_bits"] != float64(want.dhBits) {
						t.Errorf("%s dh_bits = %#v, want %d", v.VID, fm["dh_bits"], want.dhBits)
					}
					if want.policyID != "" {
						if fm["policy_id"] != want.policyID || fm["vantage_class"] != want.vantage || fm["policy_match"] != true {
							t.Errorf("%s policy metadata = %#v", v.VID, fm)
						}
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

func TestTLSWirePostureFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	repoPath := os.Getenv("TLS_WIRE_POSTURE_REPO")
	if repoPath == "" {
		t.Fatal("TLS_WIRE_POSTURE_REPO must be set")
	}
	catalog := scribe.NewCatalog(repoPath, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup("tls-wire-posture")
	if !ok {
		t.Fatal("tls-wire-posture not found in catalog")
	}

	var dialCount atomic.Int32
	port, closeServer := startLoopbackTCP(t, func(conn net.Conn, _ <-chan struct{}) {
		dialCount.Add(1)
		_, _ = conn.Write(buildServerHelloBytes(0x0300, 0x002f, 0x00, false, false))
	})
	defer closeServer()

	// Part A: Direct Scribe runtime with app-scanner-main's registered capabilities
	// (no tls.wire_probe registered) verifies pcall catches the unregistered capability
	// and returns verdict="unknown", outcome="unavailable", reason="capability_unavailable"
	// with 0 findings and 0 runtime errors.
	httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	fns := scribe.Functions(httpClient)
	if _, registered := fns["tls.wire_probe"]; registered {
		t.Fatalf("expected tls.wire_probe to be unregistered in fail-closed scanner checkout")
	}
	rt, err := lua54.NewNative(lua54.Options{
		Limits:    lua54.Limits{CPU: 10_000_000, Memory: 32 << 20, Timeout: 10 * time.Second},
		Functions: fns,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := rt.Execute(ctx, sdk.Task{
		Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(port), Protocol: "tcp", State: "open", TLS: true},
		Script: sdk.Script{
			ID:      module.ID,
			Dialect: sdk.Sirius,
			Source:  module.Source,
			Args:    map[string]any{"endpoint_ip": "127.0.0.1", "endpoint_port": int64(port)},
		},
	})
	if err != nil {
		t.Fatalf("direct fail-closed execution returned runtime error: %v", err)
	}
	if out.Verdict != sdk.Unknown {
		t.Fatalf("direct fail-closed verdict = %q, want %q", out.Verdict, sdk.Unknown)
	}
	if len(out.Findings) != 0 {
		t.Fatalf("direct fail-closed emitted %d findings, want 0", len(out.Findings))
	}
	dataMap, _ := out.Data.(map[string]any)
	if dataMap["outcome"] != "unavailable" || dataMap["reason"] != "capability_unavailable" {
		t.Fatalf("direct fail-closed data = %#v, want outcome=unavailable reason=capability_unavailable", dataMap)
	}

	// Part B: Full Runner.RunForHost against app-scanner-main verifies the host run
	// succeeds without panics, emits 0 findings, makes 0 dials, flags tls-wire-posture
	// as unsupported, and only records engine-level capability denial (no Lua errors).
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	rawArgs := map[string]json.RawMessage{
		"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
		"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
	}
	records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
		IP: "127.0.0.1",
		Ports: []scribe.PortFact{
			{Port: port, Protocol: "tcp", State: "open", Service: "https", TLS: true},
		},
	}, scribe.Selection{
		IDs:        []string{"tls-wire-posture"},
		PolicyArgs: scribe.ProfilePolicyArgs{"tls-wire-posture": rawArgs},
	})
	if err != nil {
		t.Fatalf("RunForHost error: %v", err)
	}
	if !slices.Contains(summary.Unsupported, "tls-wire-posture") {
		t.Fatalf("expected tls-wire-posture in summary.Unsupported on scanner without tls.wire_probe, got %+v", summary)
	}
	if len(records) != 0 {
		t.Fatalf("fail-closed run emitted %d findings, want 0: %+v", len(records), records)
	}
	if dialCount.Load() != 0 {
		t.Fatalf("fail-closed run dialed target %d times, want 0", dialCount.Load())
	}
	for _, failure := range summary.Failures {
		if !strings.Contains(failure, `capability "tls.wire_probe" denied`) {
			t.Fatalf("unexpected non-capability failure during fail-closed run: %s", failure)
		}
	}
}
