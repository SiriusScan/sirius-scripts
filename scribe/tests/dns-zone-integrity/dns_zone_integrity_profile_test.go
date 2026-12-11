package scan

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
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
	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsZoneTestTypeDNSKEY = dnsmessage.Type(48)
	dnsZoneTestTypeZONEMD = dnsmessage.Type(63)
	dnsZoneTestRCodeNotAuth = dnsmessage.RCode(9)
)

type dnsZoneFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *dnsZoneFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *dnsZoneFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func dnsZoneMustName(t *testing.T, name string) dnsmessage.Name {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatalf("dns name %q: %v", name, err)
	}
	return n
}

func dnsZoneMustPack(t *testing.T, msg dnsmessage.Message) []byte {
	t.Helper()
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack dns message: %v", err)
	}
	return wire
}

func dnsZoneStartTCPServer(t *testing.T, handler func(req dnsmessage.Message) [][]byte) (int, *atomic.Int32, func()) {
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
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				raw := make([]byte, n)
				if _, err := io.ReadFull(c, raw); err != nil {
					return
				}
				hits.Add(1)
				var req dnsmessage.Message
				_ = req.Unpack(raw)
				for _, wire := range handler(req) {
					frame := make([]byte, 2+len(wire))
					binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
					copy(frame[2:], wire)
					if _, err := c.Write(frame); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, &hits, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func dnsZoneStartUDPServer(t *testing.T, handler func(req dnsmessage.Message) []byte) (int, *atomic.Int32, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			var req dnsmessage.Message
			_ = req.Unpack(buf[:n])
			if reply := handler(req); len(reply) > 0 {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return port, &hits, func() {
		_ = pc.Close()
		wg.Wait()
	}
}

func dnsZoneSOAResource(t *testing.T, owner, ns, mbox string, serial, ttl uint32) dnsmessage.Resource {
	t.Helper()
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  dnsZoneMustName(t, owner),
			Type:  dnsmessage.TypeSOA,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		},
		Body: &dnsmessage.SOAResource{
			NS:      dnsZoneMustName(t, ns),
			MBox:    dnsZoneMustName(t, mbox),
			Serial:  serial,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			MinTTL:  300,
		},
	}
}

func dnsZoneWireName(fqdn string) []byte {
	lower := strings.ToLower(fqdn)
	if lower == "." {
		return []byte{0}
	}
	trimmed := strings.TrimSuffix(lower, ".")
	var out []byte
	for _, label := range strings.Split(trimmed, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func dnsZoneCanonicalRR(ownerFQDN string, rrType uint16, ttl uint32, rdata []byte) []byte {
	owner := dnsZoneWireName(ownerFQDN)
	out := make([]byte, 0, len(owner)+10+len(rdata))
	out = append(out, owner...)
	out = binary.BigEndian.AppendUint16(out, rrType)
	out = binary.BigEndian.AppendUint16(out, uint16(dnsmessage.ClassINET))
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	out = append(out, rdata...)
	return out
}

func dnsZoneSOARData(nsFQDN, mboxFQDN string, serial uint32) []byte {
	var rdata []byte
	rdata = append(rdata, dnsZoneWireName(nsFQDN)...)
	rdata = append(rdata, dnsZoneWireName(mboxFQDN)...)
	rdata = binary.BigEndian.AppendUint32(rdata, serial)
	rdata = binary.BigEndian.AppendUint32(rdata, 3600)
	rdata = binary.BigEndian.AppendUint32(rdata, 600)
	rdata = binary.BigEndian.AppendUint32(rdata, 86400)
	rdata = binary.BigEndian.AppendUint32(rdata, 300)
	return rdata
}

func dnsZoneZONEMDRData(serial uint32, scheme, hashAlg uint8, digest []byte) []byte {
	out := make([]byte, 6+len(digest))
	binary.BigEndian.PutUint32(out[0:4], serial)
	out[4] = scheme
	out[5] = hashAlg
	copy(out[6:], digest)
	return out
}

func dnsZoneDNSKEYRData(flags uint16, protocol, algorithm uint8, pubkey []byte) []byte {
	out := make([]byte, 4+len(pubkey))
	binary.BigEndian.PutUint16(out[0:2], flags)
	out[2] = protocol
	out[3] = algorithm
	copy(out[4:], pubkey)
	return out
}

func dnsZoneComputeDSIdentifier(t *testing.T, zone string, dnskeyRData []byte, digestType uint8) string {
	t.Helper()
	ownerWire := dnsZoneWireName(zone + ".")
	var ac uint32
	for i, b := range dnskeyRData {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += (ac >> 16) & 0xFFFF
	keyTag := uint16(ac & 0xFFFF)

	var h hash.Hash
	switch digestType {
	case 2:
		h = sha256.New()
	case 4:
		h = sha512.New384()
	default:
		t.Fatalf("unsupported digestType %d", digestType)
	}
	_, _ = h.Write(ownerWire)
	_, _ = h.Write(dnskeyRData)
	return fmt.Sprintf("%d-%d-%d-%s", keyTag, dnskeyRData[3], digestType, hex.EncodeToString(h.Sum(nil)))
}

func dnsZoneComputeTestZONEMDDigest(serial uint32) []byte {
	// Canonical RFC 4034 §6.1 order for:
	// 1. example.test. SOA (type 6)
	// 2. internal-secret-host.example.test. A (type 1)
	h := sha512.New384()
	soaRR := dnsZoneCanonicalRR("example.test.", uint16(dnsmessage.TypeSOA), 300,
		dnsZoneSOARData("ns1.example.test.", "hostmaster.example.test.", serial))
	aRR := dnsZoneCanonicalRR("internal-secret-host.example.test.", uint16(dnsmessage.TypeA), 60, []byte{192, 0, 2, 42})
	_, _ = h.Write(soaRR)
	_, _ = h.Write(aRR)
	return h.Sum(nil)
}

func dnsZoneAXFRCompleteHandler(t *testing.T, serial uint32, zonemdRData []byte, closingSerial uint32) func(dnsmessage.Message) [][]byte {
	t.Helper()
	return func(req dnsmessage.Message) [][]byte {
		openSOA := dnsZoneSOAResource(t, "example.test.", "ns1.example.test.", "hostmaster.example.test.", serial, 300)
		closeSOA := dnsZoneSOAResource(t, "example.test.", "ns1.example.test.", "hostmaster.example.test.", closingSerial, 300)
		answers := []dnsmessage.Resource{
			openSOA,
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsZoneMustName(t, "internal-secret-host.example.test."),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}},
			},
		}
		if zonemdRData != nil {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsZoneMustName(t, "example.test."),
					Type:  dnsZoneTestTypeZONEMD,
					Class: dnsmessage.ClassINET,
					TTL:   300,
				},
				Body: &dnsmessage.UnknownResource{Type: dnsZoneTestTypeZONEMD, Data: zonemdRData},
			})
		} else {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsZoneMustName(t, "secret-txt.example.test."),
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.TXTResource{TXT: []string{"secret-zone-record-value-do-not-leak"}},
			})
		}
		answers = append(answers, closeSOA)
		return [][]byte{dnsZoneMustPack(t, dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
			Questions: req.Questions,
			Answers:   answers,
		})}
	}
}

func TestDNSZoneIntegritySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DNS_ZONE_INTEGRITY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	kskRData := dnsZoneDNSKEYRData(257, 3, 13, []byte("ksk-public-key-material-0123456789abcdef"))
	zskRData := dnsZoneDNSKEYRData(256, 3, 13, []byte("zsk-public-key-material-fedcba9876543210"))
	revokedRData := dnsZoneDNSKEYRData(257|0x0080, 3, 13, []byte("revoked-ksk-key-material-1111222233334444"))

	dsKSKSHA256 := dnsZoneComputeDSIdentifier(t, "example.test", kskRData, 2)
	dsZSKSHA384 := dnsZoneComputeDSIdentifier(t, "example.test", zskRData, 4)
	dsRevokedSHA256 := dnsZoneComputeDSIdentifier(t, "example.test", revokedRData, 2)
	dsWrongSHA256 := dnsZoneComputeDSIdentifier(t, "example.test", dnsZoneDNSKEYRData(257, 3, 13, []byte("different-key-material-not-in-zone-0000")), 2)
	dsUnsupportedSHA1 := "12345-13-1-" + strings.Repeat("aa", 20)

	const serial uint32 = 2026121101
	validDigest := dnsZoneComputeTestZONEMDDigest(serial)
	badDigest := append([]byte(nil), validDigest...)
	badDigest[0] ^= 0xFF

	validZONEMD := dnsZoneZONEMDRData(serial, 1, 1, validDigest)
	badZONEMD := dnsZoneZONEMDRData(serial, 1, 1, badDigest)
	unsupportedZONEMD := dnsZoneZONEMDRData(serial, 2, 1, validDigest)

	dnskeyReplyHandler := func(rcode dnsmessage.RCode, truncated bool, keys [][]byte) func(dnsmessage.Message) []byte {
		return func(req dnsmessage.Message) []byte {
			answers := make([]dnsmessage.Resource, 0, len(keys))
			for _, k := range keys {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsZoneTestTypeDNSKEY,
						Class: dnsmessage.ClassINET,
						TTL:   300,
					},
					Body: &dnsmessage.UnknownResource{Type: dnsZoneTestTypeDNSKEY, Data: k},
				})
			}
			return dnsZoneMustPack(t, dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:            req.Header.ID,
					Response:      true,
					Authoritative: true,
					Truncated:     truncated,
					RCode:         rcode,
				},
				Questions: req.Questions,
				Answers:   answers,
			})
		}
	}

	axfrErrorHandler := func(rcode dnsmessage.RCode) func(dnsmessage.Message) [][]byte {
		return func(req dnsmessage.Message) [][]byte {
			return [][]byte{dnsZoneMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, RCode: rcode},
				Questions: req.Questions,
			})}
		}
	}

	axfrTruncatedHandler := func(req dnsmessage.Message) [][]byte {
		return [][]byte{dnsZoneMustPack(t, dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Truncated: true},
			Questions: req.Questions,
		})}
	}

	type testCase struct {
		name            string
		proto           string // "tcp" or "udp"
		useTLS          bool
		wrongPort       bool
		forged          bool
		policyArgs      map[string]any
		tcpHandler      func(dnsmessage.Message) [][]byte
		udpHandler      func(dnsmessage.Message) []byte
		wantVID         string
		wantSeverity    string
		wantConditionID string
		wantMinDials    int32
		wantMaxDials    int32
	}

	cases := []testCase{
		// --- Rank 44: AXFR ---
		{
			name:  "positive AXFR permitted against policy",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
			tcpHandler:      dnsZoneAXFRCompleteHandler(t, serial, nil, serial),
			wantVID:         "SCRIBE-DNS-ZONE-INTEGRITY-TRANSFER",
			wantSeverity:    "medium",
			wantConditionID: "SCRIBE-DNS-POLICY-TRANSFER",
			wantMinDials:    1,
			wantMaxDials:    1,
		},
		{
			name:  "negative AXFR REFUSED is not_vulnerable",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
			tcpHandler:   axfrErrorHandler(dnsmessage.RCodeRefused),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "negative AXFR NOTAUTH is not_vulnerable",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "internal",
				"disallow_axfr": true,
			},
			tcpHandler:   axfrErrorHandler(dnsZoneTestRCodeNotAuth),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown AXFR SERVFAIL fails closed",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
			tcpHandler:   axfrErrorHandler(dnsmessage.RCodeServerFailure),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown AXFR truncated fails closed",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
			tcpHandler:   axfrTruncatedHandler,
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "pre-dial AXFR disallow_axfr=false makes zero dials",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": false,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, nil, serial),
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:  "pre-dial AXFR IP literal zone makes zero dials",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":          "127.0.0.1",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, nil, serial),
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:  "protocol enforcement AXFR skipped on UDP with zero dials",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
			udpHandler:   dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{kskRData}),
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:   "TLS enforcement AXFR skipped on TLS with zero dials",
			proto:  "tcp",
			useTLS: true,
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, nil, serial),
			wantMinDials: 0,
			wantMaxDials: 0,
		},

		// --- Rank 84: DS Mismatch ---
		{
			name:  "positive UDP DS mismatch (revoked key excluded)",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "ds_mismatch",
				"vantage_class": "external",
				"parent_ds":     dsRevokedSHA256,
				"ds_validated":  true,
			},
			udpHandler:      dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{revokedRData, kskRData}),
			wantVID:         "SCRIBE-DNS-ZONE-INTEGRITY-DNSSEC-DS-MISMATCH",
			wantSeverity:    "high",
			wantConditionID: "SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH",
			wantMinDials:    1,
			wantMaxDials:    1,
		},
		{
			name:  "positive TCP DS mismatch (3-label zone)",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":          "sub.example.test",
				"check":         "ds_mismatch",
				"vantage_class": "internal",
				"parent_ds":     dsWrongSHA256,
				"ds_validated":  true,
			},
			tcpHandler: func(req dnsmessage.Message) [][]byte {
				return [][]byte{dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{kskRData})(req)}
			},
			wantVID:         "SCRIBE-DNS-ZONE-INTEGRITY-DNSSEC-DS-MISMATCH",
			wantSeverity:    "high",
			wantConditionID: "SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH",
			wantMinDials:    1,
			wantMaxDials:    1,
		},
		{
			name:  "negative DS matched SHA-256 is not_vulnerable",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "ds_mismatch",
				"vantage_class": "external",
				"parent_ds":     dsKSKSHA256,
				"ds_validated":  true,
			},
			udpHandler:   dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{kskRData, zskRData}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "negative DS rollover matched SHA-384 is not_vulnerable",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":               "example.test",
				"check":              "ds_mismatch",
				"vantage_class":      "external",
				"parent_ds":          dsWrongSHA256,
				"parent_ds_rollover": dsZSKSHA384,
				"ds_validated":       true,
			},
			udpHandler:   dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{kskRData, zskRData}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown DS unsupported digest type (SHA-1)",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "ds_mismatch",
				"vantage_class": "external",
				"parent_ds":     dsUnsupportedSHA1,
				"ds_validated":  true,
			},
			udpHandler:   dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{kskRData}),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown DS truncated DNSKEY reply",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "ds_mismatch",
				"vantage_class": "external",
				"parent_ds":     dsWrongSHA256,
				"ds_validated":  true,
			},
			udpHandler:   dnskeyReplyHandler(dnsmessage.RCodeSuccess, true, nil),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown DS SERVFAIL DNSKEY reply",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "ds_mismatch",
				"vantage_class": "external",
				"parent_ds":     dsWrongSHA256,
				"ds_validated":  true,
			},
			udpHandler:   dnskeyReplyHandler(dnsmessage.RCodeServerFailure, false, nil),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "pre-dial DS ds_validated=false makes zero dials",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "ds_mismatch",
				"vantage_class": "external",
				"parent_ds":     dsWrongSHA256,
				"ds_validated":  false,
			},
			udpHandler:   dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{kskRData}),
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:  "pre-dial DS malformed parent_ds makes zero dials",
			proto: "udp",
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "ds_mismatch",
				"vantage_class": "external",
				"parent_ds":     "12345-13-2-deadbeef",
				"ds_validated":  true,
			},
			udpHandler:   dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{kskRData}),
			wantMinDials: 0,
			wantMaxDials: 0,
		},

		// --- Rank 136: ZONEMD ---
		{
			name:  "positive ZONEMD digest mismatch",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":                 "example.test",
				"check":                "zonemd",
				"vantage_class":        "internal",
				"zonemd_authenticated": true,
			},
			tcpHandler:      dnsZoneAXFRCompleteHandler(t, serial, badZONEMD, serial),
			wantVID:         "SCRIBE-DNS-ZONE-INTEGRITY-ZONEMD-FAILURE",
			wantSeverity:    "high",
			wantConditionID: "SCRIBE-DNS-POLICY-ZONEMD-FAILURE",
			wantMinDials:    1,
			wantMaxDials:    1,
		},
		{
			name:  "negative ZONEMD valid digest is not_vulnerable",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":                 "example.test",
				"check":                "zonemd",
				"vantage_class":        "internal",
				"zonemd_authenticated": true,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, validZONEMD, serial),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown ZONEMD absent fails closed",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":                 "example.test",
				"check":                "zonemd",
				"vantage_class":        "internal",
				"zonemd_authenticated": true,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, nil, serial),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown ZONEMD unsupported scheme fails closed",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":                 "example.test",
				"check":                "zonemd",
				"vantage_class":        "internal",
				"zonemd_authenticated": true,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, unsupportedZONEMD, serial),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown ZONEMD closing SOA serial mismatch fails closed",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":                 "example.test",
				"check":                "zonemd",
				"vantage_class":        "internal",
				"zonemd_authenticated": true,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, badZONEMD, serial+1),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "unknown ZONEMD refused AXFR fails closed",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":                 "example.test",
				"check":                "zonemd",
				"vantage_class":        "internal",
				"zonemd_authenticated": true,
			},
			tcpHandler:   axfrErrorHandler(dnsmessage.RCodeRefused),
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:  "pre-dial ZONEMD zonemd_authenticated=false makes zero dials",
			proto: "tcp",
			policyArgs: map[string]any{
				"zone":                 "example.test",
				"check":                "zonemd",
				"vantage_class":        "internal",
				"zonemd_authenticated": false,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, badZONEMD, serial),
			wantMinDials: 0,
			wantMaxDials: 0,
		},

		// --- General endpoint & admission guards ---
		{
			name:      "wrong endpoint port skipped with zero dials",
			proto:     "tcp",
			wrongPort: true,
			policyArgs: map[string]any{
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
			tcpHandler:   dnsZoneAXFRCompleteHandler(t, serial, nil, serial),
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:   "forged undeclared policy arg rejected at admission",
			proto:  "tcp",
			forged: true,
			policyArgs: map[string]any{
				"zone":               "example.test",
				"check":              "axfr",
				"vantage_class":      "external",
				"disallow_axfr":      true,
				"transfer_completed": true,
			},
			tcpHandler: dnsZoneAXFRCompleteHandler(t, serial, nil, serial),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var port int
			var dialCount *atomic.Int32
			var closeServer func()
			if tc.proto == "udp" {
				port, dialCount, closeServer = dnsZoneStartUDPServer(t, tc.udpHandler)
			} else {
				port, dialCount, closeServer = dnsZoneStartTCPServer(t, tc.tcpHandler)
			}
			defer closeServer()

			decoyTCPPort, decoyTCPHits, closeDecoyTCP := dnsZoneStartTCPServer(t, dnsZoneAXFRCompleteHandler(t, serial, nil, serial))
			defer closeDecoyTCP()
			decoyUDPPort, decoyUDPHits, closeDecoyUDP := dnsZoneStartUDPServer(t, dnskeyReplyHandler(dnsmessage.RCodeSuccess, false, [][]byte{kskRData}))
			defer closeDecoyUDP()

			kv := &fakeKVStore{data: map[string]string{"scan:dns-zone": encodeTestScan(t, activeTestScan("dns-zone", 1))}}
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

			logger := &dnsZoneFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "dns-zone", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
				"id":              "dns-zone",
				"name":            "DNS zone integrity",
				"type":            "custom",
				"enabled_scripts": []string{"scribe:dns-zone-integrity"},
				"scan_options":    map[string]any{"scan_types": []string{"vulnerability"}},
				"scribe_policy_args": map[string]any{
					"dns-zone-integrity": argsMap,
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

			serviceName := "domain"
			if tc.useTLS {
				serviceName = "ssl/domain"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: tc.proto, State: "open", ServiceName: serviceName},
				{Number: decoyTCPPort, Protocol: "tcp", State: "open", ServiceName: "domain"},
				{Number: decoyUDPPort, Protocol: "udp", State: "open", ServiceName: "domain"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if summary := logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
			}
			if decoyTCPHits.Load() != 0 || decoyUDPHits.Load() != 0 {
				t.Fatalf("decoy server received unexpected hits (tcp=%d, udp=%d)", decoyTCPHits.Load(), decoyUDPHits.Load())
			}
			if got := dialCount.Load(); got < tc.wantMinDials || got > tc.wantMaxDials {
				t.Fatalf("dial count = %d, want [%d..%d]", got, tc.wantMinDials, tc.wantMaxDials)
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
				"secret-zone-record-value-do-not-leak",
				"internal-secret-host",
				"secret-txt",
				"example.test",
				"ksk-public-key-material",
			} {
				if strings.Contains(serialized, forbidden) {
					t.Fatalf("submission leaked sensitive zone/record content %q: %s", forbidden, serialized)
				}
			}
			if len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("got %d vulnerabilities, want 1: %+v", len(req.Host.Vulnerabilities), req.Host.Vulnerabilities)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != tc.wantVID {
				t.Errorf("VID = %q, want %q", v.VID, tc.wantVID)
			}
			if v.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, want %q", v.Severity, tc.wantSeverity)
			}
			if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != tc.proto || v.Metadata["verdict"] != "vulnerable" {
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
			if fm["condition_id"] != tc.wantConditionID {
				t.Errorf("condition_id = %#v, want %q", fm["condition_id"], tc.wantConditionID)
			}
			if fm["observation_complete"] != true {
				t.Errorf("observation_complete = %#v, want true", fm["observation_complete"])
			}
		})
	}
}

func TestDNSZoneIntegrityFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DNS_ZONE_INTEGRITY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const serial uint32 = 2026121101
	kskRData := dnsZoneDNSKEYRData(257, 3, 13, []byte("ksk-public-key-material-0123456789abcdef"))
	dsWrongSHA256 := dnsZoneComputeDSIdentifier(t, "example.test", dnsZoneDNSKEYRData(257, 3, 13, []byte("different-key-material-not-in-zone-0000")), 2)
	badDigest := dnsZoneComputeTestZONEMDDigest(serial)
	badDigest[0] ^= 0xFF
	badZONEMD := dnsZoneZONEMDRData(serial, 1, 1, badDigest)

	tcpPort, tcpHits, closeTCP := dnsZoneStartTCPServer(t, dnsZoneAXFRCompleteHandler(t, serial, badZONEMD, serial))
	defer closeTCP()
	udpPort, udpHits, closeUDP := dnsZoneStartUDPServer(t, func(req dnsmessage.Message) []byte {
		return dnsZoneMustPack(t, dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
			Questions: req.Questions,
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsZoneTestTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.UnknownResource{Type: dnsZoneTestTypeDNSKEY, Data: kskRData},
			}},
		})
	})
	defer closeUDP()

	checks := []struct {
		name    string
		proto   string
		port    int
		wantCap string
		args    map[string]any
	}{
		{
			name:    "axfr fails closed when capability missing",
			proto:   "tcp",
			port:    tcpPort,
			wantCap: "dns.axfr_summary",
			args: map[string]any{
				"endpoint_ip":   "127.0.0.1",
				"endpoint_port": tcpPort,
				"zone":          "example.test",
				"check":         "axfr",
				"vantage_class": "external",
				"disallow_axfr": true,
			},
		},
		{
			name:    "ds_mismatch fails closed when capability missing",
			proto:   "udp",
			port:    udpPort,
			wantCap: "dns.ds_check",
			args: map[string]any{
				"endpoint_ip":   "127.0.0.1",
				"endpoint_port": udpPort,
				"zone":          "example.test",
				"check":         "ds_mismatch",
				"vantage_class": "external",
				"parent_ds":     dsWrongSHA256,
				"ds_validated":  true,
			},
		},
		{
			name:    "zonemd fails closed when capability missing",
			proto:   "tcp",
			port:    tcpPort,
			wantCap: "dns.zonemd_verify",
			args: map[string]any{
				"endpoint_ip":          "127.0.0.1",
				"endpoint_port":        tcpPort,
				"zone":                 "example.test",
				"check":                "zonemd",
				"vantage_class":        "internal",
				"zonemd_authenticated": true,
			},
		},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			rawArgs := make(map[string]json.RawMessage, len(tc.args))
			for k, v := range tc.args {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				rawArgs[k] = b
			}
			records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{
					{Port: tc.port, Protocol: tc.proto, State: "open", Service: "domain"},
				},
			}, scribe.Selection{
				IDs:        []string{"dns-zone-integrity"},
				PolicyArgs: scribe.ProfilePolicyArgs{"dns-zone-integrity": rawArgs},
			})
			if err != nil {
				t.Fatalf("RunForHost error: %v", err)
			}
			if !slices.Contains(summary.Unsupported, "dns-zone-integrity") {
				t.Fatalf("expected dns-zone-integrity in Unsupported, got %v", summary.Unsupported)
			}
			if len(records) != 0 {
				t.Fatalf("fail-closed run emitted unexpected records: %+v", records)
			}
			if summary.Failed != 1 || len(summary.Failures) != 1 || !strings.Contains(summary.Failures[0], fmt.Sprintf(`capability %q denied`, tc.wantCap)) {
				t.Fatalf("expected clean capability denial for %q, got summary=%+v", tc.wantCap, summary)
			}
		})
	}

	if tcpHits.Load() != 0 || udpHits.Load() != 0 {
		t.Fatalf("fail-closed scanner dialed loopback servers (tcp=%d, udp=%d)", tcpHits.Load(), udpHits.Load())
	}
}
