package scribe_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	"golang.org/x/crypto/ssh"
)

const (
	wireMsgIgnore   = 2
	wireMsgKexInit  = 20
	wireKexStrictS  = "kex-strict-s-v00@openssh.com"
	wireMaxPacket   = 35000
)

func startLoopbackSSH(t *testing.T, cfg *ssh.ServerConfig) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				sc, _, _, err := ssh.NewServerConn(conn, cfg)
				if err == nil && sc != nil {
					_ = sc.Close()
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return ln.Addr().(*net.TCPAddr).Port, &conns
}

func startLoopbackRaw(t *testing.T, handler func(net.Conn)) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return ln.Addr().(*net.TCPAddr).Port, &conns
}

func wirePacket(payload []byte) []byte {
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	buf := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(buf[0:4], pktLen)
	buf[4] = byte(padLen)
	copy(buf[5:], payload)
	return buf
}

func wireReadPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[0:4])
	padLen := int(hdr[4])
	if pktLen < 2 || pktLen > wireMaxPacket {
		return nil, errors.New("invalid packet length")
	}
	rest := make([]byte, int(pktLen)-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	payloadLen := int(pktLen) - 1 - padLen
	if payloadLen <= 0 {
		return nil, errors.New("invalid payload length")
	}
	return rest[:payloadLen], nil
}

func wireReadLine(r io.Reader) ([]byte, error) {
	var out []byte
	var b [1]byte
	for len(out) < 512 {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		if b[0] == '\n' {
			return bytes.TrimSuffix(out, []byte{'\r'}), nil
		}
		out = append(out, b[0])
	}
	return nil, errors.New("line too long")
}

func wireKexInit(kex, hostKey, c2sCipher, s2cCipher, c2sMAC, s2cMAC []string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(wireMsgKexInit)
	buf.Write(make([]byte, 16))
	writeList := func(items []string) {
		joined := strings.Join(items, ",")
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(joined)))
		buf.Write(l[:])
		buf.WriteString(joined)
	}
	writeList(kex)
	writeList(hostKey)
	writeList(c2sCipher)
	writeList(s2cCipher)
	writeList(c2sMAC)
	writeList(s2cMAC)
	writeList([]string{"none"})
	writeList([]string{"none"})
	writeList(nil)
	writeList(nil)
	buf.WriteByte(0)
	buf.Write([]byte{0, 0, 0, 0})
	return buf.Bytes()
}

func wireAppendString(b, s []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	b = append(b, l[:]...)
	return append(b, s...)
}

func wireAppendMPInt(b, v []byte) []byte {
	raw := new(big.Int).SetBytes(v).Bytes()
	if len(raw) > 0 && raw[0]&0x80 != 0 {
		raw = append([]byte{0}, raw...)
	}
	return wireAppendString(b, raw)
}

func serveCustomCurve25519(conn net.Conn, banner string, kexPayload []byte, signer ssh.AlgorithmSigner, sigAlgo string, preKexIgnore bool) {
	_, _ = conn.Write([]byte(banner + "\r\n"))
	clientBanner, err := wireReadLine(conn)
	if err != nil {
		return
	}
	if preKexIgnore {
		_, _ = conn.Write(wirePacket([]byte{wireMsgIgnore, 0, 0, 0, 0}))
	}
	_, _ = conn.Write(wirePacket(kexPayload))

	clientKexInit, err := wireReadPacket(conn)
	if err != nil || len(clientKexInit) == 0 || clientKexInit[0] != wireMsgKexInit {
		return
	}
	ecdhInit, err := wireReadPacket(conn)
	if err != nil || len(ecdhInit) < 5 || ecdhInit[0] != 30 {
		return
	}
	qLen := int(binary.BigEndian.Uint32(ecdhInit[1:5]))
	if 5+qLen > len(ecdhInit) {
		return
	}
	clientPubBytes := ecdhInit[5 : 5+qLen]
	clientPub, err := ecdh.X25519().NewPublicKey(clientPubBytes)
	if err != nil {
		return
	}
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	shared, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return
	}
	serverPubBytes := serverPriv.PublicKey().Bytes()
	hostKeyBlob := signer.PublicKey().Marshal()

	var hIn []byte
	hIn = wireAppendString(hIn, clientBanner)
	hIn = wireAppendString(hIn, []byte(banner))
	hIn = wireAppendString(hIn, clientKexInit)
	hIn = wireAppendString(hIn, kexPayload)
	hIn = wireAppendString(hIn, hostKeyBlob)
	hIn = wireAppendString(hIn, clientPubBytes)
	hIn = wireAppendString(hIn, serverPubBytes)
	hIn = wireAppendMPInt(hIn, shared)
	digest := sha256.Sum256(hIn)

	sig, err := signer.SignWithAlgorithm(rand.Reader, digest[:], sigAlgo)
	if err != nil {
		return
	}
	reply := []byte{31}
	reply = wireAppendString(reply, hostKeyBlob)
	reply = wireAppendString(reply, serverPubBytes)
	reply = wireAppendString(reply, ssh.Marshal(sig))
	_, _ = conn.Write(wirePacket(reply))
	_, _ = conn.Write(wirePacket([]byte{21}))
}

func indexByVID(records []sirius.Vulnerability) map[string]sirius.Vulnerability {
	out := make(map[string]sirius.Vulnerability, len(records))
	for _, r := range records {
		out[r.VID] = r
	}
	return out
}

func findingMeta(t *testing.T, v sirius.Vulnerability) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s: %v", v.VID, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded map[string]any
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("decode %s: %v", v.VID, err)
	}
	meta, ok := decoded["metadata"].(map[string]any)
	if !ok {
		t.Fatalf("%s missing metadata", v.VID)
	}
	fmeta, ok := meta["finding_metadata"].(map[string]any)
	if !ok {
		t.Fatalf("%s missing finding_metadata: %#v", v.VID, meta)
	}
	if omitted, _ := fmeta["omitted"].(bool); omitted {
		t.Fatalf("%s finding_metadata omitted due to size limit: %#v", v.VID, fmeta)
	}
	return fmeta
}

func TestSSHAlgorithmsProductionModuleLoopback(t *testing.T) {
	repo := os.Getenv("SSH_ALGORITHMS_CATALOG_REPO")
	if repo == "" {
		t.Fatal("SSH_ALGORITHMS_CATALOG_REPO is required")
	}

	catalog := scribe.NewCatalog(repo, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	mod, ok := catalog.Lookup("ssh-algorithms")
	if !ok {
		t.Fatal("ssh-algorithms not registered in catalog manifest")
	}
	if !slices.Contains(mod.Capabilities, scribe.CapSSHHandshake) {
		t.Fatalf("manifest capabilities = %v, want %q", mod.Capabilities, scribe.CapSSHHandshake)
	}

	runner, err := scribe.NewRunner(catalog, scribe.Options{ScriptTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	runPort := func(port int, svc, prod, ver string) ([]sirius.Vulnerability, scribe.Summary) {
		t.Helper()
		records, summary, runErr := runner.RunForHost(context.Background(), scribe.HostFacts{
			IP: "127.0.0.1",
			Ports: []scribe.PortFact{{
				Port:     port,
				Protocol: "tcp",
				State:    "open",
				Service:  svc,
				Product:  prod,
				Version:  ver,
			}},
		}, scribe.Selection{IDs: []string{"ssh-algorithms"}})
		if runErr != nil {
			t.Fatal(runErr)
		}
		if summary.Completed != 1 || summary.Failed != 0 || len(summary.Unsupported) != 0 {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		return records, summary
	}

	// Pre-generate keys once for fast deterministic execution.
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsa1024Signer, err := ssh.NewSignerFromKey(rsa1024)
	if err != nil {
		t.Fatal(err)
	}
	rsa1024SHA2Only, err := ssh.NewSignerWithAlgorithms(rsa1024Signer.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512})
	if err != nil {
		t.Fatal(err)
	}

	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048Signer, err := ssh.NewSignerFromKey(rsa2048)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048SHA2Only, err := ssh.NewSignerWithAlgorithms(rsa2048Signer.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512})
	if err != nil {
		t.Fatal(err)
	}

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	edAlgSigner := edSigner.(ssh.AlgorithmSigner)

	t.Run("hardened-rsa2048-sha2-only-with-forged-vulnerable-hints", func(t *testing.T) {
		var authCalls atomic.Int32
		cfg := &ssh.ServerConfig{
			Config: ssh.Config{
				KeyExchanges: []string{"curve25519-sha256"},
				Ciphers:      []string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
				MACs:         []string{"hmac-sha2-256-etm@openssh.com"},
			},
			PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
				authCalls.Add(1)
				return nil, errors.New("forbidden")
			},
		}
		cfg.AddHostKey(rsa2048SHA2Only)
		port, conns := startLoopbackSSH(t, cfg)

		// Forged vulnerable product/version hints must NEVER manufacture findings.
		records, _ := runPort(port, "ssh", "OpenSSH", "1.2.3-ancient")
		if len(records) != 0 {
			t.Fatalf("expected 0 records for hardened server, got %d: %#v", len(records), records)
		}
		if authCalls.Load() != 0 || conns.Load() != 1 {
			t.Fatalf("authCalls=%d conns=%d", authCalls.Load(), conns.Load())
		}
	})

	t.Run("weak-all-in-one-with-rsa1024-and-strict-kex", func(t *testing.T) {
		var authCalls atomic.Int32
		cfg := &ssh.ServerConfig{
			Config: ssh.Config{
				KeyExchanges: []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "curve25519-sha256"},
				Ciphers:      []string{"aes128-cbc", "aes128-ctr"},
				MACs:         []string{"hmac-sha1-96", "hmac-sha2-256"},
			},
			PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
				authCalls.Add(1)
				return nil, errors.New("forbidden")
			},
		}
		cfg.AddHostKey(rsa1024Signer)
		port, conns := startLoopbackSSH(t, cfg)

		// Contradictory HTTP service hint must NOT prevent live SSH evaluation.
		records, _ := runPort(port, "http", "nginx", "1.25.0")
		if authCalls.Load() != 0 || conns.Load() != 1 {
			t.Fatalf("authCalls=%d conns=%d", authCalls.Load(), conns.Load())
		}
		byVID := indexByVID(records)
		wantVIDs := []string{
			"SCRIBE-SSH-ALGORITHMS-CBC",
			"SCRIBE-SSH-ALGORITHMS-WEAK-MAC",
			"SCRIBE-SSH-ALGORITHMS-WEAK-KEX",
			"SCRIBE-SSH-ALGORITHMS-SSH-RSA-SHA1",
			"SCRIBE-SSH-ALGORITHMS-SHORT-RSA",
		}
		if len(byVID) != len(wantVIDs) {
			t.Fatalf("got VIDs %v, want %v", byVID, wantVIDs)
		}
		for _, vid := range wantVIDs {
			rec, present := byVID[vid]
			if !present {
				t.Fatalf("missing expected VID %s", vid)
			}
			fmeta := findingMeta(t, rec)
			if fmeta["strict_kex"] != true {
				t.Fatalf("%s expected strict_kex=true, got %#v", vid, fmeta["strict_kex"])
			}
			if fmeta["host_key_bits"] != json.Number("1024") {
				t.Fatalf("%s expected host_key_bits=1024, got %#v (%T)", vid, fmeta["host_key_bits"], fmeta["host_key_bits"])
			}
		}
		shortRSA := findingMeta(t, byVID["SCRIBE-SSH-ALGORITHMS-SHORT-RSA"])
		if shortRSA["host_key_type"] != "ssh-rsa" || shortRSA["host_key_signature_algorithm"] != "rsa-sha2-256" || shortRSA["policy_match"] != true {
			t.Fatalf("short-rsa metadata = %#v", shortRSA)
		}
	})

	t.Run("rsa1024-sha2-only-distinguishes-key-size-from-signature-algo", func(t *testing.T) {
		cfg := &ssh.ServerConfig{
			Config: ssh.Config{
				KeyExchanges: []string{"curve25519-sha256"},
				Ciphers:      []string{"aes128-gcm@openssh.com"},
				MACs:         []string{"hmac-sha2-256"},
			},
			NoClientAuth: true,
		}
		cfg.AddHostKey(rsa1024SHA2Only)
		port, _ := startLoopbackSSH(t, cfg)

		records, _ := runPort(port, "", "", "")
		byVID := indexByVID(records)
		if len(byVID) != 1 || byVID["SCRIBE-SSH-ALGORITHMS-SHORT-RSA"].VID == "" {
			t.Fatalf("expected only SHORT-RSA (no SSH-RSA-SHA1), got %#v", byVID)
		}
		fmeta := findingMeta(t, byVID["SCRIBE-SSH-ALGORITHMS-SHORT-RSA"])
		if fmeta["host_key_type"] != "ssh-rsa" || fmeta["host_key_signature_algorithm"] != "rsa-sha2-256" || fmeta["host_key_bits"] != json.Number("1024") {
			t.Fatalf("metadata = %#v", fmeta)
		}
	})

	t.Run("legacy-unnegotiable-asymmetric-offer-and-dual-version-hint", func(t *testing.T) {
		kexPayload := wireKexInit(
			[]string{"diffie-hellman-group1-sha1"},
			[]string{"ssh-dss"},
			[]string{"arcfour", "none"},
			[]string{"aes128-cbc"},
			[]string{"hmac-md5"},
			[]string{"hmac-sha2-256"},
		)
		port, _ := startLoopbackRaw(t, func(c net.Conn) {
			_, _ = c.Write([]byte("SSH-1.99-Legacy_1.0\r\n"))
			_, _ = wireReadLine(c)
			_, _ = c.Write(wirePacket(kexPayload))
			_, _ = wireReadPacket(c)
		})

		records, _ := runPort(port, "", "", "")
		byVID := indexByVID(records)
		wantVIDs := []string{
			"SCRIBE-SSH-ALGORITHMS-ARCFOUR-NULL",
			"SCRIBE-SSH-ALGORITHMS-CBC",
			"SCRIBE-SSH-ALGORITHMS-WEAK-MAC",
			"SCRIBE-SSH-ALGORITHMS-WEAK-KEX",
			"SCRIBE-SSH-ALGORITHMS-SSH-DSS",
		}
		if len(byVID) != len(wantVIDs) {
			t.Fatalf("got %d VIDs (%v), want %v", len(byVID), byVID, wantVIDs)
		}
		if findingMeta(t, byVID["SCRIBE-SSH-ALGORITHMS-ARCFOUR-NULL"])["direction"] != "client_to_server" {
			t.Fatalf("expected c2s direction for arcfour-null")
		}
		if findingMeta(t, byVID["SCRIBE-SSH-ALGORITHMS-CBC"])["direction"] != "server_to_client" {
			t.Fatalf("expected s2c direction for cbc")
		}
		if findingMeta(t, byVID["SCRIBE-SSH-ALGORITHMS-WEAK-MAC"])["direction"] != "client_to_server" {
			t.Fatalf("expected c2s direction for weak-mac")
		}
		if _, hasSSH1 := byVID["SCRIBE-SSH-ALGORITHMS-SSH1"]; hasSSH1 {
			t.Fatal("dual-version 1.99 banner must NOT emit SCRIBE-SSH-ALGORITHMS-SSH1")
		}
	})

	t.Run("terrapin-prerequisite-only-chacha20-no-strict-kex", func(t *testing.T) {
		kexPayload := wireKexInit(
			[]string{"curve25519-sha256"},
			[]string{"ssh-ed25519"},
			[]string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
			[]string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
			[]string{"hmac-sha2-256"},
			[]string{"hmac-sha2-256"},
		)
		port, _ := startLoopbackRaw(t, func(c net.Conn) {
			serveCustomCurve25519(c, "SSH-2.0-OpenSSH_9.5", kexPayload, edAlgSigner, ssh.KeyAlgoED25519, false)
		})

		records, _ := runPort(port, "ssh", "", "")
		if len(records) != 1 {
			t.Fatalf("expected 1 prerequisite review record, got %d: %#v", len(records), records)
		}
		rec := records[0]
		if rec.VID != "SIRIUS-REVIEW-CVE-2023-48795" || rec.CVEID != "" {
			t.Fatalf("VID=%q CVEID=%q (must be SIRIUS-REVIEW-CVE-2023-48795 with empty CVEID)", rec.VID, rec.CVEID)
		}
		if rec.RiskScore != 0 || rec.CVSSScore != 0 || rec.Severity != "informational" || rec.Confidence != 0.3 {
			t.Fatalf("prerequisite must be zero-risk informational review confidence 0.3, got risk=%v cvss=%v sev=%q conf=%v",
				rec.RiskScore, rec.CVSSScore, rec.Severity, rec.Confidence)
		}
		if !slices.Equal(rec.Tags, []string{"scribe", "patch-review"}) {
			t.Fatalf("tags = %v, want [scribe patch-review]", rec.Tags)
		}
		if rec.Metadata["review"] != true || rec.Metadata["verdict"] != "unknown" || rec.Metadata["related_cve"] != "CVE-2023-48795" || rec.Metadata["evidence_class"] != "prerequisite" {
			t.Fatalf("metadata = %#v", rec.Metadata)
		}
		fmeta := findingMeta(t, rec)
		if fmeta["review"] != true || fmeta["related_cve"] != "CVE-2023-48795" || fmeta["catalog_condition_id"] != "CVE-2023-48795" ||
			fmeta["evidence_class"] != "prerequisite" || fmeta["prerequisite_met"] != true || fmeta["impact_demonstrated"] != false || fmeta["strict_kex"] != false {
			t.Fatalf("terrapin metadata = %#v", fmeta)
		}
	})

	t.Run("terrapin-cbc-etm-negotiated-vs-advertised-only", func(t *testing.T) {
		// Case A (mixed findings): CBC+EtM ONLY without strict KEX -> emits
		// confirmed observed SCRIBE-SSH-ALGORITHMS-CBC (verdict=vulnerable,
		// confidence=0.9) AND prerequisite-only SIRIUS-REVIEW-CVE-2023-48795
		// (empty CVEID, risk=0, confidence=0.3, review=true, verdict=unknown).
		kexCBCOnly := wireKexInit(
			[]string{"curve25519-sha256"},
			[]string{"ssh-ed25519"},
			[]string{"aes128-cbc"},
			[]string{"aes128-cbc"},
			[]string{"hmac-sha2-256-etm@openssh.com"},
			[]string{"hmac-sha2-256-etm@openssh.com"},
		)
		portA, _ := startLoopbackRaw(t, func(c net.Conn) {
			serveCustomCurve25519(c, "SSH-2.0-CBCOnly", kexCBCOnly, edAlgSigner, ssh.KeyAlgoED25519, false)
		})
		recordsA, _ := runPort(portA, "ssh", "", "")
		byVIDA := indexByVID(recordsA)
		if len(byVIDA) != 2 || byVIDA["SCRIBE-SSH-ALGORITHMS-CBC"].VID == "" || byVIDA["SIRIUS-REVIEW-CVE-2023-48795"].VID == "" {
			t.Fatalf("CBC+EtM negotiated expected SCRIBE-SSH-ALGORITHMS-CBC + SIRIUS-REVIEW-CVE-2023-48795, got %#v", byVIDA)
		}
		if _, canonical := byVIDA["CVE-2023-48795"]; canonical {
			t.Fatal("must never emit canonical confirmed CVE-2023-48795 for prerequisite-only Terrapin")
		}
		cbcRec := byVIDA["SCRIBE-SSH-ALGORITHMS-CBC"]
		if cbcRec.CVEID != "" || cbcRec.Confidence != 0.9 || cbcRec.RiskScore != 2.0 || cbcRec.Metadata["review"] != false || cbcRec.Metadata["related_cve"] != "" {
			t.Fatalf("sibling CBC record = %+v", cbcRec)
		}
		terrapinRec := byVIDA["SIRIUS-REVIEW-CVE-2023-48795"]
		if terrapinRec.CVEID != "" || terrapinRec.RiskScore != 0 || terrapinRec.CVSSScore != 0 || terrapinRec.Severity != "informational" || terrapinRec.Confidence != 0.3 {
			t.Fatalf("mixed Terrapin record inherited wrong risk/confidence: %+v", terrapinRec)
		}
		if !slices.Equal(terrapinRec.Tags, []string{"scribe", "patch-review"}) {
			t.Fatalf("mixed Terrapin tags = %v", terrapinRec.Tags)
		}
		if terrapinRec.Metadata["review"] != true || terrapinRec.Metadata["related_cve"] != "CVE-2023-48795" || terrapinRec.Metadata["evidence_class"] != "prerequisite" {
			t.Fatalf("mixed Terrapin metadata = %#v", terrapinRec.Metadata)
		}
		terrapinMeta := findingMeta(t, terrapinRec)
		if terrapinMeta["prerequisite_met"] != true || terrapinMeta["impact_demonstrated"] != false || terrapinMeta["strict_kex"] != false || terrapinMeta["catalog_condition_id"] != "CVE-2023-48795" {
			t.Fatalf("mixed Terrapin finding_metadata = %#v", terrapinMeta)
		}

		// Case B: CTR + CBC + EtM (no ChaCha20) -> client negotiates aes128-ctr -> emits CBC only, NOT SIRIUS-REVIEW-CVE-2023-48795!
		kexCTRAndCBC := wireKexInit(
			[]string{"curve25519-sha256"},
			[]string{"ssh-ed25519"},
			[]string{"aes128-ctr", "aes128-cbc"},
			[]string{"aes128-ctr", "aes128-cbc"},
			[]string{"hmac-sha2-256-etm@openssh.com"},
			[]string{"hmac-sha2-256-etm@openssh.com"},
		)
		portB, _ := startLoopbackRaw(t, func(c net.Conn) {
			serveCustomCurve25519(c, "SSH-2.0-CTRAndCBC", kexCTRAndCBC, edAlgSigner, ssh.KeyAlgoED25519, false)
		})
		recordsB, _ := runPort(portB, "ssh", "", "")
		byVIDB := indexByVID(recordsB)
		if len(byVIDB) != 1 || byVIDB["SCRIBE-SSH-ALGORITHMS-CBC"].VID == "" {
			t.Fatalf("CTR negotiated with CBC offered expected CBC only (not SIRIUS-REVIEW-CVE-2023-48795), got %#v", byVIDB)
		}
	})

	t.Run("pre-kex-ignore-aborts-strict-kex-handshake", func(t *testing.T) {
		kexPayload := wireKexInit(
			[]string{"curve25519-sha256", wireKexStrictS},
			[]string{"ssh-ed25519"},
			[]string{"chacha20-poly1305@openssh.com"},
			[]string{"chacha20-poly1305@openssh.com"},
			[]string{"hmac-sha2-256"},
			[]string{"hmac-sha2-256"},
		)
		port, _ := startLoopbackRaw(t, func(c net.Conn) {
			serveCustomCurve25519(c, "SSH-2.0-BadStrictKex", kexPayload, edAlgSigner, ssh.KeyAlgoED25519, true)
		})
		// Strict-KEX client aborts when an extraneous packet precedes KEXINIT,
		// so KEX does not complete and no Terrapin prerequisite is emitted.
		records, _ := runPort(port, "ssh", "", "")
		if len(records) != 0 {
			t.Fatalf("expected 0 records when strict-KEX client aborts on pre-KEX IGNORE, got %#v", records)
		}
		if cli := os.Getenv("SSH_ALGORITHMS_SCRIBE_CLI"); cli != "" {
			scriptPath := filepath.Join(repo, "scribe", "ssh-algorithms.lua")
			cmd := exec.Command(cli, "--dialect", "sirius", "--script", scriptPath,
				"--host", "127.0.0.1", "--port", strconv.Itoa(port), "--protocol", "tcp")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("CLI failed: %v\n%s", err, string(out))
			}
			var res map[string]any
			if err := json.Unmarshal(out, &res); err != nil {
				t.Fatalf("decode CLI JSON: %v", err)
			}
			obs := res["output"].(map[string]any)["data"].(map[string]any)["assessment"].(map[string]any)["observations"].(map[string]any)
			if obs["first_packet_kexinit"] != false || obs["server_strict_kex_offered"] != true || obs["strict_kex"] != false || obs["kex_completed"] != false {
				t.Fatalf("observations = %#v", obs)
			}
		}
	})

	t.Run("missing-malformed-non-ssh-and-ssh1-banner-yield-zero-records", func(t *testing.T) {
		payloads := map[string][]byte{
			"http":       []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
			"ssh1-only":  []byte("SSH-1.5-OpenSSH_1.2\r\n"),
			"truncated":  append([]byte("SSH-2.0-Trunc\r\n"), []byte{0, 0, 0, 96, 6, wireMsgKexInit, 1, 2}...),
			"empty-list": append([]byte("SSH-2.0-Empty\r\n"), wirePacket(wireKexInit([]string{"curve25519-sha256"}, []string{"ssh-ed25519"}, nil, nil, []string{"hmac-sha2-256"}, []string{"hmac-sha2-256"}))...),
			"eof":        nil,
		}
		for name, p := range payloads {
			t.Run(name, func(t *testing.T) {
				port, _ := startLoopbackRaw(t, func(c net.Conn) {
					if len(p) > 0 {
						_, _ = c.Write(p)
					}
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					_, _ = io.Copy(io.Discard, io.LimitReader(c, 4096))
				})
				records, _ := runPort(port, "ssh", "OpenSSH", "1.0")
				if len(records) != 0 {
					t.Fatalf("%s expected 0 records, got %#v", name, records)
				}
			})
		}
	})

	// Optional standalone scribe-cli verification for CLI args, caller-supplied
	// evidence rejection, dispatch modes, and custom policy thresholds.
	if cli := os.Getenv("SSH_ALGORITHMS_SCRIBE_CLI"); cli != "" {
		scriptPath := filepath.Join(repo, "scribe", "ssh-algorithms.lua")
		cfg := &ssh.ServerConfig{
			Config: ssh.Config{
				KeyExchanges: []string{"curve25519-sha256"},
				Ciphers:      []string{"aes128-gcm@openssh.com"},
				MACs:         []string{"hmac-sha2-256"},
			},
			NoClientAuth: true,
		}
		cfg.AddHostKey(rsa2048SHA2Only)
		port, conns := startLoopbackSSH(t, cfg)

		// 1. Forged caller-supplied evidence must fail validation with 0 connections.
		cmd := exec.Command(cli, "--dialect", "sirius", "--script", scriptPath,
			"--host", "127.0.0.1", "--port", strconv.Itoa(port), "--protocol", "tcp",
			"--args", `{"server_offer":["aes128-cbc"]}`)
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), "unsupported argument") || conns.Load() != 0 {
			t.Fatalf("expected caller evidence rejection with 0 conns, got conns=%d out=%s", conns.Load(), string(out))
		}

		// 2. Disabled dispatch mode must skip with 0 connections.
		cmd = exec.Command(cli, "--dialect", "sirius", "--script", scriptPath,
			"--host", "127.0.0.1", "--port", strconv.Itoa(port), "--protocol", "tcp",
			"--args", `{"dispatch_mode":"disabled"}`)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), `"status":"skipped"`) || conns.Load() != 0 {
			t.Fatalf("disabled mode failed: err=%v conns=%d out=%s", err, conns.Load(), string(out))
		}

		// 3. Custom min_rsa_bits=3072 flags the live 2048-bit RSA key with custom policy_id/vantage_class.
		cmd = exec.Command(cli, "--dialect", "sirius", "--script", scriptPath,
			"--host", "127.0.0.1", "--port", strconv.Itoa(port), "--protocol", "tcp",
			"--args", `{"min_rsa_bits":3072,"policy_id":"corp-rsa-3072","vantage_class":"internal"}`)
		out, err = cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("custom policy CLI run failed: %v\n%s", err, string(out))
		}
		var res map[string]any
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatalf("decode CLI JSON: %v\n%s", err, string(out))
		}
		if res["verdict"] != "vulnerable" || conns.Load() != 1 {
			t.Fatalf("expected vulnerable with 1 conn, got verdict=%v conns=%d", res["verdict"], conns.Load())
		}
		outputObj := res["output"].(map[string]any)
		findings := outputObj["findings"].([]any)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %#v", findings)
		}
		f := findings[0].(map[string]any)
		fm := f["metadata"].(map[string]any)
		if f["id"] != "short-rsa" || fm["policy_id"] != "corp-rsa-3072" || fm["vantage_class"] != "internal" || fm["host_key_bits"] != float64(2048) {
			t.Fatalf("custom policy finding = %#v", f)
		}
	}
}
