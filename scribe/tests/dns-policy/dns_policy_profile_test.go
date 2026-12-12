package scan

// Saved-profile verification for the opt-in dns-policy checks folded in from
// dns-policy-exposure and dns-zone-integrity. Every positive asserts the exact
// catalog VID produced by the app-scanner mapper (SCRIBE-DNS-POLICY-*), and the
// default (no check argument) path is proven to keep its DNSSEC-only exchange.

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
	"path/filepath"
	"reflect"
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
	dnsPolicyProfileModule      = "dns-policy"
	dnsPolicyProfileTypeDNSKEY  = dnsmessage.Type(48)
	dnsPolicyProfileTypeZONEMD  = dnsmessage.Type(63)
	dnsPolicyProfileRCodeNoAuth = dnsmessage.RCode(9)
	dnsPolicyProfileCanaryTXT   = "CANARY_INTERNAL_RECURSION_SECRET_9911"
	dnsPolicyProfileSerial      = uint32(2026121101)
)

var dnsPolicyProfileWantCapabilities = []string{
	"dns.dnssec_rrset",
	"dns.recursion_probe",
	"dns.chaos_txt",
	"dns.axfr_summary",
	"dns.ds_check",
	"dns.zonemd_verify",
}

type dnsPolicyProfileLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *dnsPolicyProfileLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *dnsPolicyProfileLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

// dnsPolicyProfileQuery records what reached a loopback server so tests can
// prove which DNS exchanges a check performed.
type dnsPolicyProfileQuery struct {
	qtype dnsmessage.Type
	class dnsmessage.Class
	rd    bool
}

type dnsPolicyProfileServer struct {
	port    int
	hits    *atomic.Int32
	mu      sync.Mutex
	queries []dnsPolicyProfileQuery
}

func (s *dnsPolicyProfileServer) record(req dnsmessage.Message) {
	if len(req.Questions) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, dnsPolicyProfileQuery{qtype: req.Questions[0].Type, class: req.Questions[0].Class, rd: req.Header.RecursionDesired})
}

func (s *dnsPolicyProfileServer) seen() []dnsPolicyProfileQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.queries)
}

func dnsPolicyProfileStartUDP(t *testing.T, handler func(req dnsmessage.Message) []byte) *dnsPolicyProfileServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dnsPolicyProfileServer{port: pc.LocalAddr().(*net.UDPAddr).Port, hits: &atomic.Int32{}}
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
			server.hits.Add(1)
			var req dnsmessage.Message
			if err := req.Unpack(append([]byte(nil), buf[:n]...)); err != nil {
				continue
			}
			server.record(req)
			if reply := handler(req); len(reply) > 0 {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		wg.Wait()
	})
	return server
}

func dnsPolicyProfileStartTCP(t *testing.T, handler func(req dnsmessage.Message) [][]byte) *dnsPolicyProfileServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dnsPolicyProfileServer{port: ln.Addr().(*net.TCPAddr).Port, hits: &atomic.Int32{}}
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
				raw := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
				if _, err := io.ReadFull(c, raw); err != nil {
					return
				}
				server.hits.Add(1)
				var req dnsmessage.Message
				if err := req.Unpack(raw); err != nil {
					return
				}
				server.record(req)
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
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return server
}

func dnsPolicyProfileMustName(t *testing.T, name string) dnsmessage.Name {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatalf("dns name %q: %v", name, err)
	}
	return n
}

func dnsPolicyProfileMustPack(t *testing.T, msg dnsmessage.Message) []byte {
	t.Helper()
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack dns message: %v", err)
	}
	return wire
}

func dnsPolicyProfileSOA(t *testing.T, serial uint32) dnsmessage.Resource {
	t.Helper()
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsPolicyProfileMustName(t, "example.test."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 300},
		Body: &dnsmessage.SOAResource{
			NS: dnsPolicyProfileMustName(t, "ns1.example.test."), MBox: dnsPolicyProfileMustName(t, "hostmaster.example.test."),
			Serial: serial, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 300,
		},
	}
}

func dnsPolicyProfileWireName(fqdn string) []byte {
	trimmed := strings.TrimSuffix(strings.ToLower(fqdn), ".")
	var out []byte
	for _, label := range strings.Split(trimmed, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func dnsPolicyProfileCanonicalRR(owner string, rrType uint16, ttl uint32, rdata []byte) []byte {
	out := dnsPolicyProfileWireName(owner)
	out = binary.BigEndian.AppendUint16(out, rrType)
	out = binary.BigEndian.AppendUint16(out, uint16(dnsmessage.ClassINET))
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

func dnsPolicyProfileSOARData(serial uint32) []byte {
	rdata := dnsPolicyProfileWireName("ns1.example.test.")
	rdata = append(rdata, dnsPolicyProfileWireName("hostmaster.example.test.")...)
	for _, v := range []uint32{serial, 3600, 600, 86400, 300} {
		rdata = binary.BigEndian.AppendUint32(rdata, v)
	}
	return rdata
}

func dnsPolicyProfileZONEMDRData(serial uint32, scheme, hashAlg uint8, digest []byte) []byte {
	out := make([]byte, 6+len(digest))
	binary.BigEndian.PutUint32(out[0:4], serial)
	out[4], out[5] = scheme, hashAlg
	copy(out[6:], digest)
	return out
}

// dnsPolicyProfileZONEMDDigest is the SHA-384 Simple ZONEMD digest over the
// canonical SOA and A records served by dnsPolicyProfileAXFR.
func dnsPolicyProfileZONEMDDigest(serial uint32) []byte {
	h := sha512.New384()
	_, _ = h.Write(dnsPolicyProfileCanonicalRR("example.test.", uint16(dnsmessage.TypeSOA), 300, dnsPolicyProfileSOARData(serial)))
	_, _ = h.Write(dnsPolicyProfileCanonicalRR("internal-secret-host.example.test.", uint16(dnsmessage.TypeA), 60, []byte{192, 0, 2, 42}))
	return h.Sum(nil)
}

func dnsPolicyProfileDNSKEYRData(flags uint16, protocol, algorithm uint8, pubkey []byte) []byte {
	out := make([]byte, 4+len(pubkey))
	binary.BigEndian.PutUint16(out[0:2], flags)
	out[2], out[3] = protocol, algorithm
	copy(out[4:], pubkey)
	return out
}

// dnsPolicyProfileDS formats a DS for zone/key in the canonical
// "<key_tag> <algorithm> <digest_type> <hex>" form admitted by dnssec-ds.
func dnsPolicyProfileDS(t *testing.T, zone string, dnskey []byte, digestType uint8) string {
	t.Helper()
	var ac uint32
	for i, b := range dnskey {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += (ac >> 16) & 0xFFFF
	var h hash.Hash
	switch digestType {
	case 2:
		h = sha256.New()
	case 4:
		h = sha512.New384()
	default:
		t.Fatalf("unsupported digest type %d", digestType)
	}
	_, _ = h.Write(dnsPolicyProfileWireName(zone + "."))
	_, _ = h.Write(dnskey)
	return fmt.Sprintf("%d %d %d %s", uint16(ac&0xFFFF), dnskey[3], digestType, hex.EncodeToString(h.Sum(nil)))
}

func dnsPolicyProfileAXFR(t *testing.T, serial uint32, zonemd []byte, closingSerial uint32) func(dnsmessage.Message) [][]byte {
	t.Helper()
	return func(req dnsmessage.Message) [][]byte {
		answers := []dnsmessage.Resource{
			dnsPolicyProfileSOA(t, serial),
			{
				Header: dnsmessage.ResourceHeader{Name: dnsPolicyProfileMustName(t, "internal-secret-host.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}},
			},
		}
		if zonemd != nil {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: dnsPolicyProfileMustName(t, "example.test."), Type: dnsPolicyProfileTypeZONEMD, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.UnknownResource{Type: dnsPolicyProfileTypeZONEMD, Data: zonemd},
			})
		} else {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: dnsPolicyProfileMustName(t, "secret-txt.example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.TXTResource{TXT: []string{"secret-zone-record-value-do-not-leak"}},
			})
		}
		answers = append(answers, dnsPolicyProfileSOA(t, closingSerial))
		return [][]byte{dnsPolicyProfileMustPack(t, dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true},
			Questions: req.Questions,
			Answers:   answers,
		})}
	}
}

func dnsPolicyProfileAXFRError(t *testing.T, rcode dnsmessage.RCode, truncated bool) func(dnsmessage.Message) [][]byte {
	return func(req dnsmessage.Message) [][]byte {
		return [][]byte{dnsPolicyProfileMustPack(t, dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, RCode: rcode, Truncated: truncated},
			Questions: req.Questions,
		})}
	}
}

func dnsPolicyProfileDNSKEYReply(t *testing.T, rcode dnsmessage.RCode, truncated bool, keys [][]byte) func(dnsmessage.Message) []byte {
	return func(req dnsmessage.Message) []byte {
		answers := make([]dnsmessage.Resource, 0, len(keys))
		for _, k := range keys {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsPolicyProfileTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.UnknownResource{Type: dnsPolicyProfileTypeDNSKEY, Data: k},
			})
		}
		return dnsPolicyProfileMustPack(t, dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true, Truncated: truncated, RCode: rcode},
			Questions: req.Questions,
			Answers:   answers,
		})
	}
}

// dnsPolicyProfileExposureReply answers CHAOS version.bind with verTXTs and
// IN-class recursion probes according to the recursion flags.
type dnsPolicyProfileExposureReply struct {
	recRCode     dnsmessage.RCode
	recRA        bool
	recAA        bool
	recTrunc     bool
	recAddAnswer bool
	verRCode     dnsmessage.RCode
	verAA        bool
	verTrunc     bool
	verTXTs      []string
}

func (r dnsPolicyProfileExposureReply) handler(t *testing.T) func(dnsmessage.Message) []byte {
	return func(req dnsmessage.Message) []byte {
		if len(req.Questions) != 1 {
			return nil
		}
		q := req.Questions[0]
		if q.Class == dnsmessage.ClassCHAOS {
			answers := make([]dnsmessage.Resource, 0, len(r.verTXTs))
			for _, txt := range r.verTXTs {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassCHAOS},
					Body:   &dnsmessage.TXTResource{TXT: []string{txt}},
				})
			}
			return dnsPolicyProfileMustPack(t, dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: r.verAA, Truncated: r.verTrunc, RCode: r.verRCode},
				Questions: req.Questions,
				Answers:   answers,
			})
		}
		var answers []dnsmessage.Resource
		if r.recAddAnswer {
			if q.Type == dnsmessage.TypeTXT {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.TXTResource{TXT: []string{dnsPolicyProfileCanaryTXT}},
				})
			} else {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 77}},
				})
			}
		}
		return dnsPolicyProfileMustPack(t, dnsmessage.Message{
			Header: dnsmessage.Header{
				ID: req.Header.ID, Response: true, Authoritative: r.recAA, RecursionAvailable: r.recRA,
				Truncated: r.recTrunc, RCode: r.recRCode,
			},
			Questions: req.Questions,
			Answers:   answers,
		})
	}
}

func dnsPolicyProfileRuntime(t *testing.T) (*scribe.Catalog, *scribe.Runner) {
	t.Helper()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	root := os.Getenv("DNS_POLICY_REPO")
	if root == "" {
		t.Fatal("set DNS_POLICY_REPO to the scripts checkout")
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := catalog.Lookup(dnsPolicyProfileModule); !ok {
		t.Fatalf("catalog does not admit %s", dnsPolicyProfileModule)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	return catalog, runner
}

type dnsPolicyProfileRun struct {
	admissionErr error
	submissions  []SourcedHostRequest
	summary      map[string]any
}

// dnsPolicyProfileRunSaved saves a profile, admits it through the real plan
// resolver and runs the Scribe phase against host ports.
func dnsPolicyProfileRunSaved(t *testing.T, catalog *scribe.Catalog, runner *scribe.Runner, args map[string]any, ports []sirius.Port) dnsPolicyProfileRun {
	t.Helper()
	ctx := context.Background()
	kv := &fakeKVStore{data: map[string]string{"scan:dns-policy": encodeTestScan(t, activeTestScan("dns-policy", 1))}}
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

	logger := &dnsPolicyProfileLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "dns-policy", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	raw, err := json.Marshal(map[string]any{
		"id": "dns-policy", "name": "DNS policy", "type": "custom",
		"enabled_scripts":    []string{"scribe:" + dnsPolicyProfileModule},
		"scan_options":       map[string]any{"scan_types": []string{"vulnerability"}},
		"scribe_policy_args": map[string]any{dnsPolicyProfileModule: args},
	})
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
	if err != nil {
		return dnsPolicyProfileRun{admissionErr: err}
	}
	manager.scribeSelection = plan.scribeSelection
	manager.scribePolicyArgs = plan.scribePolicyArgs
	host := sirius.Host{IP: "127.0.0.1", Ports: ports}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	close(submitted)
	run := dnsPolicyProfileRun{summary: logger.lastScribeResult()}
	for req := range submitted {
		run.submissions = append(run.submissions, req)
	}
	return run
}

func dnsPolicyProfileAssertAffirmative(t *testing.T, v sirius.Vulnerability, port int, proto string) {
	t.Helper()
	if strings.HasPrefix(v.VID, "SIRIUS-REVIEW-") {
		t.Fatalf("unexpected review VID %q for affirmative policy finding", v.VID)
	}
	if _, hasReview := v.Metadata["review"]; hasReview {
		t.Fatalf("unexpected retired review key for %s: %+v", v.VID, v)
	}
	if v.Metadata["verdict"] != "vulnerable" ||
		v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != proto ||
		v.Confidence != 0.9 || !slices.Equal(v.Tags, []string{"scribe"}) {
		t.Fatalf("unexpected affirmative record envelope for %s: %+v", v.VID, v)
	}
	dataBytes, err := json.Marshal(v.Metadata["data"])
	if err != nil {
		t.Fatal(err)
	}
	if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
		t.Fatalf("data size=%d validUTF8=%v (want < 4096 and valid UTF-8)", len(dataBytes), utf8.Valid(dataBytes))
	}
}

func TestDNSPolicySavedProfile(t *testing.T) {
	catalog, runner := dnsPolicyProfileRuntime(t)

	t.Run("manifest registers every dns-policy capability and check", func(t *testing.T) {
		module, _ := catalog.Lookup(dnsPolicyProfileModule)
		if !slices.Equal(module.Capabilities, dnsPolicyProfileWantCapabilities) {
			t.Fatalf("capabilities = %v, want %v", module.Capabilities, dnsPolicyProfileWantCapabilities)
		}
		check, ok := module.PolicyArgs["check"]
		wantChecks := []string{"dnssec_expired", "open_recursion", "dns_version", "open_recursion_and_dns_version", "transfer", "dnssec_ds_mismatch", "zonemd_failure"}
		if !ok || check.Type != "enum" || !slices.Equal(check.Values, wantChecks) {
			t.Fatalf("check policy arg = %+v", check)
		}
		if module.EnabledByDefault {
			t.Fatal("dns-policy must stay disabled by default")
		}
		manifest, err := os.ReadFile(filepath.Join(os.Getenv("DNS_POLICY_REPO"), "scribe", "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var entries struct {
			Modules map[string]struct {
				SHA256 string `json:"sha256"`
			} `json:"modules"`
		}
		if err := json.Unmarshal(manifest, &entries); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(module.Source)
		if entries.Modules[dnsPolicyProfileModule].SHA256 != hex.EncodeToString(digest[:]) {
			t.Fatal("manifest sha256 does not match scribe/dns-policy.lua")
		}
		for _, dissolved := range []string{"dns-policy-exposure", "dns-zone-integrity"} {
			if _, ok := entries.Modules[dissolved]; ok {
				t.Fatalf("dissolved module %s must not be registered in this catalog", dissolved)
			}
		}
	})

	t.Run("exposure", func(t *testing.T) { dnsPolicyProfileExposureCases(t, catalog, runner) })
	t.Run("zone integrity", func(t *testing.T) { dnsPolicyProfileZoneCases(t, catalog, runner) })
	t.Run("default and check selection", func(t *testing.T) { dnsPolicyProfileDefaultCases(t, catalog, runner) })
}

func dnsPolicyProfileExposureCases(t *testing.T, catalog *scribe.Catalog, runner *scribe.Runner) {
	for _, tc := range []struct {
		name        string
		proto       string
		check       string
		vantage     string
		probeDomain string
		probeQType  string
		reply       dnsPolicyProfileExposureReply
		wrongPort   bool
		wrongProto  bool
		forged      bool
		wantHits    int32
		wantVIDs    []string
		wantImpl    string
		wantRelease string
	}{
		{name: "open recursion external udp positive", proto: "udp", check: "open_recursion", vantage: "external", probeDomain: "probe.example.test", probeQType: "A",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recRA: true, recAddAnswer: true}, wantHits: 1,
			wantVIDs: []string{"SCRIBE-DNS-POLICY-OPEN-RECURSION"}},
		{name: "open recursion external tcp TXT positive without leaking answer payload", proto: "tcp", check: "open_recursion", vantage: "external", probeDomain: "probe.example.test", probeQType: "TXT",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recRA: true, recAddAnswer: true}, wantHits: 1,
			wantVIDs: []string{"SCRIBE-DNS-POLICY-OPEN-RECURSION"}},
		{name: "dns version external udp BIND distro banner positive", proto: "udp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"9.18.24-0ubuntu0.22.04.1-Ubuntu"}}, wantHits: 1,
			wantVIDs: []string{"SCRIBE-DNS-POLICY-DNS-VERSION"}, wantImpl: "bind", wantRelease: "9.18.24-0ubuntu0.22.04.1-Ubuntu"},
		{name: "dns version external tcp PowerDNS banner positive", proto: "tcp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"PowerDNS Authoritative Server 4.8.3"}}, wantHits: 1,
			wantVIDs: []string{"SCRIBE-DNS-POLICY-DNS-VERSION"}, wantImpl: "powerdns", wantRelease: "4.8.3"},
		{name: "dns version external udp Unbound banner positive", proto: "udp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"unbound 1.19.3"}}, wantHits: 1,
			wantVIDs: []string{"SCRIBE-DNS-POLICY-DNS-VERSION"}, wantImpl: "unbound", wantRelease: "1.19.3"},
		{name: "dns version dnsmasq two-part release positive", proto: "udp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"dnsmasq-2.89"}}, wantHits: 1,
			wantVIDs: []string{"SCRIBE-DNS-POLICY-DNS-VERSION"}, wantImpl: "dnsmasq", wantRelease: "2.89"},
		{name: "both exposure checks external udp emit both findings", proto: "udp", check: "open_recursion_and_dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recRA: true, recAddAnswer: true, verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"9.20.22"}}, wantHits: 2,
			wantVIDs: []string{"SCRIBE-DNS-POLICY-DNS-VERSION", "SCRIBE-DNS-POLICY-OPEN-RECURSION"}, wantImpl: "bind", wantRelease: "9.20.22"},
		{name: "open recursion internal vantage negative", proto: "udp", check: "open_recursion", vantage: "internal",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recRA: true, recAddAnswer: true}, wantHits: 1},
		{name: "dns version loopback vantage negative", proto: "udp", check: "dns_version", vantage: "loopback",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"9.18.24"}}, wantHits: 1},
		{name: "open recursion REFUSED negative", proto: "udp", check: "open_recursion", vantage: "external",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeRefused}, wantHits: 1},
		{name: "open recursion authoritative-only AA=1 negative", proto: "udp", check: "open_recursion", vantage: "external",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recRA: true, recAA: true, recAddAnswer: true}, wantHits: 1},
		{name: "open recursion RA=0 negative", proto: "udp", check: "open_recursion", vantage: "external",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recAddAnswer: true}, wantHits: 1},
		{name: "open recursion zero answers negative", proto: "udp", check: "open_recursion", vantage: "external",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recRA: true}, wantHits: 1},
		{name: "open recursion truncated inconclusive", proto: "udp", check: "open_recursion", vantage: "external",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recRA: true, recTrunc: true, recAddAnswer: true}, wantHits: 1},
		{name: "open recursion SERVFAIL inconclusive", proto: "udp", check: "open_recursion", vantage: "external",
			reply: dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeServerFailure, recRA: true}, wantHits: 1},
		{name: "dns version masked not disclosed negative", proto: "udp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"not disclosed"}}, wantHits: 1},
		{name: "dns version masked [SECURED] negative", proto: "udp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"[SECURED]"}}, wantHits: 1},
		{name: "dns version bare IPv4 and leading-zero releases negative", proto: "udp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"192.0.2.1", "9.18.024"}}, wantHits: 1},
		{name: "dns version REFUSED negative", proto: "udp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeRefused}, wantHits: 1},
		{name: "dns version truncated inconclusive", proto: "udp", check: "dns_version", vantage: "external",
			reply: dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTrunc: true, verTXTs: []string{"9.18.24"}}, wantHits: 1},
		{name: "wrong endpoint port skipped before dial", proto: "udp", check: "open_recursion_and_dns_version", vantage: "external", wrongPort: true},
		{name: "wrong protocol skipped before dial", proto: "udp", check: "open_recursion_and_dns_version", vantage: "external", wrongProto: true},
		{name: "forged policy args rejected at admission", proto: "udp", check: "open_recursion", vantage: "external", forged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var server *dnsPolicyProfileServer
			if tc.proto == "tcp" {
				h := tc.reply.handler(t)
				server = dnsPolicyProfileStartTCP(t, func(req dnsmessage.Message) [][]byte { return [][]byte{h(req)} })
			} else {
				server = dnsPolicyProfileStartUDP(t, tc.reply.handler(t))
			}
			decoy := dnsPolicyProfileStartUDP(t, tc.reply.handler(t))

			args := map[string]any{
				"check": tc.check, "endpoint_ip": "127.0.0.1", "endpoint_port": server.port, "endpoint_protocol": tc.proto,
				"policy_id": "dns-boundary-policy", "vantage_class": tc.vantage,
			}
			if tc.wrongPort {
				args["endpoint_port"] = 1
			}
			if tc.wrongProto {
				args["endpoint_protocol"] = "tcp"
			}
			if tc.probeDomain != "" {
				args["probe_domain"] = tc.probeDomain
			}
			if tc.probeQType != "" {
				args["probe_qtype"] = tc.probeQType
			}
			if tc.forged {
				args["recursion_available"] = true
				args["answer_count"] = 3
			}
			run := dnsPolicyProfileRunSaved(t, catalog, runner, args, []sirius.Port{
				{Number: server.port, Protocol: tc.proto, State: "open", ServiceName: "domain"},
				{Number: decoy.port, Protocol: "udp", State: "open", ServiceName: "domain"},
			})
			if tc.forged {
				if run.admissionErr == nil || !strings.Contains(run.admissionErr.Error(), "undeclared policy argument") {
					t.Fatalf("forged evidence escaped admission: %v", run.admissionErr)
				}
				if server.hits.Load() != 0 || decoy.hits.Load() != 0 {
					t.Fatal("unexpected dial on forged profile")
				}
				return
			}
			if run.admissionErr != nil {
				t.Fatal(run.admissionErr)
			}
			if decoy.hits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoy.hits.Load())
			}
			if got := server.hits.Load(); got != tc.wantHits {
				t.Fatalf("got %d DNS exchanges, want %d", got, tc.wantHits)
			}
			for _, q := range server.seen() {
				if q.class == dnsmessage.ClassCHAOS {
					if q.rd || q.qtype != dnsmessage.TypeTXT {
						t.Fatalf("unexpected CHAOS query %+v", q)
					}
				} else if !q.rd {
					t.Fatalf("recursion probe sent RD=0: %+v", q)
				}
			}
			if s := run.summary; s != nil && (s["failed"] != 0 || s["cancelled"] != 0) {
				t.Fatalf("unexpected scribe errors/cancellations: %+v", s)
			}
			if len(tc.wantVIDs) == 0 {
				if len(run.submissions) != 0 {
					t.Fatalf("unexpected submission: %+v", run.submissions[0])
				}
				return
			}
			if len(run.submissions) != 1 {
				t.Fatalf("got %d submissions, want 1", len(run.submissions))
			}
			req := run.submissions[0]
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, canary := range []string{dnsPolicyProfileCanaryTXT, "198.51.100.77"} {
				if strings.Contains(string(encoded), canary) {
					t.Fatalf("serialized submission leaked recursion answer canary %q: %s", canary, encoded)
				}
			}
			var gotVIDs []string
			for _, v := range req.Host.Vulnerabilities {
				dnsPolicyProfileAssertAffirmative(t, v, server.port, tc.proto)
				gotVIDs = append(gotVIDs, v.VID)
				switch v.VID {
				case "SCRIBE-DNS-POLICY-OPEN-RECURSION":
					wantDomain, wantQType := tc.probeDomain, tc.probeQType
					if wantDomain == "" {
						wantDomain = "example.com"
					}
					if wantQType == "" {
						wantQType = "A"
					}
					if v.Severity != "medium" || v.RiskScore != 5.0 {
						t.Fatalf("unexpected severity/risk for open-recursion: %q %v", v.Severity, v.RiskScore)
					}
					want := map[string]any{
						"condition_id": "SCRIBE-DNS-POLICY-OPEN-RECURSION", "evidence_class": "observed",
						"policy_id": "dns-boundary-policy", "vantage_class": "external", "policy_match": true,
						"probe_domain": wantDomain, "rrtype": wantQType, "rcode": "NOERROR", "authoritative": false,
						"recursion_available": true, "validation_state": "not_requested", "rrset_complete": true,
						"record_count": float64(1), "observation_complete": true, "transport": tc.proto,
					}
					if !reflect.DeepEqual(v.Metadata["finding_metadata"], want) {
						t.Errorf("open-recursion finding_metadata = %#v, want %#v", v.Metadata["finding_metadata"], want)
					}
				case "SCRIBE-DNS-POLICY-DNS-VERSION":
					if v.Severity != "low" || v.RiskScore != 2.0 {
						t.Fatalf("unexpected severity/risk for dns-version: %q %v", v.Severity, v.RiskScore)
					}
					want := map[string]any{
						"condition_id": "SCRIBE-DNS-POLICY-DNS-VERSION", "evidence_class": "policy",
						"policy_id": "dns-boundary-policy", "vantage_class": "external", "policy_match": true,
						"qname": "version.bind", "rrclass": "CH", "rrtype": "TXT", "rcode": "NOERROR", "authoritative": true,
						"validation_state": "not_applicable", "rrset_complete": true, "record_count": float64(1),
						"observation_complete": true, "detected_implementation": tc.wantImpl, "observed_release": tc.wantRelease,
						"self_reported": true, "transport": tc.proto,
					}
					if !reflect.DeepEqual(v.Metadata["finding_metadata"], want) {
						t.Errorf("dns-version finding_metadata = %#v, want %#v", v.Metadata["finding_metadata"], want)
					}
				default:
					t.Fatalf("unexpected VID %q", v.VID)
				}
			}
			slices.Sort(gotVIDs)
			wantSorted := slices.Clone(tc.wantVIDs)
			slices.Sort(wantSorted)
			if !slices.Equal(gotVIDs, wantSorted) {
				t.Fatalf("VIDs = %v, want %v", gotVIDs, wantSorted)
			}
		})
	}

	t.Run("forged target product and version facts cannot manufacture dns_version positive", func(t *testing.T) {
		server := dnsPolicyProfileStartUDP(t, dnsPolicyProfileExposureReply{verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"not disclosed"}}.handler(t))
		records, summary, err := runner.RunForHost(context.Background(), scribe.HostFacts{
			IP:    "127.0.0.1",
			Ports: []scribe.PortFact{{Port: server.port, Protocol: "udp", State: "open", Service: "domain", Product: "ISC BIND", Version: "9.18.24"}},
		}, scribe.Selection{
			IDs: []string{dnsPolicyProfileModule},
			PolicyArgs: scribe.ProfilePolicyArgs{dnsPolicyProfileModule: {
				"check":         json.RawMessage(`"dns_version"`),
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", server.port)),
				"policy_id":     json.RawMessage(`"dns-boundary-policy"`),
				"vantage_class": json.RawMessage(`"external"`),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		// A clean not_vulnerable verdict without a declared product match is
		// reported by the SDK as skipped/unknown (module header uses "match").
		if summary.Failed != 0 || summary.Completed+summary.Skipped != 1 || len(records) != 0 || server.hits.Load() != 1 {
			t.Fatalf("summary=%+v records=%+v hits=%d", summary, records, server.hits.Load())
		}
	})
}

func dnsPolicyProfileZoneCases(t *testing.T, catalog *scribe.Catalog, runner *scribe.Runner) {
	ksk := dnsPolicyProfileDNSKEYRData(257, 3, 13, []byte("ksk-public-key-material-0123456789abcdef"))
	zsk := dnsPolicyProfileDNSKEYRData(256, 3, 13, []byte("zsk-public-key-material-fedcba9876543210"))
	revoked := dnsPolicyProfileDNSKEYRData(257|0x0080, 3, 13, []byte("revoked-ksk-key-material-1111222233334444"))
	dsKSK := dnsPolicyProfileDS(t, "example.test", ksk, 2)
	dsZSK384 := dnsPolicyProfileDS(t, "example.test", zsk, 4)
	dsRevoked := dnsPolicyProfileDS(t, "example.test", revoked, 2)
	dsWrong := dnsPolicyProfileDS(t, "example.test", dnsPolicyProfileDNSKEYRData(257, 3, 13, []byte("different-key-material-not-in-zone-0000")), 2)
	dsSubWrong := dnsPolicyProfileDS(t, "sub.example.test", dnsPolicyProfileDNSKEYRData(257, 3, 13, []byte("different-key-material-not-in-zone-0000")), 2)

	serial := dnsPolicyProfileSerial
	validDigest := dnsPolicyProfileZONEMDDigest(serial)
	badDigest := slices.Clone(validDigest)
	badDigest[0] ^= 0xFF
	validZONEMD := dnsPolicyProfileZONEMDRData(serial, 1, 1, validDigest)
	badZONEMD := dnsPolicyProfileZONEMDRData(serial, 1, 1, badDigest)
	unsupportedZONEMD := dnsPolicyProfileZONEMDRData(serial, 2, 1, validDigest)

	type zoneCase struct {
		name         string
		proto        string
		useTLS       bool
		wrongPort    bool
		args         map[string]any
		tcpHandler   func(dnsmessage.Message) [][]byte
		udpHandler   func(dnsmessage.Message) []byte
		wantAdmitErr string
		wantVID      string
		wantSeverity string
		wantHits     int32
	}
	axfr := func(extra map[string]any) map[string]any {
		args := map[string]any{"check": "transfer", "zone_name": "example.test", "vantage_class": "external", "disallow_axfr": true}
		for k, v := range extra {
			args[k] = v
		}
		return args
	}
	ds := func(anchor string, extra map[string]any) map[string]any {
		args := map[string]any{"check": "dnssec_ds_mismatch", "zone_name": "example.test", "vantage_class": "external", "trust_anchor_ds": anchor, "ds_validated": true}
		for k, v := range extra {
			args[k] = v
		}
		return args
	}
	zonemd := func(extra map[string]any) map[string]any {
		args := map[string]any{"check": "zonemd_failure", "zone_name": "example.test", "vantage_class": "internal", "zonemd_authenticated": true}
		for k, v := range extra {
			args[k] = v
		}
		return args
	}
	cases := []zoneCase{
		// Rank 44: SCRIBE-DNS-POLICY-TRANSFER
		{name: "positive AXFR permitted against policy", proto: "tcp", args: axfr(nil), tcpHandler: dnsPolicyProfileAXFR(t, serial, nil, serial),
			wantVID: "SCRIBE-DNS-POLICY-TRANSFER", wantSeverity: "medium", wantHits: 1},
		{name: "negative AXFR REFUSED", proto: "tcp", args: axfr(nil), tcpHandler: dnsPolicyProfileAXFRError(t, dnsmessage.RCodeRefused, false), wantHits: 1},
		{name: "negative AXFR NOTAUTH", proto: "tcp", args: axfr(map[string]any{"vantage_class": "internal"}), tcpHandler: dnsPolicyProfileAXFRError(t, dnsPolicyProfileRCodeNoAuth, false), wantHits: 1},
		{name: "unknown AXFR SERVFAIL", proto: "tcp", args: axfr(nil), tcpHandler: dnsPolicyProfileAXFRError(t, dnsmessage.RCodeServerFailure, false), wantHits: 1},
		{name: "unknown AXFR truncated", proto: "tcp", args: axfr(nil), tcpHandler: dnsPolicyProfileAXFRError(t, dnsmessage.RCodeSuccess, true), wantHits: 1},
		{name: "pre-dial AXFR disallow_axfr=false makes zero dials", proto: "tcp", args: axfr(map[string]any{"disallow_axfr": false}), tcpHandler: dnsPolicyProfileAXFR(t, serial, nil, serial)},
		{name: "admission rejects IP literal zone_name", proto: "tcp", args: axfr(map[string]any{"zone_name": "127.0.0.1"}), tcpHandler: dnsPolicyProfileAXFR(t, serial, nil, serial),
			wantAdmitErr: `invalid value for policy argument "zone_name"`},
		{name: "AXFR skipped on UDP with zero dials", proto: "udp", args: axfr(nil), udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk})},
		{name: "AXFR skipped on TLS with zero dials", proto: "tcp", useTLS: true, args: axfr(nil), tcpHandler: dnsPolicyProfileAXFR(t, serial, nil, serial)},
		{name: "wrong endpoint port skipped with zero dials", proto: "tcp", wrongPort: true, args: axfr(nil), tcpHandler: dnsPolicyProfileAXFR(t, serial, nil, serial)},
		{name: "forged undeclared policy arg rejected at admission", proto: "tcp", args: axfr(map[string]any{"transfer_completed": true}), tcpHandler: dnsPolicyProfileAXFR(t, serial, nil, serial),
			wantAdmitErr: "undeclared policy argument"},

		// Rank 84: SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH
		{name: "positive UDP DS mismatch (revoked key excluded)", proto: "udp", args: ds(dsRevoked, nil),
			udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{revoked, ksk}),
			wantVID:    "SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH", wantSeverity: "high", wantHits: 1},
		{name: "positive TCP DS mismatch (3-label zone)", proto: "tcp", args: ds(dsSubWrong, map[string]any{"zone_name": "sub.example.test", "vantage_class": "internal"}),
			tcpHandler: func(req dnsmessage.Message) [][]byte {
				return [][]byte{dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk})(req)}
			},
			wantVID: "SCRIBE-DNS-POLICY-DNSSEC-DS-MISMATCH", wantSeverity: "high", wantHits: 1},
		{name: "negative DS matched SHA-256", proto: "udp", args: ds(dsKSK, nil), udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk, zsk}), wantHits: 1},
		{name: "negative DS rollover matched SHA-384 via trust_anchor_ds_alt", proto: "udp", args: ds(dsWrong, map[string]any{"trust_anchor_ds_alt": dsZSK384}),
			udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk, zsk}), wantHits: 1},
		{name: "unknown DS truncated DNSKEY reply", proto: "udp", args: ds(dsWrong, nil), udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, true, nil), wantHits: 1},
		{name: "unknown DS SERVFAIL DNSKEY reply", proto: "udp", args: ds(dsWrong, nil), udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeServerFailure, false, nil), wantHits: 1},
		{name: "pre-dial DS ds_validated=false makes zero dials", proto: "udp", args: ds(dsWrong, map[string]any{"ds_validated": false}),
			udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk})},
		{name: "pre-dial DS without trust_anchor_ds makes zero dials", proto: "udp",
			args:       map[string]any{"check": "dnssec_ds_mismatch", "zone_name": "example.test", "vantage_class": "external", "ds_validated": true},
			udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk})},
		{name: "admission rejects SHA-1 parent DS", proto: "udp", args: ds("12345 13 1 "+strings.Repeat("aa", 20), nil),
			udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk}), wantAdmitErr: `invalid value for policy argument "trust_anchor_ds"`},
		{name: "admission rejects malformed parent DS", proto: "udp", args: ds("12345 13 2 deadbeef", nil),
			udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk}), wantAdmitErr: `invalid value for policy argument "trust_anchor_ds"`},

		// Rank 136: SCRIBE-DNS-POLICY-ZONEMD-FAILURE
		{name: "positive ZONEMD digest mismatch", proto: "tcp", args: zonemd(nil), tcpHandler: dnsPolicyProfileAXFR(t, serial, badZONEMD, serial),
			wantVID: "SCRIBE-DNS-POLICY-ZONEMD-FAILURE", wantSeverity: "high", wantHits: 1},
		{name: "negative ZONEMD valid digest", proto: "tcp", args: zonemd(nil), tcpHandler: dnsPolicyProfileAXFR(t, serial, validZONEMD, serial), wantHits: 1},
		{name: "unknown ZONEMD absent", proto: "tcp", args: zonemd(nil), tcpHandler: dnsPolicyProfileAXFR(t, serial, nil, serial), wantHits: 1},
		{name: "unknown ZONEMD unsupported scheme", proto: "tcp", args: zonemd(nil), tcpHandler: dnsPolicyProfileAXFR(t, serial, unsupportedZONEMD, serial), wantHits: 1},
		{name: "unknown ZONEMD closing SOA serial mismatch", proto: "tcp", args: zonemd(nil), tcpHandler: dnsPolicyProfileAXFR(t, serial, badZONEMD, serial+1), wantHits: 1},
		{name: "unknown ZONEMD refused AXFR", proto: "tcp", args: zonemd(nil), tcpHandler: dnsPolicyProfileAXFRError(t, dnsmessage.RCodeRefused, false), wantHits: 1},
		{name: "pre-dial ZONEMD zonemd_authenticated=false makes zero dials", proto: "tcp", args: zonemd(map[string]any{"zonemd_authenticated": false}),
			tcpHandler: dnsPolicyProfileAXFR(t, serial, badZONEMD, serial)},
		{name: "ZONEMD skipped on UDP with zero dials", proto: "udp", args: zonemd(nil), udpHandler: dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk})},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var server *dnsPolicyProfileServer
			if tc.proto == "udp" {
				server = dnsPolicyProfileStartUDP(t, tc.udpHandler)
			} else {
				server = dnsPolicyProfileStartTCP(t, tc.tcpHandler)
			}
			decoyTCP := dnsPolicyProfileStartTCP(t, dnsPolicyProfileAXFR(t, serial, nil, serial))
			decoyUDP := dnsPolicyProfileStartUDP(t, dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk}))

			args := map[string]any{"endpoint_ip": "127.0.0.1", "endpoint_port": server.port}
			if tc.wrongPort {
				args["endpoint_port"] = 1
			}
			for k, v := range tc.args {
				args[k] = v
			}
			serviceName := "domain"
			if tc.useTLS {
				serviceName = "ssl/domain"
			}
			run := dnsPolicyProfileRunSaved(t, catalog, runner, args, []sirius.Port{
				{Number: server.port, Protocol: tc.proto, State: "open", ServiceName: serviceName},
				{Number: decoyTCP.port, Protocol: "tcp", State: "open", ServiceName: "domain"},
				{Number: decoyUDP.port, Protocol: "udp", State: "open", ServiceName: "domain"},
			})
			if tc.wantAdmitErr != "" {
				if run.admissionErr == nil || !strings.Contains(run.admissionErr.Error(), tc.wantAdmitErr) {
					t.Fatalf("admission error = %v, want %q", run.admissionErr, tc.wantAdmitErr)
				}
				if server.hits.Load() != 0 {
					t.Fatalf("rejected profile dialed target %d times", server.hits.Load())
				}
				return
			}
			if run.admissionErr != nil {
				t.Fatal(run.admissionErr)
			}
			if s := run.summary; s != nil && s["failed"] != 0 {
				t.Fatalf("scribe reported failures: %#v", s)
			}
			if decoyTCP.hits.Load() != 0 || decoyUDP.hits.Load() != 0 {
				t.Fatalf("decoy server received unexpected hits (tcp=%d, udp=%d)", decoyTCP.hits.Load(), decoyUDP.hits.Load())
			}
			if got := server.hits.Load(); got != tc.wantHits {
				t.Fatalf("dial count = %d, want %d", got, tc.wantHits)
			}
			if tc.wantVID == "" {
				if len(run.submissions) != 0 {
					t.Fatalf("unexpected submission: %+v", run.submissions[0])
				}
				return
			}
			if len(run.submissions) != 1 {
				t.Fatalf("got %d submissions, want 1", len(run.submissions))
			}
			req := run.submissions[0]
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, forbidden := range []string{"secret-zone-record-value-do-not-leak", "internal-secret-host", "secret-txt", "example.test", "ksk-public-key-material"} {
				if strings.Contains(string(encoded), forbidden) {
					t.Fatalf("submission leaked sensitive zone/record content %q: %s", forbidden, encoded)
				}
			}
			if len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("got %d vulnerabilities, want 1: %+v", len(req.Host.Vulnerabilities), req.Host.Vulnerabilities)
			}
			v := req.Host.Vulnerabilities[0]
			dnsPolicyProfileAssertAffirmative(t, v, server.port, tc.proto)
			if v.VID != tc.wantVID || v.Severity != tc.wantSeverity {
				t.Fatalf("VID/severity = %q/%q, want %q/%q", v.VID, v.Severity, tc.wantVID, tc.wantSeverity)
			}
			fm, _ := v.Metadata["finding_metadata"].(map[string]any)
			if fm["condition_id"] != tc.wantVID || fm["observation_complete"] != true || fm["evidence_class"] != "observed" {
				t.Fatalf("unexpected finding_metadata: %#v", fm)
			}
		})
	}
}

// dnsPolicyProfileDefaultCases proves check selection is opt-in: profiles
// without `check` (or with check=dnssec_expired) keep the original DNSSEC-only
// exchange, and the opt-in checks never run without their endpoint pin.
func dnsPolicyProfileDefaultCases(t *testing.T, catalog *scribe.Catalog, runner *scribe.Runner) {
	ksk := dnsPolicyProfileDNSKEYRData(257, 3, 13, []byte("ksk-public-key-material-0123456789abcdef"))
	dsKSK := dnsPolicyProfileDS(t, "example.test", ksk, 2)
	legacy := map[string]any{
		"zone_name": "example.test", "rrtype": "SOA", "trust_anchor_ds": dsKSK,
		"vantage_class": "external", "clock_reliable": true,
	}
	for _, tc := range []struct {
		name  string
		check string
	}{
		{name: "legacy DNSSEC profile without check"},
		{name: "explicit check=dnssec_expired", check: "dnssec_expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			udp := dnsPolicyProfileStartUDP(t, dnsPolicyProfileExposureReply{
				recRCode: dnsmessage.RCodeSuccess, recRA: true, recAddAnswer: true,
				verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"9.18.24"},
			}.handler(t))
			tcp := dnsPolicyProfileStartTCP(t, dnsPolicyProfileAXFR(t, dnsPolicyProfileSerial, nil, dnsPolicyProfileSerial))
			args := dnsPolicyProfileCloneArgs(legacy)
			if tc.check != "" {
				args["check"] = tc.check
			}
			run := dnsPolicyProfileRunSaved(t, catalog, runner, args, []sirius.Port{
				{Number: udp.port, Protocol: "udp", State: "open", ServiceName: "domain"},
				{Number: tcp.port, Protocol: "tcp", State: "open", ServiceName: "domain"},
			})
			if run.admissionErr != nil {
				t.Fatal(run.admissionErr)
			}
			if s := run.summary; s == nil || s["failed"] != 0 || s["completed"] != 2 {
				t.Fatalf("unexpected scribe summary: %#v", s)
			}
			if len(run.submissions) != 0 {
				t.Fatalf("unsigned fixture produced a submission: %+v", run.submissions)
			}
			for _, server := range []*dnsPolicyProfileServer{udp, tcp} {
				if n := server.hits.Load(); n < 1 || n > 2 {
					t.Fatalf("DNSSEC default path sent %d exchanges to one endpoint, want 1..2", n)
				}
				for _, q := range server.seen() {
					if q.class != dnsmessage.ClassINET || q.rd || (q.qtype != dnsPolicyProfileTypeDNSKEY && q.qtype != dnsmessage.TypeSOA) {
						t.Fatalf("default path sent a non-DNSSEC query %+v", q)
					}
				}
			}
		})
	}

	t.Run("opt-in check without endpoint pin is skipped with zero dials", func(t *testing.T) {
		udp := dnsPolicyProfileStartUDP(t, dnsPolicyProfileExposureReply{recRCode: dnsmessage.RCodeSuccess, recRA: true, recAddAnswer: true}.handler(t))
		run := dnsPolicyProfileRunSaved(t, catalog, runner, map[string]any{
			"check": "open_recursion", "policy_id": "dns-boundary-policy", "vantage_class": "external",
		}, []sirius.Port{{Number: udp.port, Protocol: "udp", State: "open", ServiceName: "domain"}})
		if run.admissionErr != nil {
			t.Fatal(run.admissionErr)
		}
		if udp.hits.Load() != 0 || len(run.submissions) != 0 {
			t.Fatalf("hits=%d submissions=%d", udp.hits.Load(), len(run.submissions))
		}
		if s := run.summary; s == nil || s["skipped"] != 1 || s["failed"] != 0 {
			t.Fatalf("unexpected scribe summary: %#v", s)
		}
	})

	t.Run("admission rejects an unknown check", func(t *testing.T) {
		run := dnsPolicyProfileRunSaved(t, catalog, runner, map[string]any{"check": "zone_walk"}, nil)
		if run.admissionErr == nil || !strings.Contains(run.admissionErr.Error(), `invalid value for policy argument "check"`) {
			t.Fatalf("admission error = %v", run.admissionErr)
		}
	})

	t.Run("RunForHost without policy args sends zero queries", func(t *testing.T) {
		udp := dnsPolicyProfileStartUDP(t, func(dnsmessage.Message) []byte { return nil })
		records, summary, err := runner.RunForHost(context.Background(), scribe.HostFacts{
			IP: "127.0.0.1", Ports: []scribe.PortFact{{Port: udp.port, Protocol: "udp", State: "open", Service: "domain"}},
		}, scribe.Selection{IDs: []string{dnsPolicyProfileModule}})
		if err != nil || summary.Completed != 1 || summary.Failed != 0 || len(records) != 0 || udp.hits.Load() != 0 {
			t.Fatalf("summary=%+v records=%v hits=%d err=%v", summary, records, udp.hits.Load(), err)
		}
	})
}

func dnsPolicyProfileCloneArgs(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// TestDNSPolicyFailClosed runs on scanner builds that lack some or all of the
// capabilities used by the opt-in checks. Each check whose capability is not
// registered must make zero dials and produce zero records; the default
// DNSSEC path must keep running wherever dns.dnssec_rrset exists.
func TestDNSPolicyFailClosed(t *testing.T) {
	catalog, runner := dnsPolicyProfileRuntime(t)
	client, err := scribe.NewHTTPClient(scribe.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	registered := scribe.Functions(client)
	client.Close()

	ksk := dnsPolicyProfileDNSKEYRData(257, 3, 13, []byte("ksk-public-key-material-0123456789abcdef"))
	dsWrong := dnsPolicyProfileDS(t, "example.test", dnsPolicyProfileDNSKEYRData(257, 3, 13, []byte("different-key-material-not-in-zone-0000")), 2)
	badDigest := dnsPolicyProfileZONEMDDigest(dnsPolicyProfileSerial)
	badDigest[0] ^= 0xFF
	tcp := dnsPolicyProfileStartTCP(t, dnsPolicyProfileAXFR(t, dnsPolicyProfileSerial, dnsPolicyProfileZONEMDRData(dnsPolicyProfileSerial, 1, 1, badDigest), dnsPolicyProfileSerial))
	udp := dnsPolicyProfileStartUDP(t, func(req dnsmessage.Message) []byte {
		if len(req.Questions) == 1 && req.Questions[0].Type == dnsPolicyProfileTypeDNSKEY {
			return dnsPolicyProfileDNSKEYReply(t, dnsmessage.RCodeSuccess, false, [][]byte{ksk})(req)
		}
		return dnsPolicyProfileExposureReply{
			recRCode: dnsmessage.RCodeSuccess, recRA: true, recAddAnswer: true,
			verRCode: dnsmessage.RCodeSuccess, verAA: true, verTXTs: []string{"9.18.24"},
		}.handler(t)(req)
	})

	exercised := 0
	for _, tc := range []struct {
		check string
		proto string
		port  int
		caps  []string
		args  map[string]any
	}{
		{check: "open_recursion", proto: "udp", port: udp.port, caps: []string{"dns.recursion_probe"},
			args: map[string]any{"policy_id": "dns-boundary-policy", "vantage_class": "external"}},
		{check: "dns_version", proto: "udp", port: udp.port, caps: []string{"dns.chaos_txt"},
			args: map[string]any{"policy_id": "dns-boundary-policy", "vantage_class": "external"}},
		{check: "open_recursion_and_dns_version", proto: "udp", port: udp.port, caps: []string{"dns.recursion_probe", "dns.chaos_txt"},
			args: map[string]any{"policy_id": "dns-boundary-policy", "vantage_class": "external"}},
		{check: "transfer", proto: "tcp", port: tcp.port, caps: []string{"dns.axfr_summary"},
			args: map[string]any{"zone_name": "example.test", "vantage_class": "external", "disallow_axfr": true}},
		{check: "dnssec_ds_mismatch", proto: "udp", port: udp.port, caps: []string{"dns.ds_check"},
			args: map[string]any{"zone_name": "example.test", "vantage_class": "external", "trust_anchor_ds": dsWrong, "ds_validated": true}},
		{check: "zonemd_failure", proto: "tcp", port: tcp.port, caps: []string{"dns.zonemd_verify"},
			args: map[string]any{"zone_name": "example.test", "vantage_class": "internal", "zonemd_authenticated": true}},
	} {
		t.Run(tc.check, func(t *testing.T) {
			missing := ""
			for _, name := range tc.caps {
				if _, ok := registered[name]; !ok {
					missing = name
					break
				}
			}
			if missing == "" {
				t.Skipf("scanner registers %v; covered by TestDNSPolicySavedProfile", tc.caps)
			}
			exercised++
			beforeTCP, beforeUDP := tcp.hits.Load(), udp.hits.Load()
			raw := map[string]json.RawMessage{
				"check":         json.RawMessage(fmt.Sprintf("%q", tc.check)),
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", tc.port)),
			}
			for k, v := range tc.args {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				raw[k] = b
			}
			records, summary, err := runner.RunForHost(context.Background(), scribe.HostFacts{
				IP:    "127.0.0.1",
				Ports: []scribe.PortFact{{Port: tc.port, Protocol: tc.proto, State: "open", Service: "domain"}},
			}, scribe.Selection{IDs: []string{dnsPolicyProfileModule}, PolicyArgs: scribe.ProfilePolicyArgs{dnsPolicyProfileModule: raw}})
			if tcp.hits.Load() != beforeTCP || udp.hits.Load() != beforeUDP {
				t.Fatalf("fail-closed check dialed loopback servers (tcp=%d, udp=%d)", tcp.hits.Load()-beforeTCP, udp.hits.Load()-beforeUDP)
			}
			if err != nil {
				// Older scanners without the dns-name/dnssec-ds rule types refuse the
				// profile before any task runs.
				if !strings.Contains(err.Error(), "invalid value for policy argument") {
					t.Fatalf("unexpected RunForHost error: %v", err)
				}
				t.Logf("fail closed at admission: %v", err)
				return
			}
			if len(records) != 0 {
				t.Fatalf("fail-closed run emitted records: %+v", records)
			}
			if !slices.Contains(summary.Unsupported, dnsPolicyProfileModule) {
				t.Fatalf("expected %s in Unsupported, got %v", dnsPolicyProfileModule, summary.Unsupported)
			}
			// The SDK fails the task on the first ungranted capability call, before
			// any I/O; its result verdict stays unknown and the mapper emits nothing.
			want := fmt.Sprintf("capability %q denied", missing)
			if summary.Failed != 1 || len(summary.Failures) != 1 || !strings.Contains(summary.Failures[0], want) {
				t.Fatalf("expected clean capability denial %q, got summary=%+v", want, summary)
			}
		})
	}

	t.Run("default check keeps running without the opt-in capabilities", func(t *testing.T) {
		records, summary, err := runner.RunForHost(context.Background(), scribe.HostFacts{
			IP: "127.0.0.1", Ports: []scribe.PortFact{{Port: udp.port, Protocol: "udp", State: "open", Service: "domain"}},
		}, scribe.Selection{IDs: []string{dnsPolicyProfileModule}})
		if err != nil || summary.Completed != 1 || summary.Failed != 0 || len(records) != 0 {
			t.Fatalf("summary=%+v records=%v err=%v", summary, records, err)
		}
		if _, ok := registered["dns.dnssec_rrset"]; !ok {
			t.Skip("scanner lacks dns.dnssec_rrset; the DNSSEC check itself is unavailable here")
		}
		before := udp.hits.Load()
		dsKSK := dnsPolicyProfileDS(t, "example.test", ksk, 2)
		run := dnsPolicyProfileRunSaved(t, catalog, runner, map[string]any{
			"zone_name": "example.test", "rrtype": "DNSKEY", "trust_anchor_ds": dsKSK,
			"vantage_class": "external", "clock_reliable": true,
		}, []sirius.Port{{Number: udp.port, Protocol: "udp", State: "open", ServiceName: "domain"}})
		if run.admissionErr != nil {
			t.Fatal(run.admissionErr)
		}
		if s := run.summary; s == nil || s["failed"] != 0 || s["completed"] != 1 {
			t.Fatalf("legacy DNSSEC profile did not complete cleanly: %#v", s)
		}
		if got := udp.hits.Load() - before; got != 1 {
			t.Fatalf("legacy DNSKEY profile sent %d queries, want 1", got)
		}
	})
	t.Logf("fail-closed checks exercised on this scanner: %d", exercised)
}
