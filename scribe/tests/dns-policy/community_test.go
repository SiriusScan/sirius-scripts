package scribe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPublishedDNSPolicyDNSSECExpired(t *testing.T) {
	root := os.Getenv("DNS_POLICY_REPO")
	if root == "" {
		t.Fatal("set DNS_POLICY_REPO to the scripts checkout")
	}
	const (
		id       = "dns-policy"
		wantVID  = "SCRIBE-DNS-POLICY-DNSSEC-EXPIRED"
		sentinel = "PRIVATE-DNSSEC-FIXTURE-SENTINEL"
		zone     = "example.test"
	)

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	withFrozenDNSClock(t, now)
	now32 := uint32(now.Unix())

	ctx := t.Context()
	catalog := NewCatalog(root, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	module, ok := catalog.Lookup(id)
	manifest, err := os.ReadFile(filepath.Join(root, "scribe", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifestEntries struct {
		Modules map[string]struct {
			Path         string         `json:"path"`
			Hash         string         `json:"sha256"`
			Capabilities []string       `json:"capabilities"`
			PolicyArgs   map[string]any `json:"policy_args"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(manifest, &manifestEntries); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(module.Source)
	entry := manifestEntries.Modules[id]
	if !ok || entry.Path != "scribe/dns-policy.lua" || entry.Hash != hex.EncodeToString(digest[:]) {
		t.Fatalf("registration path or hash does not match admitted module: %+v", entry)
	}
	// dns.dnssec_rrset serves the default dnssec_expired check; the others serve
	// the opt-in checks selected by the `check` policy argument.
	wantCaps := []string{"dns.dnssec_rrset", "dns.recursion_probe", "dns.chaos_txt", "dns.axfr_summary", "dns.ds_check", "dns.zonemd_verify"}
	if strings.Join(entry.Capabilities, ",") != strings.Join(wantCaps, ",") {
		t.Fatalf("unexpected capabilities: %+v", entry.Capabilities)
	}
	if dsRule, ok := entry.PolicyArgs["trust_anchor_ds"].(map[string]any); !ok || dsRule["type"] != "dnssec-ds" {
		t.Fatalf("expected trust_anchor_ds policy_arg with type dnssec-ds, got %#v", entry.PolicyArgs["trust_anchor_ds"])
	}

	runner, err := NewRunner(catalog, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	// Pre-generate real cryptographic keys across supported + unsupported algorithms.
	kskP256 := generateTestECDSAKey(t, 257, 13)
	kskP384 := generateTestECDSAKey(t, 257, 14)
	kskEd25519 := generateTestEd25519Key(t, 257)
	cskRSA256 := generateTestRSAKey(t, 257, 8)
	revokedKSK := generateTestECDSAKey(t, 257|0x0080, 13)

	zskP256 := generateTestECDSAKey(t, 256, 13)
	zskEd25519 := generateTestEd25519Key(t, 256)
	zskRSA512 := generateTestRSAKey(t, 256, 10)
	zskEd448 := generateTestUnsupportedKey(t, 256, 16)
	rogueZSK := generateTestECDSAKey(t, 256, 13)

	dsKSKP256 := formatTestDS(t, zone, kskP256, 2)
	dsKSKP384 := formatTestDS(t, zone, kskP384, 2)
	dsKSKEd25519 := formatTestDS(t, zone, kskEd25519, 2)
	dsCSKRSA256SHA384 := formatTestDS(t, zone, cskRSA256, 4)
	dsRevoked := formatTestDS(t, zone, revokedKSK, 2)
	dsWrong := formatTestDS(t, zone, rogueZSK, 2)

	soaRes, soaCanon := makeTestSOAResource(t, zone)
	txtSecret := "secret=" + sentinel
	txtCanon := append([]byte{byte(len(txtSecret))}, []byte(txtSecret)...)
	aCanon := []byte{192, 0, 2, 42}

	type dnssecFixture struct {
		name             string
		proto            string
		freezeNow        *time.Time
		policy           map[string]any
		handler          func(req dnsmessage.Message, raw []byte) []byte
		wantQueries      int32
		wantVerdict      sdk.Verdict
		wantOutcome      string
		wantState        string
		wantFinding      bool
		wantValidAlt     bool
		wantRRType       string
		wantRecordCount  int64
		wantExpiredCount int64
		wantNYVCount     int64
		dumpReport       bool
	}

	makeSignedZoneHandler := func(
		dnskeys []testDNSSECKey,
		dnskeySigs [][]byte,
		targetType dnsmessage.Type,
		targetRRs []dnsmessage.Resource,
		targetSigs [][]byte,
		auth bool,
		trunc bool,
		rcode dnsmessage.RCode,
		cname string,
		ednsRCode dnsmessage.RCode,
	) func(req dnsmessage.Message, raw []byte) []byte {
		return func(req dnsmessage.Message, _ []byte) []byte {
			if req.Header.RecursionDesired {
				t.Error("module sent RD=1; recursion must be disabled")
			}
			var answers []dnsmessage.Resource
			if req.Questions[0].Type == dnsTypeDNSKEY {
				for _, k := range dnskeys {
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeDNSKEY, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeDNSKEY, Data: k.rdata},
					})
				}
				for _, s := range dnskeySigs {
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: s},
					})
				}
			} else if req.Questions[0].Type == targetType {
				if cname != "" {
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.CNAMEResource{CNAME: mustDNSName(t, cname)},
					})
				}
				answers = append(answers, targetRRs...)
				for _, s := range targetSigs {
					answers = append(answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsTypeRRSIG, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.UnknownResource{Type: dnsTypeRRSIG, Data: s},
					})
				}
			}
			var optHdr dnsmessage.ResourceHeader
			_ = optHdr.SetEDNS0(4096, ednsRCode, true)
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:            req.Header.ID,
					Response:      true,
					Authoritative: auth,
					Truncated:     trunc,
					RCode:         rcode,
				},
				Questions:   req.Questions,
				Answers:     answers,
				Additionals: []dnsmessage.Resource{{Header: optHdr, Body: &dnsmessage.OPTResource{}}},
			}
			wire, err := resp.Pack()
			if err != nil {
				t.Errorf("pack reply: %v", err)
				return nil
			}
			return wire
		}
	}

	// Build reusable signed RRsets.
	kskZskKeys := []testDNSSECKey{kskP256, zskP256, zskEd25519}
	kskZskRDatas := [][]byte{kskP256.rdata, zskP256.rdata, zskEd25519.rdata}
	validDNSKEYSig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, kskP256, kskZskRDatas)
	expiredSOASig := signTestRRset(t, zone, zone, dnsmessage.TypeSOA, 300, 2, now32-7200, now32-1200, zskP256, [][]byte{soaCanon})
	validSOASig := signTestRRset(t, zone, zone, dnsmessage.TypeSOA, 300, 2, now32-3600, now32+86400, zskEd25519, [][]byte{soaCanon})
	nyvSOASig := signTestRRset(t, zone, zone, dnsmessage.TypeSOA, 300, 2, now32+1800, now32+86400, zskEd25519, [][]byte{soaCanon})
	nearBoundarySOASig := signTestRRset(t, zone, zone, dnsmessage.TypeSOA, 300, 2, now32-7200, now32-200, zskP256, [][]byte{soaCanon})
	corruptedExpiredSOA := append([]byte(nil), expiredSOASig...)
	corruptedExpiredSOA[len(corruptedExpiredSOA)-1] ^= 0xFF
	rogueExpiredSOA := signTestRRset(t, zone, zone, dnsmessage.TypeSOA, 300, 2, now32-7200, now32-1200, rogueZSK, [][]byte{soaCanon})

	// TCP TXT with private sentinel.
	p384Keys := []testDNSSECKey{kskP384, zskEd25519}
	p384DNSKEYSig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, kskP384, [][]byte{kskP384.rdata, zskEd25519.rdata})
	txtRes := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, zone+"."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.TXTResource{TXT: []string{txtSecret}},
	}
	expiredTXTSig := signTestRRset(t, zone, zone, dnsmessage.TypeTXT, 300, 2, now32-7200, now32-1200, zskEd25519, [][]byte{txtCanon})

	// DNSKEY target (CSK RSA-SHA256 + SHA-384 DS).
	expiredCSKKeySig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-7200, now32-1200, cskRSA256, [][]byte{cskRSA256.rdata})

	// Rollover dual-anchor + subdomain A not-yet-valid (RSA-SHA512).
	rollKeys := []testDNSSECKey{kskEd25519, zskRSA512}
	rollDNSKEYSig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, kskEd25519, [][]byte{kskEd25519.rdata, zskRSA512.rdata})
	aSubRes := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: mustDNSName(t, "www."+zone+"."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}},
	}
	nyvASig := signTestRRset(t, zone, "www."+zone, dnsmessage.TypeA, 300, 3, now32+3600, now32+86400, zskRSA512, [][]byte{aCanon})

	// Dual-anchor DNSKEY valid alternate.
	dualKSKKeys := []testDNSSECKey{kskP256, kskEd25519}
	dualKSKRDatas := [][]byte{kskP256.rdata, kskEd25519.rdata}
	dualKSKExpiredSig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-7200, now32-1200, kskP256, dualKSKRDatas)
	dualKSKValidSig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, kskEd25519, dualKSKRDatas)

	// Unsupported algorithm trusted ZSK alongside expired supported ZSK.
	unsupKeys := []testDNSSECKey{kskP256, zskP256, zskEd448}
	unsupDNSKEYSig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-3600, now32+86400, kskP256, [][]byte{kskP256.rdata, zskP256.rdata, zskEd448.rdata})
	unsupSOASig := signTestRRset(t, zone, zone, dnsmessage.TypeSOA, 300, 2, now32-3600, now32+86400, zskEd448, [][]byte{soaCanon})

	// Revoked KSK.
	revokedKeySig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-7200, now32-1200, revokedKSK, [][]byte{revokedKSK.rdata})

	// Expired RRSIG(DNSKEY) when querying SOA.
	expiredKSKKeySig := signTestRRset(t, zone, zone, dnsTypeDNSKEY, 300, 2, now32-7200, now32-1200, kskP256, kskZskRDatas)

	unsaneTime := time.Unix(100000, 0).UTC()

	fixtures := []dnssecFixture{
		// === POSITIVES ===
		{
			name:  "positive expired SOA over UDP (KSK+ZSK ECDSA P-256)",
			proto: "udp",
			policy: map[string]any{
				"zone_name":                 "Example.TEST",
				"rrset_name":                "Example.TEST",
				"rrtype":                    "SOA",
				"trust_anchor_ds":           dsKSKP256,
				"vantage_class":             "loopback",
				"clock_uncertainty_seconds": int64(300),
				"clock_reliable":            true,
			},
			handler:          makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries:      2,
			wantVerdict:      sdk.Vulnerable,
			wantOutcome:      "matched",
			wantState:        "expired",
			wantFinding:      true,
			wantRRType:       "SOA",
			wantRecordCount:  1,
			wantExpiredCount: 1,
			dumpReport:       true,
		},
		{
			name:  "positive expired TXT over TCP without leaking TXT sentinel",
			proto: "tcp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "TXT",
				"trust_anchor_ds": dsKSKP384,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:          makeSignedZoneHandler(p384Keys, [][]byte{p384DNSKEYSig}, dnsmessage.TypeTXT, []dnsmessage.Resource{txtRes}, [][]byte{expiredTXTSig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries:      2,
			wantVerdict:      sdk.Vulnerable,
			wantOutcome:      "matched",
			wantState:        "expired",
			wantFinding:      true,
			wantRRType:       "TXT",
			wantRecordCount:  1,
			wantExpiredCount: 1,
		},
		{
			name:  "positive expired DNSKEY target with RSA-SHA256 and SHA-384 DS (1 query)",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "DNSKEY",
				"trust_anchor_ds": dsCSKRSA256SHA384,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:          makeSignedZoneHandler([]testDNSSECKey{cskRSA256}, [][]byte{expiredCSKKeySig}, dnsTypeDNSKEY, nil, nil, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries:      1,
			wantVerdict:      sdk.Vulnerable,
			wantOutcome:      "matched",
			wantState:        "expired",
			wantFinding:      true,
			wantRRType:       "DNSKEY",
			wantRecordCount:  1,
			wantExpiredCount: 1,
		},
		{
			name:  "positive not-yet-valid subdomain A with dual rollover DS anchor (RSA-SHA512)",
			proto: "udp",
			policy: map[string]any{
				"zone_name":           zone,
				"rrset_name":          "www." + zone,
				"rrtype":              "A",
				"trust_anchor_ds":     dsKSKP256,
				"trust_anchor_ds_alt": dsKSKEd25519,
				"vantage_class":       "loopback",
				"clock_reliable":      true,
			},
			handler:         makeSignedZoneHandler(rollKeys, [][]byte{rollDNSKEYSig}, dnsmessage.TypeA, []dnsmessage.Resource{aSubRes}, [][]byte{nyvASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries:     2,
			wantVerdict:     sdk.Vulnerable,
			wantOutcome:     "matched",
			wantState:       "not_yet_valid",
			wantFinding:     true,
			wantRRType:      "A",
			wantRecordCount: 1,
			wantNYVCount:    1,
		},
		{
			name:  "positive mixed out-of-window (expired + not-yet-valid)",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:          makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig, nyvSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries:      2,
			wantVerdict:      sdk.Vulnerable,
			wantOutcome:      "matched",
			wantState:        "out_of_window",
			wantFinding:      true,
			wantRRType:       "SOA",
			wantRecordCount:  1,
			wantExpiredCount: 1,
			wantNYVCount:     1,
		},

		// === NEGATIVES (CLEAN / VALID ALTERNATE) ===
		{
			name:  "negative clean currently valid SOA",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{validSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 2,
			wantVerdict: sdk.Unknown,
			wantOutcome: "not_matched",
			wantState:   "valid",
			wantFinding: false,
		},
		{
			name:  "negative valid alternate signature alongside expired signature",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:      makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig, validSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries:  2,
			wantVerdict:  sdk.Unknown,
			wantOutcome:  "not_matched",
			wantState:    "valid_with_alternate",
			wantValidAlt: true,
			wantFinding:  false,
		},
		{
			name:  "negative valid alternate KSK signature on DNSKEY target",
			proto: "udp",
			policy: map[string]any{
				"zone_name":           zone,
				"rrtype":              "DNSKEY",
				"trust_anchor_ds":     dsKSKP256,
				"trust_anchor_ds_alt": dsKSKEd25519,
				"vantage_class":       "loopback",
				"clock_reliable":      true,
			},
			handler:      makeSignedZoneHandler(dualKSKKeys, [][]byte{dualKSKExpiredSig, dualKSKValidSig}, dnsTypeDNSKEY, nil, nil, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries:  1,
			wantVerdict:  sdk.Unknown,
			wantOutcome:  "not_matched",
			wantState:    "valid_with_alternate",
			wantValidAlt: true,
			wantFinding:  false,
		},

		// === UNKNOWNS (CLOCK / TRUST / CRYPTO / ALGORITHM / INCOMPLETE) ===
		{
			name:  "unknown clock uncertainty boundary prevents false positive",
			proto: "udp",
			policy: map[string]any{
				"zone_name":                 zone,
				"rrtype":                    "SOA",
				"trust_anchor_ds":           dsKSKP256,
				"vantage_class":             "loopback",
				"clock_uncertainty_seconds": int64(300),
				"clock_reliable":            true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{nearBoundarySOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 2,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "clock_uncertain",
			wantFinding: false,
		},
		{
			name:  "unknown clock_reliable=false sends 0 queries",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  false,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 0,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantFinding: false,
		},
		{
			name:      "unknown unsane host clock yields clock_insane",
			proto:     "udp",
			freezeNow: &unsaneTime,
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 1, // RRSIG(DNSKEY) is in future relative to 1970, so DNSKEY fails validation, and clock_insane overrides
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "clock_insane",
			wantFinding: false,
		},
		{
			name:  "unknown corrupted expired signature never mistaken for finding",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{corruptedExpiredSOA}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 2,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "no_verified_trusted_signature",
			wantFinding: false,
		},
		{
			name:  "unknown expired signature by untrusted rogue ZSK",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{rogueExpiredSOA}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 2,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "no_verified_trusted_signature",
			wantFinding: false,
		},
		{
			name:  "unknown trust anchor mismatch stops in 1 query",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsWrong,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 1,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "anchor_mismatch",
			wantFinding: false,
		},
		{
			name:  "unknown revoked KSK fails anchor match",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "DNSKEY",
				"trust_anchor_ds": dsRevoked,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler([]testDNSSECKey{revokedKSK}, [][]byte{revokedKeySig}, dnsTypeDNSKEY, nil, nil, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 1,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "anchor_mismatch",
			wantFinding: false,
		},
		{
			name:  "unknown unsupported algorithm trusted ZSK alongside expired supported ZSK",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(unsupKeys, [][]byte{unsupDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig, unsupSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 2,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "unsupported_algorithm",
			wantFinding: false,
		},
		{
			name:  "unknown expired RRSIG(DNSKEY) when targeting SOA stops in 1 query",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{expiredKSKKeySig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 1,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "dnskey_not_validated",
			wantFinding: false,
		},
		{
			name:  "unknown unauthoritative AA=0 reply",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, false, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 1,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "dnskey_not_authoritative",
			wantFinding: false,
		},
		{
			name:  "unknown truncated TC=1 reply without retry",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, true, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 1,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "dnskey_truncated",
			wantFinding: false,
		},
		{
			name:  "unknown CNAME in target answer",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "alias.example.test.", dnsmessage.RCodeSuccess),
			wantQueries: 2,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "rrset_cname_present",
			wantFinding: false,
		},
		{
			name:  "unknown unsigned RRset",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, nil, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 2,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "rrset_unsigned",
			wantFinding: false,
		},
		{
			name:  "unknown SERVFAIL and EDNS0 BADVERS",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeServerFailure, "", dnsmessage.RCodeSuccess),
			wantQueries: 1,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantState:   "dnskey_non_noerror",
			wantFinding: false,
		},
		// === GUARD / ANTI-FORGERY ===
		{
			name:  "forged evidence without trust_anchor_ds sends 0 queries",
			proto: "udp",
			policy: map[string]any{
				"zone_name":      zone,
				"rrtype":         "SOA",
				"vantage_class":  "loopback",
				"clock_reliable": true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 0,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantFinding: false,
		},
		{
			name:  "rrset_name outside zone_name sends 0 queries",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrset_name":      "other.test",
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 0,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantFinding: false,
		},
		{
			name:  "disallowed AXFR rrtype sends 0 queries",
			proto: "udp",
			policy: map[string]any{
				"zone_name":       zone,
				"rrtype":          "AXFR",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			},
			handler:     makeSignedZoneHandler(kskZskKeys, [][]byte{validDNSKEYSig}, dnsmessage.TypeSOA, []dnsmessage.Resource{soaRes}, [][]byte{expiredSOASig}, true, false, dnsmessage.RCodeSuccess, "", dnsmessage.RCodeSuccess),
			wantQueries: 0,
			wantVerdict: sdk.Unknown,
			wantOutcome: "inconclusive",
			wantFinding: false,
		},
	}

	for _, tc := range fixtures {
		t.Run(tc.name, func(t *testing.T) {
			if tc.freezeNow != nil {
				withFrozenDNSClock(t, *tc.freezeNow)
			} else {
				withFrozenDNSClock(t, now)
			}

			var ip string
			var port uint16
			var counter interface{ Load() int32 }
			if tc.proto == "tcp" {
				ip, port, counter = startLoopbackTCPDNS(t, tc.handler)
			} else {
				ip, port, counter = startLoopbackUDPDNS(t, tc.handler)
			}

			// Inject forged inventory/evidence keys into direct SDK args to prove they are ignored and never leaked.
			args := map[string]any{
				"observed_at_unix": int64(2500000000),
				"dnskey":           sentinel,
				"rrsig":            sentinel,
				"records":          []any{sentinel},
				"validation_state": "expired",
				"findings":         []any{map[string]any{"id": "dnssec-expired"}},
			}
			for k, v := range tc.policy {
				args[k] = v
			}

			facts := HostFacts{
				IP:       ip,
				Hostname: "ns1.fixture.invalid",
				Ports:    []PortFact{{Port: int(port), Protocol: tc.proto, State: "open", Service: "dns", Product: "BIND", Version: "9.18.0"}},
			}
			targets := Targets(facts)
			if len(targets) != 1 {
				t.Fatalf("expected 1 target, got %v", targets)
			}
			task := sdk.Task{
				Target:       targets[0],
				Script:       sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: args},
				Capabilities: module.Capabilities,
			}
			var result sdk.Result
			err := runner.engine.Run(ctx, []sdk.Task{task}, func(out sdk.Result) error {
				result = out
				return nil
			})
			if err != nil || result.Status != sdk.Completed {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if result.Verdict != tc.wantVerdict {
				t.Fatalf("verdict = %s, want %s (output=%#v)", result.Verdict, tc.wantVerdict, result.Output)
			}
			if got := counter.Load(); got != tc.wantQueries {
				t.Fatalf("DNS queries = %d, want %d", got, tc.wantQueries)
			}

			outJSON, err := json.Marshal(result.Output)
			if err != nil || strings.Contains(string(outJSON), sentinel) {
				t.Fatalf("output leaked fixture sentinel or failed to marshal: %s err=%v", outJSON, err)
			}

			dataMap := result.Output.Data.(map[string]any)
			assessment := dataMap["assessment"].(map[string]any)
			if assessment["outcome"] != tc.wantOutcome {
				t.Fatalf("outcome = %v, want %s", assessment["outcome"], tc.wantOutcome)
			}
			obs := assessment["observations"].(map[string]any)
			if tc.wantState != "" && obs["validation_state"] != tc.wantState {
				t.Fatalf("validation_state = %v, want %s (obs=%#v)", obs["validation_state"], tc.wantState, obs)
			}
			if tc.wantValidAlt && obs["valid_alternate_present"] != true {
				t.Fatalf("expected valid_alternate_present=true, got %#v", obs)
			}

			records := MapResult(module, result)
			if !tc.wantFinding {
				if len(records) != 0 {
					t.Fatalf("expected 0 mapped records, got %+v", records)
				}
				return
			}
			if len(records) != 1 {
				t.Fatalf("expected 1 mapped record, got %d (%+v)", len(records), records)
			}
			rec := records[0]
			if rec.VID != wantVID {
				t.Fatalf("VID = %s, want %s", rec.VID, wantVID)
			}
			if rec.Severity != "medium" || rec.Confidence != 0.9 {
				t.Fatalf("severity=%s confidence=%v, want medium/0.9", rec.Severity, rec.Confidence)
			}
			meta := rec.Metadata["finding_metadata"].(map[string]any)
			if meta["evidence_class"] != "observed" ||
				meta["zone_name"] != zone ||
				meta["rrtype"] != tc.wantRRType ||
				meta["authoritative"] != true ||
				meta["validation_state"] != tc.wantState ||
				meta["vantage_class"] != "loopback" ||
				meta["rrset_complete"] != true ||
				meta["observation_complete"] != true ||
				meta["record_count"] != tc.wantRecordCount ||
				meta["trust_anchor_matched"] != true ||
				meta["clock_reliable"] != true ||
				meta["valid_signature_count"] != int64(0) ||
				meta["expired_signature_count"] != tc.wantExpiredCount ||
				meta["not_yet_valid_signature_count"] != tc.wantNYVCount ||
				meta["observed_at_unix"] != now.Unix() {
				t.Fatalf("unexpected typed finding_metadata: %#v", meta)
			}
			recJSON, err := json.Marshal(rec)
			if err != nil || strings.Contains(string(recJSON), sentinel) {
				t.Fatalf("mapped record leaked sentinel: %s err=%v", recJSON, err)
			}

			if tc.dumpReport {
				if dumpPath := os.Getenv("DNS_POLICY_DUMP_REPORT"); dumpPath != "" {
					payload := map[string]any{
						"host": sirius.Host{
							IP:              "127.0.0.1",
							Hostname:        "ns1.fixture.invalid",
							Vulnerabilities: records,
						},
						"source": map[string]any{
							"name":    "scribe",
							"version": "test",
							"config":  "dns-policy-loopback",
						},
					}
					raw, err := json.MarshalIndent(payload, "", "  ")
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(dumpPath, raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}

	t.Run("RunForHost without policy args sends zero queries and creates zero records", func(t *testing.T) {
		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			t.Error("RunForHost without policy args must not send DNS queries")
			return nil
		})
		facts := HostFacts{
			IP:    ip,
			Ports: []PortFact{{Port: int(port), Protocol: "udp", State: "open", Service: "dns"}},
		}
		records, summary, err := runner.RunForHost(ctx, facts, Selection{IDs: []string{id}})
		if err != nil || summary.Completed != 1 || len(records) != 0 || hits.Load() != 0 {
			t.Fatalf("summary=%+v records=%v hits=%d err=%v", summary, records, hits.Load(), err)
		}
	})

	t.Run("TLS endpoint is skipped with zero queries", func(t *testing.T) {
		ip, port, hits := startLoopbackTCPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			t.Error("TLS target must not receive plaintext DNS query")
			return nil
		})
		task := sdk.Task{
			Target: sdk.Target{IP: ip, Host: ip, Port: port, Protocol: "tcp", State: "open", TLS: true},
			Script: sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: map[string]any{
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			}},
			Capabilities: module.Capabilities,
		}
		var result sdk.Result
		if err := runner.engine.Run(ctx, []sdk.Task{task}, func(out sdk.Result) error {
			result = out
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if result.Status != sdk.Skipped || hits.Load() != 0 {
			t.Fatalf("expected skipped with 0 queries, got status=%s hits=%d", result.Status, hits.Load())
		}
	})

	t.Run("identity-filtered skips non-DNS service with zero queries", func(t *testing.T) {
		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			t.Error("non-DNS service under identity-filtered must not receive DNS query")
			return nil
		})
		task := sdk.Task{
			Target: sdk.Target{IP: ip, Host: ip, Port: port, Protocol: "udp", State: "open", Service: "ntp"},
			Script: sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: map[string]any{
				"dispatch_mode":   "identity-filtered",
				"zone_name":       zone,
				"rrtype":          "SOA",
				"trust_anchor_ds": dsKSKP256,
				"vantage_class":   "loopback",
				"clock_reliable":  true,
			}},
			Capabilities: module.Capabilities,
		}
		var result sdk.Result
		if err := runner.engine.Run(ctx, []sdk.Task{task}, func(out sdk.Result) error {
			result = out
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if result.Status != sdk.Skipped || hits.Load() != 0 {
			t.Fatalf("expected skipped with 0 queries, got status=%s hits=%d", result.Status, hits.Load())
		}
	})

	// A scanner without the opt-in capabilities grants only what it registers
	// (here: dns.dnssec_rrset). Each opt-in check must then fail closed before
	// any I/O, leave the verdict unknown and map to zero records, while the
	// default DNSSEC check above keeps working with the same grants.
	for _, tc := range []struct {
		check string
		proto string
		deny  string
		args  map[string]any
	}{
		{check: "open_recursion", proto: "udp", deny: "dns.recursion_probe", args: map[string]any{"policy_id": "dns-boundary-policy", "vantage_class": "external"}},
		{check: "dns_version", proto: "tcp", deny: "dns.chaos_txt", args: map[string]any{"policy_id": "dns-boundary-policy", "vantage_class": "external"}},
		{check: "open_recursion_and_dns_version", proto: "udp", deny: "dns.recursion_probe", args: map[string]any{"policy_id": "dns-boundary-policy", "vantage_class": "external"}},
		{check: "transfer", proto: "tcp", deny: "dns.axfr_summary", args: map[string]any{"zone_name": zone, "vantage_class": "external", "disallow_axfr": true}},
		{check: "dnssec_ds_mismatch", proto: "udp", deny: "dns.ds_check", args: map[string]any{"zone_name": zone, "vantage_class": "external", "trust_anchor_ds": dsWrong, "ds_validated": true}},
		{check: "zonemd_failure", proto: "tcp", deny: "dns.zonemd_verify", args: map[string]any{"zone_name": zone, "vantage_class": "internal", "zonemd_authenticated": true}},
	} {
		t.Run("opt-in "+tc.check+" fails closed without its capability", func(t *testing.T) {
			handler := func(req dnsmessage.Message, _ []byte) []byte {
				t.Errorf("check %s sent a DNS query without its capability", tc.check)
				return nil
			}
			var ip string
			var port uint16
			var hits interface{ Load() int32 }
			if tc.proto == "tcp" {
				ip, port, hits = startLoopbackTCPDNS(t, handler)
			} else {
				ip, port, hits = startLoopbackUDPDNS(t, handler)
			}
			args := map[string]any{"check": tc.check, "endpoint_ip": ip, "endpoint_port": int64(port)}
			for k, v := range tc.args {
				args[k] = v
			}
			task := sdk.Task{
				Target:       sdk.Target{IP: ip, Host: ip, Port: port, Protocol: tc.proto, State: "open", Service: "domain"},
				Script:       sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: args},
				Capabilities: []string{"dns.dnssec_rrset"},
			}
			var result sdk.Result
			if err := runner.engine.Run(ctx, []sdk.Task{task}, func(out sdk.Result) error {
				result = out
				return nil
			}); err == nil {
				t.Fatal("expected the engine to report the denied capability")
			}
			if result.Status != sdk.Failed || result.Verdict != sdk.Unknown ||
				!strings.Contains(result.Error, fmt.Sprintf("capability %q denied", tc.deny)) {
				t.Fatalf("status=%s verdict=%s error=%q", result.Status, result.Verdict, result.Error)
			}
			if hits.Load() != 0 {
				t.Fatalf("fail-closed check sent %d DNS queries", hits.Load())
			}
			if records := MapResult(module, result); len(records) != 0 {
				t.Fatalf("fail-closed check mapped records: %+v", records)
			}
		})
	}
}
