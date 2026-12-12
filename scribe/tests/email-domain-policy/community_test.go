package scribe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/SiriusScan/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPublishedEmailDomainPolicy(t *testing.T) {
	root := os.Getenv("EMAIL_DOMAIN_POLICY_REPO")
	if root == "" {
		t.Fatal("set EMAIL_DOMAIN_POLICY_REPO to the scripts checkout")
	}
	const id = "email-domain-policy"
	const prefix = "SCRIBE-EMAIL-DOMAIN-POLICY-"
	const sentinel = "PRIVATE-FIXTURE-SENTINEL"
	const mxSentinel = "secret-mx-sentinel.example.test"
	const ruaSentinel = "mailto:dmarc-private-sentinel@example.test"

	rsa512 := makeTestRSASPKIBase64(t, 512)
	rsa1023 := makeTestRSASPKIBase64(t, 1023)
	rsa1024 := makeTestRSASPKIBase64(t, 1024)
	rsa2048 := makeTestRSASPKIBase64(t, 2048)
	n512 := new(big.Int).Lsh(big.NewInt(1), 511)
	n512.SetBit(n512, 0, 1)
	pkcs1Raw := base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&rsa.PublicKey{N: n512, E: 65537}))
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecB64 := base64.StdEncoding.EncodeToString(ecDER)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edB64 := base64.StdEncoding.EncodeToString(edPub)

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
	if !ok || entry.Path != "scribe/email-domain-policy.lua" || entry.Hash != hex.EncodeToString(digest[:]) {
		t.Fatalf("registration path or hash does not match admitted module: %+v", entry)
	}
	// dns.dane_smtp_check backs only the opt-in check_dane SMTP endpoint; the
	// DNS checks exercised here use dns.query alone.
	if len(entry.Capabilities) != 2 || entry.Capabilities[0] != "dns.query" || entry.Capabilities[1] != "dns.dane_smtp_check" {
		t.Fatalf("unexpected capabilities: %+v", entry.Capabilities)
	}
	for _, check := range []struct {
		key, typ string
	}{
		{"mail_domain", "host"},
		{"policy_id", "identifier"},
		{"vantage_class", "enum"},
		{"check_spf", "boolean"},
		{"check_mx", "boolean"},
		{"require_spf", "boolean"},
		{"require_dmarc_enforcement", "boolean"},
		{"dkim_selector", "identifier"},
		{"check_dane", "boolean"},
		{"dane_endpoint_ip", "host"},
		{"dane_endpoint_port", "integer"},
		{"dane_mail_host", "host"},
		{"dane_tlsa_record", "identifier"},
		{"dane_tlsa_record_rollover", "identifier"},
		{"dane_tlsa_dnssec_validated", "boolean"},
	} {
		rule, ok := entry.PolicyArgs[check.key].(map[string]any)
		if !ok || rule["type"] != check.typ {
			t.Fatalf("expected policy_arg %q type %q, got %#v", check.key, check.typ, entry.PolicyArgs[check.key])
		}
	}

	runner, err := NewRunner(catalog, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	type mxEntry struct {
		pref uint16
		exch string
	}
	type wantFinding struct {
		id            string
		policyKind    string
		effectiveMode string
		rrtype        string
		severity      string
		denialKind    string
		keyBits       int64
		selector      string
		observedOnly  bool
	}
	type dnsFixture struct {
		rcode         dnsmessage.RCode
		authoritative bool
		truncated     bool
		cname         string
		soaOwner      string
		nsOwner       string
		txt           [][]string
		mx            []mxEntry
	}

	buildAnswer := func(t *testing.T, req dnsmessage.Message, wantDomain, wantSelector string, f dnsFixture) []byte {
		t.Helper()
		if req.Header.RecursionDesired {
			t.Errorf("module sent RD=1 query for %s", req.Questions[0].Name.String())
		}
		qname := strings.ToLower(req.Questions[0].Name.String())
		wantDKIM := ""
		if wantSelector != "" {
			wantDKIM = strings.ToLower(wantSelector) + "._domainkey." + wantDomain + "."
		}
		if qname != wantDomain+"." && qname != "_dmarc."+wantDomain+"." && (wantDKIM == "" || qname != wantDKIM) {
			t.Errorf("unexpected DNS walk or query name: %s (want %s., _dmarc.%s., or %s)", qname, wantDomain, wantDomain, wantDKIM)
		}
		var answers []dnsmessage.Resource
		if f.cname != "" {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  req.Questions[0].Name,
					Type:  dnsmessage.TypeCNAME,
					Class: dnsmessage.ClassINET,
					TTL:   300,
				},
				Body: &dnsmessage.CNAMEResource{CNAME: mustDNSName(t, f.cname)},
			})
		}
		switch req.Questions[0].Type {
		case dnsmessage.TypeTXT:
			for _, chunks := range f.txt {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeTXT,
						Class: dnsmessage.ClassINET,
						TTL:   300,
					},
					Body: &dnsmessage.TXTResource{TXT: chunks},
				})
			}
		case dnsmessage.TypeMX:
			for _, m := range f.mx {
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeMX,
						Class: dnsmessage.ClassINET,
						TTL:   300,
					},
					Body: &dnsmessage.MXResource{Pref: m.pref, MX: mustDNSName(t, m.exch)},
				})
			}
		default:
			t.Errorf("unexpected query type: %v", req.Questions[0].Type)
		}
		var authorities []dnsmessage.Resource
		if f.soaOwner != "" {
			authorities = append(authorities, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  mustDNSName(t, f.soaOwner),
					Type:  dnsmessage.TypeSOA,
					Class: dnsmessage.ClassINET,
					TTL:   300,
				},
				Body: &dnsmessage.SOAResource{
					NS: mustDNSName(t, "ns1.example.test."), MBox: mustDNSName(t, "hostmaster.example.test."),
					Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 300,
				},
			})
		}
		if f.nsOwner != "" {
			authorities = append(authorities, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  mustDNSName(t, f.nsOwner),
					Type:  dnsmessage.TypeNS,
					Class: dnsmessage.ClassINET,
					TTL:   300,
				},
				Body: &dnsmessage.NSResource{NS: mustDNSName(t, "ns1.delegated.test.")},
			})
		}
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:            req.Header.ID,
				Response:      true,
				Authoritative: f.authoritative,
				Truncated:     f.truncated,
				RCode:         f.rcode,
			},
			Questions:   req.Questions,
			Answers:     answers,
			Authorities: authorities,
		}
		wire, err := resp.Pack()
		if err != nil {
			t.Errorf("pack reply: %v", err)
			return nil
		}
		return wire
	}

	basePolicy := map[string]any{
		"mail_domain":   "Example.TEST",
		"policy_id":     "mail-domain-baseline",
		"vantage_class": "loopback",
	}
	cleanNODATA := dnsFixture{authoritative: true, soaOwner: "example.test."}

	tests := []struct {
		name         string
		proto        string
		mailDomain   string
		selector     string
		noBasePolicy bool
		txt          dnsFixture
		dmarc        dnsFixture
		dkim         dnsFixture
		mx           dnsFixture
		argsOverride map[string]any
		wantQueries  int32
		want         []wantFinding
	}{
		// Positive cases for all 6 stable catalog IDs
		{
			name:  "positive SPF duplicate (UDP)",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt: [][]string{
					{"v=spf1 ip4:192.0.2.0/24 -all"},
					{"v=spf1 include:_spf.partner.test ~all"},
					{"verification=" + sentinel},
				},
			},
			mx:          dnsFixture{authoritative: true, mx: []mxEntry{{10, mxSentinel + "."}}},
			wantQueries: 2,
			want:        []wantFinding{{id: "SPF-DUPLICATE", policyKind: "spf", effectiveMode: "permerror", rrtype: "TXT", severity: "low"}},
		},
		{
			name:  "positive SPF duplicate suppresses SPF +all and SPF absent",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"v=spf1 +all"}, {"v=spf1 -all"}},
			},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
			want:         []wantFinding{{id: "SPF-DUPLICATE", policyKind: "spf", effectiveMode: "permerror", rrtype: "TXT", severity: "low"}},
		},
		{
			name:  "positive SPF explicit +all with local IPv4 prefix (UDP)",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"v=spf1 ip4:192.0.2.0/24 +all"}, {"note=" + sentinel}},
			},
			mx:          dnsFixture{authoritative: true, mx: []mxEntry{{10, mxSentinel + "."}}},
			wantQueries: 2,
			want:        []wantFinding{{id: "SPF-ALL", policyKind: "spf", effectiveMode: "+all", rrtype: "TXT", severity: "medium"}},
		},
		{
			name:        "positive SPF bare all (RFC 7208 default + qualifier)",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"V=SPF1 ip6:2001:db8::/32 all"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
			want:        []wantFinding{{id: "SPF-ALL", policyKind: "spf", effectiveMode: "+all", rrtype: "TXT", severity: "medium"}},
		},
		{
			name:        "positive SPF -ip4:0.0.0.0/0 +all still reachable by IPv6",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -ip4:0.0.0.0/0 +all"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
			want:        []wantFinding{{id: "SPF-ALL", policyKind: "spf", effectiveMode: "+all", rrtype: "TXT", severity: "medium"}},
		},
		{
			name:         "positive SPF absent via authoritative NODATA with covering SOA",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, soaOwner: "example.test."},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
			want:         []wantFinding{{id: "SPF-ABSENT", policyKind: "spf", effectiveMode: "none", rrtype: "TXT", severity: "low", denialKind: "nodata"}},
		},
		{
			name:         "positive SPF absent via authoritative NXDOMAIN with covering SOA",
			proto:        "udp",
			mailDomain:   "send.example.test",
			txt:          dnsFixture{authoritative: true, rcode: dnsmessage.RCodeNameError, soaOwner: "example.test."},
			mx:           dnsFixture{authoritative: true, rcode: dnsmessage.RCodeNameError, soaOwner: "example.test."},
			argsOverride: map[string]any{"mail_domain": "send.example.test", "require_spf": true},
			wantQueries:  2,
			want:         []wantFinding{{id: "SPF-ABSENT", policyKind: "spf", effectiveMode: "none", rrtype: "TXT", severity: "low", denialKind: "nxdomain"}},
		},
		{
			name:  "positive SPF absent via authoritative non-SPF TXT RRset",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"google-site-verification=" + sentinel}, {"v=spf10 -all"}},
			},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
			want:         []wantFinding{{id: "SPF-ABSENT", policyKind: "spf", effectiveMode: "none", rrtype: "TXT", severity: "low", denialKind: "non_spf_txt"}},
		},
		{
			name:  "positive DMARC monitor-only p=none under enforcement policy (UDP)",
			proto: "udp",
			txt:   dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc: dnsFixture{
				authoritative: true,
				txt: [][]string{
					{"v=DMARC1; ", "p=none; sp=reject; adkim=s; aspf=r; rua=" + ruaSentinel + ";"},
					{"note=" + sentinel},
				},
			},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
			want:         []wantFinding{{id: "DMARC-MONITOR", policyKind: "dmarc", effectiveMode: "none", rrtype: "TXT", severity: "low"}},
		},
		{
			name:     "positive DKIM short 512-bit RSA key multi-chunk (UDP)",
			proto:    "udp",
			selector: "s1",
			txt:      dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dkim: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"v=DKIM1; k=rsa; n=" + sentinel + "; p=" + rsa512[:40], rsa512[40:]}},
			},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"dkim_selector": "S1"},
			wantQueries:  3,
			want:         []wantFinding{{id: "DKIM-SHORT", policyKind: "dkim", effectiveMode: "short_rsa", rrtype: "TXT", severity: "medium", keyBits: 512, selector: "s1", observedOnly: true}},
		},
		{
			name:         "positive DKIM short 1023-bit RSA observed-only without policy_id (TCP)",
			proto:        "tcp",
			selector:     "202601.mail",
			noBasePolicy: true,
			dkim: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"p=" + rsa1023}},
			},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "202601.mail"},
			wantQueries:  1,
			want:         []wantFinding{{id: "DKIM-SHORT", policyKind: "dkim", effectiveMode: "short_rsa", rrtype: "TXT", severity: "medium", keyBits: 1023, selector: "202601.mail", observedOnly: true}},
		},
		{
			name:     "positive combined SPF absent, DMARC monitor, DKIM short, and MX null conflict (TCP)",
			proto:    "tcp",
			selector: "s1",
			txt:      dnsFixture{authoritative: true, soaOwner: "example.test."},
			dmarc: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"v=DMARC1; p=NONE; pct=100; rua=" + ruaSentinel}},
			},
			dkim: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"v=DKIM1; k=rsa; t=y; p=" + rsa512}},
			},
			mx: dnsFixture{
				authoritative: true,
				mx:            []mxEntry{{0, "."}, {20, mxSentinel + "."}},
			},
			argsOverride: map[string]any{"require_spf": true, "require_dmarc_enforcement": true, "dkim_selector": "s1"},
			wantQueries:  4,
			want: []wantFinding{
				{id: "SPF-ABSENT", policyKind: "spf", effectiveMode: "none", rrtype: "TXT", severity: "low", denialKind: "nodata"},
				{id: "DMARC-MONITOR", policyKind: "dmarc", effectiveMode: "none", rrtype: "TXT", severity: "low"},
				{id: "DKIM-SHORT", policyKind: "dkim", effectiveMode: "short_rsa", rrtype: "TXT", severity: "medium", keyBits: 512, selector: "s1", observedOnly: true},
				{id: "MX-NULL-CONFLICT", policyKind: "mx", effectiveMode: "null_mx_conflict", rrtype: "MX", severity: "low"},
			},
		},
		{
			name:  "positive MX null conflict (UDP)",
			proto: "udp",
			txt:   dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			mx: dnsFixture{
				authoritative: true,
				mx:            []mxEntry{{0, "."}, {10, mxSentinel + "."}},
			},
			wantQueries: 2,
			want:        []wantFinding{{id: "MX-NULL-CONFLICT", policyKind: "mx", effectiveMode: "null_mx_conflict", rrtype: "MX", severity: "low"}},
		},

		// Counterexamples & missing-evidence for DKIM-SHORT
		{
			name:         "counterexample DKIM 1024-bit RSA boundary is not short",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=rsa; p=" + rsa1024}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "counterexample DKIM 2048-bit RSA is not short",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=rsa; p=" + rsa2048[:200], rsa2048[200:]}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "counterexample DKIM revoked empty p= is not short",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=rsa; p="}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "counterexample DKIM non-RSA ed25519 key is not short",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=ed25519; p=" + edB64}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "missing-evidence DKIM CNAME alias yields unknown",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, cname: "s1._domainkey.provider.test.", txt: [][]string{{"v=DKIM1; k=rsa; p=" + rsa512}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "missing-evidence DKIM referral NS without SOA yields unknown",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: false, nsOwner: "_domainkey.example.test."},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "missing-evidence DKIM authoritative NODATA absent key yields unknown",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, soaOwner: "example.test."},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "missing-evidence DKIM multiple TXT records yields unknown",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=rsa; p=" + rsa512}, {"v=DKIM1; k=rsa; p=" + rsa1024}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "missing-evidence DKIM malformed raw PKCS1 yields unknown",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=rsa; p=" + pkcs1Raw}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "missing-evidence DKIM malformed ECDSA SPKI under k=rsa yields unknown",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=rsa; p=" + ecB64}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "missing-evidence DKIM non-email service s=other yields unknown",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=rsa; s=other; p=" + rsa512}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "missing-evidence DKIM unauthoritative and truncated yield unknown",
			proto:        "udp",
			selector:     "s1",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: false, truncated: true, txt: [][]string{{"v=DKIM1; k=rsa; p=" + rsa512}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1"},
			wantQueries:  1,
		},
		{
			name:         "invalid dkim_selector with trailing dot sends 0 queries",
			proto:        "udp",
			noBasePolicy: true,
			dkim:         dnsFixture{authoritative: true, txt: [][]string{{"v=DKIM1; k=rsa; p=" + rsa512}}},
			argsOverride: map[string]any{"mail_domain": "example.test", "dkim_selector": "s1."},
			wantQueries:  0,
		},

		// Counterexamples for SPF-ABSENT
		{
			name:        "counterexample SPF absent does not fire without require_spf",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, soaOwner: "example.test."},
			mx:          cleanNODATA,
			wantQueries: 2,
		},
		{
			name:         "counterexample SPF absent does not fire when SPF record exists",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
		},
		{
			name:         "counterexample SPF absent does not fire on malformed SPF record",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 badmech"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
		},
		{
			name:         "missing-evidence SPF absent stays unknown on referral NS without SOA",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, nsOwner: "example.test."},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
		},
		{
			name:         "missing-evidence SPF absent stays unknown on empty authority without SOA",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
		},
		{
			name:         "missing-evidence SPF absent stays unknown on non-covering SOA",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, soaOwner: "unrelated.test."},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
		},
		{
			name:         "missing-evidence SPF absent stays unknown on CNAME",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, cname: "alias.example.test."},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
		},
		{
			name:         "missing-evidence SPF absent stays unknown on SERVFAIL",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, rcode: dnsmessage.RCodeServerFailure},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_spf": true},
			wantQueries:  2,
		},

		// Counterexamples & missing-evidence for DMARC-MONITOR
		{
			name:        "counterexample DMARC p=none skipped when require_dmarc_enforcement is omitted",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:       dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=none"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
		},
		{
			name:         "counterexample DMARC enforcing p=reject with sp=none at exact domain",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=reject; sp=none"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "counterexample DMARC enforcing p=quarantine",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=quarantine; pct=100"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC authoritative NODATA on subdomain requires ancestry -> unknown",
			proto:        "udp",
			mailDomain:   "sub.example.test",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, soaOwner: "example.test."},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"mail_domain": "sub.example.test", "require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC authoritative NXDOMAIN requires ancestry -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, rcode: dnsmessage.RCodeNameError, soaOwner: "example.test."},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC multiple records -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=none"}, {"v=DMARC1; p=reject"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC malformed missing p tag -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; sp=none"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC malformed out-of-order p tag -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; rua=mailto:a@example.test; p=none"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC malformed duplicate p tag -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=none; p=reject"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC wrong version case v=dmarc1 ignored -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=dmarc1; p=none"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC psd=y record -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=none; psd=y"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC partial pct=0 on quarantine -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=quarantine; pct=0"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC RFC 9989 testing mode t=y on reject -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=reject; t=y"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC CNAME referral and SERVFAIL -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, cname: "dmarc.other.test.", txt: [][]string{{"v=DMARC1; p=none"}}},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC referral NS without SOA -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: false, nsOwner: "_dmarc.example.test."},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "missing-evidence DMARC SERVFAIL -> unknown",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			dmarc:        dnsFixture{authoritative: true, rcode: dnsmessage.RCodeServerFailure},
			mx:           cleanNODATA,
			argsOverride: map[string]any{"require_dmarc_enforcement": true},
			wantQueries:  3,
		},

		// Counterexamples for SPF-DUPLICATE & SPF-ALL (unreachable / ambiguous / permerror)
		{
			name:        "counterexample single SPF split across TXT chunks",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 ", "ip4:192.0.2.1 ", "-all"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
		},
		{
			name:        "counterexample unreachable +all after -all",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all +all"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
		},
		{
			name:        "counterexample unreachable +all after full IPv4 and IPv6 cover",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -ip4:0.0.0.0/0 -ip6:::/0 +all"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
		},
		{
			name:        "counterexample unreachable +all after split full-space cover",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -ip4:0.0.0.0/1 -ip4:128.0.0.0/1 -ip6:::/1 -ip6:8000::/1 +all"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
		},
		{
			name:        "counterexample earlier include unfollowed yields unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 include:_spf.other.test +all"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
		},
		{
			name:        "counterexample syntax error after +all yields unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all badmech"}}},
			mx:          cleanNODATA,
			wantQueries: 2,
		},

		// Counterexamples for MX-NULL-CONFLICT
		{
			name:        "counterexample standalone null MX",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			mx:          dnsFixture{authoritative: true, mx: []mxEntry{{0, "."}}},
			wantQueries: 2,
		},
		{
			name:        "counterexample pref-0 ordinary MX is not null MX",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			mx:          dnsFixture{authoritative: true, mx: []mxEntry{{0, "mx0.example.test."}, {10, mxSentinel + "."}}},
			wantQueries: 2,
		},
		{
			name:        "counterexample nonzero preference root MX is ambiguous",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all"}}},
			mx:          dnsFixture{authoritative: true, mx: []mxEntry{{10, "."}, {20, mxSentinel + "."}}},
			wantQueries: 2,
		},

		// Unauthoritative & truncated -> unknown
		{
			name:         "unauthoritative reply stays unknown for all checks",
			proto:        "udp",
			txt:          dnsFixture{authoritative: false, soaOwner: "example.test."},
			dmarc:        dnsFixture{authoritative: false, txt: [][]string{{"v=DMARC1; p=none"}}},
			mx:           dnsFixture{authoritative: false, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			argsOverride: map[string]any{"require_spf": true, "require_dmarc_enforcement": true},
			wantQueries:  3,
		},
		{
			name:         "truncated reply stays unknown without TCP fallback",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, truncated: true, txt: [][]string{{"v=spf1 +all"}}},
			dmarc:        dnsFixture{authoritative: true, truncated: true, txt: [][]string{{"v=DMARC1; p=none"}}},
			mx:           dnsFixture{authoritative: true, truncated: true, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			argsOverride: map[string]any{"require_spf": true, "require_dmarc_enforcement": true},
			wantQueries:  3,
		},

		// Selective request budget checks
		{
			name:         "DMARC-only sends 1 query",
			proto:        "udp",
			dmarc:        dnsFixture{authoritative: true, txt: [][]string{{"v=DMARC1; p=none"}}},
			argsOverride: map[string]any{"check_spf": false, "check_mx": false, "require_dmarc_enforcement": true},
			wantQueries:  1,
			want:         []wantFinding{{id: "DMARC-MONITOR", policyKind: "dmarc", effectiveMode: "none", rrtype: "TXT", severity: "low"}},
		},
		{
			name:         "forged records without valid mail_domain sends 0 queries",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, soaOwner: "example.test."},
			argsOverride: map[string]any{"mail_domain": "127.0.0.1", "require_spf": true, "require_dmarc_enforcement": true},
			wantQueries:  0,
		},
		{
			name:         "non-boolean require_spf sends 0 queries",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, soaOwner: "example.test."},
			argsOverride: map[string]any{"require_spf": "yes"},
			wantQueries:  0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wantDomain := tc.mailDomain
			if wantDomain == "" {
				wantDomain = "example.test"
			}
			handler := func(req dnsmessage.Message, _ []byte) []byte {
				qname := strings.ToLower(req.Questions[0].Name.String())
				if req.Questions[0].Type == dnsmessage.TypeTXT && qname == "_dmarc."+wantDomain+"." {
					return buildAnswer(t, req, wantDomain, tc.selector, tc.dmarc)
				}
				if req.Questions[0].Type == dnsmessage.TypeTXT && tc.selector != "" && qname == strings.ToLower(tc.selector)+"._domainkey."+wantDomain+"." {
					return buildAnswer(t, req, wantDomain, tc.selector, tc.dkim)
				}
				switch req.Questions[0].Type {
				case dnsmessage.TypeTXT:
					return buildAnswer(t, req, wantDomain, tc.selector, tc.txt)
				case dnsmessage.TypeMX:
					return buildAnswer(t, req, wantDomain, tc.selector, tc.mx)
				default:
					t.Errorf("unexpected qtype %v", req.Questions[0].Type)
					return nil
				}
			}
			var ip string
			var port uint16
			var counter interface{ Load() int32 }
			if tc.proto == "tcp" {
				ip, port, counter = startLoopbackTCPDNS(t, handler)
			} else {
				ip, port, counter = startLoopbackUDPDNS(t, handler)
			}
			args := map[string]any{
				"spf_records":       []any{"v=spf1 +all", "v=spf1 -all"},
				"dmarc_records":     []any{"v=DMARC1; p=none"},
				"dkim_records":      []any{"v=DKIM1; k=rsa; p=" + rsa512},
				"dkim_key_bits":     512,
				"mx_records":        []any{"0 .", "10 " + mxSentinel},
				"mta_sts_txt":       "v=STSv1; id=20261211T000000",
				"mta_sts_policy":    "version: STSv1\nmode: testing\nmx: " + mxSentinel + "\nmax_age: 86400\n",
				"mta_sts_mode":      "testing",
				"mta_sts_advertised": true,
				"dns_response":      map[string]any{"authoritative": true, "rcode": "NOERROR"},
				"raw_evidence":      sentinel,
				"records":           []any{sentinel},
				"findings":          []any{map[string]any{"id": "forged"}},
			}
			if !tc.noBasePolicy {
				for k, v := range basePolicy {
					args[k] = v
				}
			}
			for k, v := range tc.argsOverride {
				args[k] = v
			}
			facts := HostFacts{
				IP:       ip,
				Hostname: "ns1.fixture.invalid",
				Ports:    []PortFact{{Port: int(port), Protocol: tc.proto, State: "open", Service: "dns"}},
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
			data, _ := result.Output.Data.(map[string]any)
			assessment, _ := data["assessment"].(map[string]any)
			reason, _ := data["reason"].(map[string]any)
			outcome, _ := assessment["outcome"].(string)
			wantVerdict := sdk.Unknown
			if len(tc.want) > 0 {
				wantVerdict = sdk.Vulnerable
			} else if outcome == "not_matched" {
				wantVerdict = sdk.NotVulnerable
			}
			if result.Verdict != wantVerdict || assessment["verdict"] != string(wantVerdict) || reason["status"] != string(wantVerdict) {
				t.Fatalf("verdict=%s assessment.verdict=%v reason.status=%v outcome=%q want=%s",
					result.Verdict, assessment["verdict"], reason["status"], outcome, wantVerdict)
			}
			if got := counter.Load(); got != tc.wantQueries {
				t.Fatalf("DNS queries = %d, want %d", got, tc.wantQueries)
			}
			outJSON, err := json.Marshal(result.Output)
			if err != nil || strings.Contains(string(outJSON), sentinel) || strings.Contains(string(outJSON), mxSentinel) ||
				strings.Contains(string(outJSON), ruaSentinel) || strings.Contains(string(outJSON), rsa512[:24]) ||
				strings.Contains(string(outJSON), rsa1023[:24]) {
				t.Fatalf("output leaked fixture sentinel or raw key material: %s err=%v", outJSON, err)
			}
			records := MapResult(module, result)
			if len(records) != len(tc.want) {
				t.Fatalf("mapped records = %d (%+v), want %d (%+v)", len(records), records, len(tc.want), tc.want)
			}
			for i, w := range tc.want {
				rec := records[i]
				if rec.VID != prefix+w.id {
					t.Fatalf("VID = %s, want %s%s", rec.VID, prefix, w.id)
				}
				if rec.Severity != w.severity {
					t.Fatalf("severity = %s, want %s", rec.Severity, w.severity)
				}
				meta := rec.Metadata["finding_metadata"].(map[string]any)
				if w.observedOnly {
					if meta["policy_kind"] != w.policyKind ||
						meta["effective_mode"] != w.effectiveMode ||
						meta["scope"] != "selector" ||
						meta["mail_domain"] != wantDomain ||
						meta["selector"] != w.selector ||
						meta["rrset_complete"] != true ||
						meta["selector_supplied"] != true ||
						meta["key_bits"] != w.keyBits ||
						meta["key_algorithm"] != "rsa" ||
						meta["observation_complete"] != true ||
						meta["rrtype"] != w.rrtype ||
						meta["authoritative"] != true {
						t.Fatalf("unexpected DKIM typed finding_metadata: %#v", meta)
					}
				} else {
					if meta["policy_kind"] != w.policyKind ||
						meta["effective_mode"] != w.effectiveMode ||
						meta["scope"] != "mail_domain" ||
						meta["mail_domain"] != wantDomain ||
						meta["rrset_complete"] != true ||
						meta["selector_supplied"] != false ||
						meta["policy_id"] != "mail-domain-baseline" ||
						meta["vantage_class"] != "loopback" ||
						meta["policy_match"] != true ||
						meta["rrtype"] != w.rrtype ||
						meta["authoritative"] != true {
						t.Fatalf("unexpected typed finding_metadata: %#v", meta)
					}
					if w.denialKind != "" && meta["denial_kind"] != w.denialKind {
						t.Fatalf("denial_kind = %#v, want %q", meta["denial_kind"], w.denialKind)
					}
				}
				recJSON, err := json.Marshal(rec)
				if err != nil || strings.Contains(string(recJSON), sentinel) || strings.Contains(string(recJSON), mxSentinel) ||
					strings.Contains(string(recJSON), ruaSentinel) || strings.Contains(string(recJSON), rsa512[:24]) {
					t.Fatalf("mapped record leaked sentinel or raw key: %s err=%v", recJSON, err)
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
			Target:       sdk.Target{IP: ip, Host: ip, Port: port, Protocol: "tcp", State: "open", TLS: true},
			Script:       sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: basePolicy},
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

	t.Run("MTA-STS ranks 81 and 82 remain inconclusive on single-endpoint HTTPS or DNS controls", func(t *testing.T) {
		// Control 1: Loopback HTTPS policy server serving /.well-known/mta-sts.txt with
		// mode: testing cannot supply a live _mta-sts.<domain> TXT advertisement in the same
		// single-endpoint invocation and must not emit MTA-STS-TESTING or MTA-STS-INVALID.
		var httpsHits atomic.Int32
		stsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpsHits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("version: STSv1\nmode: testing\nmx: mail.example.test\nmax_age: 86400\n"))
		}))
		defer stsServer.Close()
		stsIP, stsPort := endpoint(t, stsServer)
		stsTask := sdk.Task{
			Target: sdk.Target{IP: stsIP, Host: "mta-sts.example.test", Port: stsPort, Protocol: "tcp", State: "open", TLS: true},
			Script: sdk.Script{
				ID: id, Dialect: sdk.Sirius, Source: module.Source,
				Args: map[string]any{
					"mail_domain":        "example.test",
					"policy_id":          "mail-domain-baseline",
					"vantage_class":      "loopback",
					"mta_sts_txt":        "v=STSv1; id=20261211T000000",
					"mta_sts_advertised": true,
				},
			},
			Capabilities: module.Capabilities,
		}
		var stsRes sdk.Result
		if err := runner.engine.Run(ctx, []sdk.Task{stsTask}, func(out sdk.Result) error {
			stsRes = out
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if stsRes.Status != sdk.Skipped || httpsHits.Load() != 0 || len(MapResult(module, stsRes)) != 0 {
			t.Fatalf("HTTPS control must stay skipped/inconclusive with 0 requests and 0 findings: status=%s hits=%d", stsRes.Status, httpsHits.Load())
		}

		// Control 2: Authoritative DNS server cannot fetch the authenticated HTTPS policy
		// document within single-endpoint confinement; both MTA-STS conditions stay unknown
		// and zero _mta-sts queries or MTA-STS findings are produced.
		ip, port, dnsHits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			qname := strings.ToLower(req.Questions[0].Name.String())
			if strings.HasPrefix(qname, "_mta-sts.") {
				t.Errorf("unexpected _mta-sts query when HTTPS policy fetch is out of single-endpoint scope: %s", qname)
			}
			return buildAnswer(t, req, "example.test", "", dnsFixture{authoritative: true, soaOwner: "example.test."})
		})
		dnsTask := sdk.Task{
			Target: sdk.Target{IP: ip, Host: "ns1.fixture.invalid", Port: port, Protocol: "udp", State: "open", Service: "dns"},
			Script: sdk.Script{
				ID: id, Dialect: sdk.Sirius, Source: module.Source,
				Args: map[string]any{
					"mail_domain":    "example.test",
					"policy_id":      "mail-domain-baseline",
					"vantage_class":  "loopback",
					"mta_sts_policy": "version: STSv1\nmode: testing\n",
				},
			},
			Capabilities: module.Capabilities,
		}
		var dnsRes sdk.Result
		if err := runner.engine.Run(ctx, []sdk.Task{dnsTask}, func(out sdk.Result) error {
			dnsRes = out
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if dnsRes.Status != sdk.Completed || dnsHits.Load() != 2 || len(MapResult(module, dnsRes)) != 0 {
			t.Fatalf("DNS control unexpected result: status=%s hits=%d findings=%d", dnsRes.Status, dnsHits.Load(), len(dnsRes.Output.Findings))
		}
		data := dnsRes.Output.Data.(map[string]any)
		conds := data["assessment"].(map[string]any)["observations"].(map[string]any)["conditions"].(map[string]any)
		if conds["mta_sts_invalid"] != "unknown" || conds["mta_sts_testing"] != "unknown" {
			t.Fatalf("expected mta_sts_invalid and mta_sts_testing unknown, got %#v", conds)
		}
	})

	t.Run("check_dane leaves DNS endpoint request count and verdict unchanged and sends no DANE traffic", func(t *testing.T) {
		ip, port, hits := startLoopbackUDPDNS(t, func(req dnsmessage.Message, _ []byte) []byte {
			return buildAnswer(t, req, "example.test", "", dnsFixture{authoritative: true, soaOwner: "example.test."})
		})
		daneArgs := map[string]any{
			"check_dane":                 true,
			"dane_endpoint_ip":           ip,
			"dane_endpoint_port":         int64(port) + 1,
			"dane_mail_host":             "mx1.example.test",
			"dane_tlsa_record":           "3-1-1-" + strings.Repeat("ab", 32),
			"dane_tlsa_dnssec_validated": true,
		}
		run := func(args map[string]any) (sdk.Result, int32) {
			hits.Store(0)
			var result sdk.Result
			task := sdk.Task{
				Target:       sdk.Target{IP: ip, Host: "ns1.fixture.invalid", Port: port, Protocol: "udp", State: "open", Service: "dns"},
				Script:       sdk.Script{ID: id, Dialect: sdk.Sirius, Source: module.Source, Args: args},
				Capabilities: module.Capabilities,
			}
			if err := runner.engine.Run(ctx, []sdk.Task{task}, func(out sdk.Result) error {
				result = out
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			return result, hits.Load()
		}
		observations := func(res sdk.Result) map[string]any {
			return res.Output.Data.(map[string]any)["assessment"].(map[string]any)["observations"].(map[string]any)
		}

		baseline, baseQueries := run(basePolicy)
		if baseline.Status != sdk.Completed || baseline.Verdict != sdk.NotVulnerable || baseQueries != 2 {
			t.Fatalf("baseline status=%s verdict=%s queries=%d", baseline.Status, baseline.Verdict, baseQueries)
		}
		if _, ok := observations(baseline)["dane"]; ok {
			t.Fatalf("default output gained a dane observation: %#v", observations(baseline))
		}
		if _, ok := observations(baseline)["conditions"].(map[string]any)["dane_bogus"]; ok {
			t.Fatalf("default output gained a dane_bogus condition: %#v", observations(baseline))
		}

		combined := map[string]any{}
		for k, v := range basePolicy {
			combined[k] = v
		}
		for k, v := range daneArgs {
			combined[k] = v
		}
		withDANE, daneQueries := run(combined)
		if withDANE.Status != sdk.Completed || withDANE.Verdict != baseline.Verdict || daneQueries != baseQueries ||
			len(MapResult(module, withDANE)) != 0 {
			t.Fatalf("check_dane changed DNS endpoint: status=%s verdict=%s queries=%d", withDANE.Status, withDANE.Verdict, daneQueries)
		}
		dane, _ := observations(withDANE)["dane"].(map[string]any)
		if dane["state"] != "not_evaluated" || dane["detail_code"] != "dane_endpoint_not_selected" {
			t.Fatalf("unexpected dane observation on DNS endpoint: %#v", dane)
		}
		baseIO, _ := json.Marshal(baseline.Output.Data.(map[string]any)["io"])
		daneIO, _ := json.Marshal(withDANE.Output.Data.(map[string]any)["io"])
		if string(baseIO) != string(daneIO) {
			t.Fatalf("io accounting changed: %s vs %s", baseIO, daneIO)
		}

		daneOnly := map[string]any{"mail_domain": "example.test"}
		for k, v := range daneArgs {
			daneOnly[k] = v
		}
		skipped, skipQueries := run(daneOnly)
		if skipped.Status != sdk.Skipped || skipQueries != 0 || len(MapResult(module, skipped)) != 0 {
			t.Fatalf("DANE-only selection must skip a non-pinned DNS endpoint: status=%s queries=%d", skipped.Status, skipQueries)
		}
	})
}
