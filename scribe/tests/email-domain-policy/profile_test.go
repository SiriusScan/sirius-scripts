package scan

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"golang.org/x/net/dns/dnsmessage"
)

// TestEmailDomainPolicySavedProfileRegression exercises the saved-profile
// scribe_policy_args admission path (SiriusScan/app-scanner#33) together with
// the bounded dns.query adapter (SiriusScan/app-scanner#40) and the registered
// email-domain-policy module on loopback UDP DNS.
func TestEmailDomainPolicySavedProfileRegression(t *testing.T) {
	root := os.Getenv("EMAIL_DOMAIN_POLICY_REPO")
	if root == "" {
		t.Fatal("set EMAIL_DOMAIN_POLICY_REPO to the scripts checkout")
	}
	ctx := context.Background()
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	resolver := &scribeRuntime{catalog: catalog, runner: runner}

	makeRSAB64 := func(bits int) string {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		n.Or(n, big.NewInt(0x55555555))
		n.SetBit(n, 0, 1)
		der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	rsa768 := makeRSAB64(768)
	rsa1024 := makeRSAB64(1024)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edB64 := base64.StdEncoding.EncodeToString(edPub)

	mustName := func(s string) dnsmessage.Name {
		n, err := dnsmessage.NewName(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	soa := func(owner string) dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: mustName(owner), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 300},
			Body: &dnsmessage.SOAResource{
				NS: mustName("ns1.example.test."), MBox: mustName("hostmaster.example.test."),
				Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 300,
			},
		}
	}
	ns := func(owner string) dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: mustName(owner), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 300},
			Body:   &dnsmessage.NSResource{NS: mustName("ns1.child.test.")},
		}
	}

	type scenario struct {
		name       string
		profile    string
		wantQuery  int32
		wantVIDs   []string
		wantModes  map[string]string
		wantDenial string
		wantBits   int64
		wantSel    string
	}

	// Single authoritative loopback UDP DNS server serving distinct domains per scenario.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var queries atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil {
				continue
			}
			if req.Header.RecursionDesired {
				t.Errorf("saved-profile invocation sent RD=1 query for %s", req.Questions[0].Name.String())
			}
			qname := strings.ToLower(req.Questions[0].Name.String())
			qtype := req.Questions[0].Type
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.Header.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeSuccess},
				Questions: req.Questions,
			}
			switch qname {
			case "_dmarc.empty.absent.test.", "_dmarc.absent.test.", "_dmarc.test.",
				"_dmarc.a.b.c.d.e.f.g.h.test.", "_dmarc.c.d.e.f.g.h.test.",
				"_dmarc.d.e.f.g.h.test.", "_dmarc.e.f.g.h.test.",
				"_dmarc.f.g.h.test.", "_dmarc.g.h.test.", "_dmarc.h.test.",
				"_dmarc.child.enforcing.example.test.", "_dmarc.child.referral.test.":
				resp.Authorities = []dnsmessage.Resource{soa("test.")}
			case "_dmarc.referral.test.":
				resp.Header.Authoritative = false
				resp.Authorities = []dnsmessage.Resource{ns("referral.test.")}
			case "positive.example.test.":
				if qtype == dnsmessage.TypeTXT {
					resp.Authorities = []dnsmessage.Resource{soa("example.test.")}
				} else {
					resp.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET},
						Body:   &dnsmessage.MXResource{Pref: 10, MX: mustName("mx1.example.test.")},
					}}
				}
			case "_dmarc.positive.example.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{"v=DMARC1; p=none; rua=mailto:private-sentinel@example.test"}},
				}}
			case "s768._domainkey.positive.example.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{"v=DKIM1; k=rsa; n=private-sentinel; p=" + rsa768}},
				}}
			case "enforcing.example.test.":
				if qtype == dnsmessage.TypeTXT {
					resp.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
						Body:   &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}},
					}}
				} else {
					resp.Authorities = []dnsmessage.Resource{soa("example.test.")}
				}
			case "_dmarc.enforcing.example.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{"v=DMARC1; p=reject; sp=none"}},
				}}
			case "s1024._domainkey.enforcing.example.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{"v=DKIM1; k=rsa; p=" + rsa1024}},
				}}
			case "revoked._domainkey.enforcing.example.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{"v=DKIM1; k=rsa; p="}},
				}}
			case "ed1._domainkey.enforcing.example.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{"v=DKIM1; k=ed25519; p=" + edB64}},
				}}
			case "missing.example.test.":
				if qtype == dnsmessage.TypeTXT {
					resp.Header.Authoritative = false
					resp.Authorities = []dnsmessage.Resource{ns("missing.example.test.")}
				} else {
					resp.Authorities = []dnsmessage.Resource{soa("example.test.")}
				}
			case "_dmarc.missing.example.test.":
				resp.Authorities = []dnsmessage.Resource{soa("example.test.")}
			case "alias._domainkey.missing.example.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.CNAMEResource{CNAME: mustName("alias._domainkey.vendor.test.")},
				}}
			default:
				t.Errorf("unexpected DNS walk/query name: %s", qname)
			}
			if wire, err := resp.Pack(); err == nil {
				_, _ = pc.WriteTo(wire, addr)
			}
		}
	}()
	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	facts := scribe.HostFacts{
		IP:    udpAddr.IP.String(),
		Ports: []scribe.PortFact{{Port: udpAddr.Port, Protocol: "udp", State: "open", Service: "dns"}},
	}

	for _, sc := range []scenario{
		{
			name: "DMARC discovery for a.b.c.d.e.f.g.h.test",
			profile: `{"id":"dmarc-discovery","enabled_scripts":["scribe:email-domain-policy"],
				"scribe_policy_args":{"email-domain-policy":{"mail_domain":"a.b.c.d.e.f.g.h.test","require_dmarc":true,
				"policy_id":"prod-sending-enforcement","vantage_class":"loopback","check_spf":false,"check_mx":false}}}`,
			wantQuery: 8,
			wantVIDs:  []string{"SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-ABSENT"},
			wantModes: map[string]string{"SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-ABSENT": "absent"},
		},
		{
			name: "DMARC discovery for child.referral.test",
			profile: `{"id":"dmarc-discovery","enabled_scripts":["scribe:email-domain-policy"],
				"scribe_policy_args":{"email-domain-policy":{"mail_domain":"child.referral.test","require_dmarc":true,
				"policy_id":"prod-sending-enforcement","vantage_class":"loopback","check_spf":false,"check_mx":false}}}`,
			wantQuery: 2,
		},
		{
			name: "DMARC discovery for child.enforcing.example.test",
			profile: `{"id":"dmarc-discovery","enabled_scripts":["scribe:email-domain-policy"],
				"scribe_policy_args":{"email-domain-policy":{"mail_domain":"child.enforcing.example.test","require_dmarc":true,
				"policy_id":"prod-sending-enforcement","vantage_class":"loopback","check_spf":false,"check_mx":false}}}`,
			wantQuery: 2,
		},
		{
			name: "DMARC discovery for empty.absent.test",
			profile: `{"id":"dmarc-discovery","enabled_scripts":["scribe:email-domain-policy"],
				"scribe_policy_args":{"email-domain-policy":{"mail_domain":"empty.absent.test","require_dmarc":true,
				"policy_id":"prod-sending-enforcement","vantage_class":"loopback","check_spf":false,"check_mx":false}}}`,
			wantQuery: 3,
			wantVIDs:  []string{"SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-ABSENT"},
			wantModes: map[string]string{"SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-ABSENT": "absent"},
		},
		{
			name: "positive saved profile triggers SPF-ABSENT and DMARC-MONITOR",
			profile: `{
				"id": "mail-enforce-profile",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "positive.example.test",
						"policy_id": "prod-sending-enforcement",
						"vantage_class": "loopback",
						"require_spf": true,
						"require_dmarc_enforcement": true
					}
				}
			}`,
			wantQuery: 3,
			wantVIDs:  []string{"SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ABSENT", "SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-MONITOR"},
			wantModes: map[string]string{
				"SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ABSENT":    "none",
				"SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-MONITOR": "none",
			},
			wantDenial: "nodata",
		},
		{
			name: "positive saved profile triggers observed-only DKIM-SHORT 768-bit RSA",
			profile: `{
				"id": "dkim-selector-profile",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "positive.example.test",
						"dkim_selector": "s768"
					}
				}
			}`,
			wantQuery: 1,
			wantVIDs:  []string{"SCRIBE-EMAIL-DOMAIN-POLICY-DKIM-SHORT"},
			wantModes: map[string]string{"SCRIBE-EMAIL-DOMAIN-POLICY-DKIM-SHORT": "short_rsa"},
			wantBits:  768,
			wantSel:   "s768",
		},
		{
			name: "positive saved profile triggers SPF-ABSENT, DMARC-MONITOR, and DKIM-SHORT together",
			profile: `{
				"id": "mail-full-profile",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "positive.example.test",
						"policy_id": "prod-sending-enforcement",
						"vantage_class": "loopback",
						"require_spf": true,
						"require_dmarc_enforcement": true,
						"dkim_selector": "s768"
					}
				}
			}`,
			wantQuery: 4,
			wantVIDs: []string{
				"SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ABSENT",
				"SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-MONITOR",
				"SCRIBE-EMAIL-DOMAIN-POLICY-DKIM-SHORT",
			},
			wantModes: map[string]string{
				"SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ABSENT":    "none",
				"SCRIBE-EMAIL-DOMAIN-POLICY-DMARC-MONITOR": "none",
				"SCRIBE-EMAIL-DOMAIN-POLICY-DKIM-SHORT":    "short_rsa",
			},
			wantDenial: "nodata",
			wantBits:   768,
			wantSel:    "s768",
		},
		{
			name: "negative saved profile with valid SPF, enforcing DMARC, and 1024-bit DKIM produces zero records",
			profile: `{
				"id": "mail-enforce-clean",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "enforcing.example.test",
						"policy_id": "prod-sending-enforcement",
						"vantage_class": "loopback",
						"require_spf": true,
						"require_dmarc_enforcement": true,
						"dkim_selector": "s1024"
					}
				}
			}`,
			wantQuery: 4,
		},
		{
			name: "negative saved profile with revoked DKIM key produces zero records",
			profile: `{
				"id": "dkim-revoked",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "enforcing.example.test",
						"dkim_selector": "revoked"
					}
				}
			}`,
			wantQuery: 1,
		},
		{
			name: "negative saved profile with Ed25519 non-RSA DKIM key produces zero records",
			profile: `{
				"id": "dkim-ed25519",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "enforcing.example.test",
						"dkim_selector": "ed1"
					}
				}
			}`,
			wantQuery: 1,
		},
		{
			name: "missing-evidence referral, ambiguous DMARC ancestry, and CNAME DKIM alias produce zero records",
			profile: `{
				"id": "mail-enforce-unknown",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "missing.example.test",
						"policy_id": "prod-sending-enforcement",
						"vantage_class": "loopback",
						"require_spf": true,
						"require_dmarc_enforcement": true,
						"dkim_selector": "alias"
					}
				}
			}`,
			wantQuery: 4,
		},
	} {
		t.Run(sc.name, func(t *testing.T) {
			queries.Store(0)
			var tmpl Template
			if err := json.Unmarshal([]byte(sc.profile), &tmpl); err != nil {
				t.Fatal(err)
			}
			plan := admit(t, tmpl, resolver)
			records, summary, err := runner.RunForHost(ctx, facts, scribe.Selection{
				IDs:        plan.scribeSelection,
				PolicyArgs: plan.scribePolicyArgs,
			})
			if err != nil || summary.Completed != 1 || summary.Failed != 0 || queries.Load() != sc.wantQuery {
				t.Fatalf("summary=%+v queries=%d (want %d) err=%v", summary, queries.Load(), sc.wantQuery, err)
			}
			if len(records) != len(sc.wantVIDs) {
				t.Fatalf("records=%d (%+v), want %v", len(records), records, sc.wantVIDs)
			}
			for i, wantVID := range sc.wantVIDs {
				rec := records[i]
				if rec.VID != wantVID {
					t.Fatalf("VID=%s, want %s", rec.VID, wantVID)
				}
				meta := rec.Metadata["finding_metadata"].(map[string]any)
				if wantVID == "SCRIBE-EMAIL-DOMAIN-POLICY-DKIM-SHORT" {
					if meta["policy_kind"] != "dkim" ||
						meta["effective_mode"] != "short_rsa" ||
						meta["scope"] != "selector" ||
						meta["selector"] != sc.wantSel ||
						meta["selector_supplied"] != true ||
						meta["key_bits"] != sc.wantBits ||
						meta["key_algorithm"] != "rsa" ||
						meta["observation_complete"] != true ||
						meta["rrset_complete"] != true ||
						meta["authoritative"] != true {
						t.Fatalf("unexpected DKIM finding_metadata: %#v", meta)
					}
				} else {
					if meta["effective_mode"] != sc.wantModes[wantVID] ||
						meta["policy_id"] != "prod-sending-enforcement" ||
						meta["vantage_class"] != "loopback" ||
						meta["policy_match"] != true ||
						meta["rrset_complete"] != true ||
						meta["authoritative"] != true {
						t.Fatalf("unexpected finding_metadata on %s: %#v", wantVID, meta)
					}
					if wantVID == "SCRIBE-EMAIL-DOMAIN-POLICY-SPF-ABSENT" && meta["denial_kind"] != sc.wantDenial {
						t.Fatalf("denial_kind=%#v, want %q", meta["denial_kind"], sc.wantDenial)
					}
				}
				raw, _ := json.Marshal(rec)
				if strings.Contains(string(raw), "private-sentinel") || strings.Contains(string(raw), rsa768[:24]) {
					t.Fatalf("record leaked private sentinel or raw key: %s", raw)
				}
			}
		})
	}

	// Admission rejects forged / invalid saved-profile arguments against trusted manifest schema.
	for _, tc := range []struct {
		name, args, want string
	}{
		{"forged dmarc_records", `{"mail_domain":"example.test","dmarc_records":"v=DMARC1; p=none"}`, "undeclared policy argument"},
		{"forged dkim_key_bits", `{"mail_domain":"example.test","dkim_selector":"s1","dkim_key_bits":512}`, "undeclared policy argument"},
		{"forged mta_sts_policy", `{"mail_domain":"example.test","policy_id":"p","vantage_class":"loopback","mta_sts_policy":"version: STSv1"}`, "undeclared policy argument"},
		{"forged mta_sts_txt", `{"mail_domain":"example.test","policy_id":"p","vantage_class":"loopback","mta_sts_txt":"v=STSv1; id=1"}`, "undeclared policy argument"},
		{"invalid mail_domain trailing dot", `{"mail_domain":"example.test.","policy_id":"p","vantage_class":"loopback","require_spf":true}`, "invalid value"},
		{"invalid dkim_selector spaces", `{"mail_domain":"example.test","dkim_selector":"bad selector"}`, "invalid value"},
		{"non-boolean require_dmarc_enforcement", `{"mail_domain":"example.test","policy_id":"p","vantage_class":"loopback","require_dmarc_enforcement":"yes"}`, "invalid value"},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			var bad Template
			raw := `{"id":"bad","enabled_scripts":["scribe:email-domain-policy"],"scribe_policy_args":{"email-domain-policy":` + tc.args + `}}`
			if err := json.Unmarshal([]byte(raw), &bad); err != nil {
				t.Fatal(err)
			}
			_, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "bad"},
				func(context.Context, string) (*Template, error) { return &bad, nil }, resolver, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("admission err = %v; want substring %q", err, tc.want)
			}
		})
	}
}
