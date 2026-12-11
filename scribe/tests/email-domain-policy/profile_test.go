package scan

import (
	"context"
	"encoding/json"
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
			case "positive.example.test.":
				// Authoritative NODATA for TXT -> SPF-ABSENT; clean MX.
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
			case "missing.example.test.":
				// Referral for TXT (no SOA) and NODATA for MX -> SPF unknown, MX clean.
				if qtype == dnsmessage.TypeTXT {
					resp.Header.Authoritative = false
					resp.Authorities = []dnsmessage.Resource{ns("missing.example.test.")}
				} else {
					resp.Authorities = []dnsmessage.Resource{soa("example.test.")}
				}
			case "_dmarc.missing.example.test.":
				// Authoritative NODATA at exact domain -> ambiguous ancestry -> unknown.
				resp.Authorities = []dnsmessage.Resource{soa("example.test.")}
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
			name: "negative saved profile with valid SPF and enforcing DMARC produces zero records",
			profile: `{
				"id": "mail-enforce-clean",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "enforcing.example.test",
						"policy_id": "prod-sending-enforcement",
						"vantage_class": "loopback",
						"require_spf": true,
						"require_dmarc_enforcement": true
					}
				}
			}`,
			wantQuery: 3,
		},
		{
			name: "missing-evidence referral and ambiguous DMARC ancestry produce zero records",
			profile: `{
				"id": "mail-enforce-unknown",
				"enabled_scripts": ["scribe:email-domain-policy"],
				"scribe_policy_args": {
					"email-domain-policy": {
						"mail_domain": "missing.example.test",
						"policy_id": "prod-sending-enforcement",
						"vantage_class": "loopback",
						"require_spf": true,
						"require_dmarc_enforcement": true
					}
				}
			}`,
			wantQuery: 3,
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
				raw, _ := json.Marshal(rec)
				if strings.Contains(string(raw), "private-sentinel") {
					t.Fatalf("record leaked private rua sentinel: %s", raw)
				}
			}
		})
	}

	// Admission rejects forged / invalid saved-profile arguments against trusted manifest schema.
	for _, tc := range []struct {
		name, args, want string
	}{
		{"forged dmarc_records", `{"mail_domain":"example.test","dmarc_records":"v=DMARC1; p=none"}`, "undeclared policy argument"},
		{"invalid mail_domain trailing dot", `{"mail_domain":"example.test.","policy_id":"p","vantage_class":"loopback","require_spf":true}`, "invalid value"},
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
