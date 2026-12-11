package scribe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
	if len(entry.Capabilities) != 1 || entry.Capabilities[0] != "dns.query" {
		t.Fatalf("unexpected capabilities: %+v", entry.Capabilities)
	}
	if mailRule, ok := entry.PolicyArgs["mail_domain"].(map[string]any); !ok || mailRule["type"] != "host" {
		t.Fatalf("expected mail_domain policy_arg with type host, got %#v", entry.PolicyArgs["mail_domain"])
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
	}
	type dnsFixture struct {
		rcode         dnsmessage.RCode
		authoritative bool
		truncated     bool
		cname         string
		txt           [][]string
		mx            []mxEntry
	}

	buildAnswer := func(t *testing.T, req dnsmessage.Message, f dnsFixture) []byte {
		t.Helper()
		if req.Header.RecursionDesired {
			t.Errorf("module sent RD=1 query for %s", req.Questions[0].Name.String())
		}
		if !strings.EqualFold(req.Questions[0].Name.String(), "example.test.") {
			t.Errorf("unexpected DNS walk or query name: %s", req.Questions[0].Name.String())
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
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:            req.Header.ID,
				Response:      true,
				Authoritative: f.authoritative,
				Truncated:     f.truncated,
				RCode:         f.rcode,
			},
			Questions: req.Questions,
			Answers:   answers,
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

	tests := []struct {
		name         string
		proto        string
		txt          dnsFixture
		mx           dnsFixture
		argsOverride map[string]any
		wantQueries  int32
		want         []wantFinding
	}{
		// Positive cases for all 3 stable catalog IDs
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
			want:        []wantFinding{{"SPF-DUPLICATE", "spf", "permerror", "TXT", "low"}},
		},
		{
			name:  "positive SPF duplicate suppresses SPF +all (permerror takes precedence)",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt: [][]string{
					{"v=spf1 +all"},
					{"v=spf1 -all"},
				},
			},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
			want:        []wantFinding{{"SPF-DUPLICATE", "spf", "permerror", "TXT", "low"}},
		},
		{
			name:  "positive SPF explicit +all with local IPv4 prefix (UDP)",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt: [][]string{
					{"v=spf1 ip4:192.0.2.0/24 +all"},
					{"note=" + sentinel},
				},
			},
			mx:          dnsFixture{authoritative: true, mx: []mxEntry{{10, mxSentinel + "."}}},
			wantQueries: 2,
			want:        []wantFinding{{"SPF-ALL", "spf", "+all", "TXT", "medium"}},
		},
		{
			name:  "positive SPF bare all (RFC 7208 default + qualifier)",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"V=SPF1 ip6:2001:db8::/32 all"}},
			},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
			want:        []wantFinding{{"SPF-ALL", "spf", "+all", "TXT", "medium"}},
		},
		{
			name:  "positive SPF -ip4:0.0.0.0/0 +all still reachable by IPv6",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"v=spf1 -ip4:0.0.0.0/0 +all"}},
			},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
			want:        []wantFinding{{"SPF-ALL", "spf", "+all", "TXT", "medium"}},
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
			want:        []wantFinding{{"MX-NULL-CONFLICT", "mx", "null_mx_conflict", "MX", "low"}},
		},
		{
			name:  "positive combined SPF +all and MX null conflict (TCP)",
			proto: "tcp",
			txt:   dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all redirect=ignored.example.test"}}},
			mx: dnsFixture{
				authoritative: true,
				mx:            []mxEntry{{0, "."}, {20, mxSentinel + "."}},
			},
			wantQueries: 2,
			want: []wantFinding{
				{"SPF-ALL", "spf", "+all", "TXT", "medium"},
				{"MX-NULL-CONFLICT", "mx", "null_mx_conflict", "MX", "low"},
			},
		},

		// Counterexamples for SPF-DUPLICATE
		{
			name:  "counterexample single SPF split across TXT chunks",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt:           [][]string{{"v=spf1 ", "ip4:192.0.2.1 ", "-all"}},
			},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:  "counterexample v=spf10 and leading-space non-SPF TXT",
			proto: "udp",
			txt: dnsFixture{
				authoritative: true,
				txt: [][]string{
					{"v=spf1 -all"},
					{"v=spf10 +all"},
					{" v=spf1 +all"},
					{"google-site-verification=" + sentinel},
				},
			},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},

		// Counterexamples for SPF-ALL (unreachable / ambiguous / permerror)
		{
			name:        "counterexample unreachable +all after -all",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -all +all"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample unreachable +all after ~all",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 ~all +all"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample unreachable +all after ?all",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 ?all +all"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample unreachable +all after full IPv4 and IPv6 cover",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -ip4:0.0.0.0/0 -ip6:::/0 +all"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample unreachable +all after split full-space IPv4 and IPv6 cover",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -ip4:0.0.0.0/1 -ip4:128.0.0.0/1 -ip6:::/1 -ip6:8000::/1 +all"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample earlier include unfollowed yields unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 include:_spf.other.test +all"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample earlier exists unfollowed yields unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 -exists:%{i}.block.test +all"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample earlier a/mx unfollowed yields unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 a mx +all"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample redirect unfollowed yields unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 redirect=_spf.other.test"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample syntax error after +all yields unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all badmech"}}},
			mx:          dnsFixture{authoritative: true},
			wantQueries: 2,
		},
		{
			name:        "counterexample duplicate redirect yields unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all redirect=a.test redirect=b.test"}}},
			mx:          dnsFixture{authoritative: true},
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

		// Incomplete / unauthoritative / truncated / CNAME / non-NOERROR -> unknown
		{
			name:        "unauthoritative reply stays unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: false, txt: [][]string{{"v=spf1 +all"}}},
			mx:          dnsFixture{authoritative: false, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			wantQueries: 2,
		},
		{
			name:        "truncated reply stays unknown without TCP fallback",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, truncated: true, txt: [][]string{{"v=spf1 +all"}}},
			mx:          dnsFixture{authoritative: true, truncated: true, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			wantQueries: 2,
		},
		{
			name:        "CNAME answer stays unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, cname: "alias.example.test.", txt: [][]string{{"v=spf1 +all"}}},
			mx:          dnsFixture{authoritative: true, cname: "alias.example.test.", mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			wantQueries: 2,
		},
		{
			name:        "SERVFAIL and NXDOMAIN stay unknown",
			proto:       "udp",
			txt:         dnsFixture{authoritative: true, rcode: dnsmessage.RCodeServerFailure},
			mx:          dnsFixture{authoritative: true, rcode: dnsmessage.RCodeNameError},
			wantQueries: 2,
		},

		// Selective request budget checks
		{
			name:         "check_spf only sends 1 query",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all"}}},
			mx:           dnsFixture{authoritative: true, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			argsOverride: map[string]any{"check_spf": true, "check_mx": false},
			wantQueries:  1,
			want:         []wantFinding{{"SPF-ALL", "spf", "+all", "TXT", "medium"}},
		},
		{
			name:         "check_mx only sends 1 query",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all"}}},
			mx:           dnsFixture{authoritative: true, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			argsOverride: map[string]any{"check_spf": false, "check_mx": true},
			wantQueries:  1,
			want:         []wantFinding{{"MX-NULL-CONFLICT", "mx", "null_mx_conflict", "MX", "low"}},
		},

		// Forged / missing / invalid policy args send 0 queries and produce 0 findings
		{
			name:         "forged records without valid mail_domain sends 0 queries",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all"}}},
			mx:           dnsFixture{authoritative: true, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			argsOverride: map[string]any{"mail_domain": "127.0.0.1"},
			wantQueries:  0,
		},
		{
			name:         "missing policy_id sends 0 queries",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all"}}},
			mx:           dnsFixture{authoritative: true, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			argsOverride: map[string]any{"policy_id": ""},
			wantQueries:  0,
		},
		{
			name:         "invalid vantage_class sends 0 queries",
			proto:        "udp",
			txt:          dnsFixture{authoritative: true, txt: [][]string{{"v=spf1 +all"}}},
			mx:           dnsFixture{authoritative: true, mx: []mxEntry{{0, "."}, {10, mxSentinel + "."}}},
			argsOverride: map[string]any{"vantage_class": "untrusted"},
			wantQueries:  0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler := func(req dnsmessage.Message, _ []byte) []byte {
				switch req.Questions[0].Type {
				case dnsmessage.TypeTXT:
					return buildAnswer(t, req, tc.txt)
				case dnsmessage.TypeMX:
					return buildAnswer(t, req, tc.mx)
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
				"spf_records":  []any{"v=spf1 +all", "v=spf1 -all"},
				"mx_records":   []any{"0 .", "10 " + mxSentinel},
				"dns_response": map[string]any{"authoritative": true, "rcode": "NOERROR"},
				"raw_evidence": sentinel,
				"records":      []any{sentinel},
				"findings":     []any{map[string]any{"id": "forged"}},
			}
			for k, v := range basePolicy {
				args[k] = v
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
			if err != nil || result.Status != sdk.Completed || result.Verdict != sdk.Unknown {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if got := counter.Load(); got != tc.wantQueries {
				t.Fatalf("DNS queries = %d, want %d", got, tc.wantQueries)
			}
			outJSON, err := json.Marshal(result.Output)
			if err != nil || strings.Contains(string(outJSON), sentinel) || strings.Contains(string(outJSON), mxSentinel) {
				t.Fatalf("output leaked fixture sentinel or failed to marshal: %s err=%v", outJSON, err)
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
				if meta["policy_kind"] != w.policyKind ||
					meta["effective_mode"] != w.effectiveMode ||
					meta["scope"] != "mail_domain" ||
					meta["mail_domain"] != "example.test" ||
					meta["rrset_complete"] != true ||
					meta["selector_supplied"] != false ||
					meta["policy_id"] != "mail-domain-baseline" ||
					meta["vantage_class"] != "loopback" ||
					meta["policy_match"] != true ||
					meta["rrtype"] != w.rrtype ||
					meta["authoritative"] != true {
					t.Fatalf("unexpected typed finding_metadata: %#v", meta)
				}
				recJSON, err := json.Marshal(rec)
				if err != nil || strings.Contains(string(recJSON), sentinel) || strings.Contains(string(recJSON), mxSentinel) {
					t.Fatalf("mapped record leaked sentinel: %s err=%v", recJSON, err)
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
}
