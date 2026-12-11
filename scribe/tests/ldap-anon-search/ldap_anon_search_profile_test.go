package scan

import (
	"context"
	"encoding/json"
	"fmt"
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
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type ldapAnonFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *ldapAnonFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *ldapAnonFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func encodeBER(tag byte, val []byte) []byte {
	n := len(val)
	var out []byte
	switch {
	case n < 0x80:
		out = append(out, tag, byte(n))
	case n <= 0xff:
		out = append(out, tag, 0x81, byte(n))
	default:
		out = append(out, tag, 0x82, byte(n>>8), byte(n))
	}
	return append(out, val...)
}

func readBEREnvelope(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	tag := hdr[0]
	var length int
	if hdr[1]&0x80 == 0 {
		length = int(hdr[1])
	} else {
		numOctets := int(hdr[1] & 0x7f)
		if numOctets == 0 || numOctets > 2 {
			return 0, nil, fmt.Errorf("unsupported BER length octets %d", numOctets)
		}
		lenBuf := make([]byte, numOctets)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return 0, nil, err
		}
		for _, b := range lenBuf {
			length = (length << 8) | int(b)
		}
	}
	if length > 8192 {
		return 0, nil, fmt.Errorf("BER payload too large: %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return tag, body, nil
}

func takeBERField(buf *[]byte, expectedTag byte) ([]byte, bool) {
	if len(*buf) < 2 || (*buf)[0] != expectedTag {
		return nil, false
	}
	b := (*buf)[1]
	pos := 2
	var length int
	if b&0x80 == 0 {
		length = int(b)
	} else {
		numOctets := int(b & 0x7f)
		if numOctets == 0 || numOctets > 2 || pos+numOctets > len(*buf) {
			return nil, false
		}
		for i := 0; i < numOctets; i++ {
			length = (length << 8) | int((*buf)[pos+i])
		}
		pos += numOctets
	}
	if pos+length > len(*buf) {
		return nil, false
	}
	val := (*buf)[pos : pos+length]
	*buf = (*buf)[pos+length:]
	return val, true
}

func extractSearchBaseDN(envelope []byte) (string, bool) {
	rem := envelope
	if _, ok := takeBERField(&rem, 0x02); !ok {
		return "", false
	}
	reqBody, ok := takeBERField(&rem, 0x63)
	if !ok {
		return "", false
	}
	dn, ok := takeBERField(&reqBody, 0x04)
	if !ok {
		return "", false
	}
	return string(dn), true
}

type mockLDAPAttr struct {
	name string
	vals []string
}

func buildLDAPSearchEntry(dn string, attrs []mockLDAPAttr) []byte {
	var attrSeq []byte
	for _, a := range attrs {
		var vals []byte
		for _, v := range a.vals {
			vals = append(vals, encodeBER(0x04, []byte(v))...)
		}
		var pa []byte
		pa = append(pa, encodeBER(0x04, []byte(a.name))...)
		pa = append(pa, encodeBER(0x31, vals)...)
		attrSeq = append(attrSeq, encodeBER(0x30, pa)...)
	}
	var entry []byte
	entry = append(entry, encodeBER(0x04, []byte(dn))...)
	entry = append(entry, encodeBER(0x30, attrSeq)...)
	var msg []byte
	msg = append(msg, 0x02, 0x01, 0x01)
	msg = append(msg, encodeBER(0x64, entry)...)
	return encodeBER(0x30, msg)
}

func buildLDAPSearchDone(code byte, matchedDN, diag string) []byte {
	var done []byte
	done = append(done, 0x0a, 0x01, code)
	done = append(done, encodeBER(0x04, []byte(matchedDN))...)
	done = append(done, encodeBER(0x04, []byte(diag))...)
	var msg []byte
	msg = append(msg, 0x02, 0x01, 0x01)
	msg = append(msg, encodeBER(0x65, done)...)
	return encodeBER(0x30, msg)
}

func startMockLDAPServer(t *testing.T, handler func(conn net.Conn)) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				handler(c)
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func evalLDAPDirectVerdict(t *testing.T, catalog *scribe.Catalog, target sdk.Target, args map[string]any) sdk.Result {
	t.Helper()
	mod, ok := catalog.Lookup("ldap-anon-search")
	if !ok {
		t.Fatal("ldap-anon-search not found in catalog")
	}
	httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	funcs := scribe.Functions(httpClient)
	rt, err := lua54.NewNative(lua54.Options{
		Limits:    lua54.Limits{CPU: 10_000_000, Memory: 32 << 20, Timeout: 10 * time.Second},
		Functions: funcs,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := sdk.New(sdk.Options{Concurrency: 1, HostConcurrency: 1, ScriptTimeout: 10 * time.Second}, rt)
	if err != nil {
		t.Fatal(err)
	}
	grants := make([]string, 0, len(funcs))
	for name := range funcs {
		grants = append(grants, name)
	}
	var got sdk.Result
	err = eng.Run(context.Background(), []sdk.Task{{
		Script:       sdk.Script{ID: mod.ID, Dialect: sdk.Sirius, Source: mod.Source, Args: args},
		Target:       target,
		Capabilities: grants,
	}}, func(r sdk.Result) error {
		got = r
		return nil
	})
	if err != nil {
		t.Fatalf("direct sdk run failed: %v", err)
	}
	return got
}

func TestLDAPAnonSearchSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("LDAP_ANON_SEARCH_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	positiveHandler := func(dnSeen *atomic.Value) func(net.Conn) {
		return func(c net.Conn) {
			tag, env, err := readBEREnvelope(c)
			if err != nil || tag != 0x30 {
				return
			}
			if dn, ok := extractSearchBaseDN(env); ok && dnSeen != nil {
				dnSeen.Store(dn)
			}
			entry := buildLDAPSearchEntry("cn=alice,ou=users,dc=example,dc=com", []mockLDAPAttr{
				// Even if a non-compliant server sends secret values, they must never leak.
				{name: "mail", vals: []string{"alice.secret.salary999@example.com"}},
				{name: "employeeNumber", vals: []string{"CONFIDENTIAL-EMP-4242"}},
			})
			done := buildLDAPSearchDone(0, "cn=alice,ou=users,dc=example,dc=com", "SENSITIVE-DIAG-MSG")
			_, _ = c.Write(entry)
			_, _ = c.Write(done)
		}
	}

	attrAbsentHandler := func(c net.Conn) {
		if _, _, err := readBEREnvelope(c); err != nil {
			return
		}
		entry := buildLDAPSearchEntry("cn=alice,dc=example,dc=com", []mockLDAPAttr{
			{name: "cn", vals: nil},
		})
		done := buildLDAPSearchDone(0, "", "")
		_, _ = c.Write(entry)
		_, _ = c.Write(done)
	}

	deniedHandler := func(code byte) func(net.Conn) {
		return func(c net.Conn) {
			if _, _, err := readBEREnvelope(c); err != nil {
				return
			}
			_, _ = c.Write(buildLDAPSearchDone(code, "", "Anonymous bind disallowed"))
		}
	}

	for _, tc := range []struct {
		name               string
		useTLS             bool
		policyID           string
		vantage            string
		disallowAnon       bool
		baseDomain         string
		entryRDNValue      string
		entryRDNAttr       string
		containerOU        string
		protectedAttr      string
		wrongPort          bool
		forged             bool
		handler            func(*atomic.Value) func(net.Conn)
		wantVIDs           []string
		wantVerdict        sdk.Verdict
		wantReason         string
		wantBaseDN         string
		wantMinDials       int32
		wantMaxDials       int32
		checkDirectVerdict bool
	}{
		{
			name:          "positive anonymous read with container_ou",
			policyID:      "corp-ldap-acl-v1",
			vantage:       "internal",
			disallowAnon:  true,
			baseDomain:    "example.com",
			entryRDNValue: "alice",
			containerOU:   "users",
			protectedAttr: "mail",
			handler:       positiveHandler,
			wantVIDs:      []string{"SCRIBE-LDAP-ANON-SEARCH-LDAP-ANON-SEARCH"},
			wantVerdict:   sdk.Vulnerable,
			wantBaseDN:    "cn=alice,ou=users,dc=example,dc=com",
			wantMinDials:  1,
			wantMaxDials:  1,
		},
		{
			name:          "positive anonymous read without container_ou and custom entry_rdn_attr",
			policyID:      "corp-ldap-acl-v1",
			vantage:       "external",
			disallowAnon:  true,
			baseDomain:    "corp.example.test",
			entryRDNValue: "svc-audit",
			entryRDNAttr:  "uid",
			protectedAttr: "employeeNumber",
			handler:       positiveHandler,
			wantVIDs:      []string{"SCRIBE-LDAP-ANON-SEARCH-LDAP-ANON-SEARCH"},
			wantVerdict:   sdk.Vulnerable,
			wantBaseDN:    "uid=svc-audit,dc=corp,dc=example,dc=test",
			wantMinDials:  1,
			wantMaxDials:  1,
		},
		{
			name:               "clean insufficientAccessRights (50) yields not_vulnerable",
			policyID:           "corp-ldap-acl-v1",
			vantage:            "internal",
			disallowAnon:       true,
			baseDomain:         "example.com",
			entryRDNValue:      "alice",
			containerOU:        "users",
			protectedAttr:      "mail",
			handler:            func(*atomic.Value) func(net.Conn) { return deniedHandler(50) },
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "clean noSuchObject (32) yields not_vulnerable",
			policyID:           "corp-ldap-acl-v1",
			vantage:            "internal",
			disallowAnon:       true,
			baseDomain:         "example.com",
			entryRDNValue:      "alice",
			protectedAttr:      "mail",
			handler:            func(*atomic.Value) func(net.Conn) { return deniedHandler(32) },
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "clean matched entry without requested attribute yields not_vulnerable",
			policyID:           "corp-ldap-acl-v1",
			vantage:            "internal",
			disallowAnon:       true,
			baseDomain:         "example.com",
			entryRDNValue:      "alice",
			protectedAttr:      "mail",
			handler:            func(*atomic.Value) func(net.Conn) { return attrAbsentHandler },
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "clean disallow_anonymous_read=false suppresses finding",
			policyID:           "public-dir-v1",
			vantage:            "loopback",
			disallowAnon:       false,
			baseDomain:         "example.com",
			entryRDNValue:      "alice",
			containerOU:        "users",
			protectedAttr:      "mail",
			handler:            positiveHandler,
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive RootDSE supportedSASLMechanisms rejected pre-dial with zero dials",
			policyID:           "corp-ldap-acl-v1",
			vantage:            "internal",
			disallowAnon:       true,
			baseDomain:         "example.com",
			entryRDNValue:      "alice",
			protectedAttr:      "supportedSASLMechanisms",
			handler:            positiveHandler,
			wantVerdict:        sdk.Unknown,
			wantReason:         "rootdse_attribute_rejected",
			wantMinDials:       0,
			wantMaxDials:       0,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive RootDSE namingContexts mixed case rejected pre-dial with zero dials",
			policyID:           "corp-ldap-acl-v1",
			vantage:            "internal",
			disallowAnon:       true,
			baseDomain:         "example.com",
			entryRDNValue:      "alice",
			protectedAttr:      "NAMINGCONTEXTS",
			handler:            positiveHandler,
			wantVerdict:        sdk.Unknown,
			wantReason:         "rootdse_attribute_rejected",
			wantMinDials:       0,
			wantMaxDials:       0,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive bare IPv4 base_domain rejected pre-dial with zero dials",
			policyID:           "corp-ldap-acl-v1",
			vantage:            "internal",
			disallowAnon:       true,
			baseDomain:         "127.0.0.1",
			entryRDNValue:      "alice",
			protectedAttr:      "mail",
			handler:            positiveHandler,
			wantVerdict:        sdk.Unknown,
			wantReason:         "ip_literal_base_domain_rejected",
			wantMinDials:       0,
			wantMaxDials:       0,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive malformed non-LDAP reply yields unknown",
			policyID:           "corp-ldap-acl-v1",
			vantage:            "external",
			disallowAnon:       true,
			baseDomain:         "example.com",
			entryRDNValue:      "alice",
			protectedAttr:      "mail",
			handler:            func(*atomic.Value) func(net.Conn) { return func(c net.Conn) { _, _ = c.Write([]byte("NOT-LDAP")) } },
			wantVerdict:        sdk.Unknown,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:          "TLS target skipped with zero dials",
			useTLS:        true,
			policyID:      "corp-ldap-acl-v1",
			vantage:       "internal",
			disallowAnon:  true,
			baseDomain:    "example.com",
			entryRDNValue: "alice",
			protectedAttr: "mail",
			handler:       positiveHandler,
			wantMinDials:  0,
			wantMaxDials:  0,
		},
		{
			name:          "wrong endpoint port skipped with zero dials",
			policyID:      "corp-ldap-acl-v1",
			vantage:       "internal",
			disallowAnon:  true,
			baseDomain:    "example.com",
			entryRDNValue: "alice",
			protectedAttr: "mail",
			wrongPort:     true,
			handler:       positiveHandler,
			wantMinDials:  0,
			wantMaxDials:  0,
		},
		{
			name:          "forged undeclared policy arg rejected at admission",
			policyID:      "corp-ldap-acl-v1",
			vantage:       "internal",
			disallowAnon:  true,
			baseDomain:    "example.com",
			entryRDNValue: "alice",
			protectedAttr: "mail",
			forged:        true,
			handler:       positiveHandler,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			var dnSeen atomic.Value
			h := tc.handler(&dnSeen)
			port, closeServer := startMockLDAPServer(t, func(conn net.Conn) {
				dialCount.Add(1)
				h(conn)
			})
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startMockLDAPServer(t, func(conn net.Conn) {
				decoyHits.Add(1)
				positiveHandler(nil)(conn)
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:ldap-pol": encodeTestScan(t, activeTestScan("ldap-pol", 1))}}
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

			logger := &ldapAnonFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "ldap-pol", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := fmt.Sprintf(
				`,"policy_id":%q,"vantage_class":%q,"disallow_anonymous_read":%t,"base_domain":%q,"entry_rdn_value":%q,"protected_attribute":%q`,
				tc.policyID, tc.vantage, tc.disallowAnon, tc.baseDomain, tc.entryRDNValue, tc.protectedAttr,
			)
			if tc.entryRDNAttr != "" {
				extra += fmt.Sprintf(`,"entry_rdn_attr":%q`, tc.entryRDNAttr)
			}
			if tc.containerOU != "" {
				extra += fmt.Sprintf(`,"container_ou":%q`, tc.containerOU)
			}
			if tc.forged {
				extra += `,"attribute_present":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ldap-pol","name":"LDAP anon search","type":"custom",
				"enabled_scripts":["scribe:ldap-anon-search"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ldap-anon-search":{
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

			serviceName := "ldap"
			if tc.useTLS {
				serviceName = "ssl/ldap"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ldap"},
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
			if got := dialCount.Load(); got < tc.wantMinDials || got > tc.wantMaxDials {
				t.Fatalf("dial count = %d, want [%d..%d]", got, tc.wantMinDials, tc.wantMaxDials)
			}
			if tc.wantBaseDN != "" {
				if gotDN, _ := dnSeen.Load().(string); gotDN != tc.wantBaseDN {
					t.Fatalf("wire base_dn = %q, want %q", gotDN, tc.wantBaseDN)
				}
			}

			if tc.checkDirectVerdict {
				directArgs := map[string]any{
					"endpoint_ip":             "127.0.0.1",
					"endpoint_port":           int64(selectedPort),
					"policy_id":               tc.policyID,
					"vantage_class":           tc.vantage,
					"disallow_anonymous_read": tc.disallowAnon,
					"base_domain":             tc.baseDomain,
					"entry_rdn_value":         tc.entryRDNValue,
					"protected_attribute":     tc.protectedAttr,
				}
				if tc.entryRDNAttr != "" {
					directArgs["entry_rdn_attr"] = tc.entryRDNAttr
				}
				if tc.containerOU != "" {
					directArgs["container_ou"] = tc.containerOU
				}
				res := evalLDAPDirectVerdict(t, catalog, sdk.Target{
					Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(port),
					Protocol: "tcp", State: "open", TLS: tc.useTLS,
				}, directArgs)
				if tc.wantVerdict == sdk.NotVulnerable {
					cleanOK := (res.Status == sdk.Completed && res.Verdict == sdk.NotVulnerable) ||
						(res.Status == sdk.Skipped && strings.Contains(res.Output.SkipReason, "clean verdict"))
					if !cleanOK {
						t.Fatalf("direct clean result = status:%v verdict:%q reason:%q data:%#v, want not_vulnerable",
							res.Status, res.Verdict, res.Output.SkipReason, res.Output.Data)
					}
				} else {
					if res.Status != sdk.Completed {
						t.Fatalf("direct status = %v, want completed (err=%s skip=%q)", res.Status, res.Error, res.Output.SkipReason)
					}
					if res.Verdict != tc.wantVerdict {
						t.Fatalf("direct verdict = %q, want %q (data=%#v)", res.Verdict, tc.wantVerdict, res.Output.Data)
					}
					if tc.wantReason != "" {
						dataMap, _ := res.Output.Data.(map[string]any)
						if dataMap["reason"] != tc.wantReason {
							t.Fatalf("direct reason = %#v, want %q", dataMap["reason"], tc.wantReason)
						}
					}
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
			// Verify no LDAP attribute values, DNs, or diagnostic strings leaked anywhere.
			encodedStr := string(encoded)
			for _, forbidden := range []string{"alice.secret.salary999", "CONFIDENTIAL-EMP-4242", "SENSITIVE-DIAG-MSG", "dc=example"} {
				if strings.Contains(encodedStr, forbidden) {
					t.Fatalf("submission leaked sensitive LDAP value %q: %s", forbidden, encodedStr)
				}
			}
			if len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("got %d vulns, want 1: %+v", len(req.Host.Vulnerabilities), req.Host.Vulnerabilities)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != "SCRIBE-LDAP-ANON-SEARCH-LDAP-ANON-SEARCH" || v.Severity != "medium" {
				t.Fatalf("unexpected VID/severity: %q / %q", v.VID, v.Severity)
			}
			dataBytes, err := json.Marshal(v.Metadata["data"])
			if err != nil {
				t.Fatal(err)
			}
			if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
				t.Fatalf("data size=%d validUTF8=%v", len(dataBytes), utf8.Valid(dataBytes))
			}
			fm, _ := v.Metadata["finding_metadata"].(map[string]any)
			if fm["condition_id"] != "SCRIBE-DIRECTORY-POLICY-LDAP-ANON-SEARCH" ||
				fm["attribute_class"] != tc.protectedAttr ||
				fm["policy_id"] != tc.policyID ||
				fm["vantage_class"] != tc.vantage ||
				fm["bind_state"] != "anonymous" ||
				fm["transport_encrypted"] != false {
				t.Fatalf("unexpected finding_metadata: %#v", fm)
			}
		})
	}
}

func TestLDAPAnonSearchFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("LDAP_ANON_SEARCH_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	var dialCount atomic.Int32
	port, closeServer := startMockLDAPServer(t, func(conn net.Conn) {
		dialCount.Add(1)
		if _, _, err := readBEREnvelope(conn); err != nil {
			return
		}
		_, _ = conn.Write(buildLDAPSearchEntry("cn=alice,dc=example,dc=com", []mockLDAPAttr{{name: "mail", vals: []string{"secret@example.com"}}}))
		_, _ = conn.Write(buildLDAPSearchDone(0, "", ""))
	})
	defer closeServer()

	kv := &fakeKVStore{data: map[string]string{"scan:ldap-fc": encodeTestScan(t, activeTestScan("ldap-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			submitted <- request
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	logger := &ldapAnonFixtureLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "ldap-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"ldap-fc","name":"LDAP fail closed","type":"custom",
		"enabled_scripts":["scribe:ldap-anon-search"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ldap-anon-search":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,
			"policy_id":"corp-ldap-v1","vantage_class":"internal",
			"disallow_anonymous_read":true,"base_domain":"example.com",
			"entry_rdn_value":"alice","protected_attribute":"mail"}}
	}`, port)
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	templates := NewTemplateManager(kv)
	if err := templates.CreateTemplate(ctx, &profile); err != nil {
		t.Fatal(err)
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.scribeSelection = plan.scribeSelection
	manager.scribePolicyArgs = plan.scribePolicyArgs

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "ldap"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	summary := logger.lastScribeResult()
	if summary == nil {
		t.Fatal("expected scribe execution summary")
	}
	unsupported, _ := summary["unsupported_modules"].([]string)
	if !slices.Contains(unsupported, "ldap-anon-search") {
		t.Fatalf("expected ldap-anon-search in unsupported_modules, got %#v", unsupported)
	}
	if records, _ := summary["records"].(int); records != 0 {
		t.Fatalf("fail-closed run recorded %d findings, want 0", records)
	}
	if failed, _ := summary["failed"].(int); failed > 0 {
		failures, _ := summary["failures"].([]string)
		if failed != 1 || len(failures) != 1 || !strings.Contains(failures[0], `capability "ldap.anon_search" denied`) {
			t.Fatalf("unexpected fail-closed failures: %#v", summary)
		}
	}
	if dialCount.Load() != 0 {
		t.Fatalf("fail-closed run dialed target %d times, want 0", dialCount.Load())
	}
	if len(submitted) != 0 {
		t.Fatalf("fail-closed run emitted unexpected finding: %+v", <-submitted)
	}

	// Forged undeclared arg must still be rejected at admission on main checkout.
	var forgedProfile Template
	forgedRaw := fmt.Appendf(nil, `{
		"id":"ldap-fc-forged","name":"LDAP forged","type":"custom",
		"enabled_scripts":["scribe:ldap-anon-search"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ldap-anon-search":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,
			"policy_id":"corp-ldap-v1","vantage_class":"internal",
			"disallow_anonymous_read":true,"base_domain":"example.com",
			"entry_rdn_value":"alice","protected_attribute":"mail","forged_key":true}}
	}`, port)
	if err := json.Unmarshal(forgedRaw, &forgedProfile); err != nil {
		t.Fatal(err)
	}
	if err := templates.CreateTemplate(ctx, &forgedProfile); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: forgedProfile.ID}, templates.GetTemplate, manager.scribeResolver(), nil); err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
		t.Fatalf("forged policy arg escaped admission: %v", err)
	}
}
